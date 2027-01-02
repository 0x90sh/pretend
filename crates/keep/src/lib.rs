//! Writes a complete state into bytes and reads it back, with shared values still shared. What the
//! state shares with its starting point is only referenced, so the reader needs the same starting
//! point.

use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

extern crate self as pretend_keep;

pub mod pack;
pub use pretend_keep_derive::Keep;

#[derive(Debug, Clone, Copy)]
pub struct Bad;
type Res<T> = Result<T, Bad>;

pub trait State: Sized {
    fn put(&self, o: &mut Out);
    fn get(i: &mut In) -> Res<Self>;
    fn put_all(v: &[Self], o: &mut Out) {
        v.iter().for_each(|x| x.put(o))
    }

    fn get_all(i: &mut In, n: usize) -> Res<Vec<Self>> {
        (0..n).map(|_| Self::get(i)).collect()
    }
}

/// Checksum that detects changes. It is not cryptographic.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Sum(pub u64, pub u64);
impl Sum {
    pub fn add(&mut self, b: &[u8]) {
        let mut one = |x: u64| {
            let m = (self.0 ^ x) as u128 * 0x9e37_79b9_7f4a_7c15_u128;
            self.0 = m as u64 ^ (m >> 64) as u64 ^ self.1.rotate_left(23);
            self.1 = (self.1 ^ x).wrapping_mul(0xd6e8_feb8_6659_fd93).rotate_left(31)
        };
        let mut words = b.chunks_exact(8);
        words.by_ref().for_each(|w| one(u64::from_le_bytes(w.try_into().unwrap())));
        let mut last = [0; 8];
        last[..words.remainder().len()].copy_from_slice(words.remainder());
        one(u64::from_le_bytes(last));
        one(b.len() as u64)
    }
}

const BLOCK: usize = 4096;
const WORDS: usize = BLOCK / 8;
const LOOK: usize = 64;
const LOOKS: [usize; 4] = [0, 1024, 2048, 3072];
fn mark(b: &[u8]) -> Option<u64> {
    if b.iter().all(|x| *x == b[0]) {
        return None;
    }
    let mut s = Sum::default();
    s.add(b);
    Some(s.0)
}

type Load = Box<dyn Fn() -> Arc<Vec<u8>>>;

#[derive(Default)]
pub struct Start {
    all: Vec<Box<dyn Any>>,
    files: Vec<Load>,
    pub sum: Sum,
}

#[derive(Default)]
pub struct Out {
    bytes: Vec<u8>,
    /// By address and type, because Rust has a single address for all empty strings and lists.
    seen: HashMap<(usize, TypeId), usize>,
    files: HashMap<usize, usize>,
    read: BTreeMap<usize, (Arc<Vec<u8>>, bool)>,
    near: HashMap<u64, (usize, usize)>,
    walk: Option<Start>,
}

impl Out {
    pub fn after(start: &impl State) -> (Out, Start) {
        let mut o = Out { walk: Some(Start::default()), ..Out::default() };
        start.put(&mut o);
        let s = o.walk.take().unwrap();
        (o, s)
    }

    pub fn raw(&mut self, b: &[u8]) {
        match &mut self.walk {
            Some(s) => s.sum.add(b),
            None => self.bytes.extend_from_slice(b),
        }
    }

    pub fn count(&mut self, n: usize) {
        n.put(self)
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn done(self) -> Vec<u8> {
        self.bytes
    }

    pub fn file(&mut self, now: Option<&Arc<Vec<u8>>>, load: impl Fn() -> Arc<Vec<u8>> + 'static) {
        let Some(s) = &mut self.walk else { return };
        if let Some(b) = now {
            self.files.insert(Arc::as_ptr(b) as usize, s.files.len());
            self.read.insert(s.files.len(), (b.clone(), false));
        }
        s.files.push(Box::new(load))
    }

    fn name(&mut self, n: usize) {
        let (b, named) = self.read.get_mut(&n).unwrap();
        let first = !std::mem::replace(named, true);
        let mut s = Sum::default();
        if first {
            s.add(b)
        }
        (n, first).put(self);
        if first {
            (s.0, s.1).put(self)
        }
    }

    fn block(&mut self, b: &[u8]) {
        if self.near.is_empty() {
            for (n, (b, _)) in &self.read {
                let all = b.windows(LOOK).step_by(512).enumerate();
                self.near.extend(all.filter_map(|(i, b)| Some((mark(b)?, (n + 1, i * 512)))))
            }
        }
        let words = |b: &[u8]| -> [u64; WORDS] {
            std::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()))
        };
        let new = words(b);
        for at in LOOKS {
            let Some((file, p)) = mark(&b[at..at + LOOK]).and_then(|h| self.near.get(&h)).copied() else { continue };
            let from = if file == 0 { &self.bytes } else { &self.read[&(file - 1)].0 };
            let Some(old) = p.checked_sub(at).and_then(|p| from.get(p..p + BLOCK)) else { continue };
            let old = words(old);
            let other: Vec<usize> = (0..WORDS).filter(|i| old[*i] != new[*i]).collect();
            if other.len() > WORDS / 4 {
                continue;
            }
            self.count(if file == 0 { 1 } else { 2 });
            if file > 0 {
                self.name(file - 1)
            }
            (p - at, !other.is_empty()).put(self);
            if !other.is_empty() {
                let mut map = [0u8; WORDS / 8];
                other.iter().for_each(|i| map[i / 8] |= 1 << (i % 8));
                self.raw(&map);
                other.iter().for_each(|i| self.raw(&b[i * 8..i * 8 + 8]))
            }
            return;
        }
        self.count(0);
        let here = self.len();
        self.raw(b);
        self.near.extend(LOOKS.iter().filter_map(|at| Some((mark(&b[*at..at + LOOK])?, (0, here + at)))))
    }

    fn shared<T: ?Sized + 'static>(&mut self, a: &Arc<T>, inside: impl FnOnce(&mut Out)) {
        let at = Arc::as_ptr(a) as *const u8 as usize;
        let what = (at, TypeId::of::<T>());
        if let Some(n) = self.seen.get(&what) {
            return self.count(n + 2);
        }
        if let Some(n) = self.files.get(&at).copied().filter(|_| self.walk.is_none()) {
            self.count(1);
            return self.name(n);
        }
        self.count(0);
        inside(self);
        self.seen.insert(what, self.seen.len());
        if let Some(s) = &mut self.walk {
            s.all.push(Box::new(a.clone()))
        }
    }
}

/// How many lists and shared or boxed values may be inside of each other, so that damaged bytes cannot use
/// up the stack. The list of events of a long run is 1,600 deep.
const DEEPEST: u32 = 2000;

pub struct In<'a> {
    all: &'a [u8],
    bytes: &'a [u8],
    known: Start,
    deep: u32,
}

impl<'a> In<'a> {
    pub fn new(bytes: &'a [u8], start: Start) -> In<'a> {
        In { all: bytes, bytes, known: start, deep: 0 }
    }

    pub fn plain(bytes: &'a [u8]) -> In<'a> {
        In::new(bytes, Start::default())
    }

    pub fn raw(&mut self, n: usize) -> Res<&'a [u8]> {
        let (a, b) = self.bytes.split_at_checked(n).ok_or(Bad)?;
        self.bytes = b;
        Ok(a)
    }

    pub fn count(&mut self) -> Res<usize> {
        usize::get(self)
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn deeper<T>(&mut self, inside: impl FnOnce(&mut In<'a>) -> Res<T>) -> Res<T> {
        if self.deep == DEEPEST {
            return Err(Bad);
        }
        self.deep += 1;
        let r = inside(self);
        self.deep -= 1;
        r
    }

    fn file(&mut self) -> Res<Arc<Vec<u8>>> {
        let (n, first) = <(usize, bool)>::get(self)?;
        let b = self.known.files.get(n).ok_or(Bad)?();
        if first {
            let mut s = Sum::default();
            s.add(&b);
            if (s.0, s.1) != State::get(self)? {
                return Err(Bad);
            }
        }
        Ok(b)
    }

    fn block(&mut self, to: &mut Vec<u8>) -> Res<()> {
        let file = match self.count()? {
            0 => {
                to.extend_from_slice(self.raw(BLOCK)?);
                return Ok(());
            }
            1 => None,
            _ => Some(self.file()?),
        };
        let from = file.as_ref().map_or(self.all, |f| f);
        let (at, other) = <(usize, bool)>::get(self)?;
        let start = to.len();
        to.extend_from_slice(at.checked_add(BLOCK).and_then(|end| from.get(at..end)).ok_or(Bad)?);
        if other {
            let map = self.raw(WORDS / 8)?;
            for i in (0..WORDS).filter(|i| map[i / 8] >> (i % 8) & 1 != 0) {
                to[start + i * 8..][..8].copy_from_slice(self.raw(8)?)
            }
        }
        Ok(())
    }

    fn shared<T: ?Sized + 'static>(&mut self, inside: impl FnOnce(&mut In) -> Res<Arc<T>>) -> Res<Arc<T>> {
        match self.count()? {
            0 => {
                let a = self.deeper(inside)?;
                self.known.all.push(Box::new(a.clone()));
                Ok(a)
            }
            1 => {
                let b = self.file()?;
                (&b as &dyn Any).downcast_ref::<Arc<T>>().cloned().ok_or(Bad)
            }
            n => self.known.all.get(n - 2).and_then(|a| a.downcast_ref::<Arc<T>>()).cloned().ok_or(Bad),
        }
    }
}

macro_rules! fixed {
    ($($t:ty)*) => {$(impl State for $t {
        fn put(&self, o: &mut Out) {
            o.raw(&self.to_le_bytes())
        }

        fn get(i: &mut In) -> Res<$t> {
            Ok(<$t>::from_le_bytes(i.raw(size_of::<$t>())?.try_into().unwrap()))
        }
    })*};
}
fixed!(i8 u16 i16 f32 f64 u128 i128);
macro_rules! number {
    ($($t:ty as $u:ty),*) => {$(impl State for $t {
        fn put(&self, o: &mut Out) {
            let (mut v, mut b, mut n) = (*self as $u, [0u8; 10], 0);
            while v > 0x7f {
                b[n] = v as u8 | 0x80;
                v >>= 7;
                n += 1
            }
            b[n] = v as u8;
            o.raw(&b[..=n])
        }

        fn get(i: &mut In) -> Res<$t> {
            let mut v = 0u64;
            for n in 0..10 {
                let b = i.raw(1)?[0];
                v |= (b as u64 & 0x7f) << (n * 7);
                if b < 0x80 {
                    return Ok(v as $t);
                }
            }
            Err(Bad)
        }
    })*};
}
number!(u32 as u32, u64 as u64, usize as u64, i32 as u32, i64 as u64, isize as u64);

impl State for u8 {
    fn put(&self, o: &mut Out) {
        o.raw(&[*self])
    }

    fn get(i: &mut In) -> Res<u8> {
        Ok(i.raw(1)?[0])
    }

    fn put_all(v: &[u8], o: &mut Out) {
        if o.walk.is_some() {
            return o.raw(v);
        }
        let all = v.chunks_exact(BLOCK);
        let rest = all.remainder();
        all.for_each(|b| o.block(b));
        o.raw(rest)
    }

    fn get_all(i: &mut In, n: usize) -> Res<Vec<u8>> {
        // a corrupt length must not allocate all memory
        let mut v = Vec::with_capacity(n.min(1 << 20));
        for _ in 0..n / BLOCK {
            i.block(&mut v)?
        }
        v.extend_from_slice(i.raw(n % BLOCK)?);
        Ok(v)
    }
}

impl State for bool {
    fn put(&self, o: &mut Out) {
        (*self as u8).put(o)
    }

    fn get(i: &mut In) -> Res<bool> {
        Ok(u8::get(i)? != 0)
    }
}

impl State for char {
    fn put(&self, o: &mut Out) {
        (*self as u32).put(o)
    }

    fn get(i: &mut In) -> Res<char> {
        char::from_u32(u32::get(i)?).ok_or(Bad)
    }
}

fn put_slice<T: State>(v: &[T], o: &mut Out) {
    o.count(v.len());
    T::put_all(v, o)
}

impl<T: State, const N: usize> State for [T; N] {
    fn put(&self, o: &mut Out) {
        T::put_all(self, o)
    }

    fn get(i: &mut In) -> Res<[T; N]> {
        T::get_all(i, N)?.try_into().map_err(|_| Bad)
    }
}

impl<T: State> State for Vec<T> {
    fn put(&self, o: &mut Out) {
        put_slice(self, o)
    }

    fn get(i: &mut In) -> Res<Vec<T>> {
        let n = i.count()?;
        i.deeper(|i| T::get_all(i, n))
    }
}

impl<T: State> State for Box<[T]> {
    fn put(&self, o: &mut Out) {
        put_slice(self, o)
    }

    fn get(i: &mut In) -> Res<Box<[T]>> {
        Ok(Vec::get(i)?.into())
    }
}

impl<T: State> State for VecDeque<T> {
    fn put(&self, o: &mut Out) {
        o.count(self.len());
        self.iter().for_each(|x| x.put(o))
    }

    fn get(i: &mut In) -> Res<VecDeque<T>> {
        Ok(Vec::get(i)?.into())
    }
}

impl<T: State> State for Box<T> {
    fn put(&self, o: &mut Out) {
        (**self).put(o)
    }

    fn get(i: &mut In) -> Res<Box<T>> {
        Ok(Box::new(i.deeper(T::get)?))
    }
}

impl<T: State> State for Option<T> {
    fn put(&self, o: &mut Out) {
        self.is_some().put(o);
        if let Some(x) = self {
            x.put(o)
        }
    }

    fn get(i: &mut In) -> Res<Option<T>> {
        Ok(if bool::get(i)? { Some(T::get(i)?) } else { None })
    }
}

impl<T: State, E: State> State for Result<T, E> {
    fn put(&self, o: &mut Out) {
        self.is_ok().put(o);
        match self {
            Ok(x) => x.put(o),
            Err(x) => x.put(o),
        }
    }

    fn get(i: &mut In) -> Res<Result<T, E>> {
        Ok(if bool::get(i)? { Ok(T::get(i)?) } else { Err(E::get(i)?) })
    }
}

macro_rules! text {
    ($($t:ty: $s:ident => $as:expr, $from:expr;)*) => {$(impl State for $t {
        fn put(&self, o: &mut Out) {
            let $s = self;
            put_slice($as.as_bytes(), o)
        }

        fn get(i: &mut In) -> Res<$t> {
            let $s = String::from_utf8(Vec::get(i)?).map_err(|_| Bad)?;
            Ok($from)
        }
    })*};
}
text! {
    String: s => s, s;
    Cow<'static, str>: s => s, s.into();
    Box<str>: s => s, s.into();
    PathBuf: s => s.to_string_lossy(), s.into();
    &'static str: s => s, engine_text(s)?;
}

/// The emulator's own strings are names, so they are short and there are few.
const LONGEST_TEXT: usize = 256;
const MOST_TEXTS: usize = 4096;

/// Leaks every string once. The limits only matter for damaged bytes.
fn engine_text(s: String) -> Res<&'static str> {
    static ALL: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());
    let mut all = ALL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(t) = all.get(&*s) {
        return Ok(*t);
    }
    if s.len() > LONGEST_TEXT || all.len() >= MOST_TEXTS {
        return Err(Bad);
    }
    let t: &'static str = Box::leak(s.into());
    all.insert(t);
    Ok(t)
}

impl State for Arc<str> {
    fn put(&self, o: &mut Out) {
        o.shared(self, |o| put_slice(self.as_bytes(), o))
    }

    fn get(i: &mut In) -> Res<Arc<str>> {
        i.shared(|i| Ok(String::get(i)?.into()))
    }
}

impl<T: State + 'static> State for Arc<[T]> {
    fn put(&self, o: &mut Out) {
        o.shared(self, |o| put_slice(self, o))
    }

    fn get(i: &mut In) -> Res<Arc<[T]>> {
        i.shared(|i| Ok(Vec::get(i)?.into()))
    }
}

impl<T: State + 'static> State for Arc<T> {
    fn put(&self, o: &mut Out) {
        o.shared(self, |o| (**self).put(o))
    }

    fn get(i: &mut In) -> Res<Arc<T>> {
        i.shared(|i| Ok(Arc::new(T::get(i)?)))
    }
}

fn get_pairs<K: State, V: State, C: FromIterator<(K, V)>>(i: &mut In) -> Res<C> {
    let n = i.count()?;
    i.deeper(|i| (0..n).map(|_| <(K, V)>::get(i)).collect())
}

impl<K: State + Ord, V: State> State for BTreeMap<K, V> {
    fn put(&self, o: &mut Out) {
        o.count(self.len());
        for (k, v) in self {
            k.put(o);
            v.put(o)
        }
    }

    fn get(i: &mut In) -> Res<BTreeMap<K, V>> {
        get_pairs(i)
    }
}

impl<K: State + Ord> State for BTreeSet<K> {
    fn put(&self, o: &mut Out) {
        o.count(self.len());
        self.iter().for_each(|k| k.put(o))
    }

    fn get(i: &mut In) -> Res<BTreeSet<K>> {
        Ok(Vec::get(i)?.into_iter().collect())
    }
}
// sorted by key, so that equal states give equal bytes
impl<K: State + Ord + Hash, V: State> State for HashMap<K, V> {
    fn put(&self, o: &mut Out) {
        let mut all: Vec<(&K, &V)> = self.iter().collect();
        all.sort_by_key(|x| x.0);
        o.count(all.len());
        for (k, v) in all {
            k.put(o);
            v.put(o)
        }
    }

    fn get(i: &mut In) -> Res<HashMap<K, V>> {
        get_pairs(i)
    }
}

impl<K: State + Ord + Hash> State for HashSet<K> {
    fn put(&self, o: &mut Out) {
        let mut all: Vec<&K> = self.iter().collect();
        all.sort();
        o.count(all.len());
        all.iter().for_each(|k| k.put(o))
    }

    fn get(i: &mut In) -> Res<HashSet<K>> {
        Ok(Vec::get(i)?.into_iter().collect())
    }
}

macro_rules! tuple {
    ($($($n:ident $i:tt)*;)*) => {$(impl<$($n: State),*> State for ($($n,)*) {
        fn put(&self, _o: &mut Out) {
            $(self.$i.put(_o);)*
        }

        fn get(_i: &mut In) -> Res<Self> {
            Ok(($($n::get(_i)?,)*))
        }
    })*};
}
tuple! {
    ;
    A 0 B 1;
    A 0 B 1 C 2;
    A 0 B 1 C 2 D 3;
    A 0 B 1 C 2 D 3 E 4;
    A 0 B 1 C 2 D 3 E 4 F 5;
    A 0 B 1 C 2 D 3 E 4 F 5 G 6;
}

macro_rules! by_way {
    ($($t:ty: $x:ident => $to:expr, $from:expr;)*) => {$(impl State for $t {
        fn put(&self, o: &mut Out) {
            let $x = self;
            $to.put(o)
        }

        fn get(i: &mut In) -> Res<Self> {
            let $x = State::get(i)?;
            Ok($from)
        }
    })*};
}
by_way! {
    Duration: x => x.as_nanos().min(u64::MAX as u128) as u64, Duration::from_nanos(x);
    Ipv4Addr: x => x.octets(), <[u8; 4]>::into(x);
    Ipv6Addr: x => x.to_bits(), Ipv6Addr::from_bits(x);
    IpAddr: x => match x {
        IpAddr::V4(a) => (Some(*a), 0),
        IpAddr::V6(a) => (None, a.to_bits()),
    }, match x {
        (Some(a), _) => Ipv4Addr::into(a),
        (None, a) => IpAddr::V6(Ipv6Addr::from_bits(a)),
    };
    SocketAddr: x => match x {
        SocketAddr::V4(a) => (x.ip(), a.port(), 0, 0),
        SocketAddr::V6(a) => (x.ip(), a.port(), a.flowinfo(), a.scope_id()),
    }, match x {
        (IpAddr::V6(a), port, flow, scope) => SocketAddrV6::new(a, port, flow, scope).into(),
        (a, port, ..) => SocketAddr::new(a, port),
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Keep, Clone, Debug, PartialEq)]
    enum E {
        A,
        B(u32, Vec<(u8, i64)>),
        C { r#type: String, x: BTreeMap<u32, [u16; 3]> },
        D(N),
    }

    #[derive(Keep, Clone, Copy, Debug, PartialEq)]
    enum N {
        One = 4,
        Two = 2 + 7,
    }

    #[derive(Keep, Clone, Debug, PartialEq)]
    struct S {
        pub e: Vec<E>,
        pub(crate) a: Arc<Vec<u8>>,
        b: Arc<Vec<u8>>,
        t: &'static str,
        n: Arc<str>,
        x: Option<Box<S>>,
    }

    #[derive(Keep)]
    struct Unit;
    #[derive(Keep)]
    struct Two(Arc<Vec<u8>>, Unit);

    #[test]
    fn empty_texts_and_lists_are_not_mixed_up() {
        let all: (Arc<str>, Arc<[u8]>, Arc<[u64]>, Arc<str>) = Default::default();
        let (mut o, start) = Out::after(&all.0);
        all.put(&mut o);
        assert_eq!(<(Arc<str>, Arc<[u8]>, Arc<[u64]>, Arc<str>)>::get(&mut In::new(&o.done(), start)).unwrap(), all);
    }

    #[test]
    fn a_state_comes_back_as_it_was() {
        let start =
            S { e: vec![E::A], a: Arc::new(vec![1; 5000]), b: Arc::new(vec![]), t: "x", n: "y".into(), x: None };
        let mut now = start.clone();
        now.e = vec![
            E::C { r#type: "ä".into(), x: [(300, [1, 2, 3])].into() },
            E::D(N::Two),
            E::D(N::One),
            E::B(u32::MAX, vec![(1, -1), (2, i64::MIN)]),
        ];
        now.b = Arc::new(vec![7; 300]);
        now.x = Some(Box::new(now.clone()));
        now.t = "another";
        let (mut o, first) = Out::after(&start);
        now.put(&mut o);
        Two(now.b.clone(), Unit).put(&mut o);
        let b = o.done();
        assert!(b.len() > 300 && b.len() < 420, "{}", b.len());
        let again = || Out::after(&start).1;
        assert_eq!(first.sum, again().sum);
        let mut i = In::new(&b, again());
        let s = S::get(&mut i).unwrap();
        let two = Two::get(&mut i).unwrap();
        assert!(i.is_empty() && s == now);
        assert!(Arc::ptr_eq(&s.a, &start.a) && Arc::ptr_eq(&s.b, &s.x.unwrap().b) && Arc::ptr_eq(&s.b, &two.0));
        for n in 0..b.len() {
            let mut i = In::new(&b[..n], again());
            assert!(S::get(&mut i).is_err() || Two::get(&mut i).is_err());
        }
    }

    #[test]
    fn what_looks_like_something_else_is_its_difference() {
        let mut x = 1u64;
        let mut noise = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                    (x >> 40) as u8
                })
                .collect()
        };
        let file = File(Arc::new(noise(100_000)));
        let mut image = [vec![0; 4096], file.0[512 * 3..][..40_000].to_vec()].concat();
        (4096..40_000).step_by(700).for_each(|i| image[i] ^= 5);
        let heap = noise(3 * 4096 + 5);
        let mut later = heap.clone();
        later[4096..4106].fill(9);
        let state = (image, vec![heap, later], file.0.clone());
        let mut o = Out::after(&file).0;
        state.put(&mut o);
        let b = o.done();
        assert!(b.len() < 4096 + 3200 + 3 * 4096 + 2000, "{}", b.len());
        let mut i = In::new(&b, Out::after(&file).1);
        assert!(<(Vec<u8>, Vec<Vec<u8>>, Arc<Vec<u8>>)>::get(&mut i).unwrap() == state && i.is_empty());
    }

    #[derive(Keep)]
    struct Chain(Option<Arc<Chain>>);

    #[test]
    fn damaged_bytes_use_up_neither_stack_nor_memory() {
        let chain = |n: usize| [[1u8, 0].repeat(n), vec![0]].concat();
        let read = move |n: usize| Chain::get(&mut In::plain(&chain(n))).is_ok();
        // the thread of a connection has as much stack
        let work = move || (read(1700), read(1_000_000));
        let r = std::thread::Builder::new().stack_size(16 << 20).spawn(work).unwrap().join().unwrap();
        assert_eq!(r, (true, false));

        let text = |n: usize| {
            let mut o = Out::default();
            "t".repeat(n).put(&mut o);
            <&'static str>::get(&mut In::plain(&o.done())).is_ok()
        };
        assert!(text(LONGEST_TEXT) && !text(LONGEST_TEXT + 1));
    }

    struct File(Arc<Vec<u8>>);
    impl State for File {
        fn put(&self, o: &mut Out) {
            let b = self.0.clone();
            o.file(Some(&self.0), move || b.clone())
        }

        fn get(_: &mut In) -> Res<File> {
            Err(Bad)
        }
    }

    #[test]
    fn files_are_only_named() {
        struct F(Arc<Vec<u8>>, u8);
        impl State for F {
            fn put(&self, o: &mut Out) {
                let n = self.1;
                o.file(Some(&self.0), move || Arc::new(vec![n; 1000]))
            }
            fn get(_: &mut In) -> Res<F> {
                Err(Bad)
            }
        }
        let f = F(Arc::new(vec![3; 1000]), 3);
        let mut o = Out::after(&f).0;
        (f.0.clone(), f.0.clone()).put(&mut o);
        let b = o.done();
        assert!(b.len() < 40);
        type Two = (Arc<Vec<u8>>, Arc<Vec<u8>>);
        let two = Two::get(&mut In::new(&b, Out::after(&f).1)).unwrap();
        assert!(two.0 == f.0 && two.1 == f.0);
        assert!(Two::get(&mut In::new(&b, Out::after(&F(f.0, 4)).1)).is_err());
    }
}
