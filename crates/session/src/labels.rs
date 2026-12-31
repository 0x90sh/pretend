//! Labels: which bytes from outside influenced a value, tracked byte by byte while a range runs
//! again, rather too many than too few. A dependence through control flow alone stays invisible, so
//! the branches that depended on labels are listed as well.

use crate::origin::{answer, has_system, is_call};
use pretend_core::arch::uses::{self, How, New, Piece, Spot};
use pretend_core::arch::{Arch, WIDE};
use pretend_core::code::{Block, FxMap};
use pretend_core::cpu::{mask, reg, Seen, V};
use pretend_core::help::wide_places;
use pretend_core::interp::Observer;
use pretend_core::ir::{arg, Help, Op, Out, Pure, Term, K};
use pretend_core::shade::{Regset, Shades, FLAGS, X87};
use pretend_core::vec::wide::{self, Order, Own, What};
use pretend_core::vec::{handler, VOp};
use pretend_core::Cpu;
use pretend_os::machine::{Flow, Place, Watcher};
use pretend_os::Machine;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

/// A set of labels by number, 0 is the empty one. With the highest bit set it contains only the
/// label in the other bits, which is by far the most common kind.
pub type Id = u32;
const SINGLE: Id = 1 << 31;

pub struct Sets {
    list: Vec<Rc<[(u32, u32)]>>,
    /// Sets by a hash of their ranges. On a collision only the first one is found, and the other is
    /// merely not shared.
    by: FxMap<u64, Id>,
    unions: FxMap<u64, Id>,
    near: Box<[(u64, Id)]>,
    pub widened: bool,
    /// The most ranges a set may have. It shrinks the more work the sets cause, so that a long run
    /// stays fast.
    max: usize,
    work: usize,
    weight: usize,
    limit: usize,
}

const MAX_RANGES: usize = 512;
const MAX_WORK: usize = 5_000_000;
const NEAR: usize = 4096;
const MAX_WEIGHT: usize = 128 << 20;

impl Default for Sets {
    fn default() -> Self {
        let e: Rc<[(u32, u32)]> = Rc::new([]);
        Sets {
            list: vec![e],
            by: Default::default(),
            unions: Default::default(),
            near: vec![(0, 0); NEAR].into(),
            widened: false,
            max: MAX_RANGES,
            work: 0,
            weight: 0,
            limit: MAX_WEIGHT,
        }
    }
}

pub enum Ranges<'a> {
    One([(u32, u32); 1]),
    Many(&'a [(u32, u32)]),
}

impl std::ops::Deref for Ranges<'_> {
    type Target = [(u32, u32)];
    fn deref(&self) -> &[(u32, u32)] {
        match self {
            Ranges::One(a) => a,
            Ranges::Many(a) => a,
        }
    }
}

impl Sets {
    fn id(&mut self, mut v: Vec<(u32, u32)>) -> Id {
        self.work += v.len();
        if self.work > MAX_WORK && self.max > 8 {
            self.max /= 2;
            self.work = 0
        }
        if v.len() > self.max {
            let count = v.pop_if(|r| r.1 > COUNT);
            if v.len() > 1 {
                v = closer(v, self.max / 2)
            }
            v.extend(count);
            self.widened = true
        }
        if v.len() == 1 && v[0].1 == v[0].0 + 1 {
            return self.one(v[0].0);
        }
        if v.is_empty() {
            return 0;
        }
        let hash = v.iter().fold(v.len() as u64, |h, x| {
            (h.rotate_left(23) ^ (x.0 as u64) << 32 ^ x.1 as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        });
        let new = self.list.len() as Id;
        match self.by.entry(hash) {
            std::collections::hash_map::Entry::Occupied(i) if *self.list[*i.get() as usize] == *v => return *i.get(),
            std::collections::hash_map::Entry::Occupied(_) => {}
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(new);
            }
        }
        self.weight += 60 + 8 * v.len();
        self.list.push(v.into());
        new
    }

    pub fn all(&mut self, ids: &mut Vec<Id>) -> Id {
        ids.sort_unstable();
        ids.dedup();
        if ids.len() < 3 {
            return ids.iter().fold(0, |s, i| self.union(s, *i));
        }
        let mut v: Vec<(u32, u32)> = vec![];
        ids.iter().for_each(|i| v.extend_from_slice(&self.ranges(*i)));
        v.sort_unstable();
        let mut n = 0;
        for i in 1..v.len() {
            if v[i].0 <= v[n].1 {
                v[n].1 = v[n].1.max(v[i].1)
            } else {
                n += 1;
                v[n] = v[i]
            }
        }
        v.truncate(n + 1);
        self.id(v)
    }

    pub fn one(&self, label: u32) -> Id {
        label | SINGLE
    }

    #[inline]
    pub fn union(&mut self, a: Id, b: Id) -> Id {
        if a == b || b == 0 {
            return a;
        }
        if a == 0 {
            return b;
        }
        self.join(a.min(b), a.max(b))
    }

    fn join(&mut self, a: Id, b: Id) -> Id {
        let key = (a as u64) << 32 | b as u64;
        let slot = (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 52) as usize % NEAR;
        if self.near[slot].0 == key {
            return self.near[slot].1;
        }
        if let Some(i) = self.unions.get(&key) {
            self.near[slot] = (key, *i);
            return *i;
        }
        let (x, y) = (self.ranges(a), self.ranges(b));
        let part = if covers(&x, &y) {
            Some(a)
        } else if covers(&y, &x) {
            Some(b)
        } else {
            None
        };
        if let Some(r) = part {
            self.near[slot] = (key, r);
            return r;
        }
        let mut v: Vec<(u32, u32)> = Vec::with_capacity(x.len() + y.len());
        let (mut i, mut k) = (0, 0);
        while i < x.len() || k < y.len() {
            let n = if k >= y.len() || i < x.len() && x[i].0 <= y[k].0 {
                i += 1;
                x[i - 1]
            } else {
                k += 1;
                y[k - 1]
            };
            match v.last_mut() {
                Some(l) if n.0 <= l.1 => l.1 = l.1.max(n.1),
                _ => v.push(n),
            }
        }
        let r = self.id(v);
        if self.unions.len() > 1 << 20 {
            self.unions.clear()
        }
        self.unions.insert(key, r);
        self.near[slot] = (key, r);
        r
    }

    pub fn ranges(&self, i: Id) -> Ranges<'_> {
        if i & SINGLE != 0 {
            let l = i & !SINGLE;
            return Ranges::One([(l, l + 1)]);
        }
        Ranges::Many(&self.list[i as usize])
    }
}

fn closer(v: Vec<(u32, u32)>, n: usize) -> Vec<(u32, u32)> {
    let mut gaps: Vec<u32> = v.windows(2).map(|w| w[1].0 - w[0].1).collect();
    let k = v.len() - n.max(1);
    let (_, most, _) = gaps.select_nth_unstable(k - 1);
    let most = *most;
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(n);
    for r in v {
        match out.last_mut() {
            Some(l) if r.0 - l.1 <= most => l.1 = r.1,
            _ => out.push(r),
        }
    }
    out
}

fn covers(x: &[(u32, u32)], y: &[(u32, u32)]) -> bool {
    let mut i = 0;
    y.iter().all(|r| {
        if x.len() - i > 16 {
            i += x[i..].partition_point(|p| p.1 < r.1)
        } else {
            while i < x.len() && x[i].1 < r.1 {
                i += 1
            }
        }
        i < x.len() && x[i].0 <= r.0
    })
}

#[derive(Default)]
pub struct Kept(HashMap<(Place, u64), Shadow>);
impl Kept {
    pub fn get(&self, p: Place) -> Id {
        if self.0.is_empty() {
            return 0;
        }
        let at = offset(p);
        self.0.get(&(first_of(p), at >> 12)).map_or(0, |b| b[at as usize & 4095])
    }

    pub fn set(&mut self, p: Place, s: Id) {
        let at = offset(p);
        let k = (first_of(p), at >> 12);
        match self.0.get_mut(&k) {
            Some(b) => b[at as usize & 4095] = s,
            None if s != 0 => {
                let b = self.0.entry(k).or_insert_with(|| vec![0; 4096].into_boxed_slice().try_into().unwrap());
                b[at as usize & 4095] = s
            }
            None => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum From {
    Input,
    Typed,
    File(Option<String>),
    Net,
    /// What came in over one connection, from this position on.
    Stream(u32, u64),
    Random,
    Time,
    Args(Option<u32>),
    Env(Option<String>),
    Mem(u64, u64),
    Reg(u8, u8, u8),
    Vec(u8, u8, u8),
    /// Only the bytes from the first position to the last one, in characters for arguments.
    Only(Box<From>, u64, u64),
}

/// Which of `len` bytes from this place on are wanted, as first and end.
pub fn wanted(from: &[From], m: &Machine, p: Place, len: u64) -> Option<(u64, u64)> {
    let first = offset(p);
    let part = |x: &From| match x {
        From::Only(x, lo, hi) if wants(std::slice::from_ref(x), m, p) => {
            let (a, b) = ((*lo).max(first), hi.saturating_add(1).min(first + len));
            (a < b).then(|| (a - first, b - first))
        }
        From::Stream(s, lo) => match p {
            Place::Stream(t, _) if t == *s && first + len > *lo => Some((lo.saturating_sub(first), len)),
            _ => None,
        },
        x => wants(std::slice::from_ref(x), m, p).then_some((0, len)),
    };
    from.iter().filter_map(part).reduce(|a, b| (a.0.min(b.0), a.1.max(b.1)))
}

pub fn wants(from: &[From], m: &Machine, p: Place) -> bool {
    from.iter().any(|x| match (x, p) {
        (From::Only(x, ..), p) => wants(std::slice::from_ref(x), m, p),
        (From::Input, Place::Input(_)) | (From::Random, Place::Random) | (From::Time, Place::Time) => true,
        (From::Net, Place::Stream(..)) | (From::Typed, Place::Typed(_)) => true,
        (From::Stream(s, lo), Place::Stream(t, at)) => *s == t && at >= *lo,
        (From::File(None), Place::File(..)) => true,
        (From::File(Some(p)), Place::File(id, _)) => {
            let files = &m.sys.world.files;
            let path = files.path_of(id as usize as _);
            if files.fold {
                path.to_lowercase().contains(p.replace('\\', "/").trim_start_matches("./").to_lowercase().as_str())
            } else {
                path.contains(p.trim_start_matches("./"))
            }
        }
        _ => false,
    })
}

pub const VECTORS: u8 = 64;
/// The halves that belong to temporaries, which never outlive an instruction.
pub const TEMPORARY: u128 = 0xff << reg::V0 | 0xff << (reg::V0 as usize + reg::VECS);

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Source {
    Place(Place),
    Arg(u32, u64),
    Env(u32, u64),
    Mem(u64),
    Reg(u8, u64),
    Answer(u32, u32, u64),
    Length,
    /// Not a place, but how often a loop ran because of the others.
    Count,
}

/// The label for [`Source::Count`]. It is higher than all others and therefore always the last one.
const COUNT: u32 = SINGLE - 1;

/// The place of a use is its address, with the enclosing library call in the bits above, see
/// [`Labels::call`].
pub const CALLS: u32 = 48;
pub const PLACES: u64 = (1 << CALLS) - 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Use {
    Compare,
    Jump,
    Address,
    Leaves(Place),
}

#[derive(Clone, Debug)]
pub struct Row {
    pub times: u64,
    pub first: u64,
    pub last: u64,
    pub labels: Id,
    soon: Vec<Id>,
    last_labels: Id,
    pub values: [(u64, u64, u8); 2],
    pub pairs: Vec<(u64, u64)>,
    pub taken: u64,
    pub cc: u8,
    /// The uses by what they depended on, up to [`MOST_APART`] and one more. An interpreter compares
    /// different values with the same instruction.
    pub apart: Vec<Apart>,
}

impl Row {
    /// Adds what the same place did later.
    pub fn join(&mut self, later: Row) {
        self.times += later.times;
        self.taken += later.taken;
        self.last = self.last.max(later.last);
        self.values[1] = later.values[1];
        self.pairs.extend(later.pairs);
        self.pairs.truncate(MOST_PAIRS);
        if self.cc == 255 {
            self.cc = later.cc
        }
        // these labels belong to the part that they come from
        self.apart.clear()
    }
}

const MOST_PAIRS: usize = 40;

#[derive(Clone, Debug)]
pub struct Apart {
    pub labels: Id,
    pub first: u64,
    pub last: u64,
    pub times: u64,
    pub values: (u64, u64, u8),
    pub taken: bool,
}

pub const MOST_APART: usize = 16;

#[derive(Clone, Copy, Debug, Default)]
pub struct Asked {
    pub label: Id,
    pub pc: u64,
    pub at: u64,
    pub values: (u64, u64, u8),
    pub cc: u8,
}

#[derive(Clone, Copy, Default)]
struct Flags {
    label: Id,
    pc: u64,
    at: u64,
    a: u64,
    b: u64,
    sz: u8,
}

/// What the value of a register says about two others. Processors other than x86 keep the outcome of
/// a comparison in registers and calculate with it.
#[derive(Clone, Copy)]
struct Why {
    f: Flags,
    /// The outcomes that make it nonzero, as bits: 1 less, 2 equal, 4 greater.
    when: u8,
    signed: bool,
    how: Way,
    told: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Truth,
    Difference,
    Field,
    Choice,
}

impl Why {
    fn cc(&self) -> u8 {
        let more = |n: u8| if self.signed { n } else { 0 };
        match self.when {
            1 => 2 + more(10),
            2 => 4,
            3 => 6 + more(8),
            4 => 7 + more(8),
            5 => 5,
            6 => 3 + more(10),
            _ => 255,
        }
    }

    fn same(&self, o: &Why) -> bool {
        self.f.pc == o.f.pc && self.f.at == o.f.at
    }
}

#[derive(Clone)]
struct Set {
    r: [[Id; 8]; reg::COUNT],
    v: [[Id; 32]; reg::HALVES],
    x: Id,
    aside: FxMap<u8, [Id; 8]>,
    system: Id,
    flags: Flags,
    why: FxMap<u8, Why>,
}

impl Default for Set {
    fn default() -> Self {
        Set {
            r: [[0; 8]; reg::COUNT],
            v: [[0; 32]; reg::HALVES],
            x: 0,
            aside: Default::default(),
            system: 0,
            flags: Flags::default(),
            why: Default::default(),
        }
    }
}

type Shadow = Box<[Id; 4096]>;

pub struct Labels {
    pub sets: Sets,
    pub from: Vec<From>,
    pub places: Vec<(u32, Source, u64)>,
    next: u32,
    now: Set,
    others: HashMap<u32, Set>,
    tid: u32,
    /// Labels of memory. During a run the processor core holds them, because it skips everything
    /// that does not touch them; they are here only while an operation is examined.
    pub shades: Box<Shades>,
    kept: Kept,
    live_r: u64,
    live_v: u128,
    sp: u8,
    pub through: bool,
    pub uses: FxMap<(Use, u64), Row>,
    pub new_rows: Vec<(Use, u64)>,
    pub rows_from: u64,
    pub call: u64,
    pub want_rows: bool,
    pub want_addresses: bool,
    pc: u64,
    at: u64,
    windows: bool,
    moves: HashMap<(u16, i64, u8), [u8; 32]>,
    bare: FxMap<Id, Id>,
    /// Labels below this number do not count for loops, because the lengths of the environment and
    /// of the program name go into nearly every address.
    quiet: u32,
    way: Id,
    pub last_jump: Id,
    last_asked: (u64, u64),
    chose: u64,
    pub last_address: Id,
    last_read: (u64, Id),
    pub asked: FxMap<u64, Asked>,
    pub guesses: BTreeMap<u64, u64>,
}

impl Labels {
    pub fn new(from: Vec<From>, m: &mut Machine) -> Labels {
        let mut l = Labels {
            sets: Sets::default(),
            from,
            places: vec![],
            next: 0,
            now: Set::default(),
            others: HashMap::new(),
            tid: m.tid(),
            shades: Box::default(),
            kept: Kept::default(),
            live_r: 0,
            live_v: 0,
            sp: m.cpu.regs.sp_reg() as u8,
            through: true,
            uses: Default::default(),
            new_rows: vec![],
            rows_from: 0,
            call: 0,
            want_rows: true,
            want_addresses: false,
            pc: 0,
            at: 0,
            windows: matches!(m.sys.os, pretend_os::Os::Windows(_)),
            moves: HashMap::new(),
            bare: FxMap::default(),
            quiet: 0,
            way: 0,
            last_jump: 0,
            last_asked: (u64::MAX, 0),
            chose: u64::MAX,
            last_address: 0,
            last_read: (0, 0),
            asked: Default::default(),
            guesses: BTreeMap::new(),
        };
        l.shades.process(m.pid());
        for f in l.from.clone() {
            let (f, part) = f.parted();
            match f {
                From::Mem(at, n) => {
                    let first = l.fresh(Source::Mem(at), n);
                    for i in 0..n {
                        let s = l.sets.one(first + i as u32);
                        l.set_mem(at + i, s)
                    }
                }
                From::Reg(r, from, n) => {
                    let first = l.fresh(Source::Reg(r, from as u64), n as u64);
                    for i in 0..n {
                        l.now.r[r as usize][(from + i) as usize] = l.sets.one(first + i as u32)
                    }
                    l.live_r |= 1 << r
                }
                From::Vec(r, from, n) => {
                    let first = l.fresh(Source::Reg(VECTORS + r, from as u64), n as u64);
                    for i in 0..n {
                        l.now.v[r as usize][(from + i) as usize] = l.sets.one(first + i as u32)
                    }
                    l.live_v |= 1 << r
                }
                From::Args(which) => {
                    for (i, w) in args_of(m).into_iter().enumerate() {
                        if which.map_or(i > 0, |w| w as usize == i) {
                            l.wire(Source::Arg(i as u32, 0), &w.only(part, l.windows))
                        }
                    }
                    if which == Some(0) && l.from.len() > 1 {
                        l.quiet = l.next
                    }
                }
                From::Env(which) => {
                    for (i, (name, value)) in env_of(m).into_iter().enumerate() {
                        let fits = |w: &String| if l.windows { w.eq_ignore_ascii_case(&name) } else { *w == name };
                        if which.as_ref().is_none_or(fits) {
                            l.wire(Source::Env(i as u32, 0), &value.only(part, l.windows))
                        }
                    }
                    if which.is_none() {
                        l.quiet = l.next
                    }
                }
                _ => {}
            }
        }
        l
    }

    fn wire(&mut self, s: Source, w: &Wire) {
        let first = self.fresh(s, w.n);
        for (i, at) in &w.at {
            let s = self.sets.one(first + *i as u32);
            self.set_mem(*at, s)
        }
    }

    pub fn fresh(&mut self, s: Source, n: u64) -> u32 {
        let many = n.min(1 << 30) as u32;
        let first = self.next.min(SINGLE - 1 - many);
        self.places.push((first, s, n));
        self.next = first + many;
        first
    }

    /// Drops the sets that nothing refers to and numbers the others anew. Ids kept outside of the
    /// labels have to come along in `more`, or they would mean other sets afterwards.
    fn collect<'a>(&mut self, more: impl Iterator<Item = &'a mut Id>) {
        self.settle();
        let mut old = std::mem::take(&mut self.sets);
        let mut new = Sets { max: old.max, work: old.work, widened: old.widened, ..Default::default() };
        if old.weight > 4 * MAX_WEIGHT {
            new.max = (old.max / 4).max(1)
        }
        let list = std::mem::take(&mut old.list);
        let mut map: Vec<Id> = vec![Id::MAX; list.len()];
        let mut f = |i: &mut Id| {
            if *i != 0 && *i & SINGLE == 0 {
                let m = &mut map[*i as usize];
                if *m == Id::MAX {
                    *m = new.id(list[*i as usize].to_vec())
                }
                *i = *m
            }
        };
        for s in self.others.values_mut().chain([&mut self.now]) {
            s.r.iter_mut().flatten().for_each(&mut f);
            s.v.iter_mut().flatten().for_each(&mut f);
            s.aside.values_mut().flatten().for_each(&mut f);
            f(&mut s.x);
            f(&mut s.system);
            f(&mut s.flags.label)
        }
        self.shades.each().for_each(|p| p.iter_mut().for_each(&mut f));
        self.kept.0.values_mut().for_each(|p| p.iter_mut().for_each(&mut f));
        for r in self.uses.values_mut() {
            f(&mut r.labels);
            f(&mut r.last_labels);
            r.apart.iter_mut().for_each(|a| f(&mut a.labels))
        }
        self.asked.values_mut().for_each(|a| f(&mut a.label));
        f(&mut self.last_jump);
        f(&mut self.last_address);
        f(&mut self.last_read.1);
        f(&mut self.way);
        more.for_each(&mut f);
        self.bare.clear();
        new.limit = MAX_WEIGHT.max(2 * new.weight);
        self.sets = new
    }

    pub fn settle(&mut self) {
        for r in self.uses.values_mut() {
            if !r.soon.is_empty() {
                r.soon.push(r.labels);
                r.labels = self.sets.all(&mut r.soon);
                r.soon.clear()
            }
        }
    }

    pub fn sources(&self, set: Id) -> Vec<(Source, u64)> {
        let mut v: Vec<(Source, u64)> = vec![];
        for (a, b) in self.sets.ranges(set).iter() {
            let mut a = *a;
            while a < *b {
                if a == COUNT {
                    v.push((Source::Count, 1));
                    break;
                }
                let k = self.places.partition_point(|p| p.0 <= a) - 1;
                let (first, s, n) = self.places[k];
                let off = (a - first) as u64;
                let len = (n.saturating_sub(off)).max(1).min((*b - a) as u64);
                v.push((shift(s, off), len));
                a += len as u32;
            }
        }
        v.sort();
        let mut out: Vec<(Source, u64)> = vec![];
        for (s, n) in v {
            if let Some((l, k)) = out.last_mut() {
                if let Some(d) = distance(*l, s).filter(|d| *d <= *k) {
                    *k = (*k).max(d + n);
                    continue;
                }
            }
            out.push((s, n))
        }
        out
    }

    pub fn mem(&self, at: u64) -> Id {
        self.shades.get(at)
    }

    pub fn set_mem(&mut self, at: u64, s: Id) {
        self.shades.set(at, s)
    }

    fn mem_all(&mut self, at: u64, n: u64) -> Id {
        if !self.shades.any(at, n as usize) {
            return 0;
        }
        (0..n).fold(0, |s, i| {
            let x = self.mem(at.wrapping_add(i));
            self.sets.union(s, x)
        })
    }

    fn fill_mem(&mut self, at: u64, n: u64, s: Id) {
        if s == 0 {
            return self.shades.clear(at, n as usize);
        }
        for i in 0..n {
            self.set_mem(at.wrapping_add(i), s)
        }
    }

    #[inline]
    fn has(&self, r: u8) -> bool {
        self.live_r >> r & 1 != 0
    }

    fn get(&self, r: u8) -> [Id; 8] {
        self.now.r[r as usize]
    }

    pub fn set(&mut self, r: u8, l: [Id; 8]) {
        self.now.r[r as usize] = l;
        if l == [0; 8] {
            self.live_r &= !(1 << r)
        } else {
            self.live_r |= 1 << r
        }
        if !self.now.why.is_empty() {
            self.now.why.remove(&r);
        }
    }

    fn clear(&mut self, r: u8) {
        if self.has(r) {
            self.set(r, [0; 8])
        }
    }

    fn all(&mut self, r: u8, sz: u8) -> Id {
        if !self.has(r) {
            return 0;
        }
        let l = self.get(r);
        l[..sz as usize].iter().fold(0, |s, x| self.sets.union(s, *x))
    }

    fn set_v(&mut self, r: u8, l: [Id; 32]) {
        self.now.v[r as usize] = l;
        if l == [0; 32] {
            self.live_v &= !(1u128 << r)
        } else {
            self.live_v |= 1u128 << r
        }
    }

    fn all_v(&mut self, r: u8) -> Id {
        if self.live_v >> r & 1 == 0 {
            return 0;
        }
        let l = self.now.v[r as usize];
        l.iter().fold(0, |s, x| self.sets.union(s, *x))
    }

    pub fn forget(&mut self) {
        self.shades.forget();
        self.now = Set::default();
        self.others.clear();
        (self.live_r, self.live_v, self.way, self.last_jump, self.last_address) = (0, 0, 0, 0, 0);
        self.last_read = (0, 0)
    }

    pub fn compared_at(&self) -> u64 {
        self.now.flags.pc
    }

    pub fn reg(&mut self, r: u8, shift: u8, sz: u8) -> Id {
        let l = self.get(r);
        l[shift as usize / 8..][..sz as usize].iter().fold(0, |s, x| self.sets.union(s, *x))
    }

    pub fn vec(&mut self, r: u8, at: u8, n: u8) -> Id {
        let l = self.now.v[r as usize];
        l[at as usize..][..n as usize].iter().fold(0, |s, x| self.sets.union(s, *x))
    }

    pub fn flags(&mut self) -> Id {
        (reg::FN..reg::COUNT as u8).fold(self.now.flags.label, |s, r| {
            let x = self.reg(r, 0, 8);
            self.sets.union(s, x)
        })
    }

    fn used(&mut self, u: Use, pc: u64, label: Id, values: (u64, u64, u8), cc: u8, taken: bool) {
        let at = self.at;
        if at < self.rows_from {
            return;
        }
        let pc = pc | self.call << CALLS;
        let old = self.uses.entry((u, pc)).or_insert_with(|| {
            self.new_rows.push((u, pc));
            Row {
                times: 0,
                first: at,
                last: at,
                labels: 0,
                soon: vec![],
                last_labels: 0,
                values: [values; 2],
                pairs: vec![],
                taken: 0,
                cc,
                apart: vec![],
            }
        });
        old.times += 1;
        old.last = at;
        old.values[1] = values;
        if u == Use::Compare && old.pairs.len() < MOST_PAIRS && self.call == 0 {
            old.pairs.push((values.0, values.1))
        }
        old.taken += taken as u64;
        if old.cc == 255 {
            old.cc = cc
        }
        if u == Use::Compare && self.want_rows && old.apart.len() <= MOST_APART {
            match old.apart.iter_mut().rev().find(|a| a.labels == label) {
                Some(a) => (a.last, a.times, a.values, a.taken) = (at, a.times + 1, values, taken),
                None => old.apart.push(Apart { labels: label, first: at, last: at, times: 1, values, taken }),
            }
        }
        if old.last_labels != label && self.want_rows {
            old.last_labels = label;
            old.soon.push(label);
            if old.soon.len() >= 512 {
                old.soon.push(old.labels);
                old.labels = self.sets.all(&mut old.soon);
                old.soon.clear()
            }
        }
    }

    fn decided(&mut self, cc: u8, taken: bool) {
        let f = self.now.flags;
        if f.label != 0 {
            let at = std::mem::replace(&mut self.at, f.at);
            self.used(Use::Compare, f.pc, f.label, (f.a, f.b, f.sz), cc, taken);
            self.at = at
        }
    }

    fn why(&self, r: u8) -> Option<Why> {
        self.now.why.get(&r).copied().filter(|_| self.has(r))
    }

    fn reason(&self, o: &Op, old: &Before) -> Option<Why> {
        let (a, b) = (self.why(o.a), if o.im { None } else { self.why(o.b) });
        let m = mask(o.sz);
        let new = |when, signed, how| {
            let f = Flags {
                label: 0,
                pc: self.pc,
                at: self.at,
                a: old.a & m,
                b: if o.im { o.imm as u64 } else { old.b } & m,
                sz: o.sz,
            };
            Some(Why { f, when, signed, how, told: false })
        };
        match o.k {
            K::Is => {
                let zero = if o.im { o.imm == 0 } else { o.b == reg::ZERO };
                match a {
                    Some(w) if zero && o.c >> 1 == 2 && matches!(w.how, Way::Difference | Way::Truth) => {
                        let when = if w.how == Way::Truth { 7 ^ w.when } else { 2 };
                        Some(Why { when: if o.c == 4 { when } else { 7 ^ when }, how: Way::Truth, ..w })
                    }
                    _ => {
                        let when = match o.c >> 1 {
                            1 | 6 => 1,
                            2 => 2,
                            3 | 7 => 3,
                            _ => return None,
                        };
                        new(if o.c & 1 == 0 { when } else { 7 ^ when }, o.c >= 12, Way::Truth)
                    }
                }
            }
            K::Sub => new(0, false, Way::Difference),
            K::Mov => a,
            K::Shr if o.im && o.imm == 8 * o.sz as i64 - 1 => {
                a.filter(|w| w.how == Way::Difference).map(|w| Why { when: 1, signed: true, how: Way::Truth, ..w })
            }
            K::Xor if o.im && o.imm == 1 => a.filter(|w| w.how == Way::Truth).map(|w| Why { when: 7 ^ w.when, ..w }),
            K::And if o.im => a.and_then(|w| match w.how {
                Way::Field => {
                    let bit = |from: i64, to: u8| if o.imm & from != 0 { to } else { 0 };
                    Some(Why { when: bit(8, 1) | bit(2, 2) | bit(4, 4), how: Way::Truth, ..w })
                }
                Way::Truth if o.imm & 1 != 0 => Some(w),
                _ => None,
            }),
            K::Xor | K::Or | K::And if !o.im => match (a, b) {
                (Some(x), Some(y)) if x.how == Way::Truth && y.how == Way::Truth => Some(match (x.same(&y), o.k) {
                    (false, _) => Why { when: 0, ..if x.f.at > y.f.at { x } else { y } },
                    (_, K::Or) => Why { when: x.when | y.when, signed: x.signed | y.signed, ..x },
                    (_, K::And) => Why { when: x.when & y.when, signed: x.signed | y.signed, ..x },
                    _ => Why { when: x.when ^ y.when, signed: x.signed | y.signed, ..x },
                }),
                (Some(x), None) if x.how == Way::Truth && !self.has(o.b) => Some(x),
                (None, Some(x)) if x.how == Way::Truth && !self.has(o.a) => Some(x),
                _ => None,
            },
            K::Lea => match (a, b) {
                (Some(x), Some(y)) if x.same(&y) => Some(Why { how: Way::Field, signed: x.signed | y.signed, ..x }),
                (Some(x), None) | (None, Some(x)) if matches!(x.how, Way::Truth | Way::Field) => {
                    Some(Why { how: Way::Field, ..x })
                }
                _ => None,
            },
            K::Selz if !self.has(o.a) && !self.has(o.b) => new(0, false, Way::Choice),
            _ => None,
        }
    }

    fn decided_by(&mut self, r: u8, v: u64) {
        let s = self.all(r, 8);
        if s == 0 {
            return;
        }
        let pc = self.pc;
        match self.why(r).filter(|w| w.how == Way::Truth) {
            Some(w) if w.told => {}
            Some(w) => {
                if std::mem::replace(&mut self.last_asked, (w.f.at, self.at)) != (w.f.at, self.at) {
                    let at = std::mem::replace(&mut self.at, w.f.at);
                    self.used(Use::Compare, w.f.pc, s, (w.f.a, w.f.b, w.f.sz), w.cc(), v != 0);
                    self.at = at
                }
            }
            None => self.used(Use::Compare, pc, s, (v, 0, 8), 5, v != 0),
        }
    }

    fn decision(&mut self, a: Asked) {
        if let Some(x) = self.asked.get_mut(&self.at) {
            *x = a
        }
    }

    fn asks(&mut self, r: u8, v: u64) {
        if self.asked.contains_key(&self.at) {
            let label = self.all(r, 8);
            self.decision(match self.why(r).filter(|w| w.how == Way::Truth) {
                Some(w) => Asked { label, pc: w.f.pc, at: w.f.at, values: (w.f.a, w.f.b, w.f.sz), cc: w.cc() },
                None => Asked { label, pc: self.pc, at: self.at, values: (v, 0, 8), cc: 5 },
            })
        }
    }

    fn counted(&self, s: Id) -> bool {
        s != 0 && s & SINGLE == 0 && self.sets.ranges(s).last().is_some_and(|r| r.1 == COUNT + 1)
    }

    fn without(&mut self, s: Id) -> Id {
        if !self.counted(s) {
            return s;
        }
        if let Some(x) = self.bare.get(&s) {
            return *x;
        }
        let mut v = self.sets.ranges(s).to_vec();
        let l = v.last_mut().unwrap();
        l.1 = COUNT;
        if l.0 >= l.1 {
            v.pop();
        }
        let x = self.sets.id(v);
        self.bare.insert(s, x);
        x
    }

    /// The labels of the address of an access. Data at a position that was only counted, such as
    /// everything behind a copied string, does not depend on what was counted.
    fn address(&mut self, o: &Op) -> Id {
        self.way = 0;
        if !self.has(o.a) && !self.has(o.b) {
            return 0;
        }
        let (a, b) = (self.all(o.a, 8), self.all(o.b, 8));
        let way = [a, b].map(|x| if self.counted(x) { 0 } else { x });
        self.way = self.sets.union(way[0], way[1]);
        self.sets.union(a, b)
    }

    fn carry(&mut self, a: [Id; 8], b: [Id; 8], sz: u8) -> [Id; 8] {
        let mut l = [0; 8];
        let mut s = 0;
        for i in 0..sz as usize {
            if i == 0 || a[i] != a[i - 1] || b[i] != b[i - 1] {
                s = self.sets.union(s, a[i]);
                s = self.sets.union(s, b[i]);
            }
            l[i] = s
        }
        l
    }

    fn int(&mut self, c: &Cpu, o: &Op, old: &Before) {
        let flags = self.now.flags.label != 0;
        let reads_flags = matches!(
            o.k,
            K::Setcc
                | K::Cmov
                | K::Adc
                | K::Sbb
                | K::Rcl
                | K::Rcr
                | K::GetFl
                | K::Fl
                | K::SetFl
                | K::Inc
                | K::Dec
                | K::Pure
        ) || o.fl != 0;
        let c_reg = matches!(o.k, K::Selz | K::Pure | K::Carry | K::Over);
        // for `Lea` the flag means something else, there is always a second register
        let im = o.im && o.k != K::Lea;
        let quiet = !self.has(o.a) && (im || !self.has(o.b)) && !(c_reg && self.has(o.c)) && !(flags && reads_flags);
        let reads_d = matches!(o.k, K::Merge8 | K::Merge8h | K::Merge16 | K::Merge32 | K::Fl);
        if quiet && !(reads_d && self.has(o.d)) {
            if !matches!(o.k, K::Fl | K::SetFl | K::Store | K::Probe) {
                self.clear(o.d)
            }
            return;
        }
        let (a, b) = (self.get(o.a), if o.im { [0; 8] } else { self.get(o.b) });
        let sz = o.sz as usize;
        let mut d = [0; 8];
        if matches!(o.k, K::Mov | K::Lea | K::Add | K::Sub | K::And | K::Or | K::Xor)
            && a[..sz] == [a[0]; 8][..sz]
            && b[..sz] == [b[0]; 8][..sz]
            && !(o.im && matches!(o.k, K::And | K::Or))
            && !(o.a == o.b && !o.im && matches!(o.k, K::Sub | K::Xor))
        {
            let s = if o.k == K::Mov { a[0] } else { self.sets.union(a[0], b[0]) };
            if sets_flags(o) {
                self.flags_from(o, s, old)
            }
            d[..sz].fill(if matches!(o.k, K::And | K::Or | K::Xor) { self.without(s) } else { s });
            return self.set(o.d, d);
        }
        match o.k {
            K::Movi => {}
            K::Mov => d[..sz].copy_from_slice(&a[..sz]),
            K::Sext8 | K::Sext16 | K::Sext32 => {
                let w = [1, 2, 4][(o.k as u8 - K::Sext8 as u8) as usize];
                for (i, x) in d[..sz].iter_mut().enumerate() {
                    *x = a[i.min(w - 1)]
                }
            }
            K::Merge8 | K::Merge8h | K::Merge16 | K::Merge32 => {
                d = self.get(o.d);
                match o.k {
                    K::Merge8 => d[0] = a[0],
                    K::Merge8h => d[1] = a[0],
                    K::Merge32 => d[..4].copy_from_slice(&a[..4]),
                    _ => d[..2].copy_from_slice(&a[..2]),
                }
            }
            K::High8 => d[0] = a[1],
            K::Lea => {
                // a scaled index moves by up to 3 bits, so it can reach the next byte
                let (x, y) = (self.get(o.a), self.get(o.b));
                d = self.carry(x, y, o.sz)
            }
            K::Add | K::Sub | K::Adc | K::Sbb | K::Inc | K::Dec | K::Neg => {
                let same = o.a == o.b && !o.im && matches!(o.k, K::Sub | K::Sbb);
                if !same {
                    d = self.carry(a, if matches!(o.k, K::Inc | K::Dec | K::Neg) { [0; 8] } else { b }, o.sz)
                }
                if matches!(o.k, K::Adc | K::Sbb) {
                    let f = self.now.flags.label;
                    d[..sz].iter_mut().for_each(|x| *x = self.sets.union(*x, f))
                }
            }
            K::And | K::Or | K::Xor => {
                if !(o.k == K::Xor && o.a == o.b && !o.im) {
                    for i in 0..sz {
                        d[i] = if o.im {
                            let m = (o.imm >> (8 * i)) as u8;
                            match o.k {
                                K::And if m == 0 => 0,
                                K::Or if m == 255 => 0,
                                _ => a[i],
                            }
                        } else {
                            self.sets.union(a[i], b[i])
                        }
                    }
                }
            }
            K::Shl | K::Shr | K::Sar | K::Rol | K::Ror if o.im => {
                let bits = 8 * sz as i64;
                let n = o.imm & if o.sz == 8 { 63 } else { 31 };
                for i in 0..sz {
                    let mut s = 0;
                    for bit in [8 * i as i64, 8 * i as i64 + 7] {
                        let from = match o.k {
                            K::Shl => bit - n,
                            K::Rol => (bit - n).rem_euclid(bits),
                            K::Ror => (bit + n) % bits,
                            K::Sar => (bit + n).min(bits - 1),
                            _ => bit + n,
                        };
                        if (0..bits).contains(&from) {
                            s = self.sets.union(s, a[from as usize / 8])
                        }
                    }
                    d[i] = s
                }
            }
            K::Not => d[..sz].copy_from_slice(&a[..sz]),
            K::Bswap => (0..sz).for_each(|i| d[i] = a[sz - 1 - i]),
            K::Setcc => {
                d[0] = self.now.flags.label;
                self.decided(o.c, c.regs.r[o.d as usize] != 0)
            }
            K::Cmov => {
                let yes = c.regs.cond(o.c);
                let f = self.now.flags.label;
                self.decided(o.c, yes);
                let x = if yes { a } else { b };
                (0..sz).for_each(|i| d[i] = self.sets.union(x[i], f))
            }
            K::Selz => {
                let f = self.all(o.c, 8);
                let x = if old.c == 0 { a } else { b };
                (0..sz).for_each(|i| d[i] = self.sets.union(x[i], f))
            }
            K::GetFl => d[..2].fill(self.now.flags.label),
            K::Fl | K::SetFl => {
                let mut s = self.all(o.a, 8);
                if o.k == K::Fl {
                    for r in [o.b, o.d] {
                        let x = self.all(r, 8);
                        s = self.sets.union(s, x)
                    }
                }
                s = self.sets.union(s, self.now.flags.label);
                self.flags_from(o, s, old);
                return;
            }
            _ => {
                let mut s = a[..sz].iter().chain(&b[..sz]).fold(0, |s, x| self.sets.union(s, *x));
                if matches!(o.k, K::Shl | K::Shr | K::Sar | K::Rol | K::Ror | K::Rcl | K::Rcr) {
                    s = a[..sz].iter().chain(&b[..1]).fold(0, |s, x| self.sets.union(s, *x))
                }
                if o.k == K::Pure {
                    if !matches!(o.pure(), Pure::Bsf | Pure::Bsr) || old.a & mask(o.sz) == 0 {
                        // for bsf, b is the old destination, which only stays when the source is 0
                    } else {
                        s = a[..sz].iter().fold(0, |s, x| self.sets.union(s, *x))
                    }
                    let x = self.all(o.c, 8);
                    s = self.sets.union(s, x);
                    if o.pure().reads_flags() {
                        s = self.sets.union(s, self.now.flags.label)
                    }
                }
                if matches!(o.k, K::Rcl | K::Rcr) {
                    s = self.sets.union(s, self.now.flags.label)
                }
                if matches!(o.k, K::Carry | K::Over) {
                    let x = self.all(o.c, 8);
                    s = self.sets.union(s, x)
                }
                d[..if matches!(o.k, K::Is | K::Carry | K::Over) { 1 } else { sz }].fill(s)
            }
        }
        if sets_flags(o) {
            let same = o.a == o.b && !o.im && matches!(o.k, K::Sub | K::Xor);
            let mut s = 0;
            if !same {
                s = a[..sz].iter().chain(&b[..sz]).fold(0, |s, x| self.sets.union(s, *x));
                if o.im && o.k == K::And {
                    s = d.iter().fold(0, |s, x| self.sets.union(s, *x))
                }
            }
            if matches!(o.k, K::Adc | K::Sbb | K::Inc | K::Dec | K::Rcl | K::Rcr | K::Rol | K::Ror)
                || !o.im && matches!(o.k, K::Shl | K::Shr | K::Sar)
            {
                s = self.sets.union(s, self.now.flags.label)
            }
            self.flags_from(o, s, old)
        }
        let moved = matches!(
            o.k,
            K::Movi
                | K::Mov
                | K::Sext8
                | K::Sext16
                | K::Sext32
                | K::Lea
                | K::Add
                | K::Sub
                | K::Inc
                | K::Dec
                | K::Cmov
                | K::Selz
        ) || o.k == K::Shl && o.im && o.imm <= 3
            || matches!(o.k, K::Shr | K::Sar) && o.im && o.imm <= 3;
        if !moved && !self.bare.is_empty() {
            d.iter_mut().for_each(|x| *x = self.without(*x))
        }
        self.set(o.d, d)
    }

    fn news(&mut self, n: New) -> Id {
        let (from, place) = match n {
            New::Time => (From::Time, Place::Time),
            New::Random => (From::Random, Place::Random),
        };
        if !self.from.contains(&from) {
            return 0;
        }
        let n = self.fresh(Source::Place(place), 1);
        self.sets.one(n)
    }

    fn family(&mut self, o: &Op) {
        let how = o.args();
        let (from, to) = uses::state(o);
        let mut s = uses::new(o).map_or(0, |n| self.news(n));
        if let Some(i) = from {
            let x = *self.state(i);
            s = self.sets.union(s, x)
        }
        for (r, how) in [o.d, o.a, o.b, o.c].into_iter().zip([
            if how[0] == arg::VV { arg::V } else { arg::NO },
            how[1],
            how[2],
            how[3],
        ]) {
            let x = match how {
                arg::R => self.all(r, 8),
                arg::V => self.all_v(r),
                _ => 0,
            };
            s = self.sets.union(s, x)
        }
        s = self.without(s);
        if let Some(i) = to {
            self.set_state(i, s)
        }
        match how[0] {
            arg::NO => {}
            arg::R => self.set(o.d, [s; 8]),
            _ => {
                let mut d = [0; 32];
                d[..16].fill(s);
                self.set_v(o.d, d)
            }
        }
    }

    /// All bytes of an argument of the 512-bit unit.
    fn whole(&self, r: u8, how: u8) -> [Id; 64] {
        let mut l = [0; 64];
        match how {
            arg::NO => {}
            arg::R => l[..8].copy_from_slice(&self.get(r)),
            _ => {
                l[..32].copy_from_slice(&self.now.v[r as usize]);
                l[32..].copy_from_slice(&self.now.v[r as usize + reg::VECS])
            }
        }
        l
    }

    /// The 512-bit unit: lane by lane where it works that way, otherwise every byte from everything.
    fn wide(&mut self, o: &Op) {
        let (Some(f), how) = (wide::form(o), o.args()) else { return };
        let up = reg::VECS as u8;
        if wide::clears(o) {
            return self.set_v(o.d + up, [0; 32]);
        }
        let (a, mut b) = (self.whole(o.a, how[1]), self.whole(o.b, how[2]));
        let old = if how[0] == arg::VV { self.whole(o.d, arg::V) } else { [0; 64] };
        let mask = if how[3] == arg::R { self.all(o.c, 8) } else { 0 };
        let mut d = [0; 64];
        match f.what {
            What::Own(Own::Join) => {
                d[..32].copy_from_slice(&a[..32]);
                d[32..].copy_from_slice(&b[..32])
            }
            What::Own(Own::Upper) => d[..32].copy_from_slice(&b[32..]),
            _ => {
                let cast = f.cast as usize;
                if cast != 0 {
                    (cast..64).for_each(|i| b[i] = b[i - cast])
                }
                let (n, s, lanes) = (f.n as usize, f.s as usize, f.lanes(o.sz as usize));
                let (each, copy) = (f.by_lane() && how[0] != arg::R, f.what == What::V(VOp::Mov));
                let all = if each {
                    0
                } else {
                    [a, b, old].iter().fold(mask, |l, x| {
                        let x = self.join_all(x);
                        self.sets.union(l, x)
                    })
                };
                if how[0] == arg::R {
                    return self.set(o.d, [all; 8]);
                }
                for i in 0..lanes {
                    if copy {
                        for k in i * n..i * n + n {
                            let x = self.sets.union(b[k], old[k]);
                            d[k] = self.sets.union(x, mask)
                        }
                        continue;
                    }
                    let mut l = if each { mask } else { all };
                    if each {
                        for x in a[i * s..][..s].iter().chain(&b[i * s..][..s]).chain(&old[i * n..][..n]) {
                            l = self.sets.union(l, *x)
                        }
                    }
                    d[i * n..][..n].fill(l)
                }
                if f.one {
                    let rest = if f.order == Order::Fma { &old } else { &a };
                    d[n..16].copy_from_slice(&rest[n..16])
                }
            }
        }
        let (low, high) = d.split_at(32);
        self.set_v(o.d, low.try_into().unwrap());
        self.set_v(o.d + up, high.try_into().unwrap())
    }

    fn state(&mut self, i: u8) -> &mut Id {
        if i == uses::OTHER {
            &mut self.now.system
        } else {
            &mut self.now.x
        }
    }

    fn set_state(&mut self, i: u8, s: Id) {
        let old = *self.state(i);
        *self.state(i) = if i == uses::OTHER { self.sets.union(old, s) } else { s }
    }

    fn piece(&mut self, p: Piece) -> [Id; 32] {
        let (from, n) = (p.from as usize, p.n as usize);
        let mut d = [0; 32];
        match p.spot {
            Spot::R(i) => d[..n].copy_from_slice(&self.now.r[i as usize][from..][..n]),
            Spot::V(i) => d[..n].copy_from_slice(&self.now.v[i as usize][from..][..n]),
            Spot::Sys(i) => d[..n].copy_from_slice(&self.now.aside.get(&i).unwrap_or(&[0; 8])[from..][..n]),
            Spot::State(i) => d[0] = *self.state(i),
            Spot::Mem(at) => d = self.shades.read(at, n).unwrap_or_default(),
        }
        d
    }

    fn set_piece(&mut self, p: Piece, d: &[Id]) {
        let from = p.from as usize;
        match p.spot {
            Spot::R(i) => {
                let mut l = self.get(i);
                l[from..][..d.len()].copy_from_slice(d);
                self.set(i, l)
            }
            Spot::V(i) => {
                let mut l = self.now.v[i as usize];
                l[from..][..d.len()].copy_from_slice(d);
                self.set_v(i, l)
            }
            Spot::Sys(i) => {
                let l = self.now.aside.entry(i).or_default();
                l[from..][..d.len()].copy_from_slice(d);
                if *l == [0; 8] {
                    self.now.aside.remove(&i);
                }
            }
            Spot::State(i) => self.set_state(i, d[0]),
            Spot::Mem(at) => self.shades.write(at, d),
        }
    }

    fn join_all(&mut self, d: &[Id]) -> Id {
        d.iter().fold(0, |s, x| self.sets.union(s, *x))
    }

    fn address_of(&mut self, o: &Op) -> Id {
        self.way = 0;
        let mut s = 0;
        for r in uses::uses(o).map_or(vec![o.a, o.b], |u| u.at) {
            let x = self.all(r, 8);
            s = self.sets.union(s, x);
            if !self.counted(x) {
                self.way = self.sets.union(self.way, x)
            }
        }
        s
    }

    fn anything(&mut self, c: &Cpu, old: &pretend_core::Regs, o: &Op, seen: &[Seen]) {
        if uses::skipped(o, old) {
            return;
        }
        let known = uses::uses(o);
        let guess = known.is_none();
        let u = known.unwrap_or_else(|| {
            let given = [o.a, o.b, o.c].into_iter().filter(|r| *r != reg::ZERO && (*r as usize) < reg::COUNT);
            uses::Uses { reads: given.map(uses::r).collect(), content: true, ..Default::default() }
        });
        let list = if u.moves { uses::moves(o, old, seen) } else { None };
        let through = self.through;
        let way = if through { self.way } else { 0 };
        if let Some(s) = seen.first().filter(|_| self.last_address != 0 && self.want_addresses) {
            let (pc, label) = (self.pc, self.last_address);
            self.used(Use::Address, pc, label, (s.at, s.write as u64, 0), 255, false)
        }
        let mut s = uses::new(o).map_or(0, |n| self.news(n));
        for p in u.reads.iter().chain(u.moved.iter().filter(|_| list.is_none())) {
            let d = self.piece(*p);
            let x = self.join_all(&d);
            s = self.sets.union(s, x)
        }
        if u.content || list.is_none() {
            for x in seen.iter().filter(|x| !x.write) {
                let m = self.mem_all(x.at, x.len as u64);
                s = self.sets.union(s, m)
            }
        }
        s = self.without(s);
        s = self.sets.union(s, way);
        let moves = list.as_deref().unwrap_or(&[]);
        for m in moves.iter().filter(|m| m.how != How::Index || through) {
            let (from, n) = (self.piece(m.from), m.to.n as usize);
            let all = if m.how == How::Mixed { self.join_all(&from) } else { 0 };
            let mut d = if m.also { self.piece(m.to) } else { [0; 32] };
            for (i, d) in d[..n].iter_mut().enumerate() {
                let x = match m.how {
                    How::Same | How::Index => from[i],
                    How::Turned => from[n - 1 - i],
                    How::Mixed => all,
                };
                let x = self.sets.union(x, way);
                *d = self.sets.union(*d, x)
            }
            self.set_piece(m.to, &d[..n])
        }
        if list.is_none() {
            for x in seen.iter().filter(|x| x.write) {
                self.fill_mem(x.at, x.len as u64, s)
            }
        }
        for p in u.writes.iter().filter(|p| moves.iter().all(|m| m.to.spot != p.spot)) {
            let same = match p.spot {
                Spot::R(i) => old.r[i as usize] == c.regs.r[i as usize],
                Spot::V(i) => old.half(i as usize) == c.regs.half(i as usize),
                _ => false,
            };
            let mut d = [s; 32];
            if !u.sure && !matches!(p.spot, Spot::R(reg::FN..=reg::FV)) {
                if same && list.is_some() {
                    continue;
                }
                let old = self.piece(*p);
                d.iter_mut().zip(old).for_each(|(d, x)| *d = self.sets.union(*d, x))
            }
            self.set_piece(*p, &d[..p.n as usize])
        }
        if guess {
            self.guessed(c, old, o, s, seen.iter().any(|x| x.write))
        }
    }

    fn guessed(&mut self, c: &Cpu, old: &pretend_core::Regs, o: &Op, s: Id, mut wrote: bool) {
        let given = [o.a, o.b, o.c, reg::NEXT].iter().fold(0, |s, r| s | 1u64.checked_shl(*r as u32).unwrap_or(0));
        let n = &self.now;
        let more = self.live_r & !given != 0 || self.live_v != 0 || n.x != 0 || n.system != 0 || !n.aside.is_empty();
        for r in (0..reg::COUNT).filter(|r| old.r[*r] != c.regs.r[*r]) {
            wrote |= r as u8 != reg::NEXT;
            self.set(r as u8, [s; 8])
        }
        for r in c.regs.halves_changed(old) {
            wrote = true;
            let mut d = [0; 32];
            d[..16].fill(s);
            self.set_v(r, d)
        }
        if wrote && more {
            *self.guesses.entry(self.pc).or_default() += 1
        }
    }

    fn flags_from(&mut self, o: &Op, label: Id, old: &Before) {
        let m = mask(o.sz);
        let b = match o.k {
            _ if o.im => o.imm as u64 & m,
            K::Inc | K::Dec => 1,
            _ => old.b & m,
        };
        self.now.flags = Flags { label, pc: self.pc, at: self.at, a: old.a & m, b, sz: o.sz }
    }

    fn moved(&mut self, o: &Op) -> Option<[u8; 32]> {
        let key = (o.v, o.imm, o.sz);
        if let Some(m) = self.moves.get(&key) {
            return Some(*m);
        }
        let m = rearranged(o)?;
        self.moves.insert(key, m);
        Some(m)
    }

    fn vector(&mut self, c: &Cpu, o: &Op, control: &V) {
        let i = o.vop().info();
        let live = |s: &Labels, r: u8| s.live_v >> r & 1 != 0;
        let from_r = i.gpr_b && self.has(o.b);
        let lens = i.lens && (self.has(0) || self.has(2));
        let mm = (i.mm_a || i.mm_d) && self.now.x != 0;
        let any = !i.mm_a && (!i.no_a && live(self, o.a) || !i.gpr_b && live(self, o.b) || live(self, o.c))
            || from_r
            || lens
            || mm;
        if !any {
            if i.to_gpr {
                self.clear(o.d)
            } else if !i.mm_d && !i.flags && live(self, o.d) {
                let mut d = self.now.v[o.d as usize];
                d[..if o.sz == 32 || o.fl & 1 != 0 { 32 } else { 16 }].fill(0);
                self.set_v(o.d, d)
            }
            if i.flags {
                self.now.flags = Flags { label: 0, pc: self.pc, at: self.at, ..Default::default() }
            }
            return;
        }
        let sz = o.sz as usize;
        let mut d = [0; 32];
        let (a, b, e) = (
            self.now.v[o.a as usize % reg::HALVES],
            if i.gpr_b { [0; 32] } else { self.now.v[o.b as usize] },
            self.now.v[o.c as usize % reg::HALVES],
        );
        let same = o.a == o.b
            && matches!(
                o.vop(),
                VOp::Xor
                    | VOp::Subb
                    | VOp::Subw
                    | VOp::Subd
                    | VOp::Subq
                    | VOp::Eqb
                    | VOp::Eqw
                    | VOp::Eqd
                    | VOp::Eqq
                    | VOp::Gtb
                    | VOp::Gtw
                    | VOp::Gtd
                    | VOp::Gtq
                    | VOp::Andn
            );
        let part = |w: usize| Some(((o.imm as usize * w) & 15, w));
        let part = match o.vop() {
            VOp::Pextrb | VOp::Pinsrb => part(1),
            VOp::Pextrw | VOp::Pinsrw => part(2),
            VOp::Pextrd | VOp::Pinsrd => part(4),
            VOp::Pextrq | VOp::Pinsrq => part(8),
            VOp::Fromd => Some((0, 4)),
            VOp::Fromq => Some((0, 8)),
            _ => None,
        };
        if let Some((at, w)) = part {
            if i.to_gpr {
                let mut r = [0; 8];
                r[..w].copy_from_slice(&a[at..at + w]);
                self.set(o.d, r);
                return;
            }
            if !i.no_a {
                d[..16].copy_from_slice(&a[..16])
            }
            let r = self.get(o.b);
            d[at..at + w].copy_from_slice(&r[..w])
        } else if same {
        } else if i.mm_d || i.mm_a {
            let mut s = if i.mm_a { self.now.x } else { self.all_v(o.a) };
            if i.mm_d {
                s = self.sets.union(s, self.now.x);
                self.now.x = s;
                return;
            }
            d[..8].fill(s)
        } else if let Some(m) = self.moved(o) {
            for k in 0..sz {
                d[k] = match m[k] {
                    0 => 0,
                    n @ 1..=32 => a[n as usize - 1],
                    n => b[n as usize - 33],
                }
            }
        } else if o.vop() == VOp::Shufb {
            for k in 0..sz {
                let n = control.bytes()[k];
                d[k] = if n & 0x80 != 0 { b[k] } else { self.sets.union(a[k & 16 | n as usize & 15], b[k]) }
            }
        } else if i.lane == 255 {
            d[..sz].copy_from_slice(&a[..sz])
        } else if i.lane != 0 && !i.to_gpr && !i.flags && !i.gpr_b {
            let w = i.lane as usize;
            for k in (0..sz).step_by(w) {
                let mut s = 0;
                for x in [&a, &b, &e] {
                    for y in &x[k..k + w] {
                        s = self.sets.union(s, *y)
                    }
                }
                d[k..k + w].fill(s)
            }
        } else {
            let mut s = 0;
            for (x, yes) in [(o.a, !i.no_a), (o.b, !i.gpr_b), (o.c, true)] {
                if yes {
                    let x = self.all_v(x);
                    s = self.sets.union(s, x)
                }
            }
            if i.gpr_b {
                let x = self.all(o.b, 8);
                s = self.sets.union(s, x)
            }
            if i.lens {
                for r in [0, 2] {
                    let x = self.all(r, 4);
                    s = self.sets.union(s, x)
                }
            }
            if i.flags {
                let v = |r: u8| c.regs.half(r as usize % reg::HALVES).0[0];
                self.now.flags = Flags { label: s, pc: self.pc, at: self.at, a: v(o.a), b: v(o.b), sz: 8 }
            }
            if i.to_gpr {
                self.set(o.d, [s; 8]);
                return;
            }
            if i.flags {
                if matches!(o.vop(), VOp::Pcmpistrm | VOp::Pcmpestrm) {
                    d[..16].fill(s);
                } else {
                    return;
                }
            }
            d[..sz].fill(s)
        }
        if sz == 16 && o.fl & 1 == 0 {
            d[16..].copy_from_slice(&self.now.v[o.d as usize][16..])
        }
        self.set_v(o.d, d)
    }

    fn help(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen], old: &Before) {
        let h = o.help();
        match h {
            Help::Str => {
                let mut read = 0;
                let mut last: Option<(u64, u8)> = None;
                let (mut f, mut two) = (0, vec![]);
                for s in seen {
                    if s.write {
                        for i in 0..s.len as u64 {
                            let x = match last {
                                Some((at, n)) if n == s.len => self.mem(at + i),
                                _ => self.now.r[0][i as usize & 7],
                            };
                            self.set_mem(s.at + i, x)
                        }
                        last = None
                    } else {
                        last = Some((s.at, s.len));
                        read = self.mem_all(s.at, s.len as u64);
                        f = self.sets.union(f, read);
                        two.push(pretend_core::cpu::mask(s.len) & s.old.0[0]);
                    }
                }
                let _ = read;
                match o.c {
                    1 | 4 => {
                        if o.c == 4 {
                            let x = self.all(0, o.sz);
                            f = self.sets.union(f, x)
                        }
                        let (a, b) = if o.c == 4 {
                            (c.regs.r[0] & mask(o.sz), two.last().copied().unwrap_or(0))
                        } else {
                            let n = two.len();
                            if n < 2 {
                                (0, 0)
                            } else {
                                (two[n - 2], two[n - 1])
                            }
                        };
                        if !seen.is_empty() {
                            self.now.flags = Flags { label: f, pc: self.pc, at: self.at, a, b, sz: o.sz };
                            if o.imm >> 8 & 0xff != 0 && f != 0 {
                                self.set(1, [f; 8])
                            }
                        }
                    }
                    3 => {
                        if let Some(s) = seen.last() {
                            let mut d = if o.sz == 8 || o.sz == 4 { [0; 8] } else { self.get(0) };
                            (0..s.len as usize).for_each(|i| d[i] = self.mem(s.at + i as u64));
                            self.set(0, d)
                        }
                    }
                    _ => {}
                }
            }
            Help::Div => {
                let mut s = self.all(o.a, o.sz);
                for r in [0, 2] {
                    let x = self.all(r, o.sz);
                    s = self.sets.union(s, x)
                }
                for r in [0, 2] {
                    if o.sz > 1 || r == 0 {
                        let mut d = if o.sz >= 4 { [0; 8] } else { self.get(r) };
                        d[..o.sz.max(2) as usize].fill(s);
                        self.set(r, d)
                    }
                }
            }
            Help::Cpuid => [0, 1, 2, 3].iter().for_each(|r| self.clear(*r)),
            Help::Rdtsc | Help::Rdtscp | Help::Rdrand | Help::Rdseed => {
                let time = matches!(h, Help::Rdtsc | Help::Rdtscp);
                let s = self.news(if time { New::Time } else { New::Random });
                if time {
                    self.set(0, [s, s, s, s, 0, 0, 0, 0]);
                    self.set(2, [s, s, s, s, 0, 0, 0, 0]);
                    if h == Help::Rdtscp {
                        self.clear(1)
                    }
                } else {
                    self.set(o.d, [s; 8]);
                    self.now.flags = Flags { pc: self.pc, at: self.at, ..Default::default() }
                }
            }
            Help::GetFx => {
                let f = self.now.flags.label;
                self.set(o.d, [f, f, 0, 0, 0, 0, 0, 0])
            }
            Help::Popf => {
                let s = self.all(o.a, 2);
                self.now.flags = Flags { label: s, pc: self.pc, at: self.at, a: old.a, b: 0, sz: 2 }
            }
            Help::Cmpxchg2 => {
                let at = seen.first().map_or(0, |s| s.at);
                let n = o.sz as u64;
                let half = n / 2;
                let m = self.mem_all(at, n);
                let mut f = m;
                for r in [0, 2] {
                    let x = self.all(r, half as u8);
                    f = self.sets.union(f, x)
                }
                let done = c.regs.arith() & pretend_core::cpu::ZF != 0;
                if done {
                    for i in 0..n {
                        let x = self.now.r[if i < half { 3 } else { 1 }][(i % half) as usize];
                        self.set_mem(at + i, x)
                    }
                } else {
                    for (r, off) in [(0, 0), (2, half)] {
                        let mut d = [0; 8];
                        (0..half).for_each(|i| d[i as usize] = self.mem(at + off + i));
                        self.set(r, d)
                    }
                }
                self.now.flags = Flags { label: f, pc: self.pc, at: self.at, ..Default::default() }
            }
            Help::Pusha => {
                let (at, n) = (c.regs.sp(), o.sz as u64);
                for r in 0..8u64 {
                    for i in 0..n {
                        let x = self.now.r[r as usize][i as usize];
                        self.set_mem(at + (7 - r) * n + i, x)
                    }
                }
            }
            Help::Popa => {
                let n = o.sz as u64;
                let at = (c.regs.sp().wrapping_sub(8 * n)) as u32 as u64;
                for r in (0..8u64).filter(|r| *r != 4) {
                    let mut d = if n == 2 { self.get(r as u8) } else { [0; 8] };
                    (0..n).for_each(|i| d[i as usize] = self.mem(at + (7 - r) * n + i));
                    self.set(r as u8, d)
                }
            }
            Help::Fxsave | Help::Xsave => {
                let at = old.a;
                for r in 0..16u64 {
                    for i in 0..32u64 {
                        if i < 16 || h == Help::Xsave {
                            let x = self.now.v[r as usize][i as usize];
                            let off = if i < 16 { 160 + 16 * r + i } else { 576 + 16 * r + i - 16 };
                            if x != 0 || self.mem(at + off) != 0 {
                                self.set_mem(at + off, x)
                            }
                        }
                    }
                }
                let x = self.now.x;
                self.fill_mem(at + 32, 128, x);
                for (p, at, _) in if h == Help::Xsave { wide_places(c, at) } else { vec![] } {
                    let d = self.piece(p);
                    (0..p.n as usize).for_each(|i| self.set_mem(at + i as u64, d[i]))
                }
            }
            Help::Fxrstor | Help::Xrstor => {
                let at = old.a;
                for r in 0..16u64 {
                    let mut d = self.now.v[r as usize];
                    for i in 0..if h == Help::Xrstor { 32 } else { 16 } {
                        let off = if i < 16 { 160 + 16 * r + i } else { 576 + 16 * r + i - 16 };
                        d[i as usize] = self.mem(at + off)
                    }
                    self.set_v(r as u8, d)
                }
                self.now.x = self.mem_all(at + 32, 128);
                for (p, at, there) in if h == Help::Xrstor { wide_places(c, at) } else { vec![] } {
                    let d = if there { self.piece(Piece { spot: Spot::Mem(at), ..p }) } else { [0; 32] };
                    self.set_piece(p, &d[..p.n as usize])
                }
            }
            Help::X87 => {
                let mut s = self.now.x;
                for x in seen.iter().filter(|x| !x.write) {
                    let m = self.mem_all(x.at, x.len as u64);
                    s = self.sets.union(s, m)
                }
                self.now.x = s;
                for x in seen.iter().filter(|x| x.write) {
                    self.fill_mem(x.at, x.len as u64, s)
                }
                if s != 0 {
                    self.now.flags = Flags { label: s, pc: self.pc, at: self.at, ..Default::default() };
                    if o.d == 0 && c.regs.r[0] != old.r0 {
                        let mut d = self.get(0);
                        d[..2].fill(s);
                        self.set(0, d)
                    }
                }
                if c.regs.x87.used == 0 {
                    self.now.x = 0
                }
            }
            Help::VMem => {
                let mut s = 0;
                for x in seen.iter().filter(|x| !x.write) {
                    let m = self.mem_all(x.at, x.len as u64);
                    s = self.sets.union(s, m)
                }
                for r in [o.b, o.c] {
                    let x = self.all_v(r);
                    s = self.sets.union(s, x)
                }
                if seen.iter().any(|x| x.write) {
                    let base = c.regs.r[o.a as usize];
                    for x in seen.iter().filter(|x| x.write) {
                        for i in 0..x.len as u64 {
                            let k = (x.at + i).wrapping_sub(base) as usize & 31;
                            let l = self.now.v[o.d as usize][k];
                            let l = self.sets.union(l, s);
                            self.set_mem(x.at + i, l)
                        }
                    }
                } else {
                    let keep = self.all_v(o.d);
                    let s = self.sets.union(s, keep);
                    let mut d = [0; 32];
                    d[..o.sz as usize].fill(s);
                    self.set_v(o.d, d)
                }
            }
            Help::Vzero => {
                (0..16).for_each(|r| self.set_v(r + reg::VECS as u8, [0; 32]));
                for r in 0..16u8 {
                    if self.live_v >> r & 1 != 0 {
                        let mut d = self.now.v[r as usize];
                        d[if o.imm == 1 { 0 } else { 16 }..].fill(0);
                        self.set_v(r, d)
                    }
                }
            }
            Help::Pause | Help::Raise | Help::Aligned | Help::SetSeg | Help::SetFx | Help::Ldmxcsr | Help::SysTable => {
            }
            _ => {
                let mut s = 0;
                for x in seen.iter().filter(|x| !x.write) {
                    let m = self.mem_all(x.at, x.len as u64);
                    s = self.sets.union(s, m)
                }
                for x in seen.iter().filter(|x| x.write) {
                    self.fill_mem(x.at, x.len as u64, s)
                }
                if matches!(h, Help::GetSeg | Help::Rdpid | Help::Xgetbv) {
                    self.clear(o.d)
                }
            }
        }
    }
}

/// For a pure rearrangement, which byte of a (1 to 32) or b (33 to 64) each result byte is.
pub fn rearranged(o: &Op) -> Option<[u8; 32]> {
    use VOp::*;
    let v = o.vop();
    if !matches!(
        v,
        Unpcklbw
            | Unpcklwd
            | Unpckldq
            | Unpcklqdq
            | Unpckhbw
            | Unpckhwd
            | Unpckhdq
            | Unpckhqdq
            | Movzxbw
            | Movzxbd
            | Movzxbq
            | Movzxwd
            | Movzxwq
            | Movzxdq
            | Shufd
            | Shuflw
            | Shufhw
            | Shufps
            | Shufpd
            | Slldq
            | Srldq
            | Alignr
            | Insertps
            | Blend2
            | Blend4
            | Blend8
            | Dupb
            | Dupw
            | Dupd
            | Dupq
            | Dup128
            | Permq
            | Perm128
            | Movhlps
            | Movss
            | Movsd
            | Movq
    ) {
        return None;
    }
    let mut c = Cpu::new(pretend_core::mem::Mem::new());
    let mut x = V::default();
    let mut y = V::default();
    x.bytes_mut().iter_mut().enumerate().for_each(|(i, b)| *b = i as u8 + 1);
    y.bytes_mut().iter_mut().enumerate().for_each(|(i, b)| *b = i as u8 + 33);
    (c.regs.v[0], c.regs.v[1]) = (x, y);
    let p = Op { d: 2, a: 0, b: 1, c: 1, fl: 1, ..*o };
    unsafe { handler(v)(&mut c, &p) };
    Some(*c.regs.v[2].bytes())
}

pub fn sets_flags(o: &Op) -> bool {
    o.fl != 0 && !matches!(o.k, K::Setcc | K::Cmov | K::Mov | K::Load | K::Store | K::GetFl | K::Lea | K::VLoad | K::V)
}

#[derive(Default, Clone, Copy)]
struct Before {
    a: u64,
    b: u64,
    c: u64,
    d: u64,
    r0: u64,
}

const ROOM_ON_STACK: u64 = 16 << 20;

pub struct Tracker {
    pub l: Labels,
    old: Before,
    control: V,
    /// The parts of an operation with 512 bits, each with the value of its second source.
    halves: Option<[(Op, V); 2]>,
    whole: Option<(Op, Box<pretend_core::Regs>)>,
    asked: Option<(Box<pretend_core::Regs>, bool)>,
    turns: FxMap<(u64, u64), Turn>,
    ways: HashMap<(u64, u64, Vec<u64>), u32>,
}

/// A loop that runs as long as labeled bytes say so, to count a length or to look something up. Its
/// counters depend on the bytes, although no operation connects them.
struct Turn {
    way: bool,
    seen: u32,
    regs: [u64; 16],
    step: [i64; 16],
    stack: Vec<u8>,
    words: Vec<(u64, u32, i32)>,
    labels: Vec<Id>,
    same: bool,
}

const NEAR_STACK: usize = 512;
const BACK: usize = 31;

impl Tracker {
    pub fn new(l: Labels) -> Tracker {
        Tracker {
            l,
            old: Before::default(),
            control: V::default(),
            halves: None,
            whole: None,
            asked: None,
            turns: FxMap::default(),
            ways: HashMap::new(),
        }
    }

    fn swap(&mut self, c: &mut Cpu) {
        if let Some(s) = &mut c.shades {
            std::mem::swap(s, &mut self.l.shades)
        }
    }

    pub fn start(&mut self, c: &mut Cpu) {
        c.shades = Some(std::mem::take(&mut self.l.shades))
    }

    pub fn stop(&mut self, c: &mut Cpu) {
        if let Some(s) = c.shades.take() {
            self.l.shades = s
        }
    }
}

impl Observer for Tracker {
    const SPARSE: bool = true;
    fn live(&self) -> Regset {
        let l = &self.l;
        let flags = l.now.flags.label != 0 || !l.now.aside.is_empty();
        let x87 = l.now.x != 0 || l.now.system != 0;
        Regset { r: l.live_r | if flags { FLAGS } else { 0 } | if x87 { X87 } else { 0 }, v: Regset::vectors(l.live_v) }
    }

    fn passed(&mut self, new: Regset) {
        let l = &mut self.l;
        (l.last_jump, l.last_address) = (0, 0);
        if !new.meets(Regset { r: l.live_r | FLAGS, v: Regset::vectors(l.live_v) }) {
            return;
        }
        let mut r = new.r & l.live_r;
        while r != 0 {
            l.clear(r.trailing_zeros() as u8);
            r &= r - 1
        }
        let mut v = (new.v as u128 | (new.v as u128) << reg::VECS) & l.live_v;
        while v != 0 {
            l.set_v(v.trailing_zeros() as u8, [0; 32]);
            v &= v - 1
        }
        if new.r & FLAGS != 0 {
            l.now.flags.label = 0
        }
    }

    fn insn(&mut self, c: &mut Cpu, _b: &Block, n: usize) -> bool {
        self.l.pc = c.regs.at();
        self.l.at = c.icount + n as u64;
        let mut old = self.l.live_v & TEMPORARY;
        while old != 0 {
            self.l.set_v(old.trailing_zeros() as u8, [0; 32]);
            old &= old - 1
        }
        if self.l.sets.weight > self.l.sets.limit {
            self.swap(c);
            self.l.collect(self.turns.values_mut().flat_map(|t| &mut t.labels));
            self.swap(c)
        }
        false
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        if o.k == K::Big {
            let old = Box::new(c.regs.clone());
            let o = uses::really(c, &old, o);
            self.l.last_address = self.l.address_of(&o);
            self.whole = Some((o, old))
        }
        let r = &c.regs.r;
        if o.is_int() || o.k == K::Help {
            self.old = Before {
                a: r[o.a as usize],
                b: r[o.b as usize % reg::COUNT],
                c: r[o.c as usize % reg::COUNT],
                d: r[o.d as usize % reg::COUNT],
                r0: r[0],
            };
        } else if o.k == K::V {
            self.control = c.regs.half(o.b as usize % reg::HALVES)
        } else if o.k == K::Fn && o.v == WIDE {
            self.halves = wide::split(o).map(|two| two.map(|o| (o, c.regs.half(o.b as usize))))
        }
        if matches!(o.k, K::Load | K::Store | K::VLoad | K::VStore | K::LoadIf | K::StoreIf) {
            self.l.last_address = self.l.address(o);
            if o.k == K::Load && self.l.last_address != 0 {
                self.l.last_read = (self.l.at, self.l.last_address)
            }
        }
        if o.k == K::StoreIf {
            self.l.asks(o.c, c.regs.r[o.c as usize])
        }
    }

    fn after(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        let mem = matches!(o.k, K::Load | K::VLoad | K::Store | K::VStore | K::LoadIf | K::StoreIf | K::Help | K::Big);
        if mem {
            self.swap(c)
        }
        self.after_op(c, o, seen);
        if mem {
            self.swap(c)
        }
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        self.jump(c, b)
    }
}

impl Tracker {
    fn after_op(&mut self, c: &mut Cpu, o: &Op, seen: &[Seen]) {
        let l = &mut self.l;
        if matches!(o.k, K::Selz | K::LoadIf | K::StoreIf) {
            l.decided_by(o.c, self.old.c);
            if o.d == reg::NEXT {
                l.chose = l.at
            }
        }
        match o.k {
            K::LoadIf | K::StoreIf if seen.is_empty() => {}
            K::Fn if o.v == WIDE => match self.halves.take() {
                Some(two) => two.iter().for_each(|(o, control)| l.vector(c, o, control)),
                None => l.wide(o),
            },
            K::Fn => l.family(o),
            K::Big => {
                let (o, old) = self.whole.take().unwrap();
                l.anything(c, &old, &o, seen)
            }
            K::Load | K::VLoad | K::LoadIf => {
                let s = seen[0];
                let addr = l.last_address;
                let found = l.shades.read(s.at, s.len as usize);
                let mut any = found.is_some() as u32;
                let mut d = found.unwrap_or_default();
                if addr != 0 {
                    if l.want_addresses {
                        let pc = l.pc;
                        l.used(Use::Address, pc, addr, (s.at, 0, 0), 255, false)
                    }
                    if l.through && l.way != 0 {
                        for x in &mut d[..s.len as usize] {
                            *x = l.sets.union(*x, l.way)
                        }
                        any = 1
                    }
                }
                if o.k != K::VLoad {
                    if any != 0 {
                        l.set(o.d, d[..8].try_into().unwrap())
                    } else {
                        l.clear(o.d)
                    }
                } else {
                    if o.fl & 1 == 0 {
                        d[16..].copy_from_slice(&l.now.v[o.d as usize][16..])
                    }
                    if any != 0 || l.live_v >> o.d & 1 != 0 {
                        l.set_v(o.d, d)
                    }
                }
            }
            K::Store | K::VStore | K::StoreIf => {
                let s = seen[0];
                let addr = l.last_address;
                if addr != 0 && l.want_addresses {
                    let pc = l.pc;
                    l.used(Use::Address, pc, addr, (s.at, 1, 0), 255, false)
                }
                let live = if o.k != K::VStore { l.has(o.d) } else { l.live_v >> o.d & 1 != 0 };
                let way = if l.through { l.way } else { 0 };
                if !live && way == 0 {
                    return l.shades.clear(s.at, s.len as usize);
                }
                let n = s.len as usize;
                let mut d = [0; 32];
                match (live, o.k) {
                    (false, _) => {}
                    (_, K::Store | K::StoreIf) => d[..n].copy_from_slice(&l.now.r[o.d as usize][..n]),
                    _ => d = l.now.v[o.d as usize],
                }
                if way != 0 {
                    d[..n].iter_mut().for_each(|x| *x = l.sets.union(*x, way))
                }
                l.shades.write(s.at, &d[..n])
            }
            K::Probe => {}
            K::V => l.vector(c, o, &self.control),
            K::Help => l.help(c, o, seen, &self.old),
            _ if o.d == l.sp => {
                // how much stack a function takes may depend on input, but what is there, such as
                // the return address, does not
                let (was, now, had) = (self.old.d, c.regs.r[l.sp as usize], l.get(l.sp));
                l.int(c, o, &self.old);
                if now.abs_diff(was) < ROOM_ON_STACK && (now < was || o.a == l.sp || !o.im && o.b == l.sp) {
                    l.set(l.sp, had)
                }
            }
            _ if c.regs.arch == Arch::X86 => l.int(c, o, &self.old),
            _ => {
                let why = l.reason(o, &self.old);
                l.int(c, o, &self.old);
                if let Some(w) = why.filter(|_| l.has(o.d)) {
                    let own = o.d < reg::T0 || (reg::G16..reg::FN).contains(&o.d);
                    let told = w.told || own && w.how == Way::Truth;
                    l.now.why.insert(o.d, w);
                    if told {
                        l.decided_by(o.d, c.regs.r[o.d as usize]);
                        l.now.why.insert(o.d, Why { told, ..w });
                    }
                }
            }
        }
    }

    fn jump(&mut self, c: &mut Cpu, b: &Block) {
        let l = &mut self.l;
        match b.term {
            Term::Cond(cc, a, z) if l.now.flags.label != 0 => {
                l.last_jump = l.now.flags.label;
                let yes = c.regs.cond(cc);
                l.decided(cc, yes);
                let f = l.now.flags;
                l.decision(Asked { label: f.label, pc: f.pc, at: f.at, values: (f.a, f.b, f.sz), cc });
                self.turn(c, f.label, f.pc, yes, if yes { (a, z) } else { (z, a) })
            }
            Term::IfReg(r, a, z) => {
                let s = l.all(r, 8);
                if s != 0 {
                    let v = c.regs.r[r as usize];
                    let pc = l.pc;
                    l.asks(r, v);
                    if l.at.wrapping_sub(l.chose) > 1 {
                        l.decided_by(r, v)
                    }
                    self.turn(c, s, pc, v != 0, if v != 0 { (a, z) } else { (z, a) })
                }
            }
            Term::Reg(r) => {
                let s = l.all(r, 8);
                l.last_jump = s;
                let at = c.icount + b.n() - 1;
                if let Some(x) = l.asked.get_mut(&at) {
                    let label = if s == 0 && at - l.last_read.0 < 8 { l.last_read.1 } else { s };
                    *x = Asked { label, pc: b.last_pc(), at, values: (c.regs.r[r as usize], 0, 0), cc: 255 }
                }
                if s != 0 && l.why(r).is_none_or(|w| w.how != Way::Choice) {
                    let pc = l.pc;
                    l.used(Use::Jump, pc, s, (c.regs.r[r as usize], 0, 8), 255, false)
                }
            }
            Term::Out(o, _) => {
                if o == Out::Syscall && c.regs.arch == Arch::X86 {
                    l.clear(1);
                    l.clear(11)
                }
                self.asked = Some((Box::new(c.regs.clone()), is_call(&b.term)))
            }
            _ => {}
        }
    }

    fn returned(&mut self, m: &Machine) {
        let Some((old, call)) = self.asked.take() else { return };
        let l = &mut self.l;
        if call && has_system(m) {
            l.clear(answer(&old))
        }
        if m.tid() == l.tid {
            (0..reg::COUNT).filter(|r| old.r[*r] != m.cpu.regs.r[*r]).for_each(|r| l.clear(r as u8));
            m.cpu.regs.halves_changed(&old).into_iter().for_each(|r| l.set_v(r, [0; 32]))
        }
    }
}

impl Tracker {
    fn turn(&mut self, c: &mut Cpu, label: Id, pc: u64, way: bool, (to, other): (u64, u64)) {
        if c.regs.arch != pretend_core::arch::Arch::X86 {
            return;
        }
        let sp = c.regs.sp();
        let wide = c.regs.bits == 64;
        let small = |d: i64| matches!(d.unsigned_abs(), 1..=8);
        let regs: [u64; 16] = c.regs.r[..16].try_into().unwrap();
        if self.turns.len() > 4096 {
            self.turns.clear()
        }
        let stack = |c: &mut Cpu| {
            let mut b = vec![0; NEAR_STACK];
            let n = c.peek(sp, &mut b);
            b.truncate(n & !3);
            b
        };
        let t = match self.turns.entry((pc, sp)) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let stack = stack(c);
                e.insert(Turn {
                    way,
                    seen: 1,
                    regs,
                    step: [0; 16],
                    stack,
                    words: vec![],
                    labels: vec![label],
                    same: true,
                });
                return;
            }
        };
        for i in 0..if wide { 16 } else { 8 } {
            let d = regs[i].wrapping_sub(t.regs[i]);
            let d = if wide { d as i64 } else { d as i32 as i64 };
            if t.seen == 1 {
                t.step[i] = if small(d) { d } else { 0 }
            } else if t.step[i] != d {
                t.step[i] = 0
            }
        }
        if t.seen == 1 {
            let new = stack(c);
            let num = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
            for (i, (a, b)) in t.stack.chunks_exact(4).zip(new.chunks_exact(4)).enumerate() {
                let d = num(b).wrapping_sub(num(a)) as i32;
                if small(d as i64) && t.words.len() < BACK - 16 {
                    t.words.push((sp + 4 * i as u64, num(b), d))
                }
            }
            t.stack = vec![]
        } else if !t.words.is_empty() {
            t.words.retain_mut(|w| {
                let v = crate::expr::peek_n(c, w.0, 4).unwrap_or(0) as u32;
                let old = std::mem::replace(&mut w.1, v);
                v.wrapping_sub(old) as i32 == w.2
            })
        }
        t.seen = t.seen.saturating_add(1);
        t.regs = regs;
        t.same &= t.labels[0] == label;
        if !t.same || t.labels.is_empty() {
            t.labels.push(label);
            if t.labels.len() >= 256 {
                let s = self.l.sets.all(&mut t.labels);
                t.labels = vec![s]
            }
        }
        if way == t.way {
            return;
        }
        let mut t = self.turns.remove(&(pc, sp)).unwrap();
        let any = (0..16).any(|i| i != 4 && t.step[i] != 0) || !t.words.is_empty();
        let windows = self.l.windows;
        let mut ask = |to: u64, words: &[u64]| {
            if self.ways.len() > 10_000 {
                self.ways.clear()
            }
            let key = (pc, to, words.iter().map(|w| w - sp).collect());
            *self.ways.entry(key).or_insert_with(|| goes_on(c, to, pc, words, windows))
        };
        if any && ask(other, &[]) >> BACK & 1 != 0 {
            let words: Vec<u64> = t.words.iter().map(|w| w.0).collect();
            let on = ask(to, &words);
            if on != u32::MAX {
                let l = &mut self.l;
                let mut s = l.sets.all(&mut t.labels);
                if l.sets.ranges(s).first().is_some_and(|r| r.0 < l.quiet) {
                    let q = l.quiet;
                    let v = l.sets.ranges(s).iter().filter(|r| r.1 > q).map(|r| (r.0.max(q), r.1)).collect();
                    s = l.sets.id(v)
                }
                if !t.same && s != 0 {
                    let k = l.sets.one(COUNT);
                    s = l.sets.union(s, k)
                }
                for r in (0..16u8).filter(|r| *r != 4 && t.step[*r as usize] != 0 && on >> r & 1 == 0) {
                    let mut d = l.get(r);
                    d[..if wide { 8 } else { 4 }].iter_mut().for_each(|x| *x = l.sets.union(*x, s));
                    l.set(r, d)
                }
                self.swap(c);
                for (i, a) in words.iter().enumerate().filter(|x| on >> (16 + x.0) & 1 == 0) {
                    let _ = i;
                    for k in 0..4 {
                        let x = self.l.mem(a + k);
                        let x = self.l.sets.union(x, s);
                        self.l.set_mem(a + k, x)
                    }
                }
                self.swap(c)
            }
        }
        let stack = stack(c);
        self.turns.insert(
            (pc, sp),
            Turn { way, seen: 1, regs, step: [0; 16], stack, words: vec![], labels: vec![label], same: true },
        );
    }
}

/// Which registers (bits 0 to 15) and stack words (from bit 16) keep counting on the way from a
/// place back to the head of a loop. Bit `BACK` means that there is such a way, all bits that it is
/// unknown.
fn goes_on(c: &mut Cpu, from: u64, head: u64, words: &[u64], windows: bool) -> u32 {
    use iced_x86::{FlowControl, Instruction, Mnemonic as M, OpAccess, OpKind, Register};
    const MOST: usize = 4000;
    let bits = c.regs.bits;
    let regs = c.regs.r;
    type Line = [u32; 32];
    let place = |i: &Instruction, k: u32| -> Option<usize> {
        match i.op_kind(k) {
            OpKind::Register => {
                let r = i.op_register(k);
                (r.is_gpr32() || r.is_gpr64()).then(|| r.full_register().number())
            }
            OpKind::Memory
                if i.memory_index() == Register::None
                    && matches!(i.memory_base().full_register(), Register::RSP | Register::RBP) =>
            {
                let a = regs[i.memory_base().full_register().number()].wrapping_add(i.memory_displacement64());
                let a = if bits == 32 { a as u32 as u64 } else { a };
                words.iter().position(|w| *w == a).map(|p| 16 + p)
            }
            _ => None,
        }
    };
    let mut info = iced_x86::InstructionInfoFactory::new();
    let mut known: HashMap<u64, Line> = HashMap::new();
    let mut work = vec![(from, std::array::from_fn(|i| 1u32 << i))];
    let (mut on, mut steps) = (0, 0);
    while let Some((at, line)) = work.pop() {
        let line: Line = line;
        let e = known.entry(at).or_insert([0; 32]);
        if (0..32).all(|i| line[i] & !e[i] == 0) {
            continue;
        }
        (0..32).for_each(|i| e[i] |= line[i]);
        let mut line = *e;
        let mut p = at;
        loop {
            if p == head {
                (0..32).filter(|i| line[*i] >> i & 1 != 0).for_each(|i| on |= 1 << i);
                break;
            }
            steps += 1;
            if steps > MOST {
                return u32::MAX;
            }
            let mut b = [0; 15];
            let n = c.peek(p, &mut b);
            let i = iced_x86::Decoder::with_ip(bits, &b[..n], p, 0).decode();
            if n == 0 || i.is_invalid() {
                break;
            }
            let constant = i.op_count() == 2 && !matches!(i.op_kind(1), OpKind::Register | OpKind::Memory);
            match i.mnemonic() {
                M::Inc | M::Dec | M::Cdqe | M::Cwde => {}
                M::Add | M::Sub if constant => {}
                M::Mov | M::Movsxd if place(&i, 0).is_some() => {
                    line[place(&i, 0).unwrap()] = place(&i, 1).map_or(0, |s| line[s])
                }
                M::Lea
                    if i.memory_index() == Register::None && i.memory_base().is_gpr() && i.op0_register().is_gpr() =>
                {
                    line[i.op0_register().full_register().number()] = line[i.memory_base().full_register().number()]
                }
                _ => {
                    let f = info.info(&i);
                    for u in f.used_registers() {
                        let r = u.register();
                        if r.is_gpr()
                            && !matches!(
                                u.access(),
                                OpAccess::Read | OpAccess::CondRead | OpAccess::None | OpAccess::NoMemAccess
                            )
                        {
                            line[r.full_register().number()] = 0
                        }
                    }
                    if i.op_count() > 0
                        && i.op_kind(0) == OpKind::Memory
                        && i.op_count() != 1
                        && !matches!(i.mnemonic(), M::Cmp | M::Test)
                    {
                        if let Some(w) = place(&i, 0) {
                            line[w] = 0
                        }
                    }
                }
            }
            let next = i.next_ip();
            match i.flow_control() {
                FlowControl::Next => {}
                FlowControl::ConditionalBranch => work.push((i.near_branch_target(), line)),
                FlowControl::UnconditionalBranch => {
                    work.push((i.near_branch_target(), line));
                    break;
                }
                FlowControl::Call | FlowControl::IndirectCall => {
                    let lost: &[usize] = if bits == 32 {
                        &[0, 1, 2]
                    } else if windows {
                        &[0, 1, 2, 8, 9, 10, 11]
                    } else {
                        &[0, 1, 2, 6, 7, 8, 9, 10, 11]
                    };
                    lost.iter().for_each(|r| line[*r] = 0)
                }
                FlowControl::IndirectBranch
                    if i.op0_kind() == OpKind::Register || i.memory_index() != Register::None =>
                {
                    return u32::MAX
                }
                _ if i.mnemonic() == M::Syscall || i.mnemonic() == M::Int => line[0] = 0,
                _ => break,
            }
            p = next
        }
    }
    on
}

impl Watcher for Tracker {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        self.swap(&mut m.cpu);
        self.answered(m, seen, flows);
        self.swap(&mut m.cpu)
    }
}

impl Tracker {
    fn answered(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        self.returned(m);
        let l = &mut self.l;
        if m.tid() != l.tid {
            let new = l.others.remove(&m.tid()).unwrap_or_default();
            let old = std::mem::replace(&mut l.now, new);
            l.others.insert(l.tid, old);
            l.tid = m.tid();
            (l.live_r, l.live_v) = (0, 0);
            for r in 0..reg::COUNT as u8 {
                if l.now.r[r as usize] != [0; 8] {
                    l.live_r |= 1 << r
                }
            }
            for r in 0..reg::HALVES {
                if l.now.v[r as usize] != [0; 32] {
                    l.live_v |= 1u128 << r
                }
            }
        }
        for f in flows.iter().filter(|f| !f.into) {
            let all = l.mem_all(f.at, f.len);
            if all != 0 {
                let pc = l.pc;
                l.used(Use::Leaves(first_of(f.place)), pc, all, (f.at, f.len, 0), 255, false);
            }
            if all != 0 || !l.kept.0.is_empty() {
                for i in 0..f.len {
                    let x = l.mem(f.at + i);
                    l.kept.set(along(f.place, i), x)
                }
            }
        }
        for s in seen.iter().filter(|s| s.write) {
            l.fill_mem(s.at, s.len as u64, 0)
        }
        l.shades.process(m.pid());
        let mut got = 0;
        let mut counted = false;
        for f in flows.iter().filter(|f| f.into) {
            let part = wanted(&l.from, m, f.place, f.len);
            let want = part.is_some();
            let (from, to) = part.unwrap_or_default();
            let first = want.then(|| l.fresh(Source::Place(f.place), f.len));
            if first.is_some() || !l.kept.0.is_empty() {
                for i in 0..f.len {
                    let x = match (l.kept.get(along(f.place, i)), first) {
                        (0, Some(n)) if i >= from && i < to => l.sets.one(n + i as u32),
                        (x, _) => x,
                    };
                    l.set_mem(f.at + i, x)
                }
            } else {
                l.shades.clear(f.at, f.len as usize)
            }
            got += f.len;
            counted |= want && !matches!(f.place, Place::Random | Place::Time)
        }
        let ret = answer(&m.cpu.regs);
        if counted && (l.windows || m.cpu.regs.r[ret as usize] == got) {
            let n = match l.places.iter().find(|p| p.1 == Source::Length) {
                Some(p) => p.0,
                None => l.fresh(Source::Length, 1),
            };
            let s = l.sets.one(n);
            if !l.windows {
                return l.set(ret, [s, s, s, s, 0, 0, 0, 0]);
            }
            // Windows writes the count into memory, next to the status
            for w in seen.iter().filter(|w| w.write && w.len >= 4 && w.len <= 16) {
                if flows.iter().any(|f| f.into && w.at < f.at + f.len && f.at < w.at + w.len as u64) {
                    continue;
                }
                for a in (w.at..w.at + w.len as u64 - 3).step_by(4) {
                    if crate::expr::peek_n(&mut m.cpu, a, 4) == Some(got) {
                        (0..4).for_each(|i| l.set_mem(a + i, s))
                    }
                }
            }
        }
    }
}

pub fn along(p: Place, i: u64) -> Place {
    match p {
        Place::Input(a) => Place::Input(a + i),
        Place::Typed(a) => Place::Typed(a + i),
        Place::Out(w, a) => Place::Out(w, a + i),
        Place::File(f, a) => Place::File(f, a + i),
        Place::Stream(f, a) => Place::Stream(f, a + i),
        p => p,
    }
}

pub fn offset(p: Place) -> u64 {
    match p {
        Place::Input(a) | Place::Out(_, a) | Place::File(_, a) | Place::Stream(_, a) | Place::Typed(a) => a,
        _ => 0,
    }
}

fn first_of(p: Place) -> Place {
    match p {
        Place::Input(_) => Place::Input(0),
        Place::Typed(_) => Place::Typed(0),
        Place::Out(w, _) => Place::Out(w, 0),
        Place::File(f, _) => Place::File(f, 0),
        Place::Stream(f, _) => Place::Stream(f, 0),
        p => p,
    }
}

pub fn shift(s: Source, i: u64) -> Source {
    match s {
        Source::Place(p) => Source::Place(along(p, i)),
        Source::Arg(n, a) => Source::Arg(n, a + i),
        Source::Env(n, a) => Source::Env(n, a + i),
        Source::Mem(a) => Source::Mem(a + i),
        Source::Reg(r, a) => Source::Reg(r, a + i),
        Source::Answer(n, k, a) => Source::Answer(n, k, a + i),
        s => s,
    }
}

fn distance(a: Source, b: Source) -> Option<u64> {
    let d = |x: u64, y: u64| y.checked_sub(x);
    match (a, b) {
        (Source::Arg(n, x), Source::Arg(k, y)) | (Source::Env(n, x), Source::Env(k, y)) if n == k => d(x, y),
        (Source::Mem(x), Source::Mem(y)) => d(x, y),
        (Source::Reg(r, x), Source::Reg(q, y)) if r == q => d(x, y),
        (Source::Answer(n, k, x), Source::Answer(m, j, y)) if (n, k) == (m, j) => d(x, y),
        (Source::Place(p), Source::Place(q)) => match (p, q) {
            (Place::Input(x), Place::Input(y)) | (Place::Typed(x), Place::Typed(y)) => d(x, y),
            (Place::Out(w, x), Place::Out(v, y)) if w == v => d(x, y),
            (Place::File(w, x), Place::File(v, y)) if w == v => d(x, y),
            (Place::Stream(w, x), Place::Stream(v, y)) if w == v => d(x, y),
            (Place::Random, Place::Random) | (Place::Time, Place::Time) => Some(0),
            _ => None,
        },
        (Source::Length, Source::Length) | (Source::Count, Source::Count) => Some(0),
        _ => None,
    }
}

#[derive(Default)]
pub struct Wire {
    pub n: u64,
    pub at: Vec<(u64, u64)>,
}

impl From {
    /// Whether it is there before the first instruction.
    pub fn at_start(&self) -> bool {
        match self {
            From::Only(f, ..) => f.at_start(),
            f => matches!(f, From::Args(_) | From::Env(_)),
        }
    }

    /// The source itself and the part of it that counts.
    pub fn parted(self) -> (From, Option<(u64, u64)>) {
        match self {
            From::Only(f, a, b) => (*f, Some((a, b))),
            f => (f, None),
        }
    }
}

impl Wire {
    pub fn only(mut self, part: Option<(u64, u64)>, wide: bool) -> Wire {
        if let Some((a, b)) = part {
            self.at.retain(|x| (a..=b).contains(&if wide { x.0 / 2 } else { x.0 }))
        }
        self
    }

    fn plain(at: u64, n: u64) -> Wire {
        Wire { n, at: (0..n).map(|i| (i, at + i)).collect() }
    }
}

pub fn parameters(m: &mut Machine) -> Vec<(u64, u64, u64)> {
    let at = |m: &mut Machine, a: u64, w: u64| crate::expr::peek_n(&mut m.cpu, a, w as usize).unwrap_or(0);
    let mut v = vec![];
    let (mut wide, mut narrow) = (0, 0);
    if m.cpu.regs.bits == 64 {
        wide = m.cpu.regs.r[reg::GSB as usize];
        if pretend_os::windows::wow::front(m).is_some() {
            narrow = wide + 0x2000
        }
    } else {
        narrow = m.cpu.regs.r[reg::FSB as usize]
    }
    if wide != 0 {
        let slot = at(m, wide + 0x60, 8) + 0x20;
        v.push((8, at(m, slot, 8), slot))
    }
    if narrow != 0 {
        let slot = at(m, narrow + 0x30, 4) + 0x10;
        v.push((4, at(m, slot, 4), slot))
    }
    v
}

fn split_command(t: &[u16]) -> Vec<Vec<usize>> {
    let is = |i: usize, c: char| t.get(i) == Some(&(c as u16));
    let blank = |i: usize| is(i, ' ') || is(i, '\t');
    let mut out = vec![];
    let (mut i, mut cur, mut quote) = (0, vec![], false);
    // in the program name only quotes count, backslashes do not
    while i < t.len() && (quote || !blank(i)) {
        if is(i, '"') {
            quote = !quote
        } else {
            cur.push(i)
        }
        i += 1
    }
    out.push(cur);
    loop {
        while i < t.len() && blank(i) {
            i += 1
        }
        if i >= t.len() {
            return out;
        }
        (cur, quote) = (vec![], false);
        while i < t.len() && (quote || !blank(i)) {
            let mut n = 0;
            while is(i + n, '\\') {
                n += 1
            }
            if n > 0 && is(i + n, '"') {
                cur.extend((0..n / 2).map(|k| i + 2 * k));
                i += n;
                if n % 2 == 1 {
                    cur.push(i);
                    i += 1
                }
            } else if n > 0 {
                cur.extend(i..i + n);
                i += n
            } else if is(i, '"') {
                if quote && is(i + 1, '"') {
                    cur.push(i);
                    i += 1
                } else {
                    quote = !quote
                }
                i += 1
            } else {
                cur.push(i);
                i += 1
            }
        }
        out.push(cur)
    }
}

fn len_of(m: &mut Machine, p: u64) -> u64 {
    let mut len = 0;
    let mut b = [0u8; 256];
    loop {
        let k = m.cpu.peek(p + len, &mut b);
        let z = b[..k].iter().position(|x| *x == 0);
        len += z.unwrap_or(k) as u64;
        if z.is_some() || k < 256 || len > 1 << 20 {
            return len;
        }
    }
}

pub fn args_of(m: &mut Machine) -> Vec<Wire> {
    let word = m.cpu.regs.bits as u64 / 8;
    let at = |m: &mut Machine, a: u64| crate::expr::peek_n(&mut m.cpu, a, word as usize).unwrap_or(0);
    match &m.sys.os {
        pretend_os::Os::Linux(_) => {
            let sp = m.cpu.regs.sp();
            let n = at(m, sp).min(1024);
            (0..n)
                .map(|i| {
                    let p = at(m, sp + word * (i + 1));
                    Wire::plain(p, len_of(m, p))
                })
                .collect()
        }
        pretend_os::Os::Windows(_) => {
            let mut v: Vec<Wire> = vec![];
            for (w, p, _) in parameters(m) {
                let c = p + if w == 8 { 0x70 } else { 0x40 };
                let n = crate::expr::peek_n(&mut m.cpu, c, 2).unwrap_or(0) as usize;
                let a = crate::expr::peek_n(&mut m.cpu, c + w, w as usize).unwrap_or(0);
                let mut b = vec![0; n];
                let k = m.cpu.peek(a, &mut b);
                let t: Vec<u16> = b[..k].chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]])).collect();
                for (i, chars) in split_command(&t).into_iter().enumerate() {
                    if v.len() <= i {
                        v.push(Wire { n: 2 * chars.len() as u64, at: vec![] })
                    }
                    for (k, c) in chars.iter().enumerate().take(v[i].n as usize / 2) {
                        let (k, c) = (2 * k as u64, a + 2 * *c as u64);
                        v[i].at.extend([(k, c), (k + 1, c + 1)])
                    }
                }
            }
            v
        }
        pretend_os::Os::Bare | pretend_os::Os::Raw(_) => vec![],
    }
}

pub fn env_of(m: &mut Machine) -> Vec<(String, Wire)> {
    let mut v: Vec<(String, Wire)> = vec![];
    match &m.sys.os {
        pretend_os::Os::Linux(_) => {
            let word = m.cpu.regs.bits as u64 / 8;
            let at = |m: &mut Machine, a: u64| crate::expr::peek_n(&mut m.cpu, a, word as usize).unwrap_or(0);
            let sp = m.cpu.regs.sp();
            let mut list = sp + word * (at(m, sp).min(1 << 16) + 2);
            while v.len() < 4096 {
                let p = at(m, list);
                if p == 0 {
                    break;
                }
                let n = len_of(m, p);
                let mut b = vec![0; n as usize];
                m.cpu.peek(p, &mut b);
                let k = b.iter().position(|x| *x == b'=').unwrap_or(b.len()) as u64;
                let value = (k + 1).min(n);
                v.push((String::from_utf8_lossy(&b[..k as usize]).into(), Wire::plain(p + value, n - value)));
                list += word
            }
        }
        pretend_os::Os::Windows(_) => {
            for (w, p, _) in parameters(m) {
                let a = crate::expr::peek_n(&mut m.cpu, p + if w == 8 { 0x80 } else { 0x48 }, w as usize).unwrap_or(0);
                let mut b = vec![0; 1 << 16];
                let k = m.cpu.peek(a, &mut b);
                let t: Vec<u16> = b[..k].chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]])).collect();
                let mut from = 0;
                while let Some(n) = t[from..].iter().position(|c| *c == 0).filter(|n| *n > 0) {
                    let one = &t[from..from + n];
                    // names such as `=C:` begin with the separator
                    let k = 1 + one[1..].iter().position(|c| *c == b'=' as u16).unwrap_or(n - 1);
                    let name = String::from_utf16_lossy(&one[..k]);
                    let value = (k + 1).min(n);
                    let x = Wire::plain(a + 2 * (from + value) as u64, 2 * (n - value) as u64);
                    match v.iter_mut().find(|e| e.0 == name) {
                        Some(e) if e.1.n == x.n => e.1.at.extend(x.at),
                        _ => v.push((name, x)),
                    }
                    from += n + 1
                }
            }
        }
        pretend_os::Os::Bare | pretend_os::Os::Raw(_) => {}
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines_fall_apart_as_in_c() {
        let t = |s: &str| {
            let w: Vec<u16> = s.encode_utf16().collect();
            split_command(&w)
                .iter()
                .map(|a| a.iter().map(|i| w[*i] as u8 as char).collect::<String>())
                .collect::<Vec<_>>()
        };
        assert_eq!(t(r#""C:\a b\x.exe" "Helene V" DA7Y  c"#), [r"C:\a b\x.exe", "Helene V", "DA7Y", "c"]);
        assert_eq!(t(r#"x a\"b "c\\" d\e "" "q""r""#), ["x", "a\"b", "c\\", "d\\e", "", "q\"r"]);
    }

    #[test]
    fn sets_join_and_stay_small() {
        let mut s = Sets::default();
        let ids: Vec<Id> = (0..10).map(|i| s.one(i)).collect();
        let a = s.union(ids[1], ids[3]);
        assert_eq!(s.ranges(a)[..], [(1, 2), (3, 4)]);
        let b = s.union(a, ids[2]);
        assert_eq!(s.ranges(b)[..], [(1, 4)]);
        assert_eq!(s.union(b, a), b);
        assert_eq!(s.union(ids[2], a), b);
        assert_eq!(s.union(0, a), a);
        let mut all = 0;
        for i in 0..3000 {
            let x = s.one(i * 2);
            all = s.union(all, x)
        }
        assert!(s.widened && s.ranges(all).len() <= MAX_RANGES);
        let count = s.one(COUNT);
        all = s.union(all, count);
        s.max = 1;
        for i in 5000..5010 {
            let x = s.one(i * 2);
            all = s.union(all, x)
        }
        assert_eq!(s.ranges(all)[..], [(0, 10019), (COUNT, COUNT + 1)])
    }

    #[test]
    fn labels_survive_the_removal_of_unused_sets() {
        use pretend_core::mem::{Mem, R, W, X};
        const CODE: u64 = 0x40_0000;
        const TEXT: u64 = 0x50_0000;
        const N: usize = 600;
        // a loop that measures a text, one that knows nothing of the label in ebx, and one that writes
        // the running sums of the text behind it
        #[rustfmt::skip]
        let code = [
            0x48, 0xc7, 0xc6, 0, 0, 0x50, 0, 0x31, 0xc9,
            0x0f, 0xb6, 0x04, 0x0e, 0x48, 0xff, 0xc1, 0x84, 0xc0, 0x75, 0xf5,
            0x48, 0x89, 0x0c, 0x25, 0, 0x10, 0x50, 0,
            0x8b, 0x1e, 0xb8, 0x40, 0x1f, 0, 0, 0x83, 0xe8, 1, 0x75, 0xfb,
            0x89, 0x9e, 0, 0x18, 0, 0, 0x31, 0xd2, 0x31, 0xc9,
            0x0f, 0xb6, 0x04, 0x0e, 0x01, 0xc2, 0x88, 0x94, 0x0e, 0x08, 0x10, 0, 0, 0x48, 0xff, 0xc1, 0x84, 0xc0, 0x75, 0xec,
            0xeb, 0xfe,
        ];
        let run = |often: bool, compiled: bool| {
            let mut mem = Mem::new();
            mem.map_zero(CODE, 0x1000, R | X);
            mem.map_zero(TEXT, 0x2000, R | W);
            let mut m = Machine::new(mem, pretend_os::Os::Bare, pretend_os::world::World::new(false));
            (m.cpu.regs.bits, m.cpu.regs.pc) = (64, CODE);
            m.cpu.poke(CODE, &code);
            m.cpu.poke(TEXT, &[7; N]);
            if compiled {
                m.cpu.code.jit = Some(pretend_core::jit::Jit::new().unwrap());
                (m.cpu.code.sync, m.cpu.code.hot) = (true, 5)
            }
            let mut t = Tracker::new(Labels::new(vec![From::Mem(TEXT, N as u64 + 1)], &mut m));
            t.start(&mut m.cpu);
            for n in (1..=(10 * N as u64 + 16_030)).step_by(if often { 1 } else { 10_000 }) {
                if often {
                    t.l.sets.limit = 0
                }
                m.cpu.run_observed(n, &mut t);
            }
            m.cpu.run_observed(10 * N as u64 + 16_030, &mut t);
            t.stop(&mut m.cpu);
            assert!(!compiled || m.cpu.code.lane.insns > 10_000);
            [0, 0x800, 8, 9, 300, 607].map(|i| t.l.sources(t.l.mem(TEXT + 0x1000 + i)))
        };
        let plain = run(false, false);
        assert_eq!(plain, run(true, false));
        assert_eq!(plain, run(false, true));
        assert_eq!(plain[0], [(Source::Mem(TEXT), N as u64 + 1), (Source::Count, 1)]);
        assert_eq!(plain[1], [(Source::Mem(TEXT), 1)]);
        assert_eq!(plain[5], [(Source::Mem(TEXT), N as u64)])
    }

    #[test]
    fn labels_follow_wide_registers_and_masks() {
        use pretend_core::mem::{Mem, R, W, X};
        const CODE: u64 = 0x40_0000;
        const TEXT: u64 = 0x50_0000;
        // vmovdqu64 zmm17, [rsi]; vextracti64x4 ymm2, zmm17, 1; vmovdqu [rsi+0x100], ymm2;
        // vpmovb2m k1, zmm17; kmovq [rsi+0x200], k1; vmovdqu64 zmm3, zmm17; vzeroupper; vmovdqu64 [rsi+0x300], zmm3
        #[rustfmt::skip]
        let code = [
            0x62, 0xe1, 0xfe, 0x48, 0x6f, 0x0e, 0x62, 0xe3, 0xfd, 0x48, 0x3b, 0xca, 0x01,
            0xc5, 0xfe, 0x7f, 0x96, 0, 1, 0, 0, 0x62, 0xb2, 0x7e, 0x48, 0x29, 0xc9,
            0xc4, 0xe1, 0xf8, 0x91, 0x8e, 0, 2, 0, 0, 0x62, 0xb1, 0xfe, 0x48, 0x6f, 0xd9, 0xc5, 0xf8, 0x77,
            0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x9e, 0, 3, 0, 0,
        ];
        let mut mem = Mem::new();
        mem.map_zero(CODE, 0x1000, R | X);
        mem.map_zero(TEXT, 0x1000, R | W);
        let mut m = Machine::new(mem, pretend_os::Os::Bare, pretend_os::world::World::new(false));
        m.cpu.profile.avx512 = true;
        (m.cpu.regs.bits, m.cpu.regs.pc, m.cpu.regs.r[6]) = (64, CODE, TEXT);
        m.cpu.poke(CODE, &code);
        m.cpu.poke(TEXT, &[0x87; 64]);
        let mut t = Tracker::new(Labels::new(vec![From::Mem(TEXT, 64)], &mut m));
        t.start(&mut m.cpu);
        assert_eq!(m.cpu.run_observed(8, &mut t), pretend_core::cpu::Exit::Limit);
        t.stop(&mut m.cpu);
        assert_eq!(m.cpu.regs.pc, CODE + code.len() as u64);
        assert_eq!(m.cpu.read_u64(TEXT + 0x200), Ok(u64::MAX));
        for i in 0..32 {
            assert_eq!(t.l.sources(t.l.mem(TEXT + 0x100 + i)), [(Source::Mem(TEXT + 32 + i), 1)])
        }
        assert_eq!(t.l.sources(t.l.mem(TEXT + 0x200)), [(Source::Mem(TEXT), 64)]);
        assert_eq!(t.l.sources(t.l.mem(TEXT + 0x30f)), [(Source::Mem(TEXT + 15), 1)]);
        (16..64).for_each(|i| assert_eq!(t.l.mem(TEXT + 0x300 + i), 0, "{i}"))
    }
}
