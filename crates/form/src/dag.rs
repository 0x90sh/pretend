//! Values that depend on input, as formulas over bits. Each formula exists once, constants are
//! folded, and each one knows its value in the run it was made from.

use crate::linear::{has, Set};
use pretend_core::code::FxMap;

pub type N = u32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum F {
    In,
    /// A constant, with its halves in `a` and `b`.
    Con,
    And,
    Or,
    Xor,
    Add,
    Sub,
    Mul,
    HighU,
    HighS,
    /// Division by 0 gives the quotient of SMT-LIB; users of these check for 0 first.
    DivU,
    RemU,
    DivS,
    RemS,
    /// A count of the width or more shifts everything out.
    Shl,
    Shr,
    Sar,
    // one bit; `c` is the width of both sides
    Eq,
    Ult,
    Slt,
    /// `a` above `b`, which has `c` bits.
    Cat,
    /// The bits of `a` from bit `b` on.
    Cut,
    /// `a`, which has `b` bits, sign-extended.
    Sext,
    /// `a` is one bit wide: 1 selects `b`, 0 selects `c`.
    Pick,
    Table,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Node {
    pub f: F,
    pub w: u8,
    pub a: u32,
    pub b: u32,
    pub c: u32,
}

impl Node {
    pub fn parts(&self) -> impl Iterator<Item = N> {
        let n = match self.f {
            F::In | F::Con => 0,
            F::Cut | F::Sext | F::Table => 1,
            F::Pick => 3,
            _ => 2,
        };
        [self.a, self.b, self.c].into_iter().take(n)
    }
}

/// The value in the run, the bits that can be 1 and those that always are.
#[derive(Clone, Copy)]
pub(crate) struct Known {
    pub v: u64,
    pub may: u64,
    pub must: u64,
}

impl Known {
    /// A number of this width of which nothing is known.
    pub fn open(w: u8) -> Known {
        Known { v: 0, may: ones(w), must: 0 }
    }

    /// The value of a bit if it is always the same.
    pub fn bit(&self, k: u8) -> Option<bool> {
        let on = self.must >> k & 1 == 1;
        (on || self.may >> k & 1 == 0).then_some(on)
    }
}

pub struct Table {
    pub w: u8,
    pub v: Vec<u64>,
    may: u64,
    must: u64,
}

const MOST: usize = 1 << 22;

pub struct Dag {
    nodes: Vec<Node>,
    known: Vec<Known>,
    slots: Vec<N>,
    pub tables: Vec<Table>,
    same: FxMap<u64, u32>,
    /// The formulas are for a reader: lookups and operations on whole words stay what they are, even
    /// if a solver could do more with their parts.
    pub to_read: bool,
}

pub const fn ones(w: u8) -> u64 {
    u64::MAX >> (64 - w)
}

const fn sign(v: u64, w: u32) -> i64 {
    (v << (64 - w)) as i64 >> (64 - w)
}

pub const fn below(v: u64) -> u64 {
    if v == 0 {
        0
    } else {
        u64::MAX >> v.leading_zeros()
    }
}

const NO: Node = Node { f: F::Con, w: 0, a: 0, b: 0, c: 0 };

impl Default for Dag {
    fn default() -> Self {
        Dag {
            nodes: vec![NO],
            known: vec![Known { v: 0, may: 0, must: 0 }],
            slots: vec![0; 1 << 12],
            tables: vec![],
            same: Default::default(),
            to_read: false,
        }
    }
}

impl Dag {
    pub fn to_read() -> Dag {
        Dag { to_read: true, ..Dag::default() }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn full(&self) -> bool {
        self.nodes.len() > MOST
    }

    pub fn at(&self, n: N) -> &Node {
        &self.nodes[n as usize]
    }

    pub fn width(&self, n: N) -> u8 {
        self.at(n).w
    }

    pub fn val(&self, n: N) -> u64 {
        self.known[n as usize].v
    }

    pub fn may(&self, n: N) -> u64 {
        self.known[n as usize].may
    }

    /// The bits that are 1 for every input.
    pub fn must(&self, n: N) -> u64 {
        self.known[n as usize].must
    }

    pub fn open(&self, n: N) -> u64 {
        let k = self.known[n as usize];
        k.may & !k.must
    }

    pub fn number(&self, n: N) -> Option<u64> {
        (self.at(n).f == F::Con).then(|| self.val(n))
    }

    fn right(&self, n: N, f: F) -> Option<u64> {
        let x = self.at(n);
        if x.f == f {
            self.number(x.b)
        } else {
            None
        }
    }

    fn is(&self, n: N, v: u64) -> bool {
        self.number(n) == Some(v)
    }

    fn put(&mut self, n: Node, k: Known) -> N {
        debug_assert!(k.v & !k.may == 0 && k.must & !k.v == 0, "{n:?} {:x} {:x} {:x}", k.v, k.may, k.must);
        if self.nodes.len() * 2 > self.slots.len() {
            self.slots = vec![0; self.slots.len() * 2];
            for i in 1..self.nodes.len() {
                let p = self.place(&self.nodes[i]).unwrap_or_else(|p| p as u32);
                self.slots[p as usize] = i as N
            }
        }
        match self.place(&n) {
            Ok(i) => i,
            Err(p) => {
                self.slots[p] = self.nodes.len() as N;
                self.nodes.push(n);
                self.known.push(k);
                self.slots[p]
            }
        }
    }

    fn place(&self, n: &Node) -> Result<N, usize> {
        let mut h = (n.f as u64) << 8 | n.w as u64;
        for x in [n.a, n.b, n.c] {
            h = (h.rotate_left(23) ^ x as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        }
        let m = self.slots.len() - 1;
        let mut p = (h >> 29) as usize & m;
        loop {
            match self.slots[p] {
                0 => return Err(p),
                i if self.nodes[i as usize] == *n => return Ok(i),
                _ => p = (p + 1) & m,
            }
        }
    }

    fn make(&mut self, f: F, w: u8, a: u32, b: u32, c: u32) -> N {
        let n = Node { f, w, a, b, c };
        let (mut v, mut fixed) = ([0; 3], true);
        for (v, i) in v.iter_mut().zip(n.parts()) {
            *v = self.val(i);
            fixed &= self.at(i).f == F::Con
        }
        let k = Known { v: self.calc(&n, v[0], v[1], v[2]), ..self.know(&n, |i| self.known(i)) };
        if fixed || k.may == k.must {
            self.con(k.v, w)
        } else {
            self.put(n, k)
        }
    }

    pub fn calc(&self, n: &Node, x: u64, y: u64, z: u64) -> u64 {
        let (w, m) = (n.w as u32, ones(n.w));
        let s = |v| sign(v, w);
        m & match n.f {
            F::In | F::Con => unreachable!(),
            F::And => x & y,
            F::Or => x | y,
            F::Xor => x ^ y,
            F::Add => x.wrapping_add(y),
            F::Sub => x.wrapping_sub(y),
            F::Mul => x.wrapping_mul(y),
            F::HighU => (x as u128 * y as u128 >> w) as u64,
            F::HighS => (s(x) as i128 * s(y) as i128 >> w) as u64,
            F::DivU => x.checked_div(y).unwrap_or(m),
            F::RemU => x.checked_rem(y).unwrap_or(x),
            F::DivS if y == 0 => {
                if s(x) < 0 {
                    1
                } else {
                    m
                }
            }
            F::DivS => s(x).wrapping_div(s(y)) as u64,
            F::RemS if y == 0 => x,
            F::RemS => s(x).wrapping_rem(s(y)) as u64,
            F::Shl => {
                if y < w as u64 {
                    x << y
                } else {
                    0
                }
            }
            F::Shr => {
                if y < w as u64 {
                    x >> y
                } else {
                    0
                }
            }
            F::Sar => (s(x) >> y.min(w as u64 - 1)) as u64,
            F::Eq => (x == y) as u64,
            F::Ult => (x < y) as u64,
            F::Slt => (sign(x, n.c) < sign(y, n.c)) as u64,
            F::Cat => x << n.c | y,
            F::Cut => x >> n.b,
            F::Sext => sign(x, n.b) as u64,
            F::Pick => {
                if x == 1 {
                    y
                } else {
                    z
                }
            }
            F::Table => self.tables[n.b as usize].v[x as usize],
        }
    }

    pub(crate) fn known(&self, n: N) -> Known {
        self.known[n as usize]
    }

    /// The bits of a formula from those of its parts.
    pub(crate) fn know(&self, n: &Node, at: impl Fn(N) -> Known) -> Known {
        let m = ones(n.w);
        let all = Known::open(n.w);
        let sum = |a: Known, b: Known, c: u64| {
            let (high, low) = (a.may.wrapping_add(b.may).wrapping_add(c), a.must.wrapping_add(b.must).wrapping_add(c));
            let carry = !(high ^ a.may ^ b.may) | (low ^ a.must ^ b.must);
            let sure = !(a.may ^ a.must) & !(b.may ^ b.must) & carry;
            Known { v: 0, may: (high | !sure) & m, must: low & sure & m }
        };
        let may = |may: u64| Known { v: 0, may: may & m, must: 0 };
        match n.f {
            F::In | F::Con | F::HighS | F::DivS | F::RemS | F::Eq | F::Ult | F::Slt => all,
            F::And => Known { v: 0, may: at(n.a).may & at(n.b).may, must: at(n.a).must & at(n.b).must },
            F::Or => Known { v: 0, may: at(n.a).may | at(n.b).may, must: at(n.a).must | at(n.b).must },
            F::Xor => {
                let (a, b) = (at(n.a), at(n.b));
                Known { v: 0, may: (a.may | b.may) & !(a.must & b.must), must: a.must & !b.may | b.must & !a.may }
            }
            F::Add => sum(at(n.a), at(n.b), 0),
            F::Sub => {
                let b = at(n.b);
                sum(at(n.a), Known { v: 0, may: !b.must & m, must: !b.may & m }, 1)
            }
            F::Mul => {
                let (a, b) = (at(n.a).may, at(n.b).may);
                let low = (a.trailing_zeros() + b.trailing_zeros()).min(63);
                may(a.checked_mul(b).map_or(m, below) & u64::MAX << low)
            }
            F::HighU => may(below((at(n.a).may as u128 * at(n.b).may as u128 >> n.w) as u64)),
            F::DivU if at(n.b).must == 0 => all,
            F::DivU | F::Shr => may(below(at(n.a).may)),
            F::RemU => may(below(at(n.a).may) & if at(n.b).must == 0 { m } else { below(at(n.b).may) }),
            F::Shl => may(match at(n.a).may {
                0 => 0,
                a => u64::MAX << a.trailing_zeros(),
            }),
            F::Sar => {
                let a = at(n.a).may;
                may(if a >> (n.w - 1) & 1 == 0 { below(a) } else { m })
            }
            F::Cat => {
                let (a, b) = (at(n.a), at(n.b));
                Known { v: 0, may: a.may << n.c | b.may, must: a.must << n.c | b.must }
            }
            F::Cut => Known { v: 0, may: at(n.a).may >> n.b & m, must: at(n.a).must >> n.b & m },
            F::Sext => {
                let a = at(n.a);
                Known { v: 0, may: sign(a.may, n.b) as u64 & m, must: sign(a.must, n.b) as u64 & m }
            }
            F::Pick => Known { v: 0, may: at(n.b).may | at(n.c).may, must: at(n.b).must & at(n.c).must },
            F::Table => Known { v: 0, may: self.tables[n.b as usize].may, must: self.tables[n.b as usize].must },
        }
    }

    pub fn input(&mut self, i: u32, v: u8) -> N {
        self.put(Node { f: F::In, w: 8, a: i, b: 0, c: 0 }, Known { v: v as u64, may: 255, must: 0 })
    }

    /// An input of any width, with its value in the run and the bits that can be 1 and those that
    /// always are.
    pub fn open_input(&mut self, i: u32, w: u8, v: u64, may: u64, must: u64) -> N {
        let (may, must) = (may & ones(w), must & may & ones(w));
        self.put(Node { f: F::In, w, a: i, b: 0, c: 0 }, Known { v: v & may | must, may, must })
    }

    pub fn con(&mut self, v: u64, w: u8) -> N {
        let v = v & ones(w);
        self.put(Node { f: F::Con, w, a: v as u32, b: (v >> 32) as u32, c: 0 }, Known { v, may: v, must: v })
    }

    fn piece(&mut self, a: N, lo: u8, n: u8) -> N {
        let x = *self.at(a);
        if n == x.w {
            return a;
        }
        match x.f {
            F::Cut if self.is_word(a) && !(n == 8 && lo % 8 == 0) => self.make(F::Cut, n, a, lo as u32, 0),
            F::Cut => self.piece(x.a, x.b as u8 + lo, n),
            F::Cat => {
                let wl = x.c as u8;
                if lo >= wl {
                    self.piece(x.a, lo - wl, n)
                } else if lo + n <= wl {
                    self.piece(x.b, lo, n)
                } else {
                    let (h, l) = (self.piece(x.a, 0, lo + n - wl), self.piece(x.b, lo, wl - lo));
                    self.cat(h, l)
                }
            }
            F::Sext => {
                let wa = x.b as u8;
                if lo + n <= wa {
                    return self.piece(x.a, lo, n);
                }
                let from = lo.min(wa - 1);
                let a = self.piece(x.a, from, wa - from);
                self.sext(a, n)
            }
            _ => self.make(F::Cut, n, a, lo as u32, 0),
        }
    }

    /// Whether it is the whole of another formula, see [`Dag::word`].
    pub fn is_word(&self, a: N) -> bool {
        let x = self.at(a);
        x.f == F::Cut && x.w == self.width(x.a)
    }

    /// Several bytes that are used as one number from now on, so that operations on it are not split
    /// into operations on its bytes.
    pub fn word(&mut self, a: N) -> N {
        if !self.to_read || self.at(a).f != F::Cat {
            return a;
        }
        let (mut n, mut first) = (a, None);
        loop {
            let x = *self.at(n);
            let (part, last) = if x.f == F::Cat { (x.a, false) } else { (n, true) };
            let y = self.at(part);
            let of = if y.f == F::Cut && !self.is_word(part) { y.a } else { part };
            if self.number(part).is_none() && *first.get_or_insert(of) != of {
                return self.make(F::Cut, self.width(a), a, 0, 0);
            }
            if last {
                return a;
            }
            n = x.b
        }
    }

    pub fn byte(&mut self, a: N, i: u8) -> N {
        self.piece(a, 8 * i, 8)
    }

    pub fn cut(&mut self, a: N, lo: u8, n: u8) -> N {
        let p = self.piece(a, lo, n);
        let x = *self.at(p);
        if x.f != F::Cut {
            return p;
        }
        let (y, lo) = (*self.at(x.a), x.b as u8);
        let loose = |s: &Dag, i: N| matches!(s.at(i).f, F::Con | F::Cat | F::Sext);
        match y.f {
            F::And | F::Or | F::Xor if loose(self, y.a) || loose(self, y.b) => {
                let (a, b) = (self.cut(y.a, lo, n), self.cut(y.b, lo, n));
                self.bits(y.f, a, b)
            }
            F::Add | F::Sub | F::Mul if lo == 0 && (loose(self, y.a) || loose(self, y.b)) => {
                let (a, b) = (self.cut(y.a, 0, n), self.cut(y.b, 0, n));
                match y.f {
                    F::Add => self.add(a, b),
                    F::Sub => self.sub(a, b),
                    _ => self.mul(a, b),
                }
            }
            F::Pick if self.number(y.b).is_some() || self.number(y.c).is_some() => {
                let (a, b) = (self.cut(y.b, lo, n), self.cut(y.c, lo, n));
                self.pick(y.a, a, b)
            }
            _ => p,
        }
    }

    /// Like [`Dag::cut`], but formulas for a reader are not taken apart for it.
    pub fn part(&mut self, a: N, lo: u8, n: u8) -> N {
        if self.to_read && self.numbers(a).is_none() {
            self.piece(a, lo, n)
        } else {
            self.cut(a, lo, n)
        }
    }

    pub fn top(&mut self, a: N) -> N {
        let w = self.width(a);
        self.cut(a, w - 1, 1)
    }

    /// The sign of a sum is a comparison if it changes only once over all possible values.
    pub fn sign(&mut self, a: N) -> Option<N> {
        let (w, x) = (self.width(a), *self.at(a));
        let half = 1u64 << (w - 1);
        match x.f {
            F::Sub if (self.may(x.a) | self.may(x.b)) & half == 0 => Some(self.ult(x.a, x.b)),
            F::Add => {
                let (c, k) = (self.number(x.b)?, self.known[x.a as usize]);
                let first = k.must.wrapping_add(c) & ones(w);
                let until = half - (first & (half - 1));
                let n = k.may - k.must;
                if until > n || n - until >= half {
                    return None;
                }
                let v = self.con(k.must + until, w);
                let less = self.ult(x.a, v);
                Some(if first & half != 0 { less } else { self.not(less) })
            }
            _ => None,
        }
    }

    pub fn cat(&mut self, h: N, l: N) -> N {
        let (x, y) = (*self.at(h), *self.at(l));
        if x.f == F::Cat {
            let l = self.cat(x.b, l);
            return self.cat(x.a, l);
        }
        let first = if y.f == F::Cat { y.a } else { l };
        if let Some(j) = self.join(h, first) {
            return if y.f == F::Cat { self.cat(j, y.b) } else { j };
        }
        self.make(F::Cat, x.w + y.w, h, l, y.w as u32)
    }

    fn join(&mut self, h: N, l: N) -> Option<N> {
        let (x, y) = (*self.at(h), *self.at(l));
        let w = x.w + y.w;
        match (x.f, y.f) {
            (F::Con, F::Con) => Some(self.con(self.val(h) << y.w | self.val(l), w)),
            (F::Cut, F::Cut) if x.a == y.a && x.b == y.b + y.w as u32 => Some(self.piece(x.a, y.b as u8, w)),
            _ => None,
        }
    }

    pub fn zext(&mut self, a: N, w: u8) -> N {
        let wa = self.width(a);
        if w == wa {
            return a;
        }
        let z = self.con(0, w - wa);
        self.cat(z, a)
    }

    pub fn sext(&mut self, a: N, w: u8) -> N {
        let x = *self.at(a);
        let k = self.known[a as usize];
        if w == x.w {
            return a;
        }
        if k.may >> (x.w - 1) & 1 == 0 {
            return self.zext(a, w);
        }
        if k.must >> (x.w - 1) & 1 == 1 {
            let h = self.con(u64::MAX, w - x.w);
            return self.cat(h, a);
        }
        if x.f == F::Sext {
            self.sext(x.a, w)
        } else {
            self.make(F::Sext, w, a, x.w as u32, 0)
        }
    }

    fn order(&self, a: N, b: N) -> (N, N) {
        match (self.number(a).is_some(), self.number(b).is_some()) {
            (true, false) => (b, a),
            (false, true) => (a, b),
            _ => (a.min(b), a.max(b)),
        }
    }

    pub fn bits(&mut self, f: F, a: N, b: N) -> N {
        let ((a, b), w) = (self.order(a, b), self.width(a));
        if a == b {
            return if f == F::Xor { self.con(0, w) } else { a };
        }
        if let (Some((c, x, y)), true) = (self.numbers(a), self.to_read) {
            let other = match self.numbers(b) {
                Some((d, x, y)) if d == c => Some((x, y)),
                _ => self.number(b).map(|v| (v, v)),
            };
            if let Some((u, v)) = other {
                let one = |x: u64, y: u64| match f {
                    F::And => x & y,
                    F::Or => x | y,
                    _ => x ^ y,
                };
                let (x, y) = (self.con(one(x, u), w), self.con(one(y, v), w));
                return self.pick(c, x, y);
            }
        }
        let (x, y) = (*self.at(a), *self.at(b));
        if self.to_read && (x.f, y.f, x.b, y.b) == (F::Sext, F::Sext, 1, 1) {
            let n = self.bits(f, x.a, y.a);
            return self.sext(n, w);
        }
        let (x, y) = (self.known[a as usize], self.known[b as usize]);
        if let Some(v) = self.number(b) {
            match f {
                F::And if x.may & !v == 0 => return a,
                F::Or if v & !x.must == 0 => return a,
                F::Xor if v == 0 => return a,
                _ => {}
            }
            if let Some(u) = self.right(a, f) {
                let v = match f {
                    F::And => u & v,
                    F::Or => u | v,
                    _ => u ^ v,
                };
                let v = self.con(v, w);
                return self.bits(f, self.at(a).a, v);
            }
            let runs = (v ^ v >> 1).count_ones();
            if f == F::And && runs <= if self.to_read { 2 } else { 4 } {
                return self.masked(a, v, w);
            }
        }
        if f != F::And && x.may & y.may == 0 || self.at(a).f == F::Cat || self.at(b).f == F::Cat {
            if let Some(n) = self.apart(f, a, b, w) {
                return n;
            }
        }
        self.make(f, w, a, b, 0)
    }

    fn masked(&mut self, a: N, v: u64, w: u8) -> N {
        let (mut lo, mut r) = (0, 0);
        while lo < w {
            let rest = v >> lo;
            let one = rest & 1 == 1;
            let n = (if one { rest.trailing_ones() } else { rest.trailing_zeros() } as u8).min(w - lo);
            // a formula for a reader gets narrower only where programs do that as well
            let p = match one {
                true if lo == 0 && matches!(n, 8 | 16 | 32) => self.cut(a, lo, n),
                true => self.part(a, lo, n),
                false => self.con(0, n),
            };
            r = if r == 0 { p } else { self.cat(p, r) };
            lo += n
        }
        r
    }

    fn borders(&self, mut a: N) -> u64 {
        let mut r = 0;
        while let Node { f: F::Cat, b, c, .. } = *self.at(a) {
            r |= 1 << c;
            a = b
        }
        r
    }

    fn apart(&mut self, f: F, a: N, b: N, w: u8) -> Option<N> {
        let mut edges = self.borders(a) | self.borders(b);
        if edges == 0 {
            let (x, y) = (self.may(a), self.may(b));
            if x & y != 0 {
                return None;
            }
            for m in [x, y] {
                edges |= m & m.wrapping_neg() | below(m) << 1 & !below(m)
            }
            edges &= ones(w) & !1;
            if edges == 0 {
                return None;
            }
        }
        let mut cuts: Vec<(u8, u8)> = vec![];
        let mut lo = 0;
        for i in (1..w).filter(|i| edges >> i & 1 == 1).chain([w]) {
            cuts.push((lo, i - lo));
            lo = i
        }
        let (mut open, mut real, mut kept) = (0, 0, 0);
        for (lo, n) in &cuts {
            let m = ones(*n);
            let (x, y) = (self.known[a as usize], self.known[b as usize]);
            let plain = |k: Known| {
                let (may, must) = (k.may >> lo & m, k.must >> lo & m);
                may == 0 || must == m
            };
            open += !(plain(x) || plain(y)) as u32;
            let none = |k: Known| {
                let (may, must) = (k.may >> lo & m, k.must >> lo & m);
                may == 0 || must == m && f != F::Xor
            };
            real += !(none(x) || none(y)) as u32;
            let zero = |k: Known| k.may >> lo & m == 0;
            kept += (f != F::And && zero(x) != zero(y)) as u32
        }
        // a formula for a reader stays whole unless its parts have nothing to do with each other
        if open > 1 || self.to_read && (real > 1 || real == 1 && kept > 0) {
            return None;
        }
        let mut r = 0;
        for (lo, n) in cuts {
            let (x, y) = (self.part(a, lo, n), self.part(b, lo, n));
            let p = self.bits(f, x, y);
            r = if r == 0 { p } else { self.cat(p, r) }
        }
        Some(r)
    }

    pub fn and(&mut self, a: N, b: N) -> N {
        self.bits(F::And, a, b)
    }

    pub fn or(&mut self, a: N, b: N) -> N {
        self.bits(F::Or, a, b)
    }

    pub fn xor(&mut self, a: N, b: N) -> N {
        self.bits(F::Xor, a, b)
    }

    pub fn not(&mut self, a: N) -> N {
        let m = self.con(u64::MAX, self.width(a));
        self.bits(F::Xor, a, m)
    }

    /// The question and both answers of a choice between two numbers.
    fn numbers(&self, n: N) -> Option<(N, u64, u64)> {
        let x = self.at(n);
        if x.f == F::Sext && x.b == 1 && self.to_read {
            return Some((x.a, ones(x.w), 0));
        }
        let both = (x.f == F::Pick).then(|| self.number(x.b).zip(self.number(x.c)));
        both.flatten().map(|(p, q)| (x.a, p, q))
    }

    pub fn add(&mut self, a: N, b: N) -> N {
        let ((a, b), w) = (self.order(a, b), self.width(a));
        if w == 1 {
            return self.xor(a, b);
        }
        if self.is(b, 0) {
            return a;
        }
        if let (Some(u), Some(v)) = (self.right(a, F::Add), self.number(b)) {
            let v = self.con(u.wrapping_add(v), w);
            return self.add(self.at(a).a, v);
        }
        if let (Some((c, x, y)), Some(v)) = (self.numbers(a), self.number(b)) {
            let (x, y) = (self.con(x.wrapping_add(v), w), self.con(y.wrapping_add(v), w));
            return self.pick(c, x, y);
        }
        if self.may(a) & self.may(b) == 0 {
            self.or(a, b)
        } else {
            self.make(F::Add, w, a, b, 0)
        }
    }

    pub fn sub(&mut self, a: N, b: N) -> N {
        let w = self.width(a);
        if a == b {
            return self.con(0, w);
        }
        if w == 1 {
            return self.xor(a, b);
        }
        if let Some(v) = self.number(b) {
            let v = self.con(v.wrapping_neg(), w);
            return self.add(a, v);
        }
        if self.is(a, 0) && self.may(b) == 1 {
            let bit = self.cut(b, 0, 1);
            return self.sext(bit, w);
        }
        if self.may(b) & !self.must(a) == 0 {
            return self.xor(a, b);
        }
        self.make(F::Sub, w, a, b, 0)
    }

    pub fn mul(&mut self, a: N, b: N) -> N {
        let ((a, b), w) = (self.order(a, b), self.width(a));
        if w == 1 {
            return self.and(a, b);
        }
        if let Some(v) = self.number(b) {
            if v.is_power_of_two() {
                return self.shl_by(a, v.trailing_zeros() as u64);
            }
            if let Some(u) = self.right(a, F::Mul) {
                let v = self.con(u.wrapping_mul(v), w);
                return self.mul(self.at(a).a, v);
            }
        }
        self.make(F::Mul, w, a, b, 0)
    }

    pub fn wide(&mut self, f: F, a: N, b: N) -> N {
        let w = self.width(a);
        let plus = (self.may(a) | self.may(b)) >> (w - 1) == 0;
        let f = match f {
            F::HighS if plus => F::HighU,
            F::DivS if plus => F::DivU,
            F::RemS if plus => F::RemU,
            f => f,
        };
        match self.number(b) {
            Some(v) if v.is_power_of_two() && f == F::DivU => self.shr_by(a, v.trailing_zeros() as u64),
            Some(v) if v.is_power_of_two() && f == F::RemU => {
                let m = self.con(v - 1, w);
                self.and(a, m)
            }
            _ => self.make(f, w, a, b, 0),
        }
    }

    pub fn shl_by(&mut self, a: N, n: u64) -> N {
        let (a, w) = (if n % 8 == 0 { a } else { self.word(a) }, self.width(a));
        if n == 0 {
            return a;
        }
        if n >= w as u64 {
            return self.con(0, w);
        }
        let (h, z) = (self.part(a, 0, w - n as u8), self.con(0, n as u8));
        self.cat(h, z)
    }

    pub fn shr_by(&mut self, a: N, n: u64) -> N {
        let (a, w) = (if n % 8 == 0 { a } else { self.word(a) }, self.width(a));
        if n >= w as u64 {
            return self.con(0, w);
        }
        let h = self.part(a, n as u8, w - n as u8);
        self.zext(h, w)
    }

    pub fn sar_by(&mut self, a: N, n: u64) -> N {
        let (a, w) = (if n % 8 == 0 { a } else { self.word(a) }, self.width(a));
        let n = n.min(w as u64 - 1) as u8;
        let h = self.part(a, n, w - n);
        self.sext(h, w)
    }

    pub fn shift(&mut self, f: F, a: N, n: N) -> N {
        match (self.number(n), f) {
            (Some(n), F::Shl) => self.shl_by(a, n),
            (Some(n), F::Shr) => self.shr_by(a, n),
            (Some(n), _) => self.sar_by(a, n),
            _ if self.is(a, 0) => a,
            _ => self.make(f, self.width(a), a, n, 0),
        }
    }

    /// Whether the lower part of a value is above its upper part.
    pub fn is_rotation(&self, x: &Node) -> bool {
        let part = |n: N| {
            let mut n = n;
            while self.at(n).f == F::Cat {
                n = self.at(n).a
            }
            *self.at(n)
        };
        let (h, l) = (part(x.a), part(x.b));
        x.f == F::Cat && h.f == F::Cut && l.f == F::Cut && h.a == l.a && l.b == h.b + (x.w - l.w) as u32
    }

    /// The value of which this is a rotation by `c`, with both parts as they are.
    pub fn turned(&self, x: &Node) -> Option<N> {
        if x.f != F::Cat {
            return None;
        }
        let (h, l) = (self.at(x.a), self.at(x.b));
        let whole = h.f == F::Cut && l.f == F::Cut && h.a == l.a && h.b == 0 && l.b == h.w as u32;
        Some(h.a).filter(|n| whole && self.width(*n) == x.w)
    }

    pub fn rol_by(&mut self, a: N, n: u8) -> N {
        let (a, w) = (if n % 8 == 0 { a } else { self.word(a) }, self.width(a));
        if n == 0 {
            return a;
        }
        let (h, l) = (self.part(a, 0, w - n), self.part(a, w - n, n));
        self.cat(h, l)
    }

    pub fn eq(&mut self, a: N, b: N) -> N {
        if a == b {
            return self.con(1, 1);
        }
        let ((a, b), w) = (self.order(a, b), self.width(a));
        let (x, y) = (self.known[a as usize], self.known[b as usize]);
        if x.must & !y.may != 0 || y.must & !x.may != 0 {
            return self.con(0, 1);
        }
        if w == 1 {
            let n = self.xor(a, b);
            return self.not(n);
        }
        if self.to_read {
            let may = x.may | y.may;
            if may == 0 {
                return self.con(1, 1);
            }
            let packed = self.at(a).f == F::Cat || self.at(b).f == F::Cat;
            let lo = if packed { may.trailing_zeros() as u8 } else { 0 };
            let k = 64 - may.leading_zeros() as u8;
            if lo > 0 || k < w {
                let (a, b) = (self.part(a, lo, k - lo), self.part(b, lo, k - lo));
                return self.eq(a, b);
            }
        }
        let (n, m) = (*self.at(a), *self.at(b));
        let Some(v) = self.number(b) else {
            if n.f == F::Cat && m.f == F::Cat && n.c == m.c {
                let (h, l) = (self.eq(n.a, m.a), self.eq(n.b, m.b));
                return self.and(h, l);
            }
            if n.f == m.f && matches!(n.f, F::Xor | F::Add) {
                if let (Some(c), Some(v)) = (self.number(n.b), self.number(m.b)) {
                    // `x ^ 5 == y ^ 9` is `x == y ^ 12`
                    let c = if n.f == F::Xor { c ^ v } else { v.wrapping_sub(c) };
                    let c = self.con(c, w);
                    let b = self.with(&n, [m.a, c, 0]);
                    return self.eq(n.a, b);
                }
            }
            return self.make(F::Eq, 1, a, b, w as u32);
        };
        match n.f {
            F::Cat | F::Add | F::Mul if self.to_read => {
                let a = self.word(a);
                self.make(F::Eq, 1, a, b, w as u32)
            }
            F::Xor if self.is(n.b, ones(w)) => {
                let v = self.con(!v, w);
                self.eq(n.a, v)
            }
            F::Xor | F::Sub if self.to_read && v != 0 => self.make(F::Eq, 1, a, b, w as u32),
            F::Cat => {
                let (h, l) = (self.con(v >> n.c, w - n.c as u8), self.con(v, n.c as u8));
                let (h, l) = (self.eq(n.a, h), self.eq(n.b, l));
                self.and(h, l)
            }
            F::Xor | F::Sub if v == 0 => self.eq(n.a, n.b),
            F::Xor | F::Add if self.number(n.b).is_some() => {
                let u = self.val(n.b);
                let v = self.con(if n.f == F::Xor { v ^ u } else { v.wrapping_sub(u) }, w);
                self.eq(n.a, v)
            }
            F::Sub if self.number(n.a).is_some() => {
                let v = self.con(self.val(n.a).wrapping_sub(v), w);
                self.eq(n.b, v)
            }
            F::Mul if self.number(n.b).is_some_and(|u| u & 1 == 1) => {
                // an odd number has an inverse; each round doubles its correct bits
                let u = self.val(n.b);
                let i = (0..6).fold(u, |i, _| i.wrapping_mul(2u64.wrapping_sub(u.wrapping_mul(i))));
                let v = self.con(v.wrapping_mul(i), w);
                self.eq(n.a, v)
            }
            F::Sext => {
                if sign(v, n.b) as u64 & ones(w) != v {
                    return self.con(0, 1);
                }
                let v = self.con(v, n.b as u8);
                self.eq(n.a, v)
            }
            F::Pick if self.number(n.b).is_some() || self.number(n.c).is_some() => {
                let (x, y) = (self.eq(n.b, b), self.eq(n.c, b));
                self.pick(n.a, x, y)
            }
            F::Or if v == 0 => self.every(a, b),
            F::And if v == ones(w) => self.every(a, b),
            _ => self.make(F::Eq, 1, a, b, w as u32),
        }
    }

    fn every(&mut self, a: N, v: N) -> N {
        let f = self.at(a).f;
        let (mut work, mut had, mut r) = (vec![a], FxMap::default(), self.con(1, 1));
        while let Some(n) = work.pop() {
            if had.insert(n, ()).is_some() {
                continue;
            }
            let x = *self.at(n);
            if x.f == f {
                work.extend([x.a, x.b])
            } else {
                let e = self.eq(n, v);
                r = self.and(r, e)
            }
        }
        r
    }

    pub fn is_zero(&mut self, a: N) -> N {
        let z = self.con(0, self.width(a));
        self.eq(a, z)
    }

    /// A comparison with a choice whose result a number decides is a choice between two comparisons.
    fn chosen(&mut self, a: N, b: N, f: fn(&mut Dag, N, N) -> N) -> Option<N> {
        let (x, y) = (*self.at(a), *self.at(b));
        let plain = |s: &Dag, x: &Node| x.f == F::Pick && (s.number(x.b).is_some() || s.number(x.c).is_some());
        if plain(self, &x) && self.number(b).is_some() {
            let (yes, no) = (f(self, x.b, b), f(self, x.c, b));
            return Some(self.pick(x.a, yes, no));
        }
        if plain(self, &y) && self.number(a).is_some() {
            let (yes, no) = (f(self, a, y.b), f(self, a, y.c));
            return Some(self.pick(y.a, yes, no));
        }
        None
    }

    pub fn ult(&mut self, a: N, b: N) -> N {
        let (x, y, w) = (self.known[a as usize], self.known[b as usize], self.width(a));
        if a == b || x.must >= y.may {
            return self.con(0, 1);
        }
        if x.may < y.must {
            return self.con(1, 1);
        }
        if self.is(b, 1) {
            return self.is_zero(a);
        }
        if self.is(a, 0) {
            let z = self.is_zero(b);
            return self.not(z);
        }
        if self.number(b).is_some_and(|v| x.may & !v == 0 && below(v) == v) {
            let e = self.eq(a, b);
            return self.not(e);
        }
        // the highest bits decide nothing where they are always the same
        let n = 64 - (x.may & !x.must | y.may & !y.must | x.must ^ y.must).leading_zeros() as u8;
        if n < w {
            let (a, b) = (self.cut(a, 0, n), self.cut(b, 0, n));
            return self.ult(a, b);
        }
        if w == 1 {
            let a = self.not(a);
            return self.and(a, b);
        }
        if let Some(n) = self.chosen(a, b, Dag::ult) {
            return n;
        }
        self.make(F::Ult, 1, a, b, w as u32)
    }

    pub fn slt(&mut self, a: N, b: N) -> N {
        let w = self.width(a);
        if a == b {
            return self.con(0, 1);
        }
        if self.is(b, 0) {
            return self.top(a);
        }
        if w == 1 {
            return self.ult(b, a);
        }
        if (self.may(a) | self.may(b)) >> (w - 1) == 0 {
            return self.ult(a, b);
        }
        if let Some(n) = self.chosen(a, b, Dag::slt) {
            return n;
        }
        self.make(F::Slt, 1, a, b, w as u32)
    }

    pub fn pick(&mut self, c: N, a: N, b: N) -> N {
        if a == b {
            return a;
        }
        if let Some(v) = self.number(c) {
            return if v == 1 { a } else { b };
        }
        let x = *self.at(c);
        if x.f == F::Xor && self.is(x.b, 1) {
            return self.pick(x.a, b, a);
        }
        let inner = |s: &Dag, n: N, yes: bool| match s.at(n) {
            y if y.f == F::Pick && y.a == c => {
                if yes {
                    y.b
                } else {
                    y.c
                }
            }
            _ => n,
        };
        let (a, b) = (inner(self, a, true), inner(self, b, false));
        let w = self.width(a);
        if w == 1 {
            match (self.number(a), self.number(b)) {
                (Some(1), _) => return self.or(c, b),
                (_, Some(0)) => return self.and(c, a),
                (Some(_), _) => {
                    let c = self.not(c);
                    return self.and(c, b);
                }
                (_, Some(_)) => {
                    let c = self.not(c);
                    return self.or(c, a);
                }
                _ => {}
            }
        }
        if a == b {
            return a;
        }
        if self.to_read && w > 1 {
            match (self.number(a), self.number(b)) {
                (Some(x), Some(0)) if x == ones(w) => return self.sext(c, w),
                (Some(0), Some(x)) if x == ones(w) => {
                    let c = self.not(c);
                    return self.sext(c, w);
                }
                _ => {}
            }
        }
        self.make(F::Pick, w, c, a, b)
    }

    pub fn choose(&mut self, i: N, e: &[N]) -> N {
        if e.iter().all(|x| *x == e[0]) {
            return e[0];
        }
        let w = self.width(i);
        let bit = self.cut(i, w - 1, 1);
        if w == 1 {
            return self.pick(bit, e[1], e[0]);
        }
        let i = self.cut(i, 0, w - 1);
        let (l, h) = e.split_at(e.len() / 2);
        let (l, h) = (self.choose(i, l), self.choose(i, h));
        self.pick(bit, h, l)
    }

    pub fn table(&mut self, i: N, v: Vec<u64>, w: u8) -> N {
        let (n, first) = (self.width(i), v[0]);
        let bits = |x: usize| (0..n as usize).filter(move |k| x >> k & 1 == 1);
        // the tables of checksums are linear over xor
        if !self.to_read && v.iter().enumerate().all(|(x, y)| *y == bits(x).fold(first, |r, k| r ^ v[1 << k] ^ first)) {
            let mut r = self.con(first, w);
            for k in 0..n {
                let bit = self.cut(i, k, 1);
                let (bit, x) = (self.sext(bit, w), self.con(v[1 << k] ^ first, w));
                let x = self.and(bit, x);
                r = self.xor(r, x)
            }
            return r;
        }
        if n == 1 {
            let (a, b) = (self.con(v[1], w), self.con(first, w));
            return self.pick(i, a, b);
        }
        let hash = v.iter().fold(w as u64, |h, x| (h.rotate_left(23) ^ x).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let t = match self.same.get(&hash) {
            Some(t) if self.tables[*t as usize].v == v => *t,
            _ => {
                let (may, must) = v.iter().fold((0, u64::MAX), |(a, b), x| (a | x, b & x));
                self.tables.push(Table { w, v, may, must });
                let t = self.tables.len() as u32 - 1;
                self.same.insert(hash, t);
                t
            }
        };
        self.make(F::Table, w, i, t, 0)
    }

    /// The same formulas for bytes that can only have some values, without what these rule out. All
    /// values become those for the lowest value of each byte, and each byte needs at least one.
    pub fn under(&self, roots: &[N], may: &FxMap<u32, Set>) -> (Dag, Vec<N>) {
        let mut d = Dag::default();
        let mut new: FxMap<N, N> = Default::default();
        let mut high: FxMap<N, u64> = Default::default();
        let mut lists: FxMap<N, (u32, Vec<u64>)> = Default::default();
        for i in self.cone(roots) {
            let x = *self.at(i);
            let mut now = [0; 3];
            now.iter_mut().zip(x.parts()).for_each(|(n, p)| *n = new[&p]);
            let all = |s: Option<&Set>| {
                (0..=255u8).filter(|v| s.is_none_or(|s| has(s, *v))).map(|v| v as u64).collect::<Vec<_>>()
            };
            let list = match x.f {
                F::In => Some((x.a, all(may.get(&x.a)))),
                F::Con => None,
                _ => {
                    let mut of = x.parts().filter(|p| self.number(*p).is_none()).map(|p| lists.get(&p));
                    let first = of.next().flatten();
                    first.filter(|f| of.all(|o| o.is_some_and(|o| o.0 == f.0))).map(|f| {
                        let one = |k: usize| {
                            let mut v = [0; 3];
                            v.iter_mut()
                                .zip(x.parts())
                                .for_each(|(v, p)| *v = self.number(p).unwrap_or_else(|| lists[&p].1[k]));
                            self.calc(&x, v[0], v[1], v[2])
                        };
                        (f.0, (0..f.1.len()).map(one).collect())
                    })
                }
            };
            let n = match &list {
                Some((_, l)) if l.iter().all(|v| *v == l[0]) => d.con(l[0], x.w),
                _ if x.f == F::In => d.input(x.a, list.as_ref().unwrap().1[0] as u8),
                _ => d.again(&x, now, self, &mut high),
            };
            let k = &mut d.known[n as usize];
            match &list {
                Some((_, l)) => {
                    (k.may, k.must) = l.iter().fold((0, u64::MAX), |k, v| (k.0 | v, k.1 & v));
                    high.insert(n, *l.iter().max().unwrap());
                }
                None => k.may &= high.get(&n).map_or(u64::MAX, |h| below(*h)),
            }
            if let Some(l) = list {
                lists.insert(i, l);
            }
            new.insert(i, n);
        }
        let roots = roots.iter().map(|r| new[r]).collect();
        (d, roots)
    }

    fn again(&mut self, x: &Node, [a, b, c]: [N; 3], from: &Dag, high: &mut FxMap<N, u64>) -> N {
        let top = |d: &Dag, n: N| high.get(&n).copied().unwrap_or(u64::MAX).min(d.may(n));
        let (h, l) = (top(self, a), top(self, b));
        let m = ones(x.w);
        let zero = self.known[b as usize].must == 0;
        let most = match x.f {
            F::Add => h.checked_add(l),
            F::Mul => h.checked_mul(l),
            F::HighU => Some((h as u128 * l as u128 >> x.w) as u64),
            F::DivU if !zero => Some(self.number(b).map_or(h, |v| h / v)),
            F::RemU => Some(if zero { h } else { h.min(l - 1) }),
            F::Cat => Some((h << x.c) + l),
            F::Cut => Some(h >> x.b),
            F::And => Some(h.min(l)),
            F::Pick => Some(l.max(top(self, c))),
            _ => None,
        };
        let most = most.filter(|v| *v <= m);
        let n = 64
            - match x.f {
                F::Add | F::Mul => most.unwrap_or(m),
                F::DivU if zero => m,
                F::DivU | F::RemU => h.max(l),
                _ => m,
            }
            .max(1)
            .leading_zeros() as u8;
        if n < x.w {
            let (a, b) = (self.cut(a, 0, n), self.cut(b, 0, n));
            let r = match x.f {
                F::Add => self.add(a, b),
                F::Mul => self.mul(a, b),
                f => self.wide(f, a, b),
            };
            if let Some(v) = most {
                high.entry(r).and_modify(|h| *h = v.min(*h)).or_insert(v);
                self.known[r as usize].may &= below(v)
            }
            return self.zext(r, x.w);
        }
        let r = match x.f {
            F::Table => self.table(a, from.tables[x.b as usize].v.clone(), x.w),
            _ => self.with(x, [a, b, c]),
        };
        if let Some(v) = most {
            high.entry(r).and_modify(|h| *h = v.min(*h)).or_insert(v);
        }
        r
    }

    /// The same operation on other parts, which must have the same widths.
    pub fn with(&mut self, x: &Node, [a, b, c]: [N; 3]) -> N {
        match x.f {
            F::In => unreachable!(),
            F::Con => self.con((x.b as u64) << 32 | x.a as u64, x.w),
            F::And | F::Or | F::Xor => self.bits(x.f, a, b),
            F::Add => self.add(a, b),
            F::Sub => self.sub(a, b),
            F::Mul => self.mul(a, b),
            F::HighU | F::HighS | F::DivU | F::RemU | F::DivS | F::RemS => self.wide(x.f, a, b),
            F::Shl | F::Shr | F::Sar => self.shift(x.f, a, b),
            F::Eq => self.eq(a, b),
            F::Ult => self.ult(a, b),
            F::Slt => self.slt(a, b),
            F::Cat => self.cat(a, b),
            F::Cut if x.w == self.width(a) => self.word(a),
            F::Cut if x.w == 1 => self.cut(a, x.b as u8, 1),
            F::Cut => self.part(a, x.b as u8, x.w),
            F::Sext => self.sext(a, x.w),
            F::Pick => self.pick(a, b, c),
            F::Table => self.make(F::Table, x.w, a, x.b, 0),
        }
    }

    pub fn most(&self, n: N, known: &FxMap<N, u64>, deep: u32) -> u64 {
        let x = self.at(n);
        let own = self.may(n).min(known.get(&n).copied().unwrap_or(u64::MAX));
        if deep == 0 || own < 256 {
            return own;
        }
        let f = |i| self.most(i, known, deep - 1);
        own.min(match x.f {
            F::Cat => f(x.a) << x.c | f(x.b),
            F::Cut => (f(x.a) >> x.b).min(ones(x.w)),
            F::Sext => match f(x.a) {
                a if a >> (x.b - 1) == 0 => a,
                _ => u64::MAX,
            },
            F::Add => f(x.a).checked_add(f(x.b)).unwrap_or(u64::MAX),
            F::Mul => f(x.a).checked_mul(f(x.b)).unwrap_or(u64::MAX),
            F::And => f(x.a).min(f(x.b)),
            F::Pick => f(x.b).max(f(x.c)),
            F::Shr | F::DivU => f(x.a),
            _ => u64::MAX,
        })
    }

    pub fn base(&mut self, a: N) -> (u64, N) {
        let x = *self.at(a);
        if x.f == F::Cat {
            if let Some(u) = self.number(x.a) {
                return (u << x.c, self.zext(x.b, x.w));
            }
        }
        if x.f != F::Add {
            return (self.number(a).unwrap_or(0), if self.number(a).is_some() { 0 } else { a });
        }
        let ((u, p), (v, q)) = (self.base(x.a), self.base(x.b));
        let n = match (p, q) {
            (0, n) | (n, 0) => n,
            _ if u == 0 && v == 0 => a,
            _ => self.add(p, q),
        };
        (u.wrapping_add(v) & ones(x.w), n)
    }

    pub fn split(&mut self, n: N) -> Vec<N> {
        let (mut work, mut had, mut r) = (vec![n], FxMap::default(), vec![]);
        while let Some(n) = work.pop() {
            if had.insert(n, ()).is_some() {
                continue;
            }
            let x = *self.at(n);
            match x.f {
                F::And => work.extend([x.a, x.b]),
                F::Xor if self.is(x.b, 1) && self.at(x.a).f == F::Or => {
                    let y = *self.at(x.a);
                    work.extend([self.not(y.a), self.not(y.b)])
                }
                _ => r.push(n),
            }
        }
        r.sort_unstable();
        r
    }

    pub fn cone(&self, roots: &[N]) -> Vec<N> {
        let mut had = vec![false; self.nodes.len()];
        let mut work = roots.to_vec();
        let mut r = vec![];
        while let Some(n) = work.pop() {
            if !std::mem::replace(&mut had[n as usize], true) {
                r.push(n);
                work.extend(self.at(n).parts())
            }
        }
        r.sort_unstable();
        r
    }

    pub fn eval<V: Into<u64>>(&self, cone: &[N], input: impl Fn(u32) -> V, v: &mut Vec<u64>) {
        v.resize(self.nodes.len(), 0);
        for i in cone {
            let n = self.at(*i);
            let x = |k: u32| v.get(k as usize).copied().unwrap_or(0);
            v[*i as usize] = match n.f {
                F::In => input(n.a).into(),
                F::Con => self.val(*i),
                _ => self.calc(n, x(n.a), x(n.b), x(n.c)),
            }
        }
    }
}
