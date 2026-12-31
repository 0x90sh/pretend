//! Integer-based floating point for the architectures in [`crate::arch`], so that rounding, NaNs and
//! exceptions are those of the guest. [`Env`] holds the differences between architectures; what the
//! host does identically is left to it.

use crate::vec::unit::{fma32, fma64, has_fma};
use std::cmp::Ordering;

pub mod ex {
    pub const INVALID: u32 = 1;
    pub const DIVZERO: u32 = 2;
    pub const OVERFLOW: u32 = 4;
    pub const UNDERFLOW: u32 = 8;
    pub const INEXACT: u32 = 16;
    pub const IN_FLUSHED: u32 = 32;
    pub const OUT_FLUSHED: u32 = 64;
    pub const FIVE: u32 = 31;
    pub const SNAN: u32 = 1 << 8;
    pub const INF_SUB_INF: u32 = 1 << 9;
    pub const INF_DIV_INF: u32 = 1 << 10;
    pub const ZERO_DIV_ZERO: u32 = 1 << 11;
    pub const INF_MUL_ZERO: u32 = 1 << 12;
    pub const SQRT: u32 = 1 << 13;
    pub const COMPARE: u32 = 1 << 14;
    pub const CONVERT: u32 = 1 << 15;
    pub const UP: u32 = 1 << 16;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Round {
    #[default]
    Even,
    Zero,
    Up,
    Down,
    Away,
    /// Round to odd: an inexact result gets an odd last digit.
    Odd,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Pick {
    Default,
    #[default]
    SnanFirst,
    SnanLast,
    First,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Own {
    #[default]
    Top,
    Ones,
    Rest,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fmt {
    pub e: u32,
    pub m: u32,
}

pub const H: Fmt = Fmt { e: 5, m: 10 };
pub const BF: Fmt = Fmt { e: 8, m: 7 };
pub const S: Fmt = Fmt { e: 8, m: 23 };
pub const D: Fmt = Fmt { e: 11, m: 52 };
pub const Q: Fmt = Fmt { e: 15, m: 112 };
/// The 80 bit format with its explicit integer bit, unpacked and packed by [`Env::open_x`] and
/// [`Env::close_x`].
pub const X: Fmt = Fmt { e: 15, m: 63 };

impl Fmt {
    pub const fn bits(self) -> u32 {
        1 + self.e + self.m
    }

    const fn bias(self) -> i32 {
        (1 << (self.e - 1)) - 1
    }

    const fn top(self) -> u32 {
        (1 << self.e) - 1
    }

    const fn frac(self) -> u128 {
        (1 << self.m) - 1
    }

    pub const fn sign(self) -> u128 {
        1 << (self.e + self.m)
    }

    pub const fn inf(self) -> u128 {
        (self.top() as u128) << self.m
    }

    pub const fn max(self) -> u128 {
        self.inf() - 1
    }

    pub fn is_nan(self, v: u128) -> bool {
        v & (self.sign() - 1) > self.inf()
    }

    pub fn is_inf(self, v: u128) -> bool {
        v & (self.sign() - 1) == self.inf()
    }

    pub fn is_zero(self, v: u128) -> bool {
        v & (self.sign() - 1) == 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    Zero,
    Num,
    Inf,
    Nan,
}

/// An unpacked number: `m` / 2^127 * 2^`e` with the highest bit of `m` set. For a NaN, `m` holds the
/// fraction at the top.
#[derive(Clone, Copy, Debug)]
pub struct Num {
    pub neg: bool,
    pub c: Class,
    pub e: i32,
    pub m: u128,
    pub sig: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Env {
    pub round: Round,
    pub pick: Pick,
    pub own: Own,
    pub own_neg: bool,
    /// A set top bit of the fraction means signaling, as on older MIPS.
    pub snan_top: bool,
    pub tiny_before: bool,
    pub flush_in: bool,
    pub flush_out: bool,
    /// The caller does not need an exact `INEXACT`, which may then be reported too often.
    pub loose: bool,
    pub up: bool,
    pub ex: u32,
}

fn shr_jam(v: u128, n: u32) -> u128 {
    match n {
        0 => v,
        1..=127 => v >> n | (v << (128 - n) != 0) as u128,
        _ => (v != 0) as u128,
    }
}

type Wide = (u128, u128);
fn mul_wide(a: u128, b: u128) -> Wide {
    const L: u128 = u64::MAX as u128;
    let (ah, al, bh, bl) = (a >> 64, a & L, b >> 64, b & L);
    let (hh, hl, lh, ll) = (ah * bh, ah * bl, al * bh, al * bl);
    let mid = (ll >> 64) + (hl & L) + (lh & L);
    (hh + (hl >> 64) + (lh >> 64) + (mid >> 64), mid << 64 | ll & L)
}

fn wide_shr_jam(v: Wide, n: u32) -> Wide {
    match n {
        0 => v,
        1..=127 => (v.0 >> n, v.1 >> n | v.0 << (128 - n) | (v.1 << (128 - n) != 0) as u128),
        128 => (0, v.0 | (v.1 != 0) as u128),
        129..=255 => (0, v.0 >> (n - 128) | (v.0 << (256 - n) != 0 || v.1 != 0) as u128),
        _ => (0, (v.0 | v.1 != 0) as u128),
    }
}

fn wide_shl(v: Wide, n: u32) -> Wide {
    match n {
        0 => v,
        1..=127 => (v.0 << n | v.1 >> (128 - n), v.1 << n),
        _ => (v.1 << (n - 128), 0),
    }
}

/// Quotient of two normalized numbers, with 1 bit before the point and 127 behind it. The lowest bit
/// is sticky.
fn quotient(a: u128, b: u128, wide: bool) -> u128 {
    if a as u64 | b as u64 == 0 {
        let (n, d) = ((a >> 64) << 63, b >> 64);
        let (q, r) = (n / d, n % d);
        if wide {
            let r = r << 64;
            return q << 64 | r / d | (r % d != 0) as u128;
        }
        return q << 64 | (r != 0) as u128;
    }
    let (mut q, mut r, mut more) = (0u128, a, false);
    for _ in 0..128 {
        q <<= 1;
        if more || r >= b {
            r = r.wrapping_sub(b);
            q |= 1
        }
        more = r >> 127 != 0;
        r <<= 1
    }
    q | (more || r != 0) as u128
}

fn root(m: u128, wide: bool) -> u128 {
    if !wide {
        let r = m.isqrt();
        return r << 64 | (r * r != m) as u128;
    }
    let (mut r, mut rest) = (0u128, 0u128);
    for i in 0..120 {
        rest = rest << 2 | if i < 64 { m >> (126 - 2 * i) & 3 } else { 0 };
        let t = r << 2 | 1;
        r <<= 1;
        if rest >= t {
            rest -= t;
            r |= 1
        }
    }
    r << 8 | (rest != 0) as u128
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bad {
    Nan,
    TooSmall,
    TooBig,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Best {
    Nan,
    Number,
    AnyNumber,
}

impl Env {
    fn on(&mut self, e: u32) {
        self.ex |= e
    }

    pub fn open(&mut self, f: Fmt, v: u128) -> Num {
        let neg = v & f.sign() != 0;
        let (e, m) = ((v >> f.m) as u32 & f.top(), v & f.frac());
        let num = |c, e, m, sig| Num { neg, c, e, m, sig };
        if e == f.top() {
            if m == 0 {
                return num(Class::Inf, 0, 0, false);
            }
            let top = m >> (f.m - 1) & 1 == 1;
            return num(Class::Nan, 0, m << (128 - f.m), top == self.snan_top);
        }
        if e == 0 {
            if m == 0 {
                return num(Class::Zero, 0, 0, false);
            }
            if self.flush_in {
                self.on(ex::IN_FLUSHED);
                return num(Class::Zero, 0, 0, false);
            }
            let z = m.leading_zeros();
            return num(Class::Num, 1 - f.bias() + (127 - z as i32) - f.m as i32, m << z, false);
        }
        num(Class::Num, e as i32 - f.bias(), 1 << 127 | m << (127 - f.m), false)
    }

    pub fn open_x(&mut self, v: u128) -> Num {
        let (neg, e, m) = (v >> 79 & 1 != 0, (v >> 64) as i32 & 0x7fff, (v as u64 as u128) << 64);
        let num = |c, e, m, sig| Num { neg, c, e, m, sig };
        if e == 0x7fff {
            let m = m << 1;
            return if m == 0 {
                num(Class::Inf, 0, 0, false)
            } else {
                num(Class::Nan, 0, m, (m >> 127 == 1) == self.snan_top)
            };
        }
        if m == 0 {
            return num(Class::Zero, 0, 0, false);
        }
        let z = m.leading_zeros();
        num(Class::Num, e.max(1) - 16383 - z as i32, m << z, false)
    }

    pub fn default_nan(&self, f: Fmt) -> u128 {
        let m = match self.own {
            Own::Top => 1 << (f.m - 1),
            Own::Ones => f.frac(),
            Own::Rest => f.frac() >> 1,
        };
        f.inf() | m | if self.own_neg { f.sign() } else { 0 }
    }

    fn nan(&self, f: Fmt, n: &Num) -> u128 {
        if n.sig && self.snan_top {
            return self.default_nan(f);
        }
        let m = n.m >> (128 - f.m);
        let quiet = if self.snan_top { m } else { m | 1 << (f.m - 1) };
        if quiet == 0 {
            return self.default_nan(f);
        }
        f.inf() | quiet | if n.neg { f.sign() } else { 0 }
    }

    pub fn nan_of(&mut self, f: Fmt, all: &[Num]) -> u128 {
        let is = |n: &&Num| n.c == Class::Nan;
        let sig = |n: &&Num| n.c == Class::Nan && n.sig;
        if all.iter().any(|n| sig(&n)) {
            self.on(ex::INVALID | ex::SNAN)
        }
        let found = match self.pick {
            Pick::Default => None,
            Pick::SnanFirst => all.iter().find(sig).or(all.iter().find(is)),
            Pick::SnanLast => all.iter().rev().find(sig).or(all.iter().rev().find(is)),
            Pick::First => all.iter().find(is),
        };
        found.map_or(self.default_nan(f), |n| self.nan(f, n))
    }

    fn invalid(&mut self, f: Fmt, why: u32) -> u128 {
        self.on(ex::INVALID | why);
        self.default_nan(f)
    }

    pub fn zero(f: Fmt, neg: bool) -> u128 {
        if neg {
            f.sign()
        } else {
            0
        }
    }

    pub fn infinity(f: Fmt, neg: bool) -> u128 {
        Self::zero(f, neg) | f.inf()
    }

    fn more(&self, neg: bool, odd: bool, rest: u128, half: u128) -> bool {
        match self.round {
            Round::Even => rest > half || rest == half && odd,
            Round::Away => rest >= half,
            Round::Zero | Round::Odd => false,
            Round::Up => rest != 0 && !neg,
            Round::Down => rest != 0 && neg,
        }
    }

    /// Rounds and packs. The lowest bit of `m` is sticky.
    pub fn close(&mut self, f: Fmt, neg: bool, e: i32, m: u128) -> u128 {
        let (sign, e, m) = match self.rounded(f, neg, e, m) {
            Ok(x) => x,
            Err(v) => return v,
        };
        sign | (((e as u128) << f.m) + m)
    }

    pub fn close_x(&mut self, neg: bool, e: i32, m: u128) -> u128 {
        let sign = (neg as u128) << 79;
        match self.rounded(X, neg, e, m) {
            Ok((_, e, m)) => {
                sign | ((e as u128 + (m >> 63)) << 64) | m & u64::MAX as u128 | if m >> 64 != 0 { 1 << 63 } else { 0 }
            }
            Err(v) if v & X.inf() == X.inf() => sign | 0x7fff << 64 | 1 << 63,
            Err(v) if v & X.max() != 0 => sign | 0x7ffe << 64 | u64::MAX as u128,
            Err(_) => sign,
        }
    }

    fn rounded(&mut self, f: Fmt, neg: bool, e: i32, m: u128) -> Result<(u128, i32, u128), u128> {
        let sign = Self::zero(f, neg);
        let drop = 127 - f.m;
        let half = 1u128 << (drop - 1);
        let low = (1u128 << drop) - 1;
        let least = 1 - f.bias();
        let mut m = m;
        let mut tiny = false;
        if e < least {
            let edge = e == least - 1 && m >> drop == (2 << f.m) - 1 && self.more(neg, true, m & low, half);
            tiny = self.tiny_before || !edge;
            if tiny && self.flush_out {
                self.on(ex::OUT_FLUSHED);
                return Err(sign);
            }
            m = shr_jam(m, (least - e) as u32)
        }
        let rest = m & low;
        let mut q = m >> drop;
        if rest != 0 {
            self.on(ex::INEXACT);
            if tiny {
                self.on(ex::UNDERFLOW)
            }
            if self.round == Round::Odd {
                q |= 1
            } else if self.more(neg, q & 1 == 1, rest, half) {
                self.on(ex::UP);
                q += 1
            }
        }
        let e = e.max(least) - least + (q >> (f.m + 1)) as i32;
        if q >> (f.m + 1) != 0 {
            q >>= 1
        }
        if e + (q >> f.m) as i32 >= f.top() as i32 {
            self.on(ex::OVERFLOW | ex::INEXACT);
            let far = match self.round {
                Round::Even | Round::Away => true,
                Round::Zero | Round::Odd => false,
                Round::Up => !neg,
                Round::Down => neg,
            };
            if far {
                self.on(ex::UP)
            } else {
                self.ex &= !ex::UP
            }
            return Err(sign | if far { f.inf() } else { f.max() });
        }
        Ok((sign, e, q))
    }

    pub fn pack(&mut self, f: Fmt, n: Num) -> u128 {
        match n.c {
            Class::Zero => Self::zero(f, n.neg),
            Class::Inf => Self::infinity(f, n.neg),
            _ => self.close(f, n.neg, n.e, n.m),
        }
    }

    pub fn add(&mut self, f: Fmt, a: u128, b: u128) -> u128 {
        if let Some(v) = self.host(f, Do::Add, a, b) {
            return v;
        }
        let (x, y) = (self.open(f, a), self.open(f, b));
        if x.c == Class::Nan || y.c == Class::Nan {
            return self.nan_of(f, &[x, y]);
        }
        match self.sum(x, y) {
            Some(n) => self.pack(f, n),
            None => self.invalid(f, ex::INF_SUB_INF),
        }
    }

    pub fn sub(&mut self, f: Fmt, a: u128, b: u128) -> u128 {
        if let Some(v) = self.host(f, Do::Sub, a, b) {
            return v;
        }
        let (x, y) = (self.open(f, a), self.open(f, b));
        if x.c == Class::Nan || y.c == Class::Nan {
            return self.nan_of(f, &[x, y]);
        }
        match self.sum(x, Num { neg: !y.neg, ..y }) {
            Some(n) => self.pack(f, n),
            None => self.invalid(f, ex::INF_SUB_INF),
        }
    }

    pub fn sum(&self, x: Num, y: Num) -> Option<Num> {
        let nothing = Num { neg: self.round == Round::Down, c: Class::Zero, e: 0, m: 0, sig: false };
        match (x.c, y.c) {
            (Class::Inf, Class::Inf) if x.neg != y.neg => return None,
            (Class::Inf, _) => return Some(x),
            (_, Class::Inf) => return Some(y),
            (Class::Zero, Class::Zero) => return Some(if x.neg == y.neg { x } else { nothing }),
            (Class::Zero, _) => return Some(y),
            (_, Class::Zero) => return Some(x),
            _ => {}
        }
        let (x, y) = if (x.e, x.m) >= (y.e, y.m) { (x, y) } else { (y, x) };
        let (a, b) = (x.m >> 2 | x.m & 3, shr_jam(y.m >> 2 | y.m & 3, (x.e - y.e) as u32));
        let s = if x.neg == y.neg { a + b } else { a - b };
        if s == 0 {
            return Some(nothing);
        }
        let z = s.leading_zeros();
        Some(Num { neg: x.neg, c: Class::Num, e: x.e + 2 - z as i32, m: s << z, sig: false })
    }

    pub fn mul(&mut self, f: Fmt, a: u128, b: u128) -> u128 {
        if let Some(v) = self.host(f, Do::Mul, a, b) {
            return v;
        }
        let (x, y) = (self.open(f, a), self.open(f, b));
        if x.c == Class::Nan || y.c == Class::Nan {
            return self.nan_of(f, &[x, y]);
        }
        match Self::product(&x, &y) {
            Some(n) => self.pack(f, n),
            None => self.invalid(f, ex::INF_MUL_ZERO),
        }
    }

    pub fn product(x: &Num, y: &Num) -> Option<Num> {
        let neg = x.neg != y.neg;
        let is = |c| x.c == c || y.c == c;
        let plain = |c| Some(Num { neg, c, e: 0, m: 0, sig: false });
        if is(Class::Inf) {
            return if is(Class::Zero) { None } else { plain(Class::Inf) };
        }
        if is(Class::Zero) {
            return plain(Class::Zero);
        }
        let (h, l) = mul_wide(x.m, y.m);
        let one = h >> 127 == 0;
        let m = if one { h << 1 | l >> 127 } else { h };
        Some(Num { neg, c: Class::Num, e: x.e + y.e + !one as i32, m: m | (l << one as u32 != 0) as u128, sig: false })
    }

    pub fn div(&mut self, f: Fmt, a: u128, b: u128) -> u128 {
        if let Some(v) = self.host(f, Do::Div, a, b) {
            return v;
        }
        let (x, y) = (self.open(f, a), self.open(f, b));
        if x.c == Class::Nan || y.c == Class::Nan {
            return self.nan_of(f, &[x, y]);
        }
        match self.ratio(&x, &y, f.m > 64) {
            Ok(n) => self.pack(f, n),
            Err(why) => self.invalid(f, why),
        }
    }

    pub fn ratio(&mut self, x: &Num, y: &Num, wide: bool) -> Result<Num, u32> {
        let plain = |c| Ok(Num { neg: x.neg != y.neg, c, e: 0, m: 0, sig: false });
        match (x.c, y.c) {
            (Class::Inf, Class::Inf) => Err(ex::INF_DIV_INF),
            (Class::Zero, Class::Zero) => Err(ex::ZERO_DIV_ZERO),
            (Class::Inf, _) => plain(Class::Inf),
            (_, Class::Inf) | (Class::Zero, _) => plain(Class::Zero),
            (_, Class::Zero) => {
                self.on(ex::DIVZERO);
                plain(Class::Inf)
            }
            _ => {
                let q = quotient(x.m, y.m, wide);
                let z = q.leading_zeros();
                Ok(Num { neg: x.neg != y.neg, c: Class::Num, e: x.e - y.e - z as i32, m: q << z, sig: false })
            }
        }
    }

    pub fn sqrt(&mut self, f: Fmt, a: u128) -> u128 {
        if let Some(v) = self.host(f, Do::Sqrt, a, 0) {
            return v;
        }
        let x = self.open(f, a);
        if x.c == Class::Nan {
            return self.nan_of(f, &[x]);
        }
        match Self::root(&x, f.m > 60) {
            Some(n) => self.pack(f, n),
            None => self.invalid(f, ex::SQRT),
        }
    }

    pub fn root(x: &Num, wide: bool) -> Option<Num> {
        match x.c {
            Class::Zero => Some(*x),
            _ if x.neg => None,
            Class::Inf => Some(*x),
            _ => {
                let odd = x.e & 1 != 0;
                Some(Num { e: x.e >> 1, m: root(if odd { x.m } else { x.m >> 1 }, wide), ..*x })
            }
        }
    }

    /// Computes a * b + c with a single rounding. `order` is the order in which the operands are
    /// searched for a NaN.
    pub fn fma(&mut self, f: Fmt, a: u128, b: u128, c: u128, order: [usize; 3]) -> u128 {
        if let Some(v) = self.host_fma(f, a, b, c) {
            return v;
        }
        let n = [self.open(f, a), self.open(f, b), self.open(f, c)];
        let bad = matches!((n[0].c, n[1].c), (Class::Inf, Class::Zero) | (Class::Zero, Class::Inf));
        if n.iter().any(|n| n.c == Class::Nan) {
            if bad {
                self.on(ex::INVALID | ex::INF_MUL_ZERO)
            }
            return self.nan_of(f, &order.map(|i| n[i]));
        }
        if bad {
            return self.invalid(f, ex::INF_MUL_ZERO);
        }
        match self.product_sum(&n[0], &n[1], &n[2]) {
            Some(n) => self.pack(f, n),
            None => self.invalid(f, ex::INF_SUB_INF),
        }
    }

    pub fn product_sum(&self, x: &Num, y: &Num, z: &Num) -> Option<Num> {
        let neg = x.neg != y.neg;
        if x.c != Class::Num || y.c != Class::Num || z.c != Class::Num {
            return self.sum(Self::product(x, y)?, *z);
        }
        let p = wide_shr_jam(mul_wide(x.m, y.m), 1);
        let q = wide_shr_jam((z.m, 0), 2);
        let (pe, qe) = (x.e + y.e, z.e);
        let e = pe.max(qe);
        let (p, q) = (wide_shr_jam(p, (e - pe) as u32), wide_shr_jam(q, (e - qe) as u32));
        let (s, neg) = if neg == z.neg {
            let (l, c) = p.1.overflowing_add(q.1);
            ((p.0 + q.0 + c as u128, l), neg)
        } else {
            let (big, small, neg) = if p >= q { (p, q, neg) } else { (q, p, z.neg) };
            let (l, c) = big.1.overflowing_sub(small.1);
            ((big.0 - small.0 - c as u128, l), neg)
        };
        if s == (0, 0) {
            return Some(Num { neg: self.round == Round::Down, c: Class::Zero, e: 0, m: 0, sig: false });
        }
        let lz = if s.0 != 0 { s.0.leading_zeros() } else { 128 + s.1.leading_zeros() };
        let (h, l) = wide_shl(s, lz);
        Some(Num { neg, c: Class::Num, e: e + 2 - lz as i32, m: h | (l != 0) as u128, sig: false })
    }

    pub fn compare(&mut self, f: Fmt, a: u128, b: u128, loud: bool) -> Option<Ordering> {
        let (x, y) = (self.open(f, a), self.open(f, b));
        if x.c == Class::Nan || y.c == Class::Nan {
            if x.sig || y.sig {
                self.on(ex::INVALID | ex::SNAN)
            }
            if loud {
                self.on(ex::INVALID | ex::COMPARE)
            }
            return None;
        }
        Some(Self::order(&x, &y))
    }

    pub fn order(x: &Num, y: &Num) -> Ordering {
        let size = |n: &Num| match n.c {
            Class::Zero => (i32::MIN, 0),
            Class::Inf => (i32::MAX, 0),
            _ => (n.e, n.m),
        };
        let less = |n: &Num| n.neg && n.c != Class::Zero;
        match (less(x), less(y)) {
            (false, false) => size(x).cmp(&size(y)),
            (true, true) => size(y).cmp(&size(x)),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
        }
    }

    pub fn best(&mut self, f: Fmt, a: u128, b: u128, max: bool, size: bool, how: Best) -> u128 {
        let (x, y) = (self.open(f, a), self.open(f, b));
        let (nx, ny) = (x.c == Class::Nan, y.c == Class::Nan);
        let whole = |n: &Num, v: u128| if n.c == Class::Zero { Self::zero(f, n.neg) } else { v };
        if nx || ny {
            if how == Best::AnyNumber {
                if x.sig || y.sig {
                    self.on(ex::INVALID | ex::SNAN)
                }
                return match (nx, ny) {
                    (true, true) => self.default_nan(f),
                    (true, false) => whole(&y, b),
                    _ => whole(&x, a),
                };
            }
            if how == Best::Number && !x.sig && !y.sig && nx != ny {
                return if nx { whole(&y, b) } else { whole(&x, a) };
            }
            return self.nan_of(f, &[x, y]);
        }
        let mut o = Ordering::Equal;
        if size {
            o = Self::order(&Num { neg: false, ..x }, &Num { neg: false, ..y })
        }
        if o == Ordering::Equal {
            o = Self::order(&x, &y).then(y.neg.cmp(&x.neg))
        }
        if (o == Ordering::Less) != max {
            whole(&x, a)
        } else {
            whole(&y, b)
        }
    }

    pub fn convert(&mut self, from: Fmt, to: Fmt, v: u128) -> u128 {
        let x = self.open(from, v);
        if x.c == Class::Nan {
            return self.nan_of(to, &[x]);
        }
        self.pack(to, x)
    }

    pub fn to_int(&mut self, f: Fmt, v: u128, bits: u32, signed: bool, scale: i32) -> Result<i128, Bad> {
        let x = self.open(f, v);
        self.whole(&x, bits, signed, scale)
    }

    pub fn whole(&mut self, x: &Num, bits: u32, signed: bool, scale: i32) -> Result<i128, Bad> {
        let bad = |s: &mut Self, why, more| {
            s.on(ex::INVALID | ex::CONVERT | more);
            Err(why)
        };
        let far = if x.neg { Bad::TooSmall } else { Bad::TooBig };
        match x.c {
            Class::Zero => return Ok(0),
            Class::Nan => return bad(self, Bad::Nan, if x.sig { ex::SNAN } else { 0 }),
            Class::Inf => return bad(self, far, 0),
            _ => {}
        }
        let e = x.e.saturating_add(scale);
        if e > 100 {
            return bad(self, far, 0);
        }
        let old = self.ex;
        let v = self.at_point(x.neg, e, x.m) as i128;
        let v = if x.neg { -v } else { v };
        let (least, most) =
            if signed { (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1) } else { (0, (1i128 << bits) - 1) };
        if v < least || v > most {
            self.ex = old;
            return bad(self, far, 0);
        }
        Ok(v)
    }

    fn at_point(&mut self, neg: bool, e: i32, m: u128) -> u128 {
        let m = if e < -1 { shr_jam(m, (-1 - e) as u32) } else { m };
        let drop = (127 - e.max(-1)) as u32;
        let (q, rest, half) =
            if drop == 128 { (0, m, 1 << 127) } else { (m >> drop, m & ((1 << drop) - 1), 1 << (drop - 1)) };
        if rest == 0 {
            return q;
        }
        self.on(ex::INEXACT);
        if self.round == Round::Odd {
            return q | 1;
        }
        let up = self.more(neg, q & 1 == 1, rest, half);
        if up {
            self.on(ex::UP)
        }
        q + up as u128
    }

    pub fn from_int(&mut self, f: Fmt, v: i128, scale: i32) -> u128 {
        let n = Self::number(v, scale);
        self.pack(f, n)
    }

    pub fn number(v: i128, scale: i32) -> Num {
        let m = v.unsigned_abs();
        if m == 0 {
            return Num { neg: false, c: Class::Zero, e: 0, m: 0, sig: false };
        }
        let z = m.leading_zeros();
        Num { neg: v < 0, c: Class::Num, e: 127 - z as i32 - scale, m: m << z, sig: false }
    }

    pub fn round_int(&mut self, f: Fmt, v: u128) -> u128 {
        let x = self.open(f, v);
        match x.c {
            Class::Nan => self.nan_of(f, &[x]),
            Class::Num if x.e < f.m as i32 => {
                let q = self.at_point(x.neg, x.e, x.m);
                if q == 0 {
                    return Self::zero(f, x.neg);
                }
                let z = q.leading_zeros();
                self.close(f, x.neg, 127 - z as i32, q << z)
            }
            _ => self.pack(f, x),
        }
    }

    #[inline]
    fn host(&mut self, f: Fmt, k: Do, a: u128, b: u128) -> Option<u128> {
        if self.round != Round::Even || self.flush_in || self.flush_out || self.up {
            return None;
        }
        debug_assert!(usual());
        match f {
            D => {
                let (x, y) = (f64::from_bits(a as u64), f64::from_bits(b as u64));
                let r = match k {
                    Do::Add => x + y,
                    Do::Sub => x - y,
                    Do::Mul => x * y,
                    Do::Div => x / y,
                    Do::Sqrt => x.sqrt(),
                };
                if !(r.abs() < f64::MAX && r.abs() > 1e-290 && x.abs() < f64::MAX && (y.abs() < f64::MAX)) {
                    return None;
                }
                if self.loose || !exact64(k, x, y, r) {
                    self.ex |= ex::INEXACT
                }
                Some(r.to_bits() as u128)
            }
            S => {
                let (x, y) = (f32::from_bits(a as u32) as f64, f32::from_bits(b as u32) as f64);
                let w = match k {
                    Do::Add => x + y,
                    Do::Sub => x - y,
                    Do::Mul => x * y,
                    Do::Div => x / y,
                    Do::Sqrt => x.sqrt(),
                };
                let r = w as f32;
                if !(r.abs() < f32::MAX && r.abs() > 1e-30) {
                    return None;
                }
                let exact = match k {
                    Do::Add => r as f64 == w && w - x == y && w - y == x,
                    Do::Sub => r as f64 == w && x - w == y && w + y == x,
                    Do::Mul => r as f64 == w,
                    Do::Div => r as f64 * y == x,
                    Do::Sqrt => r as f64 * r as f64 == x,
                };
                if !exact {
                    self.ex |= ex::INEXACT
                }
                Some(r.to_bits() as u128)
            }
            _ => None,
        }
    }

    #[inline]
    fn host_fma(&mut self, f: Fmt, a: u128, b: u128, c: u128) -> Option<u128> {
        if self.round != Round::Even || self.flush_in || self.flush_out || self.up || !self.loose || !has_fma() {
            return None;
        }
        debug_assert!(usual());

        unsafe {
            match f {
                D => {
                    let (x, y, z) = (f64::from_bits(a as u64), f64::from_bits(b as u64), f64::from_bits(c as u64));
                    let r = fma64(x, y, z);
                    (r.abs() < f64::MAX && r.abs() > 1e-290 && x.abs() < f64::MAX && y.abs() < f64::MAX)
                        .then_some(r.to_bits() as u128)
                }
                S => {
                    let (x, y, z) = (f32::from_bits(a as u32), f32::from_bits(b as u32), f32::from_bits(c as u32));
                    let r = fma32(x, y, z);
                    (r.abs() < f32::MAX && r.abs() > 1e-30 && x.abs() < f32::MAX && y.abs() < f32::MAX)
                        .then_some(r.to_bits() as u128)
                }
                _ => None,
            }
        }
        .inspect(|_| self.ex |= ex::INEXACT)
    }
}

/// Guests with an MXCSR of their own run with it in the unit of the host, so what is calculated for
/// them has to stay away from [`Env::host`].
fn usual() -> bool {
    use crate::fpu::{read, MASKS, STICKY};
    read() & !STICKY == MASKS
}

#[derive(Clone, Copy, PartialEq)]
enum Do {
    Add,
    Sub,
    Mul,
    Div,
    Sqrt,
}

fn digits(v: f64) -> u64 {
    let b = v.to_bits();
    let m = if b >> 52 & 0x7ff == 0 { b & ((1 << 52) - 1) } else { b & ((1 << 52) - 1) | 1 << 52 };
    if m == 0 {
        0
    } else {
        m >> m.trailing_zeros()
    }
}

#[inline]
fn exact64(k: Do, x: f64, y: f64, r: f64) -> bool {
    let product = |a: f64, b: f64| {
        let p = digits(a) as u128 * digits(b) as u128;
        if p == 0 {
            0
        } else {
            p >> p.trailing_zeros()
        }
    };
    match k {
        // the rounding error of a sum is itself exactly representable
        Do::Add | Do::Sub => {
            let y = if k == Do::Sub { -y } else { y };
            let b = r - x;
            (x - (r - b)) + (y - b) == 0.0
        }
        Do::Mul => product(x, y) >> 53 == 0,
        Do::Div => product(r, y) == digits(x) as u128,
        Do::Sqrt => product(r, r) == digits(x) as u128,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn odd(n: &mut u64) -> u64 {
        *n = n.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *n;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }

    fn number(n: &mut u64, f: Fmt) -> u128 {
        let (r, m) = (odd(n), (odd(n) as u128) << 64 | odd(n) as u128);
        let e = match r % 8 {
            0 => 0,
            1 => f.top() as u64,
            2 => 1 + (r >> 8) % 4,
            3 => f.top() as u64 - 1 - (r >> 8) % 3,
            4 | 5 => f.bias() as u64 - 30 + (r >> 8) % 60,
            _ => (r >> 8) % f.top() as u64,
        };
        let m = match r >> 40 & 7 {
            0 => 0,
            1 => f.frac(),
            2 => m << (r >> 44 & 127),
            _ => m,
        };
        (r as u128 >> 63) << (f.e + f.m) | (e as u128 & f.top() as u128) << f.m | m & f.frac()
    }

    #[test]
    fn long_quotients() {
        let mut e = Env::default();
        let q = |v: u32| Env::default().convert(S, Q, (v as f32).to_bits() as u128);
        assert_eq!(e.div(Q, q(1), q(3)), 0x3ffd_5555_5555_5555_5555_5555_5555_5555);
        assert_eq!(e.div(Q, q(2), q(3)), 0x3ffe_5555_5555_5555_5555_5555_5555_5555);
        assert_eq!(e.div(Q, q(1), q(10)), 0x3ffb_9999_9999_9999_9999_9999_9999_999a);
        assert_eq!(e.div(Q, q(6), q(3)), q(2));
    }

    #[test]
    fn quotients_of_x87() {
        let env = &mut Env::default();
        let n = |v| Env::number(v, 0);
        let q = env.ratio(&n(1), &n(3), true).unwrap();
        assert_eq!(env.close_x(q.neg, q.e, q.m), 0x3ffd_aaaa_aaaa_aaaa_aaab);
        assert_eq!(env.close(Q, q.neg, q.e, q.m), 0x3ffd_5555_5555_5555_5555_5555_5555_5555);
        let q = env.ratio(&n(5), &n(3), true).unwrap();
        assert_eq!(env.close_x(q.neg, q.e, q.m), 0x3fff_d555_5555_5555_5555);
        assert_eq!(env.close(Q, q.neg, q.e, q.m), 0x3fff_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaab);
    }

    #[cfg(all(target_arch = "x86_64", not(feature = "plain")))]
    #[test]
    fn like_the_host() {
        let modes = [(Round::Even, 0), (Round::Down, 0x2000), (Round::Up, 0x4000), (Round::Zero, 0x6000)];
        let mut n = 7;
        for i in 0..400_000 {
            let (round, bits) = modes[i % 4];
            let e = |loose| Env { round, own_neg: true, pick: Pick::First, loose, ..Env::default() };
            let (a, b) = (number(&mut n, D), number(&mut n, D));
            let (sa, sb) = (number(&mut n, S), number(&mut n, S));
            for k in [Do::Add, Do::Sub, Do::Mul, Do::Div, Do::Sqrt] {
                // inline assembly, so that the compiler cannot move the calculation before the
                // change of the control word
                macro_rules! host {
                    ($op:literal, $a:expr, $b:expr) => {{
                        let mut r = $a;
                        let (control, mut status, old) = (0x1f80u32 | bits, 0u32, crate::fpu::read());
                        unsafe {
                            std::arch::asm!("ldmxcsr [{c}]", concat!($op, " {r}, {b}"), "stmxcsr [{s}]", "ldmxcsr [{o}]",
                                c = in(reg) &control, s = in(reg) &mut status, o = in(reg) &old, r = inout(xmm_reg) r, b = in(xmm_reg) $b)
                        }
                        (r.to_bits() as u128, status & 0x3d)
                    }};
                }
                let (x, y) = (f64::from_bits(a as u64), f64::from_bits(b as u64));
                let (p, q) = (f32::from_bits(sa as u32), f32::from_bits(sb as u32));
                let ((have, flags), (small, sflags)) = match k {
                    Do::Add => (host!("addsd", x, y), host!("addss", p, q)),
                    Do::Sub => (host!("subsd", x, y), host!("subss", p, q)),
                    Do::Mul => (host!("mulsd", x, y), host!("mulss", p, q)),
                    Do::Div => (host!("divsd", x, y), host!("divss", p, q)),
                    Do::Sqrt => (host!("sqrtsd", x, x), host!("sqrtss", p, p)),
                };
                for (f, a, b, want, flags) in [(D, a, b, have, flags), (S, sa, sb, small, sflags)] {
                    let mut v = e(false);
                    let r = match k {
                        Do::Add => v.add(f, a, b),
                        Do::Sub => v.sub(f, a, b),
                        Do::Mul => v.mul(f, a, b),
                        Do::Div => v.div(f, a, b),
                        Do::Sqrt => v.sqrt(f, a),
                    };
                    let x = v.ex;
                    let mine = x & 1 | (x & 2) << 1 | (x & 4) << 1 | (x & 8) << 1 | (x & 16) << 1;
                    assert_eq!((r, mine), (want, flags), "{f:?} {round:?} {a:x} {b:x} {}", k as u8);
                }
            }
        }
    }

    #[test]
    fn long_and_short_way() {
        let mut n = 99;
        for _ in 0..300_000 {
            for f in [S, D] {
                let (a, b, c) = (number(&mut n, f), number(&mut n, f), number(&mut n, f));
                let run = |flush: bool| {
                    let mut e = Env { flush_in: flush, ..Env::default() };
                    (e.add(f, a, b), e.mul(f, a, b), e.div(f, a, b), e.sqrt(f, a), e.ex & !ex::UP)
                };
                let tiny = |v: u128| v & f.inf() == 0;
                if !tiny(a) && !tiny(b) {
                    assert_eq!(run(true), run(false), "{a:x} {b:x}")
                }
                let mut e = Env::default();
                let want = if f == D {
                    f64::from_bits(a as u64).mul_add(f64::from_bits(b as u64), f64::from_bits(c as u64)).to_bits()
                        as u128
                } else {
                    f32::from_bits(a as u32).mul_add(f32::from_bits(b as u32), f32::from_bits(c as u32)).to_bits()
                        as u128
                };
                let have = e.fma(f, a, b, c, [0, 1, 2]);
                assert!(
                    have == want || f.is_nan(have) && f.is_nan(want),
                    "{f:?} {a:x} * {b:x} + {c:x} = {have:x}, not {want:x}"
                );
            }
        }
    }

    #[test]
    fn wide_formats() {
        let mut n = 5;
        for i in 0..100_000 {
            let round = [Round::Zero, Round::Up, Round::Down][i % 3];
            let new = || Env { round, ..Env::default() };
            let (a, b) = (number(&mut n, D), number(&mut n, D));
            if D.is_nan(a) || D.is_nan(b) {
                continue;
            }
            let up = |v| new().convert(D, Q, v);
            let (x, y) = (up(a), up(b));
            let down = |v| new().convert(Q, D, v);
            assert_eq!(down(x), a);
            let same = |p: u128, q: u128, what: &str| {
                assert!(p == q || D.is_nan(p) && D.is_nan(q), "{what} {round:?} {a:x} {b:x}: {p:x} {q:x}")
            };
            same(down(new().add(Q, x, y)), new().add(D, a, b), "add");
            same(down(new().mul(Q, x, y)), new().mul(D, a, b), "mul");
            same(down(new().div(Q, x, y)), new().div(D, a, b), "div");
            same(down(new().sqrt(Q, x)), new().sqrt(D, a), "sqrt");
        }
    }

    #[test]
    fn long_numbers() {
        let mut e = Env::default();
        let one = e.from_int(Q, 1, 0);
        for (n, want) in [
            (3, 0x3ffd_5555_5555_5555_5555_5555_5555_5555),
            (7, 0x3ffc_2492_4924_9249_2492_4924_9249_2492),
            (10, 0x3ffb_9999_9999_9999_9999_9999_9999_999a),
        ] {
            let d = e.from_int(Q, n, 0);
            assert_eq!(e.div(Q, one, d), want, "1 / {n}");
        }
        let two = e.from_int(Q, 2, 0);
        assert_eq!(e.sqrt(Q, two), 0x3fff_6a09_e667_f3bc_c908_b2fb_1366_ea95);
    }

    #[test]
    fn whole_numbers() {
        let mut n = 3;
        for _ in 0..200_000 {
            let v = number(&mut n, D);
            let f = f64::from_bits(v as u64);
            let mut e = Env { round: Round::Zero, ..Env::default() };
            let have = e.to_int(D, v, 64, true, 0);
            match have {
                Ok(x) => assert_eq!(x, (f as i64) as i128, "{f}"),
                Err(why) => assert!(why == Bad::Nan && f.is_nan() || f.abs() >= 9.2e18, "{f}"),
            }
            for (round, want) in [
                (Round::Zero, f.trunc()),
                (Round::Up, f.ceil()),
                (Round::Down, f.floor()),
                (Round::Away, f.round()),
                (Round::Even, f.round_ties_even()),
            ] {
                let mut e = Env { round, ..Env::default() };
                let r = e.round_int(D, v);
                assert!(r == want.to_bits() as u128 || f.is_nan(), "{round:?} {f} {r:x}")
            }
            let i = odd(&mut n) as i64 >> (n % 60);
            let mut e = Env::default();
            assert_eq!(e.from_int(D, i as i128, 0), (i as f64).to_bits() as u128);
            assert_eq!(e.from_int(S, i as i128, 0), (i as f32).to_bits() as u128);
        }
    }
}
