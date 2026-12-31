//! Floating point numbers as exact fractions, rounded bit by bit.

pub const IE: u32 = 1;
pub const DE: u32 = 2;
pub const ZE: u32 = 4;
pub const OE: u32 = 8;
pub const UE: u32 = 16;
pub const PE: u32 = 32;

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Shape {
    pub bits: u32,
    pub frac: u32,
}

pub fn shape(bytes: usize) -> Shape {
    let (bits, frac) = [(16, 10), (32, 23), (64, 52)][bytes.trailing_zeros() as usize - 1];
    Shape { bits, frac }
}

/// `Fin` is a sign and `m * 2^e`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Num {
    Quiet,
    Signaling,
    Inf(bool),
    Fin(bool, u128, i32),
}

/// Rounding mode in the encoding of MXCSR, and the exceptions so far.
#[derive(Clone, Copy, Default)]
pub struct Unit {
    pub mode: u8,
    pub seen: u32,
}

impl Shape {
    pub fn bias(self) -> i32 {
        (1 << (self.bits - self.frac - 2)) - 1
    }

    /// Exponent of the last place of the smallest numbers.
    fn least(self) -> i32 {
        1 - self.bias() - self.frac as i32
    }

    pub fn inf(self) -> u64 {
        (2 * self.bias() as u64 + 1) << self.frac
    }

    pub fn sign(self) -> u64 {
        1 << (self.bits - 1)
    }

    pub fn quiet(self) -> u64 {
        1 << (self.frac - 1)
    }

    pub fn nan(self) -> u64 {
        self.sign() | self.inf() | self.quiet()
    }

    pub fn signed(self, neg: bool, v: u64) -> u64 {
        v | if neg { self.sign() } else { 0 }
    }

    pub fn one(self) -> u64 {
        (self.bias() as u64) << self.frac
    }

    pub fn num(self, v: u64) -> Num {
        let neg = v & self.sign() != 0;
        let part = v & ((1 << self.frac) - 1);
        let exp = (v & self.inf()) >> self.frac;
        if exp == 2 * self.bias() as u64 + 1 {
            return match part {
                0 => Num::Inf(neg),
                _ if part & self.quiet() != 0 => Num::Quiet,
                _ => Num::Signaling,
            };
        }
        match exp {
            0 => Num::Fin(neg, part as u128, self.least()),
            _ => Num::Fin(neg, (part | 1 << self.frac) as u128, self.least() + exp as i32 - 1),
        }
    }

    pub fn is_denormal(self, v: u64) -> bool {
        v & self.inf() == 0 && v & !self.sign() != 0
    }

    pub fn is_nan(self, v: u64) -> bool {
        matches!(self.num(v), Num::Quiet | Num::Signaling)
    }

    /// Notes invalid and denormal inputs; the NaN that is the result, if there is one.
    pub fn nans(self, u: &mut Unit, all: &[u64]) -> Option<u64> {
        if all.iter().any(|v| self.num(*v) == Num::Signaling) {
            u.seen |= IE
        }
        let first = all.iter().find(|v| self.is_nan(**v));
        if first.is_none() && all.iter().any(|v| self.is_denormal(*v)) {
            u.seen |= DE
        }
        first.map(|v| v | self.quiet())
    }

    pub fn invalid(self, u: &mut Unit) -> u64 {
        u.seen = u.seen & !DE | IE;
        self.nan()
    }

    /// Rounds `m * 2^e`, to which `rest` adds less than one unit.
    pub fn pack(self, u: &mut Unit, neg: bool, m: u128, e: i32, rest: bool) -> u64 {
        if m == 0 && !rest {
            return self.signed(neg, 0);
        }
        let round = |least: i32| {
            let (mut m, mut e, mut half, mut rest) = (m, e, false, rest);
            while m >> (self.frac + 1) != 0 || e < least {
                rest |= half;
                half = m & 1 != 0;
                m >>= 1;
                e += 1;
                if m == 0 && !half {
                    rest = true;
                    e = e.max(least)
                }
            }
            while m >> self.frac == 0 && e > least {
                assert!(!half && !rest);
                m <<= 1;
                e -= 1
            }
            let up = match u.mode {
                0 => half && (rest || m & 1 != 0),
                1 => neg && (half || rest),
                2 => !neg && (half || rest),
                _ => false,
            };
            m += up as u128;
            if m >> (self.frac + 1) != 0 {
                m >>= 1;
                e += 1
            }
            (m as u64, e, half || rest)
        };
        let (m, e, inexact) = round(self.least());
        if inexact {
            u.seen |= PE;
            let (_, e, _) = round(-100_000);
            if e < self.least() {
                u.seen |= UE
            }
        }
        if m >> self.frac == 0 {
            return self.signed(neg, m);
        }
        let exp = e - self.least() + 1;
        if exp > 2 * self.bias() {
            u.seen |= OE | PE;
            let cut = matches!((u.mode, neg), (3, _) | (1, false) | (2, true));
            return self.signed(neg, self.inf() - cut as u64);
        }
        self.signed(neg, (exp as u64) << self.frac | m & ((1 << self.frac) - 1))
    }

    /// `a * b + c` for numbers of half precision, which are all multiples of 2^-24.
    pub fn fma(self, u: &mut Unit, a: u64, b: u64, c: u64) -> u64 {
        assert_eq!(self.bits, 16);
        use Num::*;
        if let Some(n) = self.nans(u, &[a, b, c]) {
            return n;
        }
        let product_is_wrong = matches!((self.num(a), self.num(b)), (Inf(_), Fin(_, 0, _)) | (Fin(_, 0, _), Inf(_)));
        if product_is_wrong {
            return self.invalid(u);
        }
        let neg = (a ^ b) & self.sign() != 0;
        match (self.num(a), self.num(b), self.num(c)) {
            (Inf(_), _, Inf(s)) | (_, Inf(_), Inf(s)) if s != neg => self.invalid(u),
            (Inf(_), ..) | (_, Inf(_), _) => self.signed(neg, self.inf()),
            (_, _, Inf(s)) => self.signed(s, self.inf()),
            (Fin(_, x, ex), Fin(_, y, ey), Fin(s, z, ez)) => {
                let p = ((x * y) << (ex + ey + 48)) as i128;
                let q = (z << (ez + 48)) as i128;
                let sum = if neg { -p } else { p } + if s { -q } else { q };
                let zero = if neg == s { neg } else { u.mode == 1 };
                let neg = if sum == 0 { zero } else { sum < 0 };
                self.pack(u, neg, sum.unsigned_abs(), -48, false)
            }
            _ => unreachable!(),
        }
    }

    pub fn add(self, u: &mut Unit, a: u64, b: u64) -> u64 {
        match self.nans(&mut *u, &[a, b]) {
            Some(n) => n,
            None => self.fma(u, a, self.one(), b),
        }
    }

    pub fn mul(self, u: &mut Unit, a: u64, b: u64) -> u64 {
        use Num::*;
        if let Some(n) = self.nans(u, &[a, b]) {
            return n;
        }
        let neg = (a ^ b) & self.sign() != 0;
        match (self.num(a), self.num(b)) {
            (Inf(_), Fin(_, 0, _)) | (Fin(_, 0, _), Inf(_)) => self.invalid(u),
            (Fin(_, x, ex), Fin(_, y, ey)) => self.pack(u, neg, x * y, ex + ey, false),
            _ => self.signed(neg, self.inf()),
        }
    }

    pub fn div(self, u: &mut Unit, a: u64, b: u64) -> u64 {
        use Num::*;
        if let Some(n) = self.nans(u, &[a, b]) {
            return n;
        }
        let neg = (a ^ b) & self.sign() != 0;
        match (self.num(a), self.num(b)) {
            (Inf(_), Inf(_)) | (Fin(_, 0, _), Fin(_, 0, _)) => self.invalid(u),
            (Inf(_), _) => self.signed(neg, self.inf()),
            (_, Inf(_)) | (Fin(_, 0, _), _) => self.signed(neg, 0),
            (_, Fin(_, 0, _)) => {
                u.seen = u.seen & !DE | ZE;
                self.signed(neg, self.inf())
            }
            (Fin(_, x, ex), Fin(_, y, ey)) => self.pack(u, neg, (x << 60) / y, ex - ey - 60, (x << 60) % y != 0),
            _ => unreachable!(),
        }
    }

    pub fn sqrt(self, u: &mut Unit, v: u64) -> u64 {
        if let Some(n) = self.nans(u, &[v]) {
            return n;
        }
        match self.num(v) {
            Num::Fin(_, 0, _) | Num::Inf(false) => v,
            Num::Inf(true) | Num::Fin(true, ..) => self.invalid(u),
            Num::Fin(_, m, e) => {
                let by = 60 + (e & 1);
                let square = m << by;
                let mut root = 0u128;
                for bit in (0..64).rev() {
                    let r = root | 1 << bit;
                    if r * r <= square {
                        root = r
                    }
                }
                self.pack(u, false, root, (e - by) / 2, root * root != square)
            }
            _ => unreachable!(),
        }
    }

    pub fn convert(self, u: &mut Unit, to: Shape, v: u64) -> u64 {
        if self.nans(u, &[v]).is_some() {
            let part = v & ((1 << self.frac) - 1);
            let part = if to.frac > self.frac { part << (to.frac - self.frac) } else { part >> (self.frac - to.frac) };
            return to.signed(v & self.sign() != 0, to.inf() | to.quiet() | part);
        }
        match self.num(v) {
            Num::Inf(neg) => to.signed(neg, to.inf()),
            Num::Fin(neg, m, e) => to.pack(u, neg, m, e, false),
            _ => unreachable!(),
        }
    }

    /// The nearest integer in units of `2^-places`, as sign and magnitude, and whether it is exact.
    fn whole(u: &Unit, neg: bool, m: u128, e: i32) -> (u128, bool) {
        if e >= 0 {
            return (m << e.min(70), true);
        }
        let by = -e as u32;
        if by > 120 {
            let up = m != 0 && matches!((u.mode, neg), (1, true) | (2, false));
            return (up as u128, m == 0);
        }
        let (low, rest) = (m >> by, m & ((1 << by) - 1));
        let half = 1u128 << (by - 1);
        let up = match u.mode {
            0 => rest > half || rest == half && low & 1 != 0,
            1 => neg && rest != 0,
            2 => !neg && rest != 0,
            _ => false,
        };
        (low + up as u128, rest == 0)
    }

    pub fn to_int(self, u: &mut Unit, v: u64, bits: u32, signed: bool) -> u64 {
        let all = u64::MAX >> (64 - bits);
        let wrong = if signed { 1 << (bits - 1) } else { all };
        if let Num::Fin(neg, m, e) = self.num(v) {
            let (r, exact) = Self::whole(u, neg, m, e);
            let most = match (signed, neg) {
                (true, true) => 1 << (bits - 1),
                (true, false) => (1 << (bits - 1)) - 1,
                (false, true) => 0,
                _ => all as u128,
            };
            if e < 70 && r <= most {
                u.seen |= if exact { 0 } else { PE };
                return if neg { (r as u64).wrapping_neg() & all } else { r as u64 };
            }
        }
        u.seen = u.seen & !DE | IE;
        wrong
    }

    /// Rounded to a multiple of `2^-places`.
    pub fn places(self, u: &mut Unit, v: u64, imm: u8) -> u64 {
        if let Some(n) = self.nans(u, &[v]) {
            return n;
        }
        // like ROUNDPS this does not mention denormal numbers
        u.seen &= !DE;
        let Num::Fin(neg, m, e) = self.num(v) else { return v };
        let e = e + (imm >> 4) as i32;
        if e >= 0 {
            return v;
        }
        let mode = if imm & 4 != 0 { u.mode } else { imm & 3 };
        let (r, exact) = Self::whole(&Unit { mode, seen: 0 }, neg, m, e);
        if !exact && imm & 8 == 0 {
            u.seen |= PE
        }
        self.pack(&mut Unit::default(), neg, r, -((imm >> 4) as i32), false)
    }

    /// The largest power of two that is not above the number.
    pub fn power(self, m: u128, e: i32) -> i32 {
        e + 127 - m.leading_zeros() as i32
    }
}
