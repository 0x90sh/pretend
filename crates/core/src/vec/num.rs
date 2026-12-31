//! Arithmetic of half, single and double precision in integers, for operations of AVX-512 that the
//! host does not have. Values are bit patterns in the low bits of a `u64`.

use super::status::{DAZ, DE, FTZ, IE, OE, PE, UE, ZE};
use std::cmp::Ordering;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fmt {
    pub bits: u32,
    pub frac: u32,
}
pub const HALF: Fmt = Fmt { bits: 16, frac: 10 };
pub const SINGLE: Fmt = Fmt { bits: 32, frac: 23 };
pub const DOUBLE: Fmt = Fmt { bits: 64, frac: 52 };

pub const fn format(bytes: u8) -> Fmt {
    match bytes {
        2 => HALF,
        4 => SINGLE,
        _ => DOUBLE,
    }
}

/// What an operation knows besides its operands, and the exceptions it raises.
#[derive(Clone, Copy, Debug, Default)]
pub struct Env {
    pub mx: u32,
    pub raised: u32,
    pub imm: u8,
    /// Exceptions that the guest handles itself. An underflow then counts even if it is exact.
    pub wanted: u32,
    /// Active lanes, and the one that is calculated.
    pub mask: u64,
    pub lane: usize,
    /// Bytes of the operation, of a lane of the result and of one of the second operand.
    pub size: usize,
    pub n: u8,
    pub s: u8,
}

impl Env {
    pub fn rc(&self) -> u32 {
        self.mx >> 13 & 3
    }

    fn with_rc(&self, rc: u32) -> Env {
        Env { mx: self.mx & !(3 << 13) | (rc & 3) << 13, raised: 0, ..*self }
    }
}

/// The highest `keep` bits of `m` rounded to an integer, and whether anything was lost.
fn cut(rc: u32, neg: bool, m: u128, keep: i32) -> (u128, bool) {
    const HALFWAY: u128 = 1 << 127;
    let (q, rest) = match 128 - keep {
        drop @ 1..=127 => (m >> drop, m << (128 - drop)),
        128 => (0, m),
        _ => (0, (m != 0) as u128),
    };
    let up = match rc {
        0 => rest > HALFWAY || rest == HALFWAY && q & 1 == 1,
        1 => neg && rest != 0,
        2 => !neg && rest != 0,
        _ => false,
    };
    (q + up as u128, rest != 0)
}

/// `m` shifted right, with a lowest bit that stands for all lost ones.
fn sticky(m: u128, by: u32) -> u128 {
    match by {
        0 => m,
        1..=127 => m >> by | (m << (128 - by) != 0) as u128,
        _ => (m != 0) as u128,
    }
}

impl Fmt {
    pub const fn sign(self) -> u64 {
        1 << (self.bits - 1)
    }

    pub const fn inf(self) -> u64 {
        self.sign() - (1 << self.frac)
    }

    const fn quiet(self) -> u64 {
        1 << (self.frac - 1)
    }

    /// The NaN of an invalid operation.
    pub const fn nan(self) -> u64 {
        self.sign() | self.inf() | self.quiet()
    }

    const fn bias(self) -> i32 {
        (1 << (self.bits - self.frac - 2)) - 1
    }

    const fn one(self) -> u64 {
        (self.bias() as u64) << self.frac
    }

    pub fn is_nan(self, v: u64) -> bool {
        v & !self.sign() > self.inf()
    }

    fn is_signaling(self, v: u64) -> bool {
        self.is_nan(v) && v & self.quiet() == 0
    }

    fn is_inf(self, v: u64) -> bool {
        v & !self.sign() == self.inf()
    }

    fn is_zero(self, v: u64) -> bool {
        v & !self.sign() == 0
    }

    pub fn is_denormal(self, v: u64) -> bool {
        v & self.inf() == 0 && !self.is_zero(v)
    }

    fn is_neg(self, v: u64) -> bool {
        v & self.sign() != 0
    }

    fn signed(self, neg: bool, v: u64) -> u64 {
        v | if neg { self.sign() } else { 0 }
    }

    /// Half precision ignores DAZ and FTZ.
    fn flush(self, e: &Env, v: u64) -> u64 {
        if self.bits != 16 && e.mx & DAZ != 0 && self.is_denormal(v) {
            v & self.sign()
        } else {
            v
        }
    }

    fn note(self, e: &mut Env, v: &[u64]) {
        if v.iter().any(|v| self.is_denormal(*v)) {
            e.raised |= DE
        }
    }

    /// The first NaN of the operands, if there is one.
    fn nan_of(self, e: &mut Env, v: &[u64]) -> Option<u64> {
        if v.iter().any(|v| self.is_signaling(*v)) {
            e.raised |= IE
        }
        v.iter().find(|v| self.is_nan(**v)).map(|v| v | self.quiet())
    }

    fn invalid(self, e: &mut Env) -> u64 {
        e.raised |= IE;
        self.nan()
    }

    /// A finite number other than 0 as m * 2^(e - 63), with the highest bit of m set.
    fn split(self, v: u64) -> (i32, u64) {
        let (e, m) = ((v & self.inf()) >> self.frac, v & ((1 << self.frac) - 1));
        let m = if e == 0 { m } else { m | 1 << self.frac };
        let z = m.leading_zeros();
        (e.max(1) as i32 - self.bias() - self.frac as i32 + 63 - z as i32, m << z)
    }

    /// Rounds ±m * 2^(exp - 127); the lowest bit of `m` may stand for all that would follow.
    fn round(self, e: &mut Env, neg: bool, exp: i32, m: u128) -> u64 {
        let z = m.leading_zeros();
        let (exp, m) = (exp - z as i32, m << z);
        let p = self.frac as i32 + 1;
        let (q, lost) = cut(e.rc(), neg, m, p);
        let real = exp + (q >> p) as i32;
        let least = 1 - self.bias();
        if real < least {
            if self.bits != 16 && e.mx & FTZ != 0 && e.wanted & UE == 0 {
                e.raised |= UE | PE;
                return self.signed(neg, 0);
            }
            let (q, lost) = cut(e.rc(), neg, m, p - (least - exp));
            if lost {
                e.raised |= UE | PE
            } else if e.wanted & UE != 0 {
                e.raised |= UE
            }
            return self.signed(neg, q as u64);
        }
        if real > self.bias() {
            e.raised |= OE | if lost || e.wanted & OE == 0 { PE } else { 0 };
            let up = match e.rc() {
                0 => true,
                1 => neg,
                2 => !neg,
                _ => false,
            };
            return self.signed(neg, if up { self.inf() } else { self.inf() - 1 });
        }
        if lost {
            e.raised |= PE
        }
        self.signed(neg, (((exp + self.bias() - 1) as i64 as u64) << self.frac).wrapping_add(q as u64))
    }

    /// ±(v0 * v1) ± v2 with one rounding; `minus` negates the product, `less` the summand.
    pub fn fma(self, e: &mut Env, v: [u64; 3], minus: bool, less: bool) -> u64 {
        if let Some(n) = self.nan_of(e, &v) {
            return n;
        }
        let v = v.map(|v| self.flush(e, v));
        let neg_p = (self.is_neg(v[0]) != self.is_neg(v[1])) != minus;
        let neg_s = self.is_neg(v[2]) != less;
        let inf_p = self.is_inf(v[0]) || self.is_inf(v[1]);
        let inf_s = self.is_inf(v[2]);
        if inf_p && (self.is_zero(v[0]) || self.is_zero(v[1]) || inf_s && neg_p != neg_s) {
            return self.invalid(e);
        }
        self.note(e, &v);
        if inf_p || inf_s {
            return self.signed(if inf_p { neg_p } else { neg_s }, self.inf());
        }
        const NONE: (i32, u128) = (i32::MIN / 2, 0);
        let p = if self.is_zero(v[0]) || self.is_zero(v[1]) {
            NONE
        } else {
            let ((ea, ma), (eb, mb)) = (self.split(v[0]), self.split(v[1]));
            let m = ma as u128 * mb as u128;
            let z = m.leading_zeros();
            (ea + eb + 1 - z as i32, m << z)
        };
        let s = if self.is_zero(v[2]) {
            NONE
        } else {
            let (es, ms) = self.split(v[2]);
            (es, (ms as u128) << 64)
        };
        let ((exp, big), (low, little), neg) = if p >= s { (p, s, neg_p) } else { (s, p, neg_s) };
        // one bit of room for the carry; the operands have zeros there
        let big = big >> 1;
        let little = sticky(little, exp.saturating_sub(low).clamp(0, 200) as u32 + 1);
        let sum = if neg_p == neg_s { big + little } else { big - little };
        if sum == 0 {
            return self.signed(if neg_p == neg_s { neg_p } else { e.rc() == 1 }, 0);
        }
        self.round(e, neg, exp + 1, sum)
    }

    pub fn add(self, e: &mut Env, a: u64, b: u64) -> u64 {
        self.fma(e, [a, self.one(), b], false, false)
    }

    pub fn sub(self, e: &mut Env, a: u64, b: u64) -> u64 {
        self.fma(e, [a, self.one(), b], false, true)
    }

    pub fn mul(self, e: &mut Env, a: u64, b: u64) -> u64 {
        if let Some(n) = self.nan_of(e, &[a, b]) {
            return n;
        }
        let (a, b) = (self.flush(e, a), self.flush(e, b));
        let neg = self.is_neg(a) != self.is_neg(b);
        let (inf, zero) = (self.is_inf(a) || self.is_inf(b), self.is_zero(a) || self.is_zero(b));
        if inf && zero {
            return self.invalid(e);
        }
        self.note(e, &[a, b]);
        if inf || zero {
            return self.signed(neg, if inf { self.inf() } else { 0 });
        }
        let ((ea, ma), (eb, mb)) = (self.split(a), self.split(b));
        self.round(e, neg, ea + eb + 1, ma as u128 * mb as u128)
    }

    pub fn div(self, e: &mut Env, a: u64, b: u64) -> u64 {
        if let Some(n) = self.nan_of(e, &[a, b]) {
            return n;
        }
        let (a, b) = (self.flush(e, a), self.flush(e, b));
        let neg = self.is_neg(a) != self.is_neg(b);
        if self.is_inf(a) && self.is_inf(b) || self.is_zero(a) && self.is_zero(b) {
            return self.invalid(e);
        }
        if self.is_zero(b) && !self.is_inf(a) {
            e.raised |= ZE;
            return self.signed(neg, self.inf());
        }
        self.note(e, &[a, b]);
        if self.is_inf(a) || self.is_zero(b) {
            return self.signed(neg, self.inf());
        }
        if self.is_inf(b) || self.is_zero(a) {
            return self.signed(neg, 0);
        }
        let ((ea, ma), (eb, mb)) = (self.split(a), self.split(b));
        let (n, d) = ((ma as u128) << 63, mb as u128);
        self.round(e, neg, ea - eb + 4, n / d << 60 | (n % d != 0) as u128)
    }

    pub fn sqrt(self, e: &mut Env, v: u64) -> u64 {
        if let Some(n) = self.nan_of(e, &[v]) {
            return n;
        }
        let v = self.flush(e, v);
        if self.is_zero(v) {
            return v;
        }
        if self.is_neg(v) {
            return self.invalid(e);
        }
        self.note(e, &[v]);
        if self.is_inf(v) {
            return v;
        }
        let (exp, m) = self.root(v);
        self.round(e, false, exp, m)
    }

    fn root(self, v: u64) -> (i32, u128) {
        let (exp, m) = self.split(v);
        let by = 63 - (exp & 1);
        let square = (m as u128) << by;
        let r = square.isqrt();
        // the root is r * 2^((exp - 63 - by) / 2)
        ((exp - 63 - by) / 2 + 67, r << 60 | (r * r != square) as u128)
    }

    fn key(self, v: u64) -> i64 {
        let m = (v & !self.sign()) as i64;
        if self.is_neg(v) {
            -m
        } else {
            m
        }
    }

    fn order(self, a: u64, b: u64) -> Option<Ordering> {
        (!self.is_nan(a) && !self.is_nan(b)).then(|| self.key(a).cmp(&self.key(b)))
    }

    /// MIN and MAX of SSE: the second operand if there is a NaN or both are zero.
    pub fn pick(self, e: &mut Env, a: u64, b: u64, most: bool) -> u64 {
        let (a, b) = (self.flush(e, a), self.flush(e, b));
        if self.is_nan(a) || self.is_nan(b) {
            e.raised |= IE;
            return b;
        }
        self.note(e, &[a, b]);
        let first = if most { Ordering::Greater } else { Ordering::Less };
        if self.order(a, b) == Some(first) {
            a
        } else {
            b
        }
    }

    /// One of the 32 comparisons of VCMP.
    pub fn compare(self, e: &mut Env, a: u64, b: u64) -> bool {
        const LESS: u8 = 1;
        const EQUAL: u8 = 2;
        const GREATER: u8 = 4;
        const UNORDERED: u8 = 8;
        const TRUE_FOR: [u8; 16] = [2, 1, 3, 8, 13, 14, 12, 7, 10, 9, 11, 0, 5, 6, 4, 15];
        let how = e.imm & 31;
        let signals = matches!(how & 3, 1 | 2) != (how >= 16);
        let is = match self.compared(e, a, b, signals) {
            None => UNORDERED,
            Some(Ordering::Less) => LESS,
            Some(Ordering::Equal) => EQUAL,
            Some(Ordering::Greater) => GREATER,
        };
        TRUE_FOR[how as usize & 15] & is != 0
    }

    fn compared(self, e: &mut Env, a: u64, b: u64, signals: bool) -> Option<Ordering> {
        if self.is_nan(a) || self.is_nan(b) {
            if signals || self.is_signaling(a) || self.is_signaling(b) {
                e.raised |= IE
            }
            return None;
        }
        let (a, b) = (self.flush(e, a), self.flush(e, b));
        self.note(e, &[a, b]);
        self.order(a, b)
    }

    /// The flags of COMI and UCOMI.
    pub fn flags(self, e: &mut Env, a: u64, b: u64, signals: bool) -> u64 {
        use crate::cpu::{CF, PF, ZF};
        match self.compared(e, a, b, signals) {
            None => ZF | PF | CF,
            Some(Ordering::Less) => CF,
            Some(Ordering::Equal) => ZF,
            Some(Ordering::Greater) => 0,
        }
    }

    pub fn convert(self, e: &mut Env, to: Fmt, v: u64) -> u64 {
        let neg = self.is_neg(v);
        if let Some(n) = self.nan_of(e, &[v]) {
            let frac = (n & ((1 << self.frac) - 1)) << (64 - self.frac) >> (64 - to.frac);
            return to.signed(neg, to.inf() | frac);
        }
        let v = self.flush(e, v);
        if self.is_inf(v) || self.is_zero(v) {
            return to.signed(neg, if self.is_inf(v) { to.inf() } else { 0 });
        }
        self.note(e, &[v]);
        let (exp, m) = self.split(v);
        to.round(e, neg, exp, (m as u128) << 64)
    }

    pub fn to_int(self, e: &mut Env, v: u64, bits: u32, signed: bool, truncate: bool) -> u64 {
        let all = u64::MAX >> (64 - bits);
        let limit = 1u128 << (bits - signed as u32);
        let v = self.flush(e, v);
        if self.is_zero(v) {
            return 0;
        }
        let neg = self.is_neg(v);
        if !self.is_nan(v) && !self.is_inf(v) {
            let (exp, m) = self.split(v);
            if exp < 64 {
                let (q, lost) = cut(if truncate { 3 } else { e.rc() }, neg, (m as u128) << 64, exp + 1);
                let most = match (neg, signed) {
                    (false, _) => limit - 1,
                    (true, true) => limit,
                    (true, false) => 0,
                };
                if q <= most {
                    if lost {
                        e.raised |= PE
                    }
                    return if neg { (q as u64).wrapping_neg() } else { q as u64 } & all;
                }
            }
        }
        e.raised |= IE;
        if signed {
            1 << (bits - 1)
        } else {
            all
        }
    }

    pub fn from_int(self, e: &mut Env, v: u64, bits: u32, signed: bool) -> u64 {
        let v = v << (64 - bits);
        let neg = signed && v >> 63 == 1;
        let m = if signed { ((v as i64) >> (64 - bits)).unsigned_abs() } else { v >> (64 - bits) };
        if m == 0 {
            return 0;
        }
        self.round(e, neg, 63, (m as u128) << 64)
    }

    /// 2^-places * round(2^places * v), and whether that differs from `v`.
    fn integral(self, v: u64, rc: u32, places: i32) -> (u64, bool) {
        if self.is_zero(v) || self.is_inf(v) {
            return (v, false);
        }
        let (exp, m) = self.split(v);
        let keep = exp + places + 1;
        if keep >= 64 {
            return (v, false);
        }
        let neg = self.is_neg(v);
        let (q, lost) = cut(rc, neg, (m as u128) << 64, keep);
        if q == 0 {
            return (self.signed(neg, 0), lost);
        }
        (self.round(&mut Env::default(), neg, 63 - places, q << 64), lost)
    }

    fn control(e: &Env) -> (u32, i32, bool) {
        let rc = if e.imm & 4 != 0 { e.rc() } else { e.imm as u32 & 3 };
        (rc, (e.imm >> 4) as i32, e.imm & 8 == 0)
    }

    /// VRNDSCALE: rounds to `imm >> 4` binary places.
    pub fn round_scale(self, e: &mut Env, v: u64) -> u64 {
        if let Some(n) = self.nan_of(e, &[v]) {
            return n;
        }
        let (rc, places, tell) = Fmt::control(e);
        let (r, lost) = self.integral(self.flush(e, v), rc, places);
        if lost && tell {
            e.raised |= PE
        }
        r
    }

    /// VREDUCE: what [`Fmt::round_scale`] takes away.
    pub fn reduce(self, e: &mut Env, v: u64) -> u64 {
        if let Some(n) = self.nan_of(e, &[v]) {
            return n;
        }
        let (rc, places, tell) = Fmt::control(e);
        if self.is_inf(v) {
            return 0;
        }
        let v = self.flush(e, v);
        let (whole, lost) = self.integral(v, rc, places);
        let mut own = e.with_rc(rc);
        let r = self.sub(&mut own, v, whole);
        if (lost || own.raised & PE != 0) && tell {
            e.raised |= PE
        }
        r
    }

    /// VGETEXP: the exponent as a number.
    pub fn exponent(self, e: &mut Env, v: u64) -> u64 {
        if let Some(n) = self.nan_of(e, &[v]) {
            return n;
        }
        let v = self.flush(e, v);
        if self.is_inf(v) || self.is_zero(v) {
            return self.signed(self.is_zero(v), self.inf());
        }
        self.note(e, &[v]);
        self.from_int(e, self.split(v).0 as i64 as u64, 64, true)
    }

    /// VGETMANT: the mantissa in the interval `imm & 3`, with the sign rule `imm >> 2 & 3`.
    pub fn mantissa(self, e: &mut Env, v: u64) -> u64 {
        if let Some(n) = self.nan_of(e, &[v]) {
            return n;
        }
        let v = self.flush(e, v);
        let neg = self.is_neg(v) && e.imm & 4 == 0;
        if self.is_zero(v) {
            return self.signed(neg, self.one());
        }
        if self.is_neg(v) && e.imm & 8 != 0 {
            return self.invalid(e);
        }
        if self.is_inf(v) {
            return self.signed(neg, self.one());
        }
        self.note(e, &[v]);
        let (exp, m) = self.split(v);
        let lower = match e.imm & 3 {
            0 => false,
            1 => exp & 1 == 1,
            2 => true,
            _ => m >> 62 & 1 == 1,
        };
        self.round(e, neg, -(lower as i32), (m as u128) << 64)
    }

    /// VSCALEF: a * 2^floor(b). A denormal b is not reported.
    pub fn scale(self, e: &mut Env, a: u64, b: u64) -> u64 {
        if self.is_nan(a) {
            if self.is_signaling(a) || self.is_signaling(b) {
                e.raised |= IE
            }
            return if !self.is_signaling(a) && self.is_inf(b) {
                if self.is_neg(b) {
                    0
                } else {
                    self.inf()
                }
            } else {
                a | self.quiet()
            };
        }
        if let Some(n) = self.nan_of(e, &[b]) {
            return n;
        }
        let (a, b) = (self.flush(e, a), self.flush(e, b));
        let neg = self.is_neg(a);
        if self.is_inf(b) {
            let up = !self.is_neg(b);
            if up && self.is_zero(a) || !up && self.is_inf(a) {
                return self.invalid(e);
            }
            self.note(e, &[a]);
            return self.signed(neg, if up { self.inf() } else { 0 });
        }
        if self.is_inf(a) || self.is_zero(a) {
            return a;
        }
        self.note(e, &[a]);
        let by = if self.is_zero(b) {
            0
        } else {
            let (exp, m) = self.split(b);
            let down = self.is_neg(b);
            // more than any exponent there is
            let n = if exp > 20 { 1 << 20 } else { cut(1, down, (m as u128) << 64, exp + 1).0 as i32 };
            if down {
                -n
            } else {
                n
            }
        };
        let (exp, m) = self.split(a);
        self.round(e, neg, exp + by, (m as u128) << 64)
    }

    /// VRANGE: minimum or maximum of values or magnitudes, with a chosen sign.
    pub fn range(self, e: &mut Env, a: u64, b: u64) -> u64 {
        if self.is_signaling(a) || self.is_signaling(b) {
            e.raised |= IE;
            return if self.is_signaling(a) { a } else { b } | self.quiet();
        }
        let (x, y) = (self.flush(e, a), self.flush(e, b));
        let (most, size) = (e.imm & 1 != 0, e.imm & 2 != 0);
        let r = match (self.is_nan(x), self.is_nan(y)) {
            (true, false) => y,
            (_, true) => x,
            _ => {
                self.note(e, &[x, y]);
                let key = |v: u64| {
                    let whole = (self.key(v), !self.is_neg(v));
                    (if size { self.key(v & !self.sign()) } else { whole.0 }, whole)
                };
                if (key(x) > key(y)) == most {
                    x
                } else {
                    y
                }
            }
        };
        let neg = match e.imm >> 2 & 3 {
            0 => self.is_neg(a),
            1 => self.is_neg(r),
            2 => false,
            _ => true,
        };
        self.signed(neg, r & !self.sign())
    }

    /// VFPCLASS: whether `v` belongs to one of the classes in `imm`.
    pub fn is_class(self, e: &Env, v: u64) -> bool {
        let v = self.flush(e, v);
        let (neg, zero) = (self.is_neg(v), self.is_zero(v));
        let odd = self.is_nan(v) || self.is_inf(v);
        let is = [
            self.is_nan(v) && !self.is_signaling(v),
            zero && !neg,
            zero && neg,
            self.is_inf(v) && !neg,
            self.is_inf(v) && neg,
            self.is_denormal(v),
            neg && !odd && !zero,
            self.is_signaling(v),
        ];
        is.iter().enumerate().any(|(i, is)| *is && e.imm >> i & 1 != 0)
    }

    /// VFIXUPIMM: replaces special values of `v` as `table` says; `old` is the destination.
    pub fn fix(self, e: &mut Env, old: u64, v: u64, table: u64) -> u64 {
        let v = self.flush(e, v);
        let neg = self.is_neg(v);
        // the kind, and the bits of imm that report it as a division by zero and as invalid
        let (kind, ze, ie) = match () {
            _ if self.is_signaling(v) => (1, 0, 0x10),
            _ if self.is_nan(v) => (0, 0, 0),
            _ if self.is_zero(v) => (2, 1, 2),
            _ if v == self.one() => (3, 4, 8),
            _ if self.is_inf(v) && neg => (4, 0, 0x20),
            _ if self.is_inf(v) => (5, 0, 0x80),
            _ if neg => (6, 0, 0x40),
            _ => (7, 0, 0),
        };
        if e.imm & ze != 0 {
            e.raised |= ZE
        }
        if e.imm & ie != 0 {
            e.raised |= IE
        }
        let real = |v: f64| DOUBLE.convert(&mut Env::default(), self, v.to_bits());
        match table >> (4 * kind) & 15 {
            0 => old,
            1 => v,
            2 => v | self.inf() | self.quiet(),
            3 => self.nan(),
            4 => self.signed(true, self.inf()),
            5 => self.inf(),
            6 => self.signed(neg, self.inf()),
            7 => self.sign(),
            8 => 0,
            9 => real(-1.0),
            10 => self.one(),
            11 => real(0.5),
            12 => real(90.0),
            13 => real(std::f64::consts::FRAC_PI_2),
            14 => self.inf() - 1,
            _ => self.signed(true, self.inf() - 1),
        }
    }

    /// The nearest value with `keep` bits to a positive result, before it is stored in the format.
    /// Raises nothing.
    fn coarse(self, e: &Env, neg: bool, exp: i32, m: u128, keep: i32) -> u64 {
        let z = m.leading_zeros();
        let q = cut(0, false, m << z, keep).0;
        let mut own = Env { wanted: 0, ..e.with_rc(0) };
        self.round(&mut own, neg, exp - z as i32 + 1, q << (127 - keep))
    }

    /// Bits of precision of RCP and RSQRT: 14 after the first one, or those of half precision.
    fn precision(self) -> i32 {
        if self.bits == 16 {
            11
        } else {
            15
        }
    }

    /// VRCP14 and VRCPPH. The documentation bounds the error, processors may return other values
    /// within that bound.
    pub fn reciprocal(self, e: &Env, v: u64) -> u64 {
        if self.is_nan(v) {
            return v | self.quiet();
        }
        let v = self.flush(e, v);
        let neg = self.is_neg(v);
        if self.is_inf(v) || self.is_zero(v) {
            return self.signed(neg, if self.is_zero(v) { self.inf() } else { 0 });
        }
        let (exp, m) = self.split(v);
        let q = (1u128 << 126) / m as u128;
        self.coarse(e, neg, -exp, q << 64, self.precision())
    }

    /// VRSQRT14 and VRSQRTPH, see [`Fmt::reciprocal`].
    pub fn reciprocal_root(self, e: &Env, v: u64) -> u64 {
        if self.is_nan(v) {
            return v | self.quiet();
        }
        let v = self.flush(e, v);
        if self.is_zero(v) {
            return v | self.inf();
        }
        if self.is_neg(v) {
            return self.nan();
        }
        if self.is_inf(v) {
            return 0;
        }
        let (exp, r) = self.root(v);
        // r * 2^(exp - 127) with r close to 2^124, and 2^186 / r = 2^126 / (r / 2^60)
        let q = (1u128 << 126) / (r >> 60);
        self.coarse(e, false, 4 - exp, q << 64, self.precision())
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use std::arch::x86_64::*;

    struct Dice(u64);
    impl Dice {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn value(&mut self, f: Fmt) -> u64 {
            let v = self.next();
            let sign = v >> 63 << (f.bits - 1);
            let near = f.one().wrapping_add((v >> 8 & 63) << f.frac) - (31 << f.frac);
            let some = v & ((1 << f.frac) - 1);
            match v >> 56 & 15 {
                0 => sign,
                1 => sign | f.inf(),
                2 => sign | f.inf() | some | 1,
                3 => sign | some,
                4 => sign | f.one(),
                5 => sign | (f.inf() - 1),
                6 => sign | 1 << f.frac,
                7 => sign | f.from_int(&mut Env::default(), v >> 20 & 0xff, 64, false),
                8 => v & (f.sign() | f.sign() - 1),
                _ => sign | near | if v & 1 == 0 { some } else { some >> 12 << 12 },
            }
        }
    }

    unsafe fn on_host(mx: u32, f: impl FnOnce() -> u64) -> (u64, u32) {
        let old = crate::fpu::read();
        crate::fpu::load(mx | 0x1f80);
        let v = std::hint::black_box(f());
        let raised = crate::fpu::read() & 63;
        crate::fpu::load(old);
        (v, raised)
    }

    /// Single and double precision against the instructions of the host; half precision runs the
    /// same code.
    #[test]
    fn arithmetic_is_that_of_the_host() {
        let mut d = Dice(0x9e37_79b9_7f4a_7c15);
        let d1 = |v: u64| unsafe { _mm_castsi128_pd(_mm_cvtsi64_si128(v as i64)) };
        let s1 = |v: u64| unsafe { _mm_castsi128_ps(_mm_cvtsi64_si128(v as i64)) };
        let d2 = |v: __m128d| unsafe { _mm_cvtsi128_si64(_mm_castpd_si128(v)) as u64 };
        let s2 = |v: __m128| unsafe { _mm_cvtsi128_si32(_mm_castps_si128(v)) as u32 as u64 };
        for i in 0..400_000u32 {
            let mx = (d.next() as u32 & 3) << 13 | if i % 4 == 0 { d.next() as u32 & (DAZ | FTZ) } else { 0 };
            for f in [SINGLE, DOUBLE] {
                let wide = f == DOUBLE;
                let (a, b, n) = (d.value(f), d.value(f), d.next());
                let check = |name: &str, own: &dyn Fn(&mut Env) -> u64, host: &dyn Fn() -> u64| {
                    let mut e = Env { mx, ..Default::default() };
                    let got = own(&mut e);
                    let want = unsafe { on_host(mx, host) };
                    assert_eq!((got, e.raised), want, "{name} {a:x} {b:x} {n:x} mxcsr {mx:x} {f:?}");
                };
                // one closure for each width, the compiler would calculate both otherwise
                macro_rules! host {
                    ($name:expr, $own:expr, $wide:expr, $narrow:expr) => {
                        if wide {
                            check($name, $own, &|| unsafe { $wide })
                        } else {
                            check($name, $own, &|| unsafe { $narrow })
                        }
                    };
                }
                macro_rules! two {
                    ($own:expr, $s:ident, $d:ident) => {
                        host!(stringify!($s), &$own, d2($d(d1(a), d1(b))), s2($s(s1(a), s1(b))))
                    };
                }
                two!(|e: &mut Env| f.add(e, a, b), _mm_add_ss, _mm_add_sd);
                two!(|e: &mut Env| f.sub(e, a, b), _mm_sub_ss, _mm_sub_sd);
                two!(|e: &mut Env| f.mul(e, a, b), _mm_mul_ss, _mm_mul_sd);
                two!(|e: &mut Env| f.div(e, a, b), _mm_div_ss, _mm_div_sd);
                two!(|e: &mut Env| f.pick(e, a, b, false), _mm_min_ss, _mm_min_sd);
                two!(|e: &mut Env| f.pick(e, a, b, true), _mm_max_ss, _mm_max_sd);
                two!(|e: &mut Env| f.sqrt(e, b), _mm_sqrt_ss_of, _mm_sqrt_sd);
                let to = if wide { SINGLE } else { DOUBLE };
                host!(
                    "to i32",
                    &|e| f.to_int(e, a, 32, true, false),
                    _mm_cvtsd_si32(d1(a)) as u32 as u64,
                    _mm_cvtss_si32(s1(a)) as u32 as u64
                );
                host!(
                    "to i64",
                    &|e| f.to_int(e, a, 64, true, true),
                    _mm_cvttsd_si64(d1(a)) as u64,
                    _mm_cvttss_si64(s1(a)) as u64
                );
                host!(
                    "from i64",
                    &|e| f.from_int(e, n, 64, true),
                    d2(_mm_cvtsi64_sd(_mm_setzero_pd(), n as i64)),
                    s2(_mm_cvtsi64_ss(_mm_setzero_ps(), n as i64))
                );
                host!(
                    "convert",
                    &|e| f.convert(e, to, a),
                    s2(_mm_cvtsd_ss(_mm_setzero_ps(), d1(a))),
                    d2(_mm_cvtss_sd(_mm_setzero_pd(), s1(a)))
                );
            }
        }
    }

    #[allow(non_snake_case)]
    unsafe fn _mm_sqrt_ss_of(_: __m128, b: __m128) -> __m128 {
        _mm_sqrt_ss(b)
    }
}
