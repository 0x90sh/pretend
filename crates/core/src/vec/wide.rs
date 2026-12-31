//! AVX-512. Element type, operation, mask, broadcast and rounding are independent, so [`run`] does
//! every register form from a [`Form`] in `imm` and a kernel, and [`memory`] every access that a
//! mask can suppress.

use super::mem::{answered, drop_answers};
use super::num::{format, Env, Fmt, SINGLE};
use super::status::{self, DAZ, DE, FTZ, IE, OE, PE, UE, ZE};
use super::*;
use crate::fpu::{self, MASKS, STICKY};
use crate::ir::{arg, K};

#[derive(Clone, Copy, PartialEq, Debug, Default)]
#[repr(C, align(64))]
pub struct Z(pub [V; 2]);

impl Z {
    pub fn words(&self) -> &[u64; 8] {
        unsafe { &*(self as *const Z as *const [u64; 8]) }
    }

    pub fn bytes(&self) -> &[u8; 64] {
        unsafe { &*(self as *const Z as *const [u8; 64]) }
    }

    pub fn bytes_mut(&mut self) -> &mut [u8; 64] {
        unsafe { &mut *(self as *mut Z as *mut [u8; 64]) }
    }

    #[inline]
    pub fn get(&self, n: usize, i: usize) -> u64 {
        let b = &self.bytes()[n * i..][..n];
        match n {
            1 => b[0] as u64,
            2 => u16::from_le_bytes([b[0], b[1]]) as u64,
            4 => u32::from_le_bytes(b.try_into().unwrap()) as u64,
            _ => u64::from_le_bytes(b[..8].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn set(&mut self, n: usize, i: usize, v: u64) {
        self.bytes_mut()[n * i..][..n].copy_from_slice(&v.to_le_bytes()[..n])
    }

    fn part(&self, from: usize) -> V {
        let mut v = V::default();
        v.bytes_mut().copy_from_slice(&self.bytes()[from..from + 32]);
        v
    }

    fn low(v: V) -> Z {
        Z([v, V::default()])
    }

    fn of(size: usize, n: usize, f: impl Fn(usize) -> u64) -> Z {
        let mut z = Z::default();
        (0..size / n).for_each(|i| z.set(n, i, f(i)));
        z
    }
}

/// Which operands an existing operation gets as its a, b and c. Here a is the first source, b the
/// one that can be in memory and c the old destination.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Order {
    #[default]
    Two,
    One,
    Fma,
    /// b is a shift count for all lanes.
    Count,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum What {
    V(VOp),
    Own(Own),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Form {
    pub what: What,
    pub imm: u8,
    /// Bytes of a lane of the result, which is what one mask bit stands for.
    pub n: u8,
    /// Bytes of a lane of b.
    pub s: u8,
    /// So many bytes of b are repeated, 0 for none.
    pub cast: u8,
    pub order: Order,
    /// Masked lanes become zero instead of keeping the old value.
    pub zero: bool,
    /// Masked lanes come from a instead of the destination.
    pub blend: bool,
    /// Scalar: only the lowest lane, the rest up to 16 bytes comes from a, or from the destination
    /// for [`Order::Fma`].
    pub one: bool,
    /// A result for a general register is a number and not one bit for each lane.
    pub number: bool,
    pub quiet: bool,
    pub rc: Option<u8>,
}

const OWN: i64 = 1 << 11;
impl Form {
    pub fn new(what: What, n: u8, s: u8) -> Form {
        Form {
            what,
            imm: 0,
            n,
            s,
            cast: 0,
            order: Order::Two,
            zero: false,
            blend: false,
            one: false,
            number: false,
            quiet: false,
            rc: None,
        }
    }

    pub fn pack(self) -> i64 {
        let log = |v: u8| v.trailing_zeros() as i64;
        let op = match self.what {
            What::V(v) => v as i64,
            What::Own(v) => v as i64 | OWN,
        };
        self.imm as i64
            | op << 8
            | log(self.n) << 20
            | log(self.s) << 22
            | if self.cast == 0 { 0 } else { log(self.cast) + 1 } << 25
            | (self.order as i64) << 28
            | (self.zero as i64) << 30
            | (self.blend as i64) << 31
            | (self.one as i64) << 32
            | (self.number as i64) << 33
            | (self.quiet as i64) << 34
            | self.rc.map_or(0, |r| r as i64 + 1) << 35
    }

    #[inline]
    pub fn unpack(v: i64) -> Form {
        let bit = |s: u32| v >> s & 1 != 0;
        let op = (v >> 8) as u16 & 0x7ff;
        let what = if v >> 8 & OWN != 0 {
            What::Own(ALL_OWN[op as usize % ALL_OWN.len()])
        } else {
            debug_assert!((op as usize) < INFO.len());
            What::V(unsafe { transmute::<u16, VOp>(op % INFO.len() as u16) })
        };
        Form {
            what,
            imm: v as u8,
            n: 1 << (v >> 20 & 3),
            s: 1 << (v >> 22 & 7),
            cast: match v >> 25 & 7 {
                0 => 0,
                n => 1 << (n - 1),
            },
            order: [Order::Two, Order::One, Order::Fma, Order::Count][(v >> 28 & 3) as usize],
            zero: bit(30),
            blend: bit(31),
            one: bit(32),
            number: bit(33),
            quiet: bit(34),
            rc: (v >> 35 & 7 != 0).then(|| ((v >> 35 & 7) - 1) as u8),
        }
    }

    fn needs(&self) -> Needs {
        match self.what {
            What::V(v) if v.info().fp => Needs::Raises,
            What::V(_) => Needs::Nothing,
            What::Own(o) => TABLE[o as usize].1,
        }
    }

    pub fn can_fault(&self) -> bool {
        self.needs() == Needs::Raises && !self.quiet
    }

    pub fn is_float(&self) -> bool {
        self.needs() != Needs::Nothing
    }

    /// Whether the kernel itself reads the destination.
    pub fn reads_old(&self) -> bool {
        match self.what {
            What::V(v) => {
                self.order == Order::Fma || matches!(v, VOp::Dpbusd | VOp::Dpbusds | VOp::Dpwssd | VOp::Dpwssds)
            }
            What::Own(o) => TABLE[o as usize].3,
        }
    }

    /// Whether a lane of the result depends only on the same lane of the sources.
    pub fn by_lane(&self) -> bool {
        match self.what {
            What::V(v) => matches!(v.info().lane, 255) || (1..=self.n).contains(&v.info().lane),
            What::Own(o) => matches!(TABLE[o as usize].2, Each(_)),
        }
    }

    pub fn lanes(&self, size: usize) -> usize {
        if self.one {
            1
        } else {
            size / self.n.max(self.s) as usize
        }
    }
}

/// What a kernel needs of MXCSR.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Needs {
    Nothing,
    Modes,
    Raises,
}
use Needs::*;

#[derive(Clone, Copy)]
pub enum Kernel {
    /// Runs for each active lane with the lanes of a, b and the old destination.
    Each(fn(&mut Env, u64, u64, u64) -> u64),
    Whole(fn(&mut Env, &Z, &Z, &Z) -> Z),
}
use Kernel::*;

macro_rules! own {
    ($($name:ident $needs:ident $(+ $old:ident)?, $kernel:expr;)*) => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        #[repr(u16)]
        pub enum Own { $($name),* }
        pub const ALL_OWN: &[Own] = &[$(Own::$name),*];
        static TABLE: &[(&str, Needs, Kernel, bool)] =
            &[$((stringify!($name), $needs, $kernel, own!(@ $($old)?))),*];
    };
    (@ old) => { true };
    (@) => { false };
}

impl Own {
    pub fn name(self) -> &'static str {
        TABLE[self as usize].0
    }
}

fn bits(e: &Env) -> u64 {
    e.n as u64 * 8
}

fn signed(e: &Env, v: u64) -> i64 {
    sext(v, e.n)
}

fn shl(e: &Env, v: u64, by: u64) -> u64 {
    if by < bits(e) {
        v << by
    } else {
        0
    }
}

fn shr(e: &Env, v: u64, by: u64) -> u64 {
    if by < bits(e) {
        v >> by
    } else {
        0
    }
}

fn sar(e: &Env, v: u64, by: u64) -> u64 {
    (signed(e, v) >> by.min(bits(e) - 1)) as u64
}

/// The upper lane of `high:low << by`.
fn double(e: &Env, high: u64, low: u64, by: u64) -> u64 {
    let (w, by) = (bits(e), by % bits(e));
    if by == 0 {
        high
    } else {
        high << by | low >> (w - by)
    }
}

/// The lower lane of `high:low >> by`.
fn double_right(e: &Env, high: u64, low: u64, by: u64) -> u64 {
    let (w, by) = (bits(e), by % bits(e));
    if by == 0 {
        low
    } else {
        low >> by | high << (w - by)
    }
}

fn relation(e: &Env, a: i128, b: i128) -> u64 {
    let r = match e.imm & 3 {
        0 => a == b,
        1 => a < b,
        2 => a <= b,
        _ => false,
    };
    (r != (e.imm & 4 != 0)) as u64
}

fn ternary(e: &Env, a: u64, b: u64, c: u64) -> u64 {
    (0..8).filter(|i| e.imm >> i & 1 != 0).fold(0, |r, i| {
        let pick = |v: u64, bit: u32| if i >> bit & 1 != 0 { v } else { !v };
        r | pick(c, 2) & pick(a, 1) & pick(b, 0)
    })
}

fn low52(v: u64) -> u128 {
    (v & ((1 << 52) - 1)) as u128
}

fn conflicts(e: &mut Env, _: &Z, b: &Z, _: &Z) -> Z {
    let n = e.n as usize;
    Z::of(e.size, n, |i| (0..i).filter(|j| b.get(n, *j) == b.get(n, i)).fold(0, |m, j| m | 1 << j))
}

fn permuted(e: &mut Env, a: &Z, b: &Z, _: &Z) -> Z {
    let (n, last) = (e.n as usize, e.size as u64 / e.n as u64 - 1);
    Z::of(e.size, n, |i| b.get(n, (a.get(n, i) & last) as usize))
}

fn from_two(e: &Env, index: &Z, first: &Z, second: &Z) -> Z {
    let (n, lanes) = (e.n as usize, e.size / e.n as usize);
    Z::of(e.size, n, |i| {
        let at = index.get(n, i) as usize;
        if at & lanes != 0 { second } else { first }.get(n, at & (lanes - 1))
    })
}

fn aligned(e: &mut Env, a: &Z, b: &Z, _: &Z) -> Z {
    let (n, lanes) = (e.n as usize, e.size / e.n as usize);
    let by = e.imm as usize & (lanes - 1);
    Z::of(e.size, n, |i| if i + by < lanes { b.get(n, i + by) } else { a.get(n, i + by - lanes) })
}

fn quarters(e: &mut Env, a: &Z, b: &Z, _: &Z) -> Z {
    let parts = e.size / 16;
    let width = parts.trailing_zeros();
    Z::of(e.size, 8, |i| {
        let k = i / 2;
        let from = e.imm as usize >> (k as u32 * width) & (parts - 1);
        if k < parts / 2 { a } else { b }.get(8, 2 * from + i % 2)
    })
}

fn inserted<const N: usize>(e: &mut Env, a: &Z, b: &Z, _: &Z) -> Z {
    let at = e.imm as usize & (e.size / N - 1);
    Z::of(e.size, 8, |i| if i / (N / 8) == at { b.get(8, i % (N / 8)) } else { a.get(8, i) })
}

fn extracted<const N: usize>(e: &mut Env, _: &Z, b: &Z, _: &Z) -> Z {
    let at = e.imm as usize & (e.size / N - 1);
    Z::of(N, 8, |i| b.get(8, at * N / 8 + i))
}

fn compressed(e: &mut Env, _: &Z, b: &Z, _: &Z) -> Z {
    let n = e.n as usize;
    let mut r = Z::default();
    let on = (0..e.size / n).filter(|i| e.mask >> i & 1 != 0);
    let count = on.enumerate().map(|(to, from)| r.set(n, to, b.get(n, from))).count();
    e.mask = if count == 64 { u64::MAX } else { (1 << count) - 1 };
    r
}

fn expanded(e: &mut Env, _: &Z, b: &Z, _: &Z) -> Z {
    let n = e.n as usize;
    let mut r = Z::default();
    let on = (0..e.size / n).filter(|i| e.mask >> i & 1 != 0);
    on.enumerate().for_each(|(from, to)| r.set(n, to, b.get(n, from)));
    r
}

fn spread(e: &mut Env, _: &Z, b: &Z, _: &Z) -> Z {
    Z::of(e.size, e.n as usize, |i| if b.words()[0] >> i & 1 != 0 { u64::MAX } else { 0 })
}

fn multishift(e: &mut Env, a: &Z, b: &Z, _: &Z) -> Z {
    Z::of(e.size, 1, |i| b.words()[i / 8].rotate_right(a.bytes()[i] as u32 & 63))
}

fn picked_bits(e: &mut Env, a: &Z, b: &Z, _: &Z) -> Z {
    let on = (0..e.size).filter(|i| a.words()[i / 8] >> (b.bytes()[*i] & 63) & 1 != 0);
    let mut r = Z::default();
    r.set(8, 0, on.fold(0, |m, i| m | 1 << i));
    r
}

fn block_sums(e: &mut Env, a: &Z, b: &Z, _: &Z) -> Z {
    Z::of(e.size, 2, |i| {
        let (lane, half, w) = (i / 8 * 16, i % 8 / 4 * 8, i % 4);
        let from = |j: usize| b.bytes()[lane + (e.imm as usize >> (j / 4 * 2) & 3) * 4 + j % 4];
        let start = lane + half + w / 2 * 4;
        (0..4).map(|j| a.bytes()[start + j].abs_diff(from(half + w + j)) as u64).sum()
    })
}

/// A bit for each lane of `x` that is also anywhere in `y`.
fn common(e: &Env, x: &Z, y: &Z) -> Z {
    let (n, lanes) = (e.n as usize, e.size / e.n as usize);
    let on = (0..lanes).filter(|i| (0..lanes).any(|j| x.get(n, *i) == y.get(n, j)));
    let mut r = Z::default();
    r.set(8, 0, on.fold(0, |m, i| m | 1 << i));
    r
}

/// Truncates to the upper half of a single; denormals count as zero.
fn to_brain(v: u64) -> u64 {
    if SINGLE.is_nan(v) {
        return v >> 16 | 0x40;
    }
    if SINGLE.is_denormal(v) {
        return v >> 16 & 0x8000;
    }
    (v + 0x7fff + (v >> 16 & 1)) >> 16
}

/// Rounds to nearest, without denormals and regardless of MXCSR.
fn brain_sum(a: u64, b: u64, c: u64) -> u64 {
    let mut own = Env { mx: MASKS | DAZ | FTZ, ..Env::default() };
    let wide = |v: u64, s: u32| (v >> s & 0xffff) << 16;
    [16, 0].into_iter().fold(c, |c, s| SINGLE.fma(&mut own, [wide(a, s), wide(b, s), c], false, false))
}

fn fused(e: &mut Env, a: u64, b: u64, c: u64) -> u64 {
    let v = match e.imm & 3 {
        0 => [c, b, a],
        1 => [a, c, b],
        _ => [a, b, c],
    };
    let kind = e.imm >> 2;
    let less = match kind {
        fma::MSUB | fma::NMSUB => true,
        fma::MADDSUB => e.lane % 2 == 0,
        fma::MSUBADD => e.lane % 2 == 1,
        _ => false,
    };
    e.fmt().fma(e, v, matches!(kind, fma::NMADD | fma::NMSUB), less)
}

/// a * b, or a * conjugate of b, plus c. The real parts are in the lower halves.
fn complex(e: &mut Env, a: u64, b: u64, c: Option<u64>, conjugate: bool) -> u64 {
    let f = num::HALF;
    let split = |v: u64| (v & 0xffff, v >> 16 & 0xffff);
    let ((ar, ai), (br, bi)) = (split(a), split(b));
    let first = |e: &mut Env, x: u64, c: Option<u64>| match c {
        Some(c) => f.fma(e, [x, br, c], false, false),
        None => f.mul(e, x, br),
    };
    let (re, im) = (first(e, ar, c.map(|c| split(c).0)), first(e, ai, c.map(|c| split(c).1)));
    let re = f.fma(e, [ai, bi, re], !conjugate, false);
    let im = f.fma(e, [ar, bi, im], conjugate, false);
    re | im << 16
}

own! {
    Clear Nothing + old, Whole(|_, _, _, c| Z::low(c.0[0]));
    Join Nothing, Whole(|_, a, b, _| Z([a.0[0], b.0[0]]));
    Upper Nothing, Whole(|_, _, b, _| Z::low(b.0[1]));
    Same Nothing, Each(|_, _, b, _| b);
    Mins Nothing, Each(|e, a, b, _| if signed(e, a) < signed(e, b) { a } else { b });
    Maxs Nothing, Each(|e, a, b, _| if signed(e, a) > signed(e, b) { a } else { b });
    Minu Nothing, Each(|_, a, b, _| a.min(b));
    Maxu Nothing, Each(|_, a, b, _| a.max(b));
    Abs Nothing, Each(|e, _, b, _| signed(e, b).unsigned_abs());
    Mul Nothing, Each(|_, a, b, _| a.wrapping_mul(b));
    Shl Nothing, Each(|e, a, b, _| shl(e, a, b));
    Shr Nothing, Each(|e, a, b, _| shr(e, a, b));
    Sar Nothing, Each(|e, a, b, _| sar(e, a, b));
    Sari Nothing, Each(|e, _, b, _| sar(e, b, e.imm as u64));
    Rol Nothing, Each(|e, a, b, _| double(e, a, a, b));
    Ror Nothing, Each(|e, a, b, _| double_right(e, a, a, b));
    Roli Nothing, Each(|e, _, b, _| double(e, b, b, e.imm as u64));
    Rori Nothing, Each(|e, _, b, _| double_right(e, b, b, e.imm as u64));
    Shld Nothing, Each(|e, a, b, _| double(e, a, b, e.imm as u64));
    Shrd Nothing, Each(|e, a, b, _| double_right(e, b, a, e.imm as u64));
    Shldv Nothing + old, Each(|e, a, b, c| double(e, c, a, b));
    Shrdv Nothing + old, Each(|e, a, b, c| double_right(e, a, c, b));
    Lzcnt Nothing, Each(|e, _, b, _| b.leading_zeros() as u64 + bits(e) - 64);
    Popcnt Nothing, Each(|_, _, b, _| b.count_ones() as u64);
    Ternlog Nothing + old, Each(ternary_lane);
    Testm Nothing, Each(|_, a, b, _| (a & b != 0) as u64);
    Testnm Nothing, Each(|_, a, b, _| (a & b == 0) as u64);
    Cmps Nothing, Each(|e, a, b, _| relation(e, signed(e, a) as i128, signed(e, b) as i128));
    Cmpu Nothing, Each(|e, a, b, _| relation(e, a as i128, b as i128));
    Madd52lo Nothing + old, Each(|_, a, b, c| c.wrapping_add(low52((low52(a) * low52(b)) as u64) as u64));
    Madd52hi Nothing + old, Each(|_, a, b, c| c.wrapping_add((low52(a) * low52(b) >> 52) as u64));
    Conflict Nothing, Whole(conflicts);
    Perm Nothing, Whole(permuted);
    Permi Nothing + old, Whole(|e, a, b, c| from_two(e, c, a, b));
    Permt Nothing + old, Whole(|e, a, b, c| from_two(e, a, c, b));
    Align Nothing, Whole(aligned);
    Quarters Nothing, Whole(quarters);
    Insert16 Nothing, Whole(inserted::<16>);
    Insert32 Nothing, Whole(inserted::<32>);
    Extract16 Nothing, Whole(extracted::<16>);
    Extract32 Nothing, Whole(extracted::<32>);
    Compress Nothing, Whole(compressed);
    Expand Nothing, Whole(expanded);
    Spread Nothing, Whole(spread);
    Multishift Nothing, Whole(multishift);
    Pickbits Nothing, Whole(picked_bits);
    Sums Nothing, Whole(block_sums);
    Common Nothing, Whole(|e, a, b, _| common(e, a, b));
    Common2 Nothing, Whole(|e, a, b, _| common(e, b, a));
    Sats Nothing, Each(|e, _, b, _| {
        let top = 1i64 << (bits(e) - 1);
        sext(b, e.s).clamp(-top, top - 1) as u64
    });
    Satu Nothing, Each(|e, _, b, _| b.min(mask(e.n)));
    Brain Nothing, Each(|_, _, b, _| to_brain(b));
    Brain2 Nothing, Whole(|e, a, b, _| {
        let half = e.size / 4;
        Z::of(e.size, 2, |i| to_brain(if i < half { b.get(4, i) } else { a.get(4, i - half) }))
    });
    Brainsum Nothing + old, Each(|_, a, b, c| brain_sum(a, b, c));
    Fadd Raises, Each(|e, a, b, _| e.fmt().add(e, a, b));
    Fsub Raises, Each(|e, a, b, _| e.fmt().sub(e, a, b));
    Fmul Raises, Each(|e, a, b, _| e.fmt().mul(e, a, b));
    Fdiv Raises, Each(|e, a, b, _| e.fmt().div(e, a, b));
    Fmin Raises, Each(|e, a, b, _| e.fmt().pick(e, a, b, false));
    Fmax Raises, Each(|e, a, b, _| e.fmt().pick(e, a, b, true));
    Fsqrt Raises, Each(|e, _, b, _| e.fmt().sqrt(e, b));
    Fused Raises + old, Each(fused);
    Fcmp Raises, Each(|e, a, b, _| e.fmt().compare(e, a, b) as u64);
    Quietly Raises, Each(|e, a, b, _| format(e.s).flags(e, a, b, false));
    Loudly Raises, Each(|e, a, b, _| format(e.s).flags(e, a, b, true));
    Convert Raises, Each(|e, _, b, _| format(e.s).convert(e, e.fmt(), b));
    Toint Raises, Each(|e, _, b, _| format(e.s).to_int(e, b, bits(e) as u32, true, false));
    Touint Raises, Each(|e, _, b, _| format(e.s).to_int(e, b, bits(e) as u32, false, false));
    Cutint Raises, Each(|e, _, b, _| format(e.s).to_int(e, b, bits(e) as u32, true, true));
    Cutuint Raises, Each(|e, _, b, _| format(e.s).to_int(e, b, bits(e) as u32, false, true));
    Fromint Raises, Each(|e, _, b, _| e.fmt().from_int(e, b, e.s as u32 * 8, true));
    Fromuint Raises, Each(|e, _, b, _| e.fmt().from_int(e, b, e.s as u32 * 8, false));
    Exponent Raises, Each(|e, _, b, _| e.fmt().exponent(e, b));
    Mantissa Raises, Each(|e, _, b, _| e.fmt().mantissa(e, b));
    Scale Raises, Each(|e, a, b, _| e.fmt().scale(e, a, b));
    Range Raises, Each(|e, a, b, _| e.fmt().range(e, a, b));
    Reduce Raises, Each(|e, _, b, _| e.fmt().reduce(e, b));
    Places Raises, Each(|e, _, b, _| e.fmt().round_scale(e, b));
    Fix Raises + old, Each(|e, a, b, c| e.fmt().fix(e, c, a, b));
    Class Modes, Each(|e, _, b, _| e.fmt().is_class(e, b) as u64);
    Reciprocal Modes, Each(|e, _, b, _| e.fmt().reciprocal(e, b));
    Rootrec Modes, Each(|e, _, b, _| e.fmt().reciprocal_root(e, b));
    Cmul Raises, Each(|e, a, b, _| complex(e, a, b, None, false));
    Cmulc Raises, Each(|e, a, b, _| complex(e, a, b, None, true));
    Cmadd Raises + old, Each(|e, a, b, c| complex(e, a, b, Some(c), false));
    Cmaddc Raises + old, Each(|e, a, b, c| complex(e, a, b, Some(c), true));
}

fn ternary_lane(e: &mut Env, a: u64, b: u64, c: u64) -> u64 {
    ternary(e, a, b, c)
}

impl Env {
    fn fmt(&self) -> Fmt {
        format(self.n)
    }
}

const SLOT: usize = reg::V0 as usize + 4;

/// Runs an existing operation on 32 bytes at a time, with its operands in temporaries.
unsafe fn in_parts(c: &mut Cpu, f: &Form, v: VOp, e: &mut Env, [a, b, old]: [&Z; 3]) -> Z {
    let (n, s) = (f.n as usize, f.s as usize);
    let part = if f.one { 16 } else { e.size.min(32) };
    let lanes = part / n.max(s);
    let mut o = Op::new(K::V, part as u8, SLOT as u8, SLOT as u8 + 1, SLOT as u8 + 2);
    (o.v, o.c, o.fl, o.imm) = (v as u16, SLOT as u8 + 3, 1, f.imm as i64);
    let run = handler(v);
    let kept: [V; 4] = c.regs.v[SLOT..SLOT + 4].try_into().unwrap();
    let mut r = Z::default();
    let late = e.wanted & (OE | UE) != 0 && v.info().step != Step::None;
    for p in 0..if f.one { 1 } else { e.size / part } {
        let of = |z: &Z, w: usize| z.part((p * lanes * w).min(32));
        let (x, z) = (of(a, n), of(old, n));
        let y = if f.order == Order::Count { b.0[0] } else { of(b, s) };
        c.regs.v[SLOT + 1..SLOT + 4].copy_from_slice(&match f.order {
            Order::Two | Order::Count => [x, y, z],
            Order::One => [y; 3],
            Order::Fma => [z, x, y],
        });
        if late {
            e.raised |= status::results(c, &o, e.wanted)
        }
        run(c, &o);
        let bytes = if f.one { 16 } else { lanes * n };
        r.bytes_mut()[p * lanes * n..][..bytes].copy_from_slice(&c.regs.v[SLOT].bytes()[..bytes]);
        // VSHUFPD and VPERMILPD take two bits for each 128-bit lane
        if v == VOp::Shufpd {
            o.imm >>= 4
        }
    }
    c.regs.v[SLOT..SLOT + 4].copy_from_slice(&kept);
    if late {
        // the host rounds with all exceptions masked and cannot tell these apart
        let host = fpu::read() & STICKY;
        fpu::load(fpu::read() & !STICKY);
        e.raised |= host & !(OE | UE | PE)
    }
    r
}

/// Gives masked lanes a value that raises nothing.
fn harmless(z: &mut Z, n: usize, lanes: usize, active: u64) {
    let one = match n {
        2 => 0x3c00,
        4 => 0x3f80_0000,
        _ => 1.0f64.to_bits(),
    };
    (0..lanes).filter(|i| active >> i & 1 == 0).for_each(|i| z.set(n, i, one))
}

unsafe fn calculate(c: &mut Cpu, f: &Form, e: &mut Env, [a, b, old]: [&Z; 3], lanes: usize) -> Z {
    match f.what {
        What::V(v) if f.is_float() && e.mask != u64::MAX >> (64 - lanes) => {
            let (mut a, mut b, mut old) = (*a, *b, *old);
            harmless(&mut a, f.n as usize, lanes, e.mask);
            harmless(&mut b, f.s as usize, lanes, e.mask);
            harmless(&mut old, f.n as usize, lanes, e.mask);
            in_parts(c, f, v, e, [&a, &b, &old])
        }
        What::V(v) => in_parts(c, f, v, e, [a, b, old]),
        What::Own(o) => match TABLE[o as usize].2 {
            Whole(k) => k(e, a, b, old),
            Each(k) => {
                let (n, s) = (f.n as usize, f.s as usize);
                // the other operand of a comparison is as wide as b, whatever the result is
                let w = if f.number { s } else { n };
                let mut r = Z::default();
                let active = e.mask;
                for i in (0..lanes).filter(|i| active >> i & 1 != 0) {
                    e.lane = i;
                    let v = k(e, a.get(w, i), b.get(s, i), old.get(n, i));
                    r.set(n, i, v)
                }
                r
            }
        },
    }
}

/// Runs the kernel with the modes of the guest and reports what it raised.
unsafe fn watched(c: &mut Cpu, f: &Form, e: &mut Env, v: [&Z; 3], lanes: usize) -> Option<Z> {
    let (guest, host) = (c.regs.mxcsr, fpu::read());
    e.mx = host & !STICKY | MASKS;
    if let Some(rc) = f.rc {
        e.mx = e.mx & !(3 << 13) | (rc as u32) << 13
    }
    e.wanted = if f.quiet { 0 } else { !(guest & MASKS) >> 7 & STICKY };
    fpu::load(e.mx);
    c.regs.mxcsr = e.mx;
    let r = calculate(c, f, e, v, lanes);
    let mut new = fpu::read() & STICKY | e.raised;
    c.regs.mxcsr = guest;
    if f.quiet {
        fpu::load(host);
        return Some(r);
    }
    // exceptions of the inputs come first, nothing is calculated then
    if new & e.wanted & (IE | DE | ZE) != 0 {
        new &= IE | DE | ZE
    }
    fpu::load(host | new);
    (new & e.wanted == 0).then_some(r)
}

pub unsafe fn run(c: &mut Cpu, o: &Op) -> bool {
    let f = Form::unpack(o.imm);
    let how = o.args();
    let size = o.sz as usize;
    let whole = |c: &Cpu, r: u8, how: u8| match how {
        arg::R => Z::low(V([c.regs.r[r as usize], 0, 0, 0])),
        arg::NO => Z::default(),
        _ => Z(c.regs.zmm(r as usize)),
    };
    let (a, mut b) = (whole(c, o.a, how[1]), whole(c, o.b, how[2]));
    let old = if how[0] == arg::VV { whole(c, o.d, arg::V) } else { Z::default() };
    if f.cast != 0 {
        let n = f.cast as usize;
        for i in (n..64).step_by(n) {
            b.bytes_mut().copy_within(0..n, i)
        }
    }
    let lanes = f.lanes(size);
    let all = u64::MAX >> (64 - lanes);
    let active = if how[3] == arg::R { c.regs.r[o.c as usize] & all } else { all };
    let mut e = Env { imm: f.imm, mask: active, size, n: f.n, s: f.s, ..Env::default() };
    let mut r = if f.one && active == 0 {
        Z::default()
    } else if f.is_float() {
        match watched(c, &f, &mut e, [&a, &b, &old], lanes) {
            Some(r) => r,
            None => {
                c.fault = Some(Fault::Simd);
                return true;
            }
        }
    } else {
        calculate(c, &f, &mut e, [&a, &b, &old], lanes)
    };
    let n = f.n as usize;
    if how[0] == arg::R {
        c.regs.r[o.d as usize] = match f.what {
            _ if f.number => r.words()[0],
            What::Own(o) if matches!(TABLE[o as usize].2, Whole(_)) => r.words()[0] & active,
            What::Own(_) => (0..lanes).fold(0, |m, i| m | (r.get(n, i) & 1) << i),
            What::V(_) => (0..lanes).fold(0, |m, i| m | (r.get(n, i) >> (8 * n - 1)) << i) & active,
        };
        return false;
    }
    if e.mask != all {
        let from = if f.blend { &a } else { &old };
        for i in (0..lanes).filter(|i| e.mask >> i & 1 == 0) {
            r.set(n, i, if f.zero { 0 } else { from.get(n, i) })
        }
    }
    let end = if f.one {
        let from = if f.order == Order::Fma { &old } else { &a };
        r.bytes_mut()[n..16].copy_from_slice(&from.bytes()[n..16]);
        16
    } else {
        lanes * n
    };
    if !matches!(f.what, What::Own(Own::Clear | Own::Join | Own::Upper)) {
        r.bytes_mut()[end..].fill(0)
    }
    c.regs.set_zmm(o.d as usize, r.0);
    false
}

/// An integer operation of the 256-bit unit on both halves, without a mask.
unsafe fn halved(c: &mut Cpu, o: &Op) -> bool {
    let f = Form::unpack(o.imm);
    let What::V(v) = f.what else { return run(c, o) };
    let (a, b) =
        (if o.args()[1] == arg::NO { [V::default(); 2] } else { c.regs.zmm(o.a as usize) }, c.regs.zmm(o.b as usize));
    let run = handler(v);
    let mut p = Op::new(K::V, 32, SLOT as u8, SLOT as u8 + 1, SLOT as u8 + 2);
    (p.v, p.c, p.fl, p.imm) = (v as u16, SLOT as u8 + 1, 1, f.imm as i64);
    let kept: [V; 3] = c.regs.v[SLOT..SLOT + 3].try_into().unwrap();
    let r = [0, 1].map(|i| {
        let second = if f.order == Order::Count { b[0] } else { b[i] };
        c.regs.v[SLOT + 1] = if f.order == Order::One { second } else { a[i] };
        c.regs.v[SLOT + 2] = second;
        run(c, &p);
        if v == VOp::Shufpd {
            p.imm >>= 4
        }
        c.regs.v[SLOT]
    });
    c.regs.v[SLOT..SLOT + 3].copy_from_slice(&kept);
    c.regs.set_zmm(o.d as usize, r);
    false
}

unsafe fn clear(c: &mut Cpu, o: &Op) -> bool {
    c.regs.high.set(o.d as usize, V::default());
    false
}

/// The operations of the 256-bit unit that do the same, first the one for the upper halves, with
/// registers as [`Regs::half`] numbers them. Only for forms without a mask.
pub fn split(o: &Op) -> Option<[Op; 2]> {
    let (f, how) = (Form::unpack(o.imm), o.args());
    let What::V(v) = f.what else { return None };
    if o.sz != 64 || how[0] == arg::R || how[3] != arg::NO || f.cast != 0 || f.one || f.n != f.s {
        return None;
    }
    let up = reg::VECS as u8;
    Some([up, 0].map(|u| {
        let (a, b, d) = (if how[1] == arg::NO { o.b } else { o.a } + u, o.b + u, o.d + u);
        let from = match f.order {
            Order::Two => [a, b, if f.reads_old() { d } else { a }],
            Order::One => [b; 3],
            Order::Fma => [d, a, b],
            Order::Count => [a, o.b, a],
        };
        let mut p = Op::new(K::V, 32, d, from[0], from[1]);
        let imm = if v == VOp::Shufpd && u != 0 { f.imm >> 4 } else { f.imm };
        (p.v, p.c, p.fl, p.imm) = (v as u16, from[2], 1, imm as i64);
        p
    }))
}

/// The form of an operation of this unit.
pub fn form(o: &Op) -> Option<Form> {
    (o.k == K::Fn && o.v == crate::arch::WIDE).then(|| Form::unpack(o.imm))
}

/// Whether an operation only zeroes the upper half of its destination.
pub fn clears(o: &Op) -> bool {
    form(o).is_some_and(|f| f.what == What::Own(Own::Clear))
}

/// The quickest function for the form in an operation.
pub fn handler_of(o: &Op) -> H {
    let f = Form::unpack(o.imm);
    let simple = o.sz == 64 && o.args()[0] == arg::V && o.args()[3] == arg::NO && f.cast == 0 && !f.one;
    match f.what {
        What::Own(Own::Clear) => clear,
        What::V(_) if simple && !f.is_float() && f.n == f.s && !f.reads_old() => halved,
        _ => run,
    }
}

/// An access of [`memory`]: d is the vector, a the address, b the vector of indices, c the mask and
/// `sz` the bytes in memory, or of the vector for indices.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reach {
    pub kind: Way,
    pub n: u8,
    /// Lanes that the mask counts. A broadcast has more of them than memory has elements.
    pub lanes: u8,
    pub index: u8,
    pub scale: u8,
    pub cut: bool,
    pub seg: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Way {
    Load,
    Store,
    Gather,
    Scatter,
    /// Stores the active lanes one after the other.
    Compress,
    /// Loads as many elements as there are active lanes.
    Expand,
}

impl Way {
    pub fn stores(self) -> bool {
        matches!(self, Way::Store | Way::Scatter | Way::Compress)
    }

    pub fn indexed(self) -> bool {
        matches!(self, Way::Gather | Way::Scatter)
    }
}

impl Reach {
    fn address(&self, regs: &Regs, at: u64, index: u64) -> u64 {
        let a = at.wrapping_add((sext(index, self.index) as u64) << self.scale);
        regs.r[self.seg as usize].wrapping_add(if self.cut { a & 0xffff_ffff } else { a })
    }

    pub fn pack(self) -> i64 {
        self.kind as i64
            | (self.n as i64) << 8
            | (self.lanes as i64) << 16
            | (self.index as i64) << 24
            | (self.scale as i64) << 32
            | (self.cut as i64) << 39
            | (self.seg as i64) << 40
    }

    pub fn unpack(v: i64) -> Reach {
        let b = |s: u32| (v >> s) as u8;
        let kinds = [Way::Load, Way::Store, Way::Gather, Way::Scatter, Way::Compress, Way::Expand];
        Reach {
            kind: kinds[b(0) as usize % kinds.len()],
            n: b(8),
            lanes: b(16),
            index: b(24),
            scale: b(32) & 3,
            cut: v >> 39 & 1 != 0,
            seg: b(40),
        }
    }
}

/// Element of the register and address in memory of everything that [`memory`] moves. `regs` are the
/// registers before it.
pub fn places(regs: &Regs, o: &Op) -> Vec<(usize, u64)> {
    let w = Reach::unpack(o.imm);
    let (n, lanes) = (w.n.max(1) as usize, (w.lanes as usize).clamp(1, 64));
    let all = u64::MAX >> (64 - lanes);
    let active = if o.c == reg::ZERO { all } else { regs.r[o.c as usize] & all };
    let at = regs.r[o.a as usize];
    let count = o.sz as usize / n;
    let on = move |m: u64| (0..64).filter(move |i| m >> i & 1 != 0);
    let row = |i: usize| at.wrapping_add((i * n) as u64);
    match w.kind {
        Way::Load => (0..count).filter(|i| on(active).any(|k| k % count == *i)).map(|i| (i, row(i))).collect(),
        Way::Store => on(active).map(|i| (i, row(i))).collect(),
        Way::Compress => on(active).enumerate().map(|(k, i)| (i, row(k))).collect(),
        Way::Expand => (0..active.count_ones() as usize).map(|i| (i, row(i))).collect(),
        Way::Gather | Way::Scatter => {
            let index = Z(regs.zmm(o.b as usize));
            on(active).map(|i| (i, w.address(regs, at, index.get(w.index as usize, i)))).collect()
        }
    }
}

/// Neighboring active elements as (first, how many).
fn stretches(m: u64) -> impl Iterator<Item = (usize, usize)> {
    let mut rest = m;
    std::iter::from_fn(move || {
        (rest != 0).then(|| {
            let from = rest.trailing_zeros();
            let n = (!(rest >> from)).trailing_zeros().min(64 - from);
            rest &= !(u64::MAX >> (64 - n) << from);
            (from as usize, n as usize)
        })
    })
}

pub unsafe fn reach(c: &mut Cpu, o: &Op) -> bool {
    match memory(c, o) {
        Ok(()) => c.code_hit || c.noted || c.again,
        Err(f) => {
            c.fault = Some(f);
            true
        }
    }
}

pub fn memory(c: &mut Cpu, o: &Op) -> Result<(), Fault> {
    let w = Reach::unpack(o.imm);
    let (n, lanes, d) = (w.n as usize, (w.lanes as usize).clamp(1, 64), o.d as usize);
    let all = u64::MAX >> (64 - lanes);
    let active = if o.c == reg::ZERO { all } else { c.regs.r[o.c as usize] & all };
    let at = c.regs.r[o.a as usize];
    let count = o.sz as usize / n;
    let run = |c: usize| if c == 0 { 0 } else { u64::MAX >> (64 - c) };
    match w.kind {
        Way::Load | Way::Expand => {
            let folded = (0..lanes.div_ceil(count)).fold(0, |m, i| m | active >> (i * count) % 64);
            let m = if w.kind == Way::Load { folded & run(count) } else { run(active.count_ones() as usize) };
            let mut v = Z::default();
            for (from, k) in stretches(m) {
                c.read(at.wrapping_add((from * n) as u64), &mut v.bytes_mut()[from * n..(from + k) * n])?
            }
            c.regs.set_zmm(d, v.0)
        }
        Way::Store | Way::Compress => {
            let mut v = Z(c.regs.zmm(d));
            let mut m = active;
            if w.kind == Way::Compress {
                let mut e = Env { mask: active, size: lanes * n, n: n as u8, ..Env::default() };
                v = compressed(&mut e, &v, &v, &v);
                m = e.mask
            }
            for (from, k) in stretches(m) {
                c.probe_write(at.wrapping_add((from * n) as u64), k * n)?
            }
            for (from, k) in stretches(m) {
                c.write(at.wrapping_add((from * n) as u64), &v.bytes()[from * n..(from + k) * n])?
            }
        }
        Way::Gather | Way::Scatter => {
            let (index, mut v) = (Z(c.regs.zmm(o.b as usize)), Z(c.regs.zmm(d)));
            let mut failed = None;
            let mut left = active;
            let mut answers = answered(c);
            for i in (0..lanes).filter(|i| active >> i & 1 != 0) {
                let a = w.address(&c.regs, at, index.get(w.index as usize, i));
                let done = if w.kind == Way::Gather {
                    c.read_n(a, n).map(|x| v.set(n, i, x))
                } else {
                    c.write_n(a, v.get(n, i), n)
                };
                if let Err(f) = done {
                    // the whole instruction runs again, with an answer or with an observer
                    if matches!(f, Fault::Outside(_) | Fault::Align) {
                        return Err(f);
                    }
                    failed = Some(f);
                    break;
                }
                left &= !(1 << i);
                answers = answered(c)
            }
            // after a fault, the access goes on with the lanes that are left
            if failed.is_some() {
                c.regs.r[o.c as usize] &= !(active ^ left)
            } else {
                c.regs.r[o.c as usize] = 0;
                v.bytes_mut()[lanes * n..].fill(0)
            }
            if w.kind == Way::Gather {
                c.regs.set_zmm(d, v.0)
            }
            if let Some(f) = failed {
                drop_answers(c, answers);
                return Err(f);
            }
        }
    }
    Ok(())
}
