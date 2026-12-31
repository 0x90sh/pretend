//! Slow path for guests with unmasked floating point exceptions: the operation runs with all of them
//! masked, then the result is examined.

use super::fma::{finite, Num, MADDSUB, MSUB, MSUBADD, NMADD, NMSUB};
use super::*;
use crate::fpu::{self, MASKS, STICKY};
use softfpu::{Double, Single};

pub const IE: u32 = 1;
pub const DE: u32 = 2;
pub const ZE: u32 = 4;
pub const OE: u32 = 8;
pub const UE: u32 = 16;
pub const PE: u32 = 32;
pub const DAZ: u32 = 0x40;
pub const FTZ: u32 = 0x8000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Step {
    None,
    Add,
    Sub,
    Mul,
    Div,
    Addsub,
    Hadd,
    Hsub,
    Narrow,
    Half,
    Fma(u8),
}

#[cold]
#[inline(never)]
pub unsafe fn unmasked(c: &mut Cpu, o: &Op, f: H) -> bool {
    let info = o.vop().info();
    let guest = c.regs.mxcsr;
    let wanted = !(guest & MASKS) >> 7 & STICKY;
    let sticky = fpu::read() & STICKY;
    let d = o.d as usize;
    let (v, r) = (c.regs.v[d.min(reg::VECS - 1)], c.regs.r[d]);
    let flags = (c.regs.fl_k, c.regs.fl_a, c.regs.fl_b, c.regs.fl_r);
    let late = if info.step != Step::None && wanted & (OE | UE) != 0 { Some(results(c, o, wanted)) } else { None };

    c.regs.mxcsr = guest | MASKS;
    fpu::load((guest | MASKS) & !STICKY);
    f(c, o);
    let mut new = fpu::read() & STICKY;
    if let Some(l) = late {
        new = new & !(OE | UE | PE) | l
    }
    // exceptions of the inputs come first, nothing is calculated then
    if new & wanted & (IE | DE | ZE) != 0 {
        new &= IE | DE | ZE
    }
    c.regs.mxcsr = guest;
    fpu::load(guest & !STICKY | MASKS | sticky | new);
    if new & wanted == 0 {
        return false;
    }
    if info.to_gpr {
        c.regs.r[d] = r
    } else {
        c.regs.v[d.min(reg::VECS - 1)] = v
    }
    (c.regs.fl_k, c.regs.fl_a, c.regs.fl_b, c.regs.fl_r) = flags;
    c.fault = Some(Fault::Simd);
    true
}

pub(super) unsafe fn results(c: &Cpu, o: &Op, wanted: u32) -> u32 {
    let info = o.vop().info();
    let mx = c.regs.mxcsr;
    let (x, y, z) = (get(c, o.a), get(c, o.b), get(c, o.c));
    let w = match info.step {
        Step::Narrow => 8,
        Step::Half => 4,
        _ => info.width as usize,
    };
    let at = |v: &V, i: usize| v.0[i * w / 8] >> (i * w % 8 * 8) & mask(w as u8);
    let one: u64 = if w == 8 { 1.0f64.to_bits() } else { 1.0f32.to_bits() as u64 };
    let mut all = 0;
    for i in 0..if info.one { 1 } else { o.sz as usize / w } {
        let (a, b, c) = (at(&x, i), at(&y, i), at(&z, i));
        let a = if info.step == Step::Narrow { b } else { a };
        let (v, minus, less) = match info.step {
            Step::Add => ([a, one, b], false, false),
            Step::Sub => ([a, one, b], false, true),
            Step::Addsub => ([a, one, b], false, i % 2 == 0),
            Step::Mul => ([a, b, 0], false, false),
            Step::Hadd | Step::Hsub => {
                let k = 8 / w;
                let from = if i / k % 2 == 0 { &x } else { &y };
                let j = i / (2 * k) * 2 * k + i % k * 2;
                ([at(from, j), one, at(from, j + 1)], false, info.step == Step::Hsub)
            }
            Step::Fma(kind) => (
                match o.imm {
                    0 => [a, c, b],
                    1 => [b, a, c],
                    _ => [b, c, a],
                },
                matches!(kind, NMADD | NMSUB),
                match kind {
                    MSUB | NMSUB => true,
                    MADDSUB => i % 2 == 0,
                    MSUBADD => i % 2 == 1,
                    _ => false,
                },
            ),
            _ => ([a, one, 0], false, false),
        };
        let r = match (info.step, w) {
            (Step::Div, 8) => quotient::<Double>(a, b, mx),
            (Step::Div, _) => quotient::<Single>(a, b, mx),
            (_, 8) => exact::<Double>(v, minus, less, mx),
            _ => exact::<Single>(v, minus, less, mx),
        };
        let Some((neg, e, m)) = r else { continue };
        let (bits, max, mode, flush) = match (info.step, info.width) {
            (Step::Half, _) => (11, 15, if o.imm & 4 != 0 { mx >> 13 & 3 } else { o.imm as u32 & 3 }, false),
            (_, 8) => (53, 1023, mx >> 13 & 3, mx & FTZ != 0),
            _ => (24, 127, mx >> 13 & 3, mx & FTZ != 0),
        };
        all |= rounded(neg, e, m, bits, max, mode, flush, wanted);
        if info.step == Step::Half && e < -126 {
            // denormal inputs of VCVTPS2PH always count as inexact
            all |= PE
        }
    }
    all
}

fn input<F: Num>(x: u64, mx: u32) -> Option<u64> {
    let e = x >> F::FRAC & ((1 << (F::BITS - 1 - F::FRAC)) - 1);
    match e {
        0 if mx & DAZ != 0 => Some(x & 1 << (F::BITS - 1)),
        _ if e == (1 << (F::BITS - 1 - F::FRAC)) - 1 => None,
        _ => Some(x),
    }
}

fn exact<F: Num>(v: [u64; 3], minus: bool, less: bool, mx: u32) -> Option<(bool, i32, u128)> {
    let v = [input::<F>(v[0], mx)?, input::<F>(v[1], mx)?, input::<F>(v[2], mx)?];
    finite::<F>(v, minus, less)
}

fn quotient<F: Num>(a: u64, b: u64, mx: u32) -> Option<(bool, i32, u128)> {
    let one = ((1u64 << (F::BITS - 2 - F::FRAC)) - 1) << F::FRAC;
    let number = |x: u64| finite::<F>([input::<F>(x, mx)?, one, 0], false, false);
    let ((na, ea, a), (nb, eb, b)) = (number(a)?, number(b)?);
    let b = b >> 64;
    let (q, rest) = (a / b, a % b);
    let z = q.leading_zeros();
    Some((na != nb, ea - eb + 63 - z as i32, q << z | (rest != 0) as u128))
}

#[allow(clippy::too_many_arguments)]
fn rounded(neg: bool, e: i32, m: u128, bits: u32, max: i32, mode: u32, flush: bool, wanted: u32) -> u32 {
    let low = (1u128 << (128 - bits)) - 1;
    let (rest, half) = (m & low, low / 2 + 1);
    let lost = if rest != 0 { PE } else { 0 };
    let up = match mode {
        0 => rest > half || rest == half && m & (low + 1) != 0,
        1 => neg && rest != 0,
        2 => !neg && rest != 0,
        _ => false,
    };
    let e2 = e + (up && m | low == u128::MAX) as i32;
    let min = 1 - max;
    if e2 > max {
        return OE | if wanted & OE != 0 { lost } else { PE };
    }
    if e2 >= min {
        return lost;
    }
    if wanted & UE != 0 {
        return UE | lost;
    }
    let drop = 128 - bits + (min - e) as u32;
    if flush || drop >= 128 || m & ((1 << drop) - 1) != 0 {
        UE | PE
    } else {
        0
    }
}
