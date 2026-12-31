//! Fused multiply-add and half precision conversion, with the host's instructions where it has them.

use super::fp::watched;
use super::status::{DAZ, DE, FTZ, IE, OE, PE, UE};
use super::*;
use crate::fpu;
use softfpu::{Double, Flags, Rounding, Single, Tininess, Unrounded};

pub const MADD: u8 = 0;
pub const MSUB: u8 = 1;
pub const NMADD: u8 = 2;
pub const NMSUB: u8 = 3;
pub const MADDSUB: u8 = 4;
pub const MSUBADD: u8 = 5;

pub unsafe fn own<const KIND: u8, const N: usize, const ONE: bool>(c: &mut Cpu, o: &Op) -> bool {
    watched!(c, o, own::<KIND, N, ONE>);
    let (x, y, z) = (get(c, o.a), get(c, o.b), get(c, o.c));
    let (mx, mut raised) = (fpu::read(), 0);
    let mut r = x;
    for i in 0..if ONE { 1 } else { o.sz as usize / 16 * N } {
        let at = |v: &V| if N == 2 { v.0[i] } else { v.0[i / 2] >> (i % 2 * 32) & 0xffff_ffff };
        let (x, y, z) = (at(&x), at(&y), at(&z));
        let v = match o.imm {
            0 => [x, z, y],
            1 => [y, x, z],
            _ => [y, z, x],
        };
        let less = match KIND {
            MSUB | NMSUB => true,
            MADDSUB => i % 2 == 0,
            MSUBADD => i % 2 == 1,
            _ => false,
        };
        let v = if N == 2 {
            add_product::<Double>(v, matches!(KIND, NMADD | NMSUB), less, mx, &mut raised)
        } else {
            add_product::<Single>(v, matches!(KIND, NMADD | NMSUB), less, mx, &mut raised)
        };
        if N == 2 {
            r.0[i] = v
        } else {
            let s = i % 2 * 32;
            r.0[i / 2] = r.0[i / 2] & !(0xffff_ffff << s) | v << s
        }
    }
    fpu::raise(raised);
    put(c, o, r);
    false
}

pub trait Num: Sized {
    const BITS: u32;
    const FRAC: u32;
    fn round(negative: bool, exponent: i32, m: u128, r: Rounding) -> (u64, bool, Flags);
}

impl Num for Single {
    const BITS: u32 = 32;
    const FRAC: u32 = 23;
    fn round(negative: bool, exponent: i32, m: u128, r: Rounding) -> (u64, bool, Flags) {
        let v = Unrounded::<Single>::new(negative, exponent, m).round(r, Tininess::AfterRounding);
        (v.value.0 as u64, v.tiny, v.flags)
    }
}

impl Num for Double {
    const BITS: u32 = 64;
    const FRAC: u32 = 52;
    fn round(negative: bool, exponent: i32, m: u128, r: Rounding) -> (u64, bool, Flags) {
        let v = Unrounded::<Double>::new(negative, exponent, m).round(r, Tininess::AfterRounding);
        (v.value.0, v.tiny, v.flags)
    }
}

fn add_product<F: Num>(v: [u64; 3], minus: bool, less: bool, mx: u32, raised: &mut u32) -> u64 {
    let top = (1u64 << (F::BITS - 1 - F::FRAC)) - 1;
    let hidden = 1u64 << F::FRAC;
    let quiet = hidden >> 1;
    let sign = 1u64 << (F::BITS - 1);
    let exp = |x: u64| x >> F::FRAC & top;
    let frac = |x: u64| x & (hidden - 1);
    let nan = |x: u64| exp(x) == top && frac(x) != 0;
    let infinite = |x: u64| exp(x) == top && frac(x) == 0;
    let default = sign | top << F::FRAC | quiet;

    if v.iter().any(|x| nan(*x) && x & quiet == 0) {
        *raised |= IE
    }
    if let Some(x) = v.iter().find(|x| nan(**x)) {
        return x | quiet;
    }
    let mut v = v;
    let mut denormal = false;
    for x in v.iter_mut().filter(|x| exp(**x) == 0 && frac(**x) != 0) {
        if mx & DAZ != 0 {
            *x &= sign
        } else {
            denormal = true
        }
    }
    let zero = |x: u64| x & !sign == 0;
    let neg_p = ((v[0] ^ v[1]) & sign != 0) != minus;
    let neg_s = (v[2] & sign != 0) != less;
    let inf_p = infinite(v[0]) || infinite(v[1]);
    if inf_p && (zero(v[0]) || zero(v[1])) || inf_p && infinite(v[2]) && neg_p != neg_s {
        *raised |= IE;
        return default;
    }
    if denormal {
        *raised |= DE
    }
    if inf_p || infinite(v[2]) {
        return if if inf_p { neg_p } else { neg_s } { sign } else { 0 } | top << F::FRAC;
    }
    let mode = match mx >> 13 & 3 {
        0 => Rounding::Nearest,
        1 => Rounding::Down,
        2 => Rounding::Up,
        _ => Rounding::TowardZero,
    };
    let Some((neg, e, m)) = finite::<F>(v, minus, less) else {
        let neg = if neg_p == neg_s { neg_p } else { mode == Rounding::Down };
        return if neg { sign } else { 0 };
    };
    let (value, tiny, flags) = F::round(neg, e, m, mode);
    if tiny && mx & FTZ != 0 {
        *raised |= UE | PE;
        return if neg { sign } else { 0 };
    }
    for (f, bit) in [(Flags::OVERFLOW, OE), (Flags::UNDERFLOW, UE), (Flags::INEXACT, PE)] {
        if flags.contains(f) {
            *raised |= bit
        }
    }
    value
}

/// ±(v0 * v1) ± v2 without rounding: sign, exponent of the highest bit, and the bits from 127 down
/// with a sticky lowest bit. `None` for zero.
pub fn finite<F: Num>(v: [u64; 3], minus: bool, less: bool) -> Option<(bool, i32, u128)> {
    let top = (1u64 << (F::BITS - 1 - F::FRAC)) - 1;
    let hidden = 1u64 << F::FRAC;
    let sign = 1u64 << (F::BITS - 1);
    let whole = |x: u64| {
        let (e, f) = ((x >> F::FRAC & top) as i32, x & (hidden - 1));
        let m = if e == 0 { f } else { f | hidden };
        (m as u128, e.max(1) - (top / 2) as i32 - F::FRAC as i32)
    };
    let high = |m: u128, e: i32| {
        let z = m.leading_zeros();
        if m == 0 {
            (0, i32::MIN / 2)
        } else {
            (m << z >> 1, e + 127 - z as i32)
        }
    };
    let ((a, ea), (b, eb), (s, es)) = (whole(v[0]), whole(v[1]), whole(v[2]));
    let (p, s) = (high(a * b, ea + eb), high(s, es));
    let neg_p = ((v[0] ^ v[1]) & sign != 0) != minus;
    let neg_s = (v[2] & sign != 0) != less;
    let p_big = (p.1, p.0) >= (s.1, s.0);
    let ((big, e), (little, el), neg) = if p_big { (p, s, neg_p) } else { (s, p, neg_s) };
    let d = e.saturating_sub(el).clamp(0, 127) as u32;
    let little = little >> d | (little & ((1 << d) - 1) != 0) as u128;
    let sum = if neg_p == neg_s { big + little } else { big - little };
    if sum == 0 {
        return None;
    }
    let z = sum.leading_zeros();
    Some((neg, e + 1 - z as i32, sum << z))
}

pub unsafe fn ph2ps(c: &mut Cpu, o: &Op) -> bool {
    watched!(c, o, ph2ps);
    let x: [u16; 16] = transmute(get(c, o.a));
    let mut raised = 0;
    let r: [u32; 8] = std::array::from_fn(|i| if i < o.sz as usize / 4 { from_half(x[i], &mut raised) } else { 0 });
    fpu::raise(raised);
    put(c, o, transmute::<[u32; 8], V>(r));
    false
}

fn from_half(h: u16, raised: &mut u32) -> u32 {
    let (s, e, f) = ((h as u32 >> 15) << 31, h as u32 >> 10 & 31, h as u32 & 0x3ff);
    s | match (e, f) {
        (0, 0) => 0,
        (0, _) => {
            let z = f.leading_zeros() - 21;
            (113 - z) << 23 | (f << z & 0x3ff) << 13
        }
        (31, 0) => 0x7f80_0000,
        (31, _) => {
            if f & 0x200 == 0 {
                *raised |= IE
            }
            0x7fc0_0000 | f << 13
        }
        _ => (e + 112) << 23 | f << 13,
    }
}

pub unsafe fn ps2ph(c: &mut Cpu, o: &Op) -> bool {
    watched!(c, o, ps2ph);
    let x: [u32; 8] = transmute(get(c, o.a));
    let (mx, mut raised) = (fpu::read(), 0);
    let mode = if o.imm & 4 != 0 { mx >> 13 & 3 } else { o.imm as u32 & 3 };
    let n = o.sz as usize / 4;
    let r: [u16; 16] = std::array::from_fn(|i| if i < n { to_half(x[i], mode, mx, &mut raised) } else { 0 });
    fpu::raise(raised);
    put(c, o, transmute::<[u16; 16], V>(r));
    false
}

fn to_half(x: u32, mode: u32, mx: u32, raised: &mut u32) -> u16 {
    let (neg, e, f) = (x >> 31 == 1, (x >> 23 & 255) as i32, x & 0x7f_ffff);
    let s = (neg as u32) << 15;
    if e == 255 {
        if f != 0 && f & 0x40_0000 == 0 {
            *raised |= IE
        }
        return (s | 0x7c00 | if f != 0 { 0x200 | f >> 13 } else { 0 }) as u16;
    }
    if e == 0 && f != 0 && mx & DAZ == 0 {
        *raised |= DE
    }
    if e == 0 && (f == 0 || mx & DAZ != 0) {
        return s as u16;
    }
    let m = if e == 0 { f } else { f | 0x80_0000 };
    let round = |n: u32| {
        let n = n.min(31);
        let (q, rest, half) = (m >> n, m & ((1 << n) - 1), 1 << (n - 1));
        let up = match mode {
            0 => rest > half || rest == half && q & 1 == 1,
            1 => neg && rest != 0,
            2 => !neg && rest != 0,
            _ => false,
        };
        (q + up as u32, rest != 0)
    };
    let to = e - 112;
    let (r, lost) = if to >= 1 { round(13) } else { round((126 - e.max(1)) as u32) };
    let r = if to >= 1 { ((to as u32 - 1) << 10) + r } else { r };
    if r >= 0x7c00 {
        *raised |= OE | PE;
        let away = mode == 0 || mode == 1 && neg || mode == 2 && !neg;
        return (s | if away { 0x7c00 } else { 0x7bff }) as u16;
    }
    // tiny, unless rounding to 11 bits already gives the smallest normal number
    if to < 1 && lost && !(to == 0 && round(13).0 == 0x800) {
        *raised |= UE
    }
    if lost {
        *raised |= PE
    }
    (s | r) as u16
}

#[cfg(all(test, target_arch = "x86_64", not(feature = "plain")))]
mod tests {
    use super::*;
    use crate::vec::{handler, VOp};
    use crate::{ir::K, Mem};

    fn number(r: &mut u64, wide: bool) -> u64 {
        let mut next = || {
            *r ^= *r << 13;
            *r ^= *r >> 7;
            *r ^= *r << 17;
            r.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 3
        };
        let (kind, a, b) = (next() % 8, next(), next());
        let (bits, frac) = if wide { (64, 52) } else { (32, 23) };
        let top = (1u64 << (bits - 1 - frac)) - 1;
        let s = (a & 1) << (bits - 1);
        let e = match kind {
            0 => 0,
            1 => top,
            2 => a >> 8 & top,
            3 => a >> 8 & 63,
            4 => top - 1 - (a >> 8 & 3),
            _ => top / 2 - 20 + (a >> 8) % 40,
        };
        let f = match a >> 40 & 3 {
            0 => 0,
            1 => 1 << (b % frac),
            2 => u64::MAX << (b % frac),
            _ => b,
        } & ((1 << frac) - 1);
        s | e << frac | f
    }

    fn same(host: H, own: H, wide: bool, forms: i64) {
        let mut c = Cpu::new(Mem::new());
        let mut r = 0x1234_5678_9abc_def1;
        for n in 0..400_000u64 {
            let mx = 0x1f80 | (n as u32 & 3) << 13 | (n as u32 >> 2 & 1) << 6 | (n as u32 >> 3 & 1) << 15;
            for v in 0..3 {
                for k in 0..4 {
                    c.regs.v[v].0[k] = number(&mut r, wide) | if wide { 0 } else { number(&mut r, wide) << 32 }
                }
            }
            let mut o = Op::new(K::V, 32, 3, 0, 1);
            (o.c, o.fl, o.imm) = (2, 1, (n >> 4) as i64 % forms);
            let mut run = |f: H| unsafe {
                let old = fpu::enter(mx);
                f(&mut c, &o);
                let s = fpu::read() & 0x3f;
                drop(old);
                (c.regs.v[3], s)
            };
            let (a, b) = (run(host), run(own));
            assert_eq!(a, b, "{:x?} form {} mxcsr {mx:x}", &c.regs.v[..3], o.imm);
        }
    }

    #[test]
    fn own_code_is_as_exact_as_the_host() {
        if !is_x86_feature_detected!("fma") || !is_x86_feature_detected!("f16c") {
            return;
        }
        same(handler(VOp::Maddps), own::<MADD, 4, false> as H, false, 3);
        same(handler(VOp::Maddpd), own::<MADD, 2, false> as H, true, 3);
        same(handler(VOp::Msubps), own::<MSUB, 4, false> as H, false, 3);
        same(handler(VOp::Nmaddpd), own::<NMADD, 2, false> as H, true, 3);
        same(handler(VOp::Nmsubps), own::<NMSUB, 4, false> as H, false, 3);
        same(handler(VOp::Maddsubps), own::<MADDSUB, 4, false> as H, false, 3);
        same(handler(VOp::Msubaddpd), own::<MSUBADD, 2, false> as H, true, 3);
        same(handler(VOp::Cvtps2ph), ps2ph as H, false, 8);
        same(handler(VOp::Cvtph2ps), ph2ps as H, false, 1);
    }
}
