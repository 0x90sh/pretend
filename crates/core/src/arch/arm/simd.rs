//! Helpers for Advanced SIMD operations without a native equivalent.
//!
//! Layout of `imm`: bits 0 to 7 operation, 8 to 13 first word of d, a and b within their registers
//! (two bits each), bit 14 quadword, bit 15 unsigned lanes, from bit 16 on an extra operand.

use super::*;
use crate::cpu::{mask, Cpu, V};
use crate::soft::{ex, Best, Class, Env, Fmt, Round, H, S};

pub(super) const Q: i64 = 1 << 14;
pub(super) const UNSIGNED: i64 = 1 << 15;

fn part(v: &V, imm: i64, at: u32, q: bool) -> u128 {
    if q {
        v.0[0] as u128 | (v.0[1] as u128) << 64
    } else {
        v.0[imm as usize >> (at + 1) & 1] as u128
    }
}

fn set_part(v: &mut V, imm: i64, q: bool, x: u128) {
    if q {
        v.0 = [x as u64, (x >> 64) as u64, 0, 0]
    } else {
        v.0[imm as usize >> 9 & 1] = x as u64
    }
}

fn no_sign(imm: i64) -> bool {
    imm & UNSIGNED != 0
}

fn is_q(imm: i64) -> bool {
    imm & Q != 0
}

fn more(imm: i64) -> i64 {
    imm >> 16
}

fn lane(x: u128, i: u32, bits: u32) -> u128 {
    x >> (i * bits) & ((1 << bits) - 1)
}

fn number(x: u128, i: u32, bits: u32, unsigned: bool) -> i128 {
    let v = lane(x, i, bits);
    if unsigned {
        v as i128
    } else {
        ((v << (128 - bits)) as i128) >> (128 - bits)
    }
}

fn cut(v: i128, i: u32, bits: u32) -> u128 {
    (v as u128 & ((1 << bits) - 1)) << (i * bits)
}

fn fit(v: i128, bits: u32, unsigned: bool, sat: &mut bool) -> i128 {
    let (lo, hi) =
        if unsigned { (0, (1i128 << bits) - 1) } else { (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1) };
    let r = v.clamp(lo, hi);
    *sat |= r != v;
    r
}

fn pairs(a: u128, b: u128, bits: u32, q: bool) -> (u128, u128) {
    let n = if q { 128 } else { 64 } / bits;
    let (mut x, mut y) = (0, 0);
    for i in 0..n / 2 {
        for (v, to) in [(a, i), (b, i + n / 2)] {
            x |= lane(v, 2 * i, bits) << (to * bits);
            y |= lane(v, 2 * i + 1, bits) << (to * bits)
        }
    }
    (x, y)
}

macro_rules! kinds {
    ($(#[$m:meta])* $name:ident: $($k:ident)*) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Debug)]
        #[repr(u8)]
        #[allow(clippy::upper_case_acronyms)]
        pub(super) enum $name { $($k),* }
        impl $name {
            const ALL: &'static [$name] = &[$($name::$k),*];
            fn of(imm: i64) -> $name {
                $name::ALL[imm as usize & 255]
            }
        }
    };
}

kinds! { Three: Hadd Rhadd Hsub Qadd Qsub Shl Qshl Rshl Qrshl Mul Mla Mls Qdmulh Qrdmulh Qrdmlah Qrdmlsh Pmul Padd Pmax Pmin }

fn shift(v: i128, s: i32, bits: u32, unsigned: bool, round: bool, sat: Option<&mut bool>) -> i128 {
    if s < 0 {
        let n = (-s).min(126) as u32;
        return (v + if round { 1 << (n - 1) } else { 0 }) >> n;
    }
    let Some(sat) = sat else {
        return if s >= bits as i32 { 0 } else { v << s };
    };
    if s >= bits as i32 && v != 0 {
        return fit(if v < 0 { -(1 << 100) } else { 1 << 100 }, bits, unsigned, sat);
    }
    fit(if v == 0 { 0 } else { v << s }, bits, unsigned, sat)
}

fn carryless(a: u128, b: u128, bits: u32) -> u128 {
    (0..bits).filter(|i| b >> i & 1 == 1).fold(0, |r, i| r ^ a << i)
}

pub(super) unsafe fn n_three(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    use Three::*;
    let (k, bits, q, u) = (Three::of(o.imm), o.sz as u32 * 8, is_q(o.imm), no_sign(o.imm));
    let d = part(&vreg!(c, o.d), o.imm, 8, q);
    let (mut a, mut b) = (part(&vreg!(c, o.a), o.imm, 10, q), part(&vreg!(c, o.b), o.imm, 12, q));
    if matches!(k, Padd | Pmax | Pmin) {
        (a, b) = pairs(a, b, bits, q)
    }
    let (mut r, mut sat) = (0, false);
    let twice = |a: i128, b: i128, d: i128, round: bool, sat: &mut bool| {
        let v = (d << bits) + 2 * a * b + if round { 1 << (bits - 1) } else { 0 };
        fit(v >> bits, bits, false, sat)
    };
    for i in 0..if q { 128 } else { 64 } / bits {
        let (x, y, z) = (number(a, i, bits, u), number(b, i, bits, u), number(d, i, bits, u));
        let s = lane(b, i, bits) as i8 as i32;
        let v = match k {
            Hadd => (x + y) >> 1,
            Rhadd => (x + y + 1) >> 1,
            Hsub => (x - y) >> 1,
            Qadd => fit(x + y, bits, u, &mut sat),
            Qsub => fit(x - y, bits, u, &mut sat),
            Shl => shift(x, s, bits, u, false, None),
            Qshl => shift(x, s, bits, u, false, Some(&mut sat)),
            Rshl => shift(x, s, bits, u, true, None),
            Qrshl => shift(x, s, bits, u, true, Some(&mut sat)),
            Pmax => x.max(y),
            Pmin => x.min(y),
            Mul => x * y,
            Mla => z + x * y,
            Mls => z - x * y,
            Qdmulh => twice(x, y, 0, false, &mut sat),
            Qrdmulh => twice(x, y, 0, true, &mut sat),
            Qrdmlah => twice(x, y, z, true, &mut sat),
            Qrdmlsh => twice(-x, y, z, true, &mut sat),
            Pmul => carryless(x as u128 & 0xff, y as u128 & 0xff, 8) as i128,
            Padd => x + y,
        };
        r |= cut(v, i, bits)
    }
    set_part(&mut vreg!(c, o.d), o.imm, q, r);
    sat_flag(c, sat);
    false
}

kinds! { Long: Qdmlal Qdmlsl Qdmull Pmull }

pub(super) unsafe fn n_long(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    use Long::*;
    let (k, bits) = (Long::of(o.imm), o.sz as u32 * 8);
    let d = part(&vreg!(c, o.d), o.imm, 8, true);
    let (a, b) = (part(&vreg!(c, o.a), o.imm, 10, false), part(&vreg!(c, o.b), o.imm, 12, false));
    let (mut r, mut sat) = (0, false);
    for i in 0..64 / bits {
        let (x, y, z) = (number(a, i, bits, false), number(b, i, bits, false), number(d, i, 2 * bits, false));
        let v = match k {
            Qdmlal | Qdmlsl | Qdmull => {
                let p = fit(2 * x * y, 2 * bits, false, &mut sat);
                match k {
                    Qdmlal => fit(z + p, 2 * bits, false, &mut sat),
                    Qdmlsl => fit(z - p, 2 * bits, false, &mut sat),
                    _ => p,
                }
            }
            Pmull => carryless(lane(a, i, bits), lane(b, i, bits), bits) as i128,
        };
        r |= cut(v, i, 2 * bits)
    }
    set_part(&mut vreg!(c, o.d), o.imm, true, r);
    sat_flag(c, sat);
    false
}

kinds! { Narrow: Addhn Raddhn Subhn Rsubhn Rshrn Qshrn Qrshrn Qshrun Qrshrun }

pub(super) unsafe fn n_narrow(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    use Narrow::*;
    let (k, bits, u) = (Narrow::of(o.imm), o.sz as u32 * 8, no_sign(o.imm));
    let (a, b) = (part(&vreg!(c, o.a), o.imm, 10, true), part(&vreg!(c, o.b), o.imm, 12, true));
    let (n, mut r, mut sat) = (more(o.imm) as i32, 0, false);
    for i in 0..64 / bits {
        let (x, y) = (number(a, i, 2 * bits, u), number(b, i, 2 * bits, u));
        let half = 1 << (bits - 1);
        let down = |round| if n == 0 { x } else { shift(x, -n, 2 * bits, u, round, None) };
        let v = match k {
            Addhn => (x + y) >> bits,
            Raddhn => (x + y + half) >> bits,
            Subhn => (x - y) >> bits,
            Rsubhn => (x - y + half) >> bits,
            Rshrn => down(true),
            Qshrn => fit(down(false), bits, u, &mut sat),
            Qrshrn => fit(down(true), bits, u, &mut sat),
            Qshrun => fit(down(false), bits, true, &mut sat),
            Qrshrun => fit(down(true), bits, true, &mut sat),
        };
        r |= cut(v, i, bits)
    }
    set_part(&mut vreg!(c, o.d), o.imm, false, r);
    sat_flag(c, sat);
    false
}

kinds! { One: Shr Sra Rshr Rsra Sri Shl Sli Qshlu Qshl Paddl Padal Cls Clz Cnt Qabs Qneg Recpe Rsqrte }

pub(super) unsafe fn n_one(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    use One::*;
    let (k, bits, q, u) = (One::of(o.imm), o.sz as u32 * 8, is_q(o.imm), no_sign(o.imm));
    let (d, a) = (part(&vreg!(c, o.d), o.imm, 8, q), part(&vreg!(c, o.b), o.imm, 12, q));
    let (n, mut r, mut sat) = (more(o.imm) as i32, 0, false);
    let count = if q { 128 } else { 64 } / bits;
    if matches!(k, Paddl | Padal) {
        for i in 0..count / 2 {
            let v = number(a, 2 * i, bits, u) + number(a, 2 * i + 1, bits, u);
            r |= cut(if k == Padal { v + number(d, i, 2 * bits, u) } else { v }, i, 2 * bits)
        }
        set_part(&mut vreg!(c, o.d), o.imm, q, r);
        return false;
    }
    for i in 0..count {
        let (x, z) = (number(a, i, bits, u), number(d, i, bits, u));
        let raw = lane(a, i, bits);
        let v = match k {
            Shr => shift(x, -n, bits, u, false, None),
            Sra => z + shift(x, -n, bits, u, false, None),
            Rshr => shift(x, -n, bits, u, true, None),
            Rsra => z + shift(x, -n, bits, u, true, None),
            Sri => {
                let keep = if n == bits as i32 { !0 } else { !(mask(o.sz) as i128 >> n) };
                z & keep | (raw >> n) as i128
            }
            Shl => x << n,
            Sli => z & ((1 << n) - 1) | x << n,
            Qshlu => fit(number(a, i, bits, false) << n, bits, true, &mut sat),
            Qshl => fit(x << n, bits, u, &mut sat),
            Cls => cls(raw, bits) as i128,
            Clz => raw.leading_zeros() as i128 - (128 - bits) as i128,
            Cnt => raw.count_ones() as i128,
            Qabs => fit(x.abs(), bits, false, &mut sat),
            Qneg => fit(-x, bits, false, &mut sat),
            Recpe => (if raw >> 31 == 0 { 0xffff_ffff } else { recip(raw as u32 >> 23) << 23 }) as i128,
            Rsqrte => (if raw >> 30 == 0 { 0xffff_ffff } else { recip_root(raw as u32 >> 23) << 23 }) as i128,
            Paddl | Padal => 0,
        };
        r |= cut(v, i, bits)
    }
    set_part(&mut vreg!(c, o.d), o.imm, q, r);
    sat_flag(c, sat);
    false
}

fn cls(v: u128, bits: u32) -> u32 {
    let x = (v << (128 - bits)) as i128;
    ((x ^ (x << 1)) as u128 | 1 << (128 - bits)).leading_zeros().min(bits - 1)
}

kinds! { Mix: Trn Uzp Zip }

pub(super) unsafe fn n_mix(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (k, bits, q, second) = (Mix::of(o.imm), o.sz as u32 * 8, is_q(o.imm), more(o.imm) as u32);
    let (a, b) = (part(&vreg!(c, o.a), o.imm, 10, q), part(&vreg!(c, o.b), o.imm, 12, q));
    let n = if q { 128 } else { 64 } / bits;
    let mut r = 0;
    for i in 0..n {
        let v = match k {
            Mix::Trn => lane(if i % 2 == 0 { a } else { b }, i & !1 | second, bits),
            Mix::Uzp => {
                let j = 2 * i + second;
                if j < n {
                    lane(a, j, bits)
                } else {
                    lane(b, j - n, bits)
                }
            }
            Mix::Zip => lane(if i % 2 == 0 { a } else { b }, i / 2 + second * n / 2, bits),
        };
        r |= v << (i * bits)
    }
    set_part(&mut vreg!(c, o.d), o.imm, q, r);
    false
}

/// VTBL and VTBX. imm: d, first table register and m as six-bit numbers, then the table length, bit
/// 20 for VTBX, which leaves out-of-range lanes unchanged.
pub(super) unsafe fn n_table(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let n = |s: u32| o.imm as usize >> s & 63;
    let (d, first, m, count) = (n(0), n(6), n(12), o.imm as usize >> 18 & 7);
    let half = |c: &Cpu, i: usize| c.regs.v[i / 2].0[i % 2].to_le_bytes();
    let (at, mut r) = (half(c, m), if o.imm >> 21 & 1 == 1 { half(c, d) } else { [0; 8] });
    for i in 0..8 {
        let j = at[i] as usize;
        if j < 8 * count {
            r[i] = half(c, (first + j / 8) & 31)[j % 8]
        }
    }
    c.regs.v[d / 2].0[d % 2] = u64::from_le_bytes(r);
    false
}

kinds! { Floats: Add Sub Mul Mla Mls Fma Fms Abd Max Min Maxnm Minnm Eq Ge Gt Age Agt Recps Rsqrts Padd Pmax Pmin }

pub(super) unsafe fn n_floats(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    use Floats::*;
    let (k, bits, q) = (Floats::of(o.imm), o.sz as u32 * 8, is_q(o.imm));
    let f = fmt(o.sz);
    let d = part(&vreg!(c, o.d), o.imm, 8, q);
    let (mut a, mut b) = (part(&vreg!(c, o.a), o.imm, 10, q), part(&vreg!(c, o.b), o.imm, 12, q));
    if matches!(k, Padd | Pmax | Pmin) {
        (a, b) = pairs(a, b, bits, q)
    }
    let mut e = env_n(c, f);
    let (mut r, all, no) = (0, (1u128 << bits) - 1, f.sign());
    for i in 0..if q { 128 } else { 64 } / bits {
        let (x, y, z) = (lane(a, i, bits), lane(b, i, bits), lane(d, i, bits));
        let v = match k {
            Add | Padd => e.add(f, x, y),
            Sub => e.sub(f, x, y),
            Mul => e.mul(f, x, y),
            Mla | Mls => {
                let p = e.mul(f, x, y);
                e.add(f, z, if k == Mls { p ^ no } else { p })
            }
            Fma => fma(&mut e, f, z, x, y),
            Fms => fma(&mut e, f, z, x ^ no, y),
            Abd => e.sub(f, x, y) & !no,
            Max | Pmax => e.best(f, x, y, true, false, Best::Nan),
            Min | Pmin => e.best(f, x, y, false, false, Best::Nan),
            Maxnm => e.best(f, x, y, true, false, Best::Number),
            Minnm => e.best(f, x, y, false, false, Best::Number),
            Eq => (e.compare(f, x, y, false).is_some_and(|r| r.is_eq())) as u128 * all,
            Ge => (e.compare(f, x, y, true).is_some_and(|r| r.is_ge())) as u128 * all,
            Gt => (e.compare(f, x, y, true).is_some_and(|r| r.is_gt())) as u128 * all,
            Age => (e.compare(f, x & !no, y & !no, true).is_some_and(|r| r.is_ge())) as u128 * all,
            Agt => (e.compare(f, x & !no, y & !no, true).is_some_and(|r| r.is_gt())) as u128 * all,
            Recps | Rsqrts => {
                let (two, three) = (small(f, 2), small(f, 3));
                if inf_zero(&mut e, f, x, y) {
                    if k == Recps {
                        two
                    } else {
                        e.mul(f, three, one_half(f))
                    }
                } else {
                    let p = e.mul(f, x, y);
                    if k == Recps {
                        e.sub(f, two, p)
                    } else {
                        let v = e.sub(f, three, p);
                        e.mul(f, v, one_half(f))
                    }
                }
            }
        };
        r |= v << (i * bits)
    }
    c.regs.fpe |= e.ex;
    set_part(&mut vreg!(c, o.d), o.imm, q, r);
    false
}

fn small(f: Fmt, n: u128) -> u128 {
    let two = (1 << (f.e - 1)) << f.m;
    if n == 3 {
        two | 1 << (f.m - 1)
    } else {
        two
    }
}

fn bias(f: Fmt) -> i32 {
    (1 << (f.e - 1)) - 1
}

fn one_half(f: Fmt) -> u128 {
    ((1 << (f.e - 1)) - 2) << f.m
}

kinds! { Float: Gt0 Ge0 Eq0 Le0 Lt0 Rint ToInt FromInt Recpe Rsqrte }

/// The operand in `imm` holds the rounding mode for `Rint` and `ToInt` (bit 3 reports INEXACT) and
/// the fraction bits from bit 8 on.
pub(super) unsafe fn n_float(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    use Float::*;
    let (k, bits, q, u) = (Float::of(o.imm), o.sz as u32 * 8, is_q(o.imm), no_sign(o.imm));
    let f = fmt(o.sz);
    let a = part(&vreg!(c, o.b), o.imm, 12, q);
    let (n, mut e, mut r) = (more(o.imm), env_n(c, f), 0);
    let all = (1u128 << bits) - 1;
    if matches!(k, Rint | ToInt) {
        e.round = way(n as usize & 7, Round::Even)
    }
    for i in 0..if q { 128 } else { 64 } / bits {
        let x = lane(a, i, bits);
        let mut is =
            |loud: bool, ok: fn(std::cmp::Ordering) -> bool| e.compare(f, x, 0, loud).is_some_and(ok) as u128 * all;
        let v = match k {
            Gt0 => is(true, |r| r.is_gt()),
            Ge0 => is(true, |r| r.is_ge()),
            Eq0 => is(false, |r| r.is_eq()),
            Le0 => is(true, |r| r.is_le()),
            Lt0 => is(true, |r| r.is_lt()),
            Rint => e.round_int(f, x),
            ToInt => whole(&mut e, f, x, bits, u, (n >> 8) as i32) as u128 & all,
            FromInt => e.from_int(f, number(a, i, bits, u), (n >> 8) as i32),
            Recpe => recip_f(&mut e, f, x),
            Rsqrte => recip_root_f(&mut e, f, x),
        };
        r |= v << (i * bits)
    }
    if k == Rint && n & 8 == 0 {
        e.ex &= !ex::INEXACT
    }
    c.regs.fpe |= e.ex;
    set_part(&mut vreg!(c, o.d), o.imm, q, r);
    false
}

pub(super) unsafe fn n_change(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let up = more(o.imm) == 1;
    let a = part(&vreg!(c, o.b), o.imm, 12, !up);
    let (from, to) = if up { (H, S) } else { (S, H) };
    let mut e = env_n(c, S);
    let r = (0..4).fold(0, |r, i| {
        r | change(c, &mut e, from, to, lane(a, i, if up { 16 } else { 32 })) << (i * if up { 32 } else { 16 })
    });
    c.regs.fpe |= e.ex;
    set_part(&mut vreg!(c, o.d), o.imm, up, r);
    false
}

/// 1 / x with 9 bits of precision, where x from 256 to 511 represents 0.5 to 1.
fn recip(x: u32) -> u32 {
    let x = x * 2 + 1;
    ((1 << 19) / x + 1) / 2
}

fn recip_root(x: u32) -> u32 {
    let x = if x < 256 { x * 2 + 1 } else { (x & !1 | 1) * 2 };
    let mut b = 512;
    while x * (b + 1) * (b + 1) < 1 << 28 {
        b += 1
    }
    (b + 1) / 2
}

fn recip_f(e: &mut Env, f: Fmt, v: u128) -> u128 {
    let x = e.open(f, v);
    match x.c {
        Class::Nan => return e.nan_of(f, &[x]),
        Class::Inf => return Env::zero(f, x.neg),
        Class::Zero => {
            e.ex |= ex::DIVZERO;
            return Env::infinity(f, x.neg);
        }
        Class::Num => {}
    }
    let bias = bias(f);
    if x.e < -bias - 1 {
        e.ex |= ex::OVERFLOW | ex::INEXACT;
        return Env::infinity(f, x.neg);
    }
    if e.flush_out && x.e >= bias - 1 {
        e.ex |= ex::OUT_FLUSHED;
        return Env::zero(f, x.neg);
    }
    let r = recip((x.m >> 119) as u32) as u128;
    let exp = -x.e - 1 + bias;
    let m = (r & 255) << (f.m - 8);
    let v = match exp {
        1.. => (exp as u128) << f.m | m,
        0 => (1 << f.m | m) >> 1,
        _ => (1 << f.m | m) >> 2,
    };
    v | if x.neg { f.sign() } else { 0 }
}

fn recip_root_f(e: &mut Env, f: Fmt, v: u128) -> u128 {
    let x = e.open(f, v);
    match x.c {
        Class::Nan => return e.nan_of(f, &[x]),
        Class::Zero => {
            e.ex |= ex::DIVZERO;
            return Env::infinity(f, x.neg);
        }
        _ if x.neg => {
            e.ex |= ex::INVALID;
            return e.default_nan(f);
        }
        Class::Inf => return 0,
        Class::Num => {}
    }
    let odd = x.e & 1 != 0;
    let r = recip_root((x.m >> if odd { 119 } else { 120 }) as u32) as u128;
    let exp = (-x.e - if odd { 1 } else { 2 }) / 2 + bias(f);
    (exp as u128) << f.m | (r & 255) << (f.m - 8)
}

pub(super) unsafe fn n_dot(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (q, n) = (is_q(o.imm), more(o.imm));
    let d = part(&vreg!(c, o.d), o.imm, 8, q);
    let (a, b) = (part(&vreg!(c, o.a), o.imm, 10, q), part(&vreg!(c, o.b), o.imm, 12, q));
    let mut r = 0;
    for i in 0..if q { 4 } else { 2 } {
        let sum: i128 = (4 * i..4 * i + 4).map(|j| number(a, j, 8, n & 1 == 1) * number(b, j, 8, n & 2 == 2)).sum();
        r |= cut(number(d, i, 32, false) + sum, i, 32)
    }
    set_part(&mut vreg!(c, o.d), o.imm, q, r);
    false
}

pub(super) unsafe fn n_complex(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (f, bits, q, n) = (fmt(o.sz), o.sz as u32 * 8, is_q(o.imm), more(o.imm));
    let d = part(&vreg!(c, o.d), o.imm, 8, q);
    let (a, b) = (part(&vreg!(c, o.a), o.imm, 10, q), part(&vreg!(c, o.b), o.imm, 12, q));
    let mut e = env_n(c, f);
    let no = |v: u128, yes: bool| if yes { v ^ f.sign() } else { v };
    let mut r = 0;
    for i in 0..if q { 64 } else { 32 } / bits {
        let get = |x: u128, j: u32| lane(x, 2 * i + j, bits);
        let turn = n & 3;
        let (x, y) = if n & 4 != 0 {
            let (x, y) = (no(get(b, 1), turn == 1), no(get(b, 0), turn == 3));
            (e.add(f, get(a, 0), x), e.add(f, get(a, 1), y))
        } else {
            let odd = turn as u32 & 1;
            let (x, y) = (no(get(b, odd), turn == 1 || turn == 2), no(get(b, 1 - odd), turn >= 2));
            let k = get(a, odd);
            (fma(&mut e, f, get(d, 0), k, x), fma(&mut e, f, get(d, 1), k, y))
        };
        r |= (x | y << bits) << (2 * i * bits)
    }
    c.regs.fpe |= e.ex;
    set_part(&mut vreg!(c, o.d), o.imm, q, r);
    false
}

pub(super) unsafe fn n_halves(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (q, minus) = (is_q(o.imm), more(o.imm) & 1 == 1);
    let d = part(&vreg!(c, o.d), o.imm, 8, q);
    let get = |v: &V, at: u32| {
        let w = o.imm as u32 >> at & 3;
        (v.0[w as usize / 2] >> (32 * (w & 1))) as u128
    };
    let (a, b) = (get(&vreg!(c, o.a), 10), get(&vreg!(c, o.b), 12));
    let (mut e, mut half) = (env_n(c, S), env_n(c, H));
    let mut r = 0;
    for i in 0..if q { 4 } else { 2 } {
        let mut wide = |v: u128| {
            if H.is_nan(v) {
                half.convert(H, S, v) & !(1 << 22) | (v >> 9 & 1) << 22 | 1
            } else {
                half.convert(H, S, v)
            }
        };
        let (x, y) = (wide(lane(a, i, 16)), wide(lane(b, i, 16)));
        let x = if minus { x ^ S.sign() } else { x };
        r |= fma(&mut e, S, lane(d, i, 32), x, y) << (32 * i)
    }
    c.regs.fpe |= e.ex | half.ex & !ex::INVALID;
    set_part(&mut vreg!(c, o.d), o.imm, q, r);
    false
}

kinds! { Hash: Sha1c Sha1p Sha1m Sha1su0 Sha1su1 Sha1h Sha256h Sha256h2 Sha256su0 Sha256su1 }

fn choose(x: u32, y: u32, z: u32) -> u32 {
    x & y | !x & z
}

fn most(x: u32, y: u32, z: u32) -> u32 {
    x & y | x & z | y & z
}

fn sha256(x: [u32; 4], y: [u32; 4], w: [u32; 4]) -> ([u32; 4], [u32; 4]) {
    let (mut x, mut y) = (x, y);
    for k in w {
        let t = y[3]
            .wrapping_add(y[0].rotate_right(6) ^ y[0].rotate_right(11) ^ y[0].rotate_right(25))
            .wrapping_add(choose(y[0], y[1], y[2]))
            .wrapping_add(k);
        let s = x[0].rotate_right(2) ^ x[0].rotate_right(13) ^ x[0].rotate_right(22);
        let (e, a) = (x[3].wrapping_add(t), t.wrapping_add(s).wrapping_add(most(x[0], x[1], x[2])));
        x = [a, x[0], x[1], x[2]];
        y = [e, y[0], y[1], y[2]]
    }
    (x, y)
}

pub(super) unsafe fn n_hash(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    use Hash::*;
    let words = |v: &V| [v.0[0] as u32, (v.0[0] >> 32) as u32, v.0[1] as u32, (v.0[1] >> 32) as u32];
    let (d, n, m) = (words(&vreg!(c, o.d)), words(&vreg!(c, o.a)), words(&vreg!(c, o.b)));
    let k = Hash::of(o.imm);
    let r = match k {
        Sha1c | Sha1p | Sha1m => {
            let (mut x, mut y) = (d, n[0]);
            for w in m {
                let t = match k {
                    Sha1c => choose(x[1], x[2], x[3]),
                    Sha1p => x[1] ^ x[2] ^ x[3],
                    _ => most(x[1], x[2], x[3]),
                };
                let a = y.wrapping_add(x[0].rotate_left(5)).wrapping_add(t).wrapping_add(w);
                y = x[3];
                x = [a, x[0], x[1].rotate_left(30), x[2]]
            }
            x
        }
        Sha1su0 => [d[2] ^ d[0] ^ m[0], d[3] ^ d[1] ^ m[1], n[0] ^ d[2] ^ m[2], n[1] ^ d[3] ^ m[3]],
        Sha1su1 => {
            let t = [d[0] ^ m[1], d[1] ^ m[2], d[2] ^ m[3], d[3]];
            let r = t.map(|v| v.rotate_left(1));
            [r[0], r[1], r[2], r[3] ^ t[0].rotate_left(2)]
        }
        Sha1h => [m[0].rotate_left(30), 0, 0, 0],
        Sha256h => sha256(d, n, m).0,
        Sha256h2 => sha256(n, d, m).1,
        Sha256su0 => {
            let t = [d[1], d[2], d[3], m[0]];
            std::array::from_fn(|i| d[i].wrapping_add(t[i].rotate_right(7) ^ t[i].rotate_right(18) ^ t[i] >> 3))
        }
        Sha256su1 => {
            let t = [n[1], n[2], n[3], m[0]];
            let mut r = [0u32; 4];
            for i in 0..4 {
                let v = if i < 2 { m[2 + i] } else { r[i - 2] };
                r[i] = d[i].wrapping_add(t[i]).wrapping_add(v.rotate_right(17) ^ v.rotate_right(19) ^ v >> 10)
            }
            r
        }
    };
    vreg!(c, o.d).0 = [r[0] as u64 | (r[1] as u64) << 32, r[2] as u64 | (r[3] as u64) << 32, 0, 0];
    false
}

/// a: address. imm: bits 0 to 5 first register, 6 to 8 elements per structure, 9 and 10 register
/// stride, 11 to 13 structures per register (0 for a single lane), 14 to 17 the lane (15 for all
/// lanes), bit 18 load, 19 and 20 registers written when loading to all lanes.
pub(super) unsafe fn n_mem(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let n = |s: u32, m: usize| o.imm as usize >> s & m;
    let (first, each, inc, sets, at, load, copies) =
        (n(0, 63), n(6, 7), n(9, 3), n(11, 7), n(14, 15), n(18, 1) == 1, n(19, 3));
    let (sz, addr, big) = (o.sz as usize, reg!(c, o.a), c.regs.big());
    let mut b = [0u8; 32];
    let len = if sets == 0 { sz * each } else { 8 * each * sets };
    if load {
        if let Err(f) = c.read(addr, &mut b[..len]) {
            return bad(c, f);
        }
    }
    let mut places = [(0usize, 0usize); 32];
    let mut k = 0;
    if sets == 0 {
        for s in 0..each {
            places[k] = (first + s * inc, at * sz);
            k += 1
        }
    } else {
        for r in 0..sets {
            for e in 0..8 / sz {
                for s in 0..each {
                    places[k] = (first + r + s * inc, e * sz);
                    k += 1
                }
            }
        }
    }
    for (i, (d, from)) in places[..k].iter().enumerate() {
        let (d, v) = (d & 31, &mut b[sz * i..sz * (i + 1)]);
        if load && big {
            v.reverse()
        }
        if load && at == 15 && sets == 0 {
            for r in 0..copies {
                let to = &mut c.regs.v[(d + r & 31) / 2].bytes_mut()[(d + r) % 2 * 8..][..8];
                to.chunks_mut(sz).for_each(|x| x.copy_from_slice(v))
            }
            continue;
        }
        if load {
            c.regs.v[d / 2].bytes_mut()[d % 2 * 8 + from..][..sz].copy_from_slice(v);
            continue;
        }
        v.copy_from_slice(&c.regs.v[d / 2].bytes()[d % 2 * 8 + from..][..sz]);
        if big {
            v.reverse()
        }
    }
    if !load {
        if let Err(f) = c.write(addr, &b[..len]) {
            return bad(c, f);
        }
    }
    false
}
