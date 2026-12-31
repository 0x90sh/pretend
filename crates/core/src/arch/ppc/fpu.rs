//! Floating point, Book I chapter 4. The scalar VSX instructions work the same way on other
//! registers and share these functions.

use super::*;
use crate::arch::RV;
use crate::soft::{ex, Bad, Class, Env, Fmt, Num, Own, Pick, Round, D, S};
use crate::vec::VOp;

pub const FX: u64 = 1 << 31;
const FEX: u64 = 1 << 30;
const VX: u64 = 1 << 29;
const OX: u64 = 1 << 28;
const UX: u64 = 1 << 27;
const ZX: u64 = 1 << 26;
const XX: u64 = 1 << 25;
const VXSNAN: u64 = 1 << 24;
const VXISI: u64 = 1 << 23;
const VXIDI: u64 = 1 << 22;
const VXZDZ: u64 = 1 << 21;
const VXIMZ: u64 = 1 << 20;
const VXVC: u64 = 1 << 19;
const FR: u64 = 1 << 18;
const FI: u64 = 1 << 17;
pub const FPRF: u64 = 31 << 12;
const VXSOFT: u64 = 1 << 10;
const VXSQRT: u64 = 1 << 9;
const VXCVI: u64 = 1 << 8;
pub const VE: u64 = 1 << 7;
const OE: u64 = 1 << 6;
const UE: u64 = 1 << 5;
const ZE: u64 = 1 << 4;
const ALL_VX: u64 = VXSNAN | VXISI | VXIDI | VXZDZ | VXIMZ | VXVC | VXSOFT | VXSQRT | VXCVI;
const STICKY: u64 = OX | UX | ZX | XX | ALL_VX;
pub const FPSCR_HAS: u64 = 0xffff_f7ff;

pub fn settled(v: u64) -> u64 {
    let mut v = v & !(FEX | VX);
    if v & ALL_VX != 0 {
        v |= VX
    }
    // the exception bits VX OX UX ZX XX are 22 bits above their enable bits
    if v >> 22 & v & 0xf8 != 0 {
        v |= FEX
    }
    v
}

fn bits_of(x: u32) -> u64 {
    if x & !(ex::UP | ex::INEXACT) == 0 {
        return if x & ex::INEXACT != 0 { XX } else { 0 };
    }
    let all = [
        (ex::INEXACT, XX),
        (ex::OVERFLOW, OX),
        (ex::UNDERFLOW, UX),
        (ex::DIVZERO, ZX),
        (ex::SNAN, VXSNAN),
        (ex::INF_SUB_INF, VXISI),
        (ex::INF_DIV_INF, VXIDI),
        (ex::ZERO_DIV_ZERO, VXZDZ),
        (ex::INF_MUL_ZERO, VXIMZ),
        (ex::COMPARE, VXVC),
        (ex::SQRT, VXSQRT),
        (ex::CONVERT, VXCVI),
    ];
    all.iter().filter(|(e, _)| x & e != 0).fold(0, |v, (_, b)| v | b)
}

pub fn note(c: &mut Cpu, x: u32, about: Option<u64>) -> bool {
    let mut v = c.regs.fcr;
    if let Some(a) = about {
        v = v & !(FR | FI | FPRF) | a
    }
    if x & !ex::UP != 0 {
        let b = bits_of(x);
        if b & !v != 0 {
            v |= b | FX
        }
        v = settled(v);
    }
    c.regs.fcr = v;
    if c.regs.mode & TRAPS != 0 && v & FEX != 0 && x & !ex::UP != 0 {
        c.fault = Some(Fault::Trap(TRAP_POINT));
        return true;
    }
    false
}

fn inexact(x: u32) -> u64 {
    (if x & ex::INEXACT != 0 { FI } else { 0 }) | if x & ex::UP != 0 && x & ex::INEXACT != 0 { FR } else { 0 }
}

pub fn kind(f: Fmt, v: u128) -> u64 {
    let (neg, m) = (v & f.sign() != 0, v & (f.sign() - 1));
    let k = if m > f.inf() {
        0b10001
    } else if m == f.inf() {
        if neg {
            0b01001
        } else {
            0b00101
        }
    } else if m == 0 {
        if neg {
            0b10010
        } else {
            0b00010
        }
    } else if m >> f.m == 0 {
        if neg {
            0b11000
        } else {
            0b10100
        }
    } else if neg {
        0b01000
    } else {
        0b00100
    };
    k << 12
}

/// The top bit of `fcr` is not part of FPSCR here but requests rounding to odd.
pub fn env(fcr: u64) -> Env {
    let round =
        if fcr >> 63 != 0 { Round::Odd } else { [Round::Even, Round::Zero, Round::Up, Round::Down][fcr as usize & 3] };
    Env { round, pick: Pick::First, own: Own::Top, tiny_before: true, up: true, ..Default::default() }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum A {
    Add,
    Sub,
    Mul,
    Div,
    Sqrt,
    To,
    Re,
    Rsqrte,
    Madd,
    Msub,
    Nmadd,
    Nmsub,
}

impl A {
    pub fn of(n: i64) -> A {
        debug_assert!(n & 15 < 12);
        unsafe { std::mem::transmute(n as u8 & 15) }
    }

    fn fused(self) -> bool {
        self as u8 >= A::Madd as u8
    }
}

pub struct Res {
    pub v: u128,
    pub ex: u32,
    pub keep: bool,
}

/// Computes with host floating point and derives the exact error, for normal numbers in
/// round-to-nearest.
#[inline]
fn quick(k: A, fi: Fmt, fo: Fmt, x: u128, y: u128, z: u128) -> Option<Res> {
    use crate::vec::unit::{fma32 as fma_s, fma64 as fma, has_fma as has};
    let two = |a: f64, b: f64| {
        let s = a + b;
        let t = s - a;
        (s, (a - (s - t)) + (b - t))
    };
    let (minus, turn) = (matches!(k, A::Sub | A::Msub | A::Nmsub), matches!(k, A::Nmadd | A::Nmsub));
    let sign = |v: f64, neg: bool| if neg { -v } else { v };
    let (r, e) = if fo == D {
        if fi != D {
            return None;
        }
        let (a, b) = (f64::from_bits(x as u64), f64::from_bits(y as u64));
        let good = |v: f64| v.abs() > 1e-270 && v.abs() < 1e300;
        let (r, e) = match k {
            A::Add | A::Sub => {
                if !(a.abs() < 1e300 && b.abs() < 1e300) {
                    return None;
                }
                two(a, sign(b, minus))
            }
            _ if !good(a) || !has() => return None,
            A::Mul => (a * b, unsafe { fma(a, b, -(a * b)) }),
            A::Div if good(b) => {
                let r = a / b;
                (r, sign(unsafe { fma(-r, b, a) }, b < 0.))
            }
            A::Sqrt if a > 0. => {
                let r = a.sqrt();
                (r, unsafe { fma(-r, r, a) })
            }
            A::Madd | A::Msub | A::Nmadd | A::Nmsub => {
                let (p, c) = (a * b, sign(f64::from_bits(z as u64), minus));
                if !good(p) || !(c.abs() < 1e300) {
                    return None;
                }
                let r = unsafe { fma(a, b, c) };
                let low = unsafe { fma(a, b, -p) };
                let (a1, a2) = two(c, low);
                let (b1, b2) = two(p, a1);
                (r, ((b1 - r) + b2) + a2)
            }
            _ => return None,
        };
        if !good(r) {
            return None;
        }
        (r.to_bits() as u128, (e, r > 0.))
    } else if fo == S {
        let get = |v: u128| {
            if fi == S {
                return Some(f32::from_bits(v as u32));
            }
            let w = f64::from_bits(v as u64);
            ((w as f32) as f64 == w).then_some(w as f32)
        };
        if k == A::To && fi == D {
            let w = f64::from_bits(x as u64);
            let r = w as f32;
            if !(r.abs() > 1e-36 && r.abs() < 1e38) {
                return None;
            }
            return Some(done(r.to_bits() as u128, w - r as f64, r > 0.));
        }
        let (a, b) = (get(x)?, if matches!(k, A::Sqrt) { 0. } else { get(y)? });
        let (aw, bw) = (a as f64, b as f64);
        let (r, e) = match k {
            A::Add | A::Sub => {
                let (w, low) = two(aw, sign(bw, minus));
                let r = w as f32;
                let e = w - r as f64;
                (r, if e != 0. { e } else { low })
            }
            A::Mul => ((aw * bw) as f32, aw * bw - (aw * bw) as f32 as f64),
            A::Div => {
                let r = (aw / bw) as f32;
                (r, sign(aw - r as f64 * bw, b < 0.))
            }
            A::Sqrt => {
                let r = aw.sqrt() as f32;
                (r, aw - r as f64 * r as f64)
            }
            A::Madd | A::Msub | A::Nmadd | A::Nmsub if has() => {
                let c = get(z)?;
                let c = if minus { -c } else { c };
                let r = unsafe { fma_s(a, b, c) };
                let (s, low) = two(aw * bw, c as f64);
                (r, (s - r as f64) + low)
            }
            _ => return None,
        };
        if !(r.abs() > 1e-36 && r.abs() < 1e38 && a.abs() < 1e38 && b.abs() < 1e38) {
            return None;
        }
        (r.to_bits() as u128, (e, r > 0.))
    } else {
        return None;
    };

    fn done(v: u128, e: f64, positive: bool) -> Res {
        let x = if e == 0. {
            0
        } else if (e < 0.) == positive {
            ex::INEXACT | ex::UP
        } else {
            ex::INEXACT
        };
        Res { v, ex: x, keep: false }
    }
    Some(done(if turn { r ^ fo.sign() } else { r }, e.0, e.1))
}

pub fn work(fcr: u64, k: A, fi: Fmt, fo: Fmt, x: u128, y: u128, z: u128) -> Res {
    if fcr & 3 == 0 {
        if let Some(r) = quick(k, fi, fo, x, y, z) {
            return r;
        }
    }
    let mut e = env(fcr);
    let n = [e.open(fi, x), e.open(fi, y), e.open(fi, z)];
    let used: &[Num] = match k {
        A::Add | A::Sub | A::Mul | A::Div => &n[..2],
        A::Sqrt | A::To | A::Re | A::Rsqrte => &n[..1],
        _ => &[n[0], n[2], n[1]],
    };
    if k.fused() && matches!((n[0].c, n[1].c), (Class::Inf, Class::Zero) | (Class::Zero, Class::Inf)) {
        e.ex |= ex::INVALID | ex::INF_MUL_ZERO
    }
    let one = Num { neg: false, c: Class::Num, e: 0, m: 1 << 127, sig: false };
    let minus = |n: Num| Num { neg: !n.neg, ..n };
    let v = if used.iter().any(|n| n.c == Class::Nan) {
        Err(e.nan_of(fo, used))
    } else {
        let r = match k {
            A::Add => e.sum(n[0], n[1]).ok_or(ex::INF_SUB_INF),
            A::Sub => e.sum(n[0], minus(n[1])).ok_or(ex::INF_SUB_INF),
            A::Mul => Env::product(&n[0], &n[1]).ok_or(ex::INF_MUL_ZERO),
            A::Div => e.ratio(&n[0], &n[1], fo.m > 60),
            A::Sqrt => Env::root(&n[0], fo.m > 60).ok_or(ex::SQRT),
            A::To => Ok(n[0]),
            A::Re => e.ratio(&one, &n[0], fo.m > 60),
            A::Rsqrte => match Env::root(&n[0], true) {
                Some(r) => e.ratio(&one, &r, true),
                None => Err(ex::SQRT),
            },
            A::Madd | A::Nmadd | A::Msub | A::Nmsub => {
                let z = if matches!(k, A::Msub | A::Nmsub) { minus(n[2]) } else { n[2] };
                let bad = if e.ex & ex::INF_MUL_ZERO != 0 { ex::INF_MUL_ZERO } else { ex::INF_SUB_INF };
                e.product_sum(&n[0], &n[1], &z).ok_or(bad)
            }
        };
        r.map_err(|why| {
            e.ex |= ex::INVALID | why;
            e.default_nan(fo)
        })
    };
    let v = match v {
        Err(v) => v,
        Ok(r) => finish(&mut e, fcr, fo, r) ^ if matches!(k, A::Nmadd | A::Nmsub) { fo.sign() } else { 0 },
    };
    let keep = e.ex & ex::INVALID != 0 && fcr & VE != 0 || e.ex & ex::DIVZERO != 0 && fcr & ZE != 0;
    Res { v, ex: e.ex, keep }
}

/// Rounds the exact result. If overflow or underflow exceptions are enabled, the exponent is
/// adjusted into the range instead (4.4.3 and 4.4.4).
pub fn finish(e: &mut Env, fcr: u64, fo: Fmt, r: Num) -> u128 {
    let old = e.ex;
    let v = e.pack(fo, r);
    if fcr & (OE | UE) == 0 || r.c != Class::Num {
        return v;
    }
    let by = 3 << (fo.e - 2);
    let (moved, what) = if e.ex & ex::OVERFLOW != 0 && fcr & OE != 0 {
        (r.e - by, ex::OVERFLOW)
    } else if r.e < 2 - (1 << (fo.e - 1)) && fcr & UE != 0 {
        (r.e + by, ex::UNDERFLOW)
    } else {
        return v;
    };
    e.ex = old;
    let v = e.pack(fo, Num { e: moved, ..r });
    e.ex |= what;
    v
}

pub fn widen(v: u32) -> u64 {
    let (s, e, m) = ((v as u64 >> 31) << 63, v >> 23 & 255, v as u64 & 0x7f_ffff);
    match e {
        255 => s | 0x7ff << 52 | m << 29,
        0 if m == 0 => s,
        0 => {
            let z = m.leading_zeros() - 40;
            s | (897 - z as u64) << 52 | (m << (z + 29)) & ((1 << 52) - 1)
        }
        _ => s | (e as u64 + 896) << 52 | m << 29,
    }
}

pub fn narrow(v: u64) -> u32 {
    let e = v >> 52 & 0x7ff;
    if e > 896 || v << 1 == 0 {
        return (v >> 32 & 0xc000_0000 | v >> 29 & 0x3fff_ffff) as u32;
    }
    if e < 874 {
        return (v >> 63) as u32 * (1 << 31);
    }
    let m = 1 << 52 | v & ((1 << 52) - 1);
    ((v >> 63) << 31 | m >> (29 + 897 - e)) as u32
}

// Bits 12 to 15 of imm select, for d, a, b and c, the lower half of the register (v0 to v31) instead
// of the upper one (f0 to f31).
const LOW: u32 = 12;
#[inline]
pub unsafe fn num(c: &Cpu, r: u8, low: bool) -> u64 {
    c.regs.v.get_unchecked(r as usize).0[if low { 1 } else { 3 }]
}

#[inline]
pub unsafe fn put_num(c: &mut Cpu, r: u8, low: bool, v: u64) {
    let at = if low { 0 } else { 2 };
    let d = &mut c.regs.v.get_unchecked_mut(r as usize).0;
    (d[at], d[at + 1]) = (0, v)
}

macro_rules! arg {
    ($c:expr, $o:expr, $f:ident, $n:expr) => {
        num($c, $o.$f, $o.imm >> (LOW + $n) & 1 != 0)
    };
}

unsafe fn result(c: &mut Cpu, o: &Op, single: bool, r: Res) -> bool {
    let f = if single { S } else { D };
    if r.keep {
        let old = c.regs.fcr & FPRF;
        return note(c, r.ex, Some(old));
    }
    let v = if single { widen(r.v as u32) } else { r.v as u64 };
    put_num(c, o.d, o.imm >> LOW & 1 != 0, v);
    note(c, r.ex, Some(inexact(r.ex) | kind(f, r.v)))
}

pub unsafe fn f_arith(c: &mut Cpu, o: &Op) -> bool {
    let single = o.imm >> 8 & 1 != 0;
    let (mut a, b) = (arg!(c, o, a, 1), arg!(c, o, b, 2));
    let (mut k, mut more) = (A::of(o.imm), 0);
    if k == A::Rsqrte && f64::from_bits(a) > 0. {
        let r = work(c.regs.fcr, A::Sqrt, D, D, a as u128, 0, 0);
        (a, k, more) = (r.v as u64, A::Re, r.ex & ex::INEXACT)
    }
    let mut r = work(c.regs.fcr, k, D, if single { S } else { D }, a as u128, b as u128, 0);
    r.ex |= more;
    result(c, o, single, r)
}

pub unsafe fn f_fma(c: &mut Cpu, o: &Op) -> bool {
    let single = o.imm >> 8 & 1 != 0;
    let (a, b, z) = (arg!(c, o, a, 1), arg!(c, o, b, 2), arg!(c, o, c, 3));
    let r = work(c.regs.fcr, A::of(o.imm), D, if single { S } else { D }, a as u128, b as u128, z as u128);
    result(c, o, single, r)
}

/// d = b rounded to an integer. imm: 0 nearest with ties away from zero, 1 to zero, 2 up, 3 down, 4
/// current mode, 5 current mode and report inexact results.
pub unsafe fn f_round(c: &mut Cpu, o: &Op) -> bool {
    let v = arg!(c, o, b, 2);
    let r = round(c.regs.fcr, D, v as u128, o.imm as u32 & 7);
    result(c, o, false, r)
}

pub fn round(fcr: u64, f: Fmt, v: u128, how: u32) -> Res {
    let mut e = env(fcr);
    match how & 7 {
        6 => e.round = Round::Even,
        n @ 0..4 => e.round = [Round::Away, Round::Zero, Round::Up, Round::Down][n as usize],
        _ => {}
    }
    let v = e.round_int(f, v);
    if how != 5 && how < 8 {
        e.ex &= !(ex::INEXACT | ex::UP)
    }
    Res { v, ex: e.ex, keep: e.ex & ex::INVALID != 0 && fcr & VE != 0 }
}

pub unsafe fn f_sel(c: &mut Cpu, o: &Op) -> bool {
    let a = f64::from_bits(num(c, o.a, false));
    let v = if a >= 0. { num(c, o.c, false) } else { num(c, o.b, false) };
    put_num(c, o.d, false, v);
    false
}

pub unsafe fn f_cmp(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (arg!(c, o, a, 1), arg!(c, o, b, 2));
    let (x, y) = (f64::from_bits(a), f64::from_bits(b));
    let v = if o.imm & 2 != 0 {
        let e = |v: u64| v >> 52 & 0x7ff;
        if x.is_nan() || y.is_nan() {
            1
        } else {
            order(e(a), e(b))
        }
    } else if x < y {
        8
    } else if x > y {
        4
    } else if x == y {
        2
    } else {
        1
    };
    let quiet = |v: u64| v >> 51 & 1 != 0;
    let mut e = 0;
    if v == 1 && o.imm & 2 == 0 {
        if x.is_nan() && !quiet(a) || y.is_nan() && !quiet(b) {
            e = ex::INVALID | ex::SNAN;
            if o.imm & 1 != 0 && c.regs.fcr & VE == 0 {
                e |= ex::COMPARE
            }
        } else if o.imm & 1 != 0 {
            e = ex::INVALID | ex::COMPARE
        }
    }
    reg!(c, o.d) = v;
    compared(c, e, v)
}

pub fn order<T: PartialOrd>(a: T, b: T) -> u64 {
    if a < b {
        8
    } else if a > b {
        4
    } else {
        2
    }
}

pub fn compared(c: &mut Cpu, e: u32, v: u64) -> bool {
    c.regs.fcr = c.regs.fcr & !(15 << 12) | v << 12;
    note(c, e, None)
}

pub unsafe fn f_to_int(c: &mut Cpu, o: &Op) -> bool {
    let v = arg!(c, o, b, 2);
    let (r, x, keep) = to_int(c.regs.fcr, D, v as u128, o.imm);
    let old = c.regs.fcr & FPRF;
    if !keep {
        put_num(c, o.d, o.imm >> LOW & 1 != 0, r)
    }
    note(c, x, Some(old | inexact(x)))
}

pub fn to_int(fcr: u64, f: Fmt, v: u128, how: i64) -> (u64, u32, bool) {
    let (bits, signed) = (if how & 1 != 0 { 64 } else { 32 }, how & 2 == 0);
    if how & 4 != 0 && f == D && signed {
        let x = f64::from_bits(v as u64);
        if x.abs() < if bits == 64 { 9e18 } else { 2147483647. } {
            let r = x as i64;
            return (r as u64, if r as f64 == x { 0 } else { ex::INEXACT }, false);
        }
    }
    let mut e = env(fcr);
    if how & 4 != 0 {
        e.round = Round::Zero
    }
    let r = match e.to_int(f, v, bits, signed, 0) {
        Ok(v) => v,
        Err(Bad::TooBig) if signed => (1 << (bits - 1)) - 1,
        Err(Bad::TooBig) => (1 << bits) - 1,
        Err(_) if signed => -1i128 << (bits - 1),
        Err(_) => 0,
    };
    (r as u64, e.ex, e.ex & ex::INVALID != 0 && fcr & VE != 0)
}

pub unsafe fn f_from_int(c: &mut Cpu, o: &Op) -> bool {
    let (v, single) = (arg!(c, o, b, 2), o.imm >> 8 & 1 != 0);
    let v = if o.imm & 1 != 0 { v as i128 } else { v as i64 as i128 };
    let r = from_int(c.regs.fcr, if single { S } else { D }, v);
    result(c, o, single, r)
}

pub fn from_int(fcr: u64, f: Fmt, v: i128) -> Res {
    if fcr & 3 == 0 && f == D && v != 0 {
        let r = v as f64;
        let back = r as i128;
        let x = if back == v { 0 } else { ex::INEXACT | if back.abs() > v.abs() { ex::UP } else { 0 } };
        return Res { v: r.to_bits() as u128, ex: x, keep: false };
    }
    let mut e = env(fcr);
    let v = e.from_int(f, v, 0);
    Res { v, ex: e.ex, keep: false }
}

pub unsafe fn f_of_single(c: &mut Cpu, o: &Op) -> bool {
    let v = widen(reg!(c, o.a) as u32);
    put_num(c, o.d, o.imm >> LOW & 1 != 0, v);
    false
}

pub unsafe fn f_to_single(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = narrow(arg!(c, o, a, 1)) as u64;
    false
}

pub unsafe fn f_test(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (arg!(c, o, a, 1), arg!(c, o, b, 2));
    reg!(c, o.d) = if o.imm & 1 == 0 { test_div(D, a as u128, b as u128) } else { test_root(D, b as u128) };
    false
}

pub fn test_div(f: Fmt, a: u128, b: u128) -> u64 {
    let e = |v: u128| (v >> f.m) as i32 & ((1 << f.e) - 1);
    let (bias, top) = ((1 << (f.e - 1)) - 1, (1 << f.e) - 1);
    let (ea, eb) = (e(a) - bias, e(b) - bias);
    let odd = |v: u128| e(v) == top;
    let small = |v: u128| e(v) == 0 && !f.is_zero(v);
    let fg = f.is_inf(a) || f.is_inf(b) || f.is_zero(b) || small(b);
    let fe = odd(a)
        || odd(b)
        || f.is_zero(b)
        || eb <= 1 - bias
        || eb >= bias - 2
        || !f.is_zero(a) && (ea - eb >= bias || ea - eb <= 2 - bias || ea <= 1 - bias + f.m as i32);
    8 | (fg as u64) << 2 | (fe as u64) << 1
}

pub fn test_root(f: Fmt, b: u128) -> u64 {
    let e = (b >> f.m) as i32 & ((1 << f.e) - 1);
    let (bias, top) = ((1 << (f.e - 1)) - 1, (1 << f.e) - 1);
    let zero = f.is_zero(b);
    let fg = f.is_inf(b) || zero || e == 0;
    let fe = e == top || zero || b & f.sign() != 0 || e - bias <= 1 - bias + f.m as i32;
    8 | (fg as u64) << 2 | (fe as u64) << 1
}

pub unsafe fn f_scr_get(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = c.regs.fcr >> (o.imm & 0xff) & ((1 << (o.imm >> 8)) - 1);
    false
}

pub unsafe fn f_scr_put(c: &mut Cpu, o: &Op) -> bool {
    let m = reg!(c, o.b);
    let v = settled(c.regs.fcr & !m | reg!(c, o.a) & m);
    c.regs.fcr = v;
    if v & FEX != 0 && c.regs.mode & TRAPS != 0 {
        return bad(c, Fault::Trap(TRAP_POINT));
    }
    false
}

pub unsafe fn f_scr_bit(c: &mut Cpu, o: &Op) -> bool {
    let b = 1u64 << (o.imm & 63);
    let v = c.regs.fcr;
    let v = if o.imm & 64 != 0 { v & !b } else { v | b | if b & STICKY & !v != 0 { FX } else { 0 } };
    c.regs.fcr = settled(v);
    if o.imm & 64 == 0 && c.regs.fcr & FEX != 0 && c.regs.mode & TRAPS != 0 {
        return bad(c, Fault::Trap(TRAP_POINT));
    }
    false
}

pub unsafe fn f_scr_field(c: &mut Cpu, o: &Op) -> bool {
    let v = c.regs.fcr;
    reg!(c, o.d) = v >> o.imm & 15;
    c.regs.fcr = settled(v & !((STICKY | FX) & 15 << o.imm));
    false
}

const R_: u8 = arg::of(arg::R, arg::NO, arg::NO, arg::NO);
const NRR: u8 = arg::of(arg::NO, arg::R, arg::R, arg::NO);
pub const TO3: u8 = arg::of(arg::VV, arg::V, arg::V, arg::V);
pub const TO2: u8 = arg::of(arg::VV, arg::V, arg::V, arg::NO);
pub const TO_R: u8 = arg::of(arg::VV, arg::R, arg::NO, arg::NO);
const CMP: u8 = arg::of(arg::R, arg::V, arg::V, arg::NO);

pub fn v(i: u32) -> u8 {
    vr(i as u8)
}

pub fn point_call(l: &mut Lifter, f: F, how: u8, d: u8, a: u8, b: u8, imm: i64) -> &mut Op {
    let traps = l.mode & TRAPS != 0;
    let o = l.call(f.number(), how, d, a, b, imm);
    o.im = traps;
    o
}

pub fn record_point(l: &mut Lifter, w: Word) {
    if w.rc() {
        l.call(F::f_scr_get.number(), R_, cr(1), ZERO, ZERO, 4 << 8 | 28);
    }
}

pub fn get_num(l: &mut Lifter, t: u8, i: u32) {
    let o = l.op(K::V, 32, t, v(i & 31), ZERO);
    (o.v, o.imm) = (VOp::Getq as u16, if i < 32 { 3 } else { 1 });
}

pub fn set_num(l: &mut Lifter, i: u32, t: u8) {
    let r = v(i & 31);
    let o = l.op(K::V, 32, r, r, t);
    (o.v, o.imm) = (VOp::Putq as u16, if i < 32 { 3 } else { 1 });
}

pub fn point_memory(l: &mut Lifter, w: Word) -> Done {
    let (op, xo, sz) = (w.0 >> 26, w.xo(), l.word());
    let wide = sz == 8;
    let (kind, b, imm) = if op != 31 {
        (op & 7, ZERO, w.si())
    } else {
        let k = match xo {
            983 | 855 | 887 => 8,
            791 | 919 if wide => 9,
            535..=759 => (xo - 535) >> 5,
            _ => return invalid(l),
        };
        (k, g(w.b()), 0)
    };
    let a = g0(w.a());
    if kind < 8 && kind & 1 != 0 && w.a() == 0 {
        return invalid(l);
    }
    let d = w.d();
    match kind {
        8 => {
            if xo == 983 {
                get_num(l, T0, d);
                l.write_at(4, T0, a, b, 0, 0, T4)
            } else {
                l.read_at(4, false, T0, a, b, 0, 0);
                if xo == 855 {
                    l.op(K::Sext32, 8, T0, T0, ZERO);
                }
                set_num(l, d, T0)
            }
        }
        9 => return pair(l, w, xo == 919, Ok(b)),
        _ => {
            let n = if kind & 2 != 0 { 8 } else { 4 };
            if kind & 4 != 0 {
                if n == 8 {
                    get_num(l, T0, d)
                } else {
                    l.call(F::f_to_single.number(), RV, T0, v(d), ZERO, 0);
                }
                l.write_at(n, T0, a, b, 0, imm, T4)
            } else {
                l.read_at(n, false, T0, a, b, 0, imm);
                if n == 8 {
                    set_num(l, d, T0)
                } else {
                    l.call(F::f_of_single.number(), TO_R, v(d), T0, ZERO, 0);
                }
            }
            if kind & 1 != 0 {
                match op {
                    31 => l.op(K::Add, sz, a, a, b),
                    _ => l.opi(K::Add, sz, a, a, imm),
                };
            }
        }
    }
    Done::Next
}

pub fn pair(l: &mut Lifter, w: Word, store: bool, off: Result<u8, i64>) -> Done {
    let d = w.d();
    if d & 1 != 0 {
        return invalid(l);
    }
    let sz = l.word();
    match off {
        Ok(b) => l.op(K::Add, sz, T3, g0(w.a()), b),
        Err(i) => l.opi(K::Add, sz, T3, g0(w.a()), i),
    };
    let (hi, lo) = if l.big() { (0, 8) } else { (8, 0) };
    if store {
        l.op(K::Probe, 8, ZERO, T3, ZERO).b = 16;
        for (r, at) in [(d, hi), (d + 1, lo)] {
            get_num(l, T0, r);
            l.write(8, T0, T3, at, T4)
        }
    } else {
        l.read(8, false, T0, T3, hi);
        l.read(8, false, T1, T3, lo);
        set_num(l, d, T0);
        set_num(l, d + 1, T1)
    }
    Done::Next
}

pub fn point(l: &mut Lifter, w: Word, op: u32) -> Done {
    if op < 56 {
        return point_memory(l, w);
    }
    let (d, a, b, c) = (v(w.d()), v(w.a()), v(w.b()), v(w.c()));
    let single = if op == 59 { 1 << 8 } else { 0 };
    let k = match w.0 >> 1 & 31 {
        18 => Some((A::Div, a, b)),
        20 => Some((A::Sub, a, b)),
        21 => Some((A::Add, a, b)),
        22 => Some((A::Sqrt, b, b)),
        24 => Some((A::Re, b, b)),
        25 => Some((A::Mul, a, c)),
        26 => Some((A::Rsqrte, b, b)),
        _ => None,
    };
    if let Some((k, x, y)) = k {
        point_call(l, F::f_arith, TO2, d, x, y, k as i64 | single);
        record_point(l, w);
        return Done::Next;
    }
    match w.0 >> 1 & 31 {
        n @ 28..=31 => {
            let k = [A::Msub, A::Madd, A::Nmsub, A::Nmadd][n as usize - 28];
            point_call(l, F::f_fma, TO3, d, a, c, k as i64 | single).c = b;
            record_point(l, w);
            return Done::Next;
        }
        23 if op == 63 => {
            l.call(F::f_sel.number(), TO3, d, a, b, 0).c = c;
            record_point(l, w);
            return Done::Next;
        }
        _ => {}
    }
    let wide = l.bits == 64;
    let xo = w.xo();
    let to_int = |l: &mut Lifter, how: i64| {
        point_call(l, F::f_to_int, TO2, d, b, b, how);
    };
    match (op, xo) {
        (63, 0 | 32) => {
            if w.d() & 3 != 0 {
                return invalid(l);
            }
            point_call(l, F::f_cmp, CMP, cr(w.d() >> 2), a, b, (xo >> 5) as i64);
            return Done::Next;
        }
        (63, 128) => {
            l.call(F::f_test.number(), CMP, cr(w.d() >> 2), a, b, 0);
            return Done::Next;
        }
        (63, 160) => {
            l.call(F::f_test.number(), CMP, cr(w.d() >> 2), b, b, 1);
            return Done::Next;
        }
        (63, 12) => {
            point_call(l, F::f_arith, TO2, d, b, b, A::To as i64 | 1 << 8);
        }
        (63, 14) => to_int(l, 0),
        (63, 15) => to_int(l, 4),
        (63, 142) => to_int(l, 2),
        (63, 143) => to_int(l, 6),
        (63, 814) => to_int(l, 1),
        (63, 815) => to_int(l, 5),
        (63, 942) => to_int(l, 3),
        (63, 943) => to_int(l, 7),
        (_, 846 | 974) => {
            point_call(l, F::f_from_int, TO2, d, b, b, single | (xo >> 7 & 1) as i64);
        }
        (63, 392 | 424 | 456 | 488) => {
            point_call(l, F::f_round, TO2, d, b, b, (xo as i64 - 392) >> 5);
        }
        (63, 72 | 40 | 136 | 264) => {
            get_num(l, T0, w.b());
            match xo {
                40 => l.opi(K::Xor, 8, T0, T0, i64::MIN),
                136 => l.opi(K::Or, 8, T0, T0, i64::MIN),
                264 => l.opi(K::And, 8, T0, T0, i64::MAX),
                _ => l.op(K::Mov, 8, T0, T0, ZERO),
            };
            set_num(l, w.d(), T0)
        }
        (63, 8) => {
            get_num(l, T0, w.a());
            get_num(l, T1, w.b());
            l.opi(K::And, 8, T0, T0, i64::MIN);
            l.opi(K::And, 8, T1, T1, i64::MAX);
            l.op(K::Or, 8, T0, T0, T1);
            set_num(l, w.d(), T0)
        }
        (63, 838 | 966) => {
            get_num(l, T0, w.a());
            get_num(l, T1, w.b());
            if xo == 838 {
                l.opi(K::Shl, 8, T0, T0, 32);
                l.op(K::Mov, 4, T1, T1, ZERO);
            } else {
                l.opi(K::And, 8, T0, T0, !0xffff_ffff);
                l.opi(K::Shr, 8, T1, T1, 32);
            }
            l.op(K::Or, 8, T0, T0, T1);
            set_num(l, w.d(), T0);
            return Done::Next;
        }
        (63, 583) => return read_status(l, w),
        (63, 711) => {
            get_num(l, T0, w.b());
            let (all, upper) = (w.0 >> 25 & 1 != 0, w.0 >> 16 & 1 != 0);
            let m = if all {
                FPSCR_HAS | if wide { 7 << 32 } else { 0 }
            } else {
                let m = (0..8).filter(|i| w.0 >> (17 + i) & 1 != 0).fold(0u64, |m, i| m | 15 << (4 * i));
                if upper && wide {
                    m << 32 & 7 << 32
                } else {
                    m & FPSCR_HAS
                }
            };
            l.movi(T1, m);
            point_call(l, F::f_scr_put, NRR, ZERO, T0, T1, 0);
        }
        (63, 134) => {
            let (at, upper) = (28 - 4 * (w.d() >> 2), w.0 >> 16 & 1 != 0);
            let (x, m) = ((w.0 as u64 >> 12 & 15) << at, 15u64 << at);
            let (x, m) = if upper && wide { (x << 32, m << 32 & 7 << 32) } else { (x, m & FPSCR_HAS) };
            l.movi(T0, x);
            l.movi(T1, m);
            point_call(l, F::f_scr_put, NRR, ZERO, T0, T1, 0);
        }
        (63, 38 | 70) => {
            let b = 31 - w.d();
            if !matches!(b, 29 | 30 | 11) {
                point_call(l, F::f_scr_bit, 0, ZERO, ZERO, ZERO, b as i64 | if xo == 70 { 64 } else { 0 });
            }
        }
        (63, 64) => {
            l.call(F::f_scr_field.number(), R_, cr(w.d() >> 2), ZERO, ZERO, 28 - 4 * (w.a() >> 2) as i64);
            return Done::Next;
        }
        _ if op == 63 => return quad_point(l, w),
        _ => return decimal(l, w, op),
    }
    record_point(l, w);
    Done::Next
}

fn read_status(l: &mut Lifter, w: Word) -> Done {
    let all: i64 = !0;
    let wide = l.bits == 64;
    let what = if wide { w.a() } else { 0 };
    l.call(F::f_scr_get.number(), R_, T0, ZERO, ZERO, 40 << 8);
    let control = 7 << 32 | 0xff;
    let keep = match what {
        0 | 1 => all,
        20..=23 => control,
        24 => control | 0x7f << 12,
        _ => return invalid(l),
    };
    let new = match what {
        1 => {
            l.movi(T2, 0);
            0xf8
        }
        20 | 22 => {
            get_num(l, T2, w.b());
            if what == 20 {
                7 << 32
            } else {
                3
            }
        }
        21 => {
            l.movi(T2, (w.0 as u64 >> 11 & 7) << 32);
            7 << 32
        }
        23 => {
            l.movi(T2, w.0 as u64 >> 11 & 3);
            3
        }
        _ => 0,
    };
    l.opi(K::And, 8, T0, T0, keep);
    set_num(l, w.d(), T0);
    if new != 0 {
        l.movi(T1, new);
        point_call(l, F::f_scr_put, NRR, ZERO, T2, T1, 0);
    }
    if what == 0 {
        record_point(l, w)
    }
    Done::Next
}
