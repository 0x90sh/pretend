//! Floating point: single, double and quad precision.
//!
//! Double register 2 * i is the lower 8 bytes of vector register i. Single registers 0 to 31 are the
//! halves of the first 16 doubles, with the even one in the upper half.

use super::*;
use crate::soft::{ex, Bad, Class, Env, Fmt, Num, Own, Pick, Round, D, Q, S};
use std::cmp::Ordering;

const VERSION: u64 = 7 << 17;
const PLAIN: u64 = 0xcfc0_03ff;
const FTT: u64 = 7 << 14;
const IEEE: u64 = 1 << 14;
pub const SEQUENCE: i64 = 4;
pub const NO_REGISTER: i64 = 6;

pub fn fsr(r: &Regs) -> u64 {
    r.fcr | r.r[FCC0 as usize] << 10 | r.r[FCCS as usize] << 32
}

pub fn set_fsr(r: &mut Regs, v: u64) {
    r.fcr = r.fcr & VERSION | v & (PLAIN | FTT);
    r.r[FCC0 as usize] = v >> 10 & 3;
    if r.bits == 64 {
        r.r[FCCS as usize] = v >> 32 & 63
    }
}

pub unsafe fn getfsr(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = c.regs.fcr | reg!(c, o.a) << 10 | reg!(c, o.b) << 32;
    false
}

pub unsafe fn putfsr(c: &mut Cpu, o: &Op) -> bool {
    let a = reg!(c, o.a);
    let f = &mut c.regs.fcr;
    *f = match o.imm {
        0 => *f & (VERSION | FTT) | a & PLAIN,
        1 => *f & !FTT,
        2 => *f & !(FTT | 31),
        n => *f & !FTT | (n as u64) << 14,
    };
    false
}

fn env(c: &Cpu) -> Env {
    let g = c.regs.sys[state::GSR];
    // the graphics status register can override the rounding mode
    let way = if g >> 27 & 1 != 0 { g >> 25 } else { c.regs.fcr >> 30 };
    let round = [Round::Even, Round::Zero, Round::Up, Round::Down][way as usize & 3];
    Env { round, pick: Pick::SnanLast, own: Own::Ones, tiny_before: true, ..Env::default() }
}

fn causes(e: u32) -> u64 {
    ((e & ex::INVALID) << 4
        | e & ex::DIVZERO
        | (e & ex::OVERFLOW) << 1
        | (e & ex::UNDERFLOW) >> 1
        | (e & ex::INEXACT) >> 4) as u64
}

fn end(c: &mut Cpu, e: &Env) -> bool {
    let v = causes(e.ex);
    let f = c.regs.fcr & !(FTT | 31);
    let trap = v & f >> 23;
    if trap != 0 {
        c.regs.fcr = f | IEEE | 1 << (63 - trap.leading_zeros());
        c.fault = Some(Fault::Trap(if state::v9(&c.regs) { 0x21 } else { 8 }));
        return true;
    }
    c.regs.fcr = f | v << 5 | v;
    false
}

pub const TO: u32 = 4;
pub const FROM: u32 = 6;
pub const UP_D: u32 = 8;
pub const UP_A: u32 = 9;
pub const UP_B: u32 = 10;
pub const UP_C: u32 = 11;

fn fmt(o: &Op, at: u32) -> Fmt {
    [S, D, Q, Q][(o.imm >> at & 3) as usize]
}

unsafe fn get(c: &Cpu, r: u8, f: Fmt, o: &Op, up: u32) -> u128 {
    let v = c.regs.v.get_unchecked(r as usize).0[0];
    if f == S {
        (v >> (32 * (o.imm >> up & 1)) & 0xffff_ffff) as u128
    } else if f == D {
        v as u128
    } else {
        (v as u128) << 64 | c.regs.v[r as usize + 1].0[0] as u128
    }
}

unsafe fn put(c: &mut Cpu, r: u8, f: Fmt, o: &Op, v: u128) {
    let d = &mut c.regs.v.get_unchecked_mut(r as usize).0[0];
    if f == S {
        let s = 32 * (o.imm >> UP_D & 1);
        *d = *d & !(0xffff_ffff << s) | (v as u64) << s
    } else if f == D {
        *d = v as u64
    } else {
        *d = (v >> 64) as u64;
        c.regs.v[r as usize + 1].0[0] = v as u64
    }
}

/// Nonzero but too small for the format. With the underflow trap enabled, exact results count too.
fn tiny(c: &Cpu, f: Fmt, v: u128) -> u32 {
    if c.regs.fcr >> 25 & 1 != 0 && v & f.inf() == 0 && !f.is_zero(v) {
        ex::UNDERFLOW
    } else {
        0
    }
}

#[inline(always)]
unsafe fn each(c: &mut Cpu, o: &Op, f: impl FnOnce(&mut Env, Fmt, [u128; 3]) -> u128) -> bool {
    let (t, s) = (fmt(o, TO), fmt(o, FROM));
    let mut e = env(c);
    let z = if s == Q { 0 } else { get(c, o.c, s, o, UP_C) };
    let r = f(&mut e, s, [get(c, o.a, s, o, UP_A), get(c, o.b, s, o, UP_B), z]);
    e.ex |= tiny(c, t, r);
    if end(c, &e) {
        return true;
    }
    put(c, o.d, t, o, r);
    false
}

pub unsafe fn f_two(c: &mut Cpu, o: &Op) -> bool {
    match o.imm & 7 {
        0 => each(c, o, |e, f, v| e.add(f, v[0], v[1])),
        1 => each(c, o, |e, f, v| e.sub(f, v[0], v[1])),
        2 => each(c, o, |e, f, v| e.mul(f, v[0], v[1])),
        3 => each(c, o, |e, f, v| e.div(f, v[0], v[1])),
        _ => each(c, o, |e, f, v| e.sqrt(f, v[1])),
    }
}

pub unsafe fn f_wide(c: &mut Cpu, o: &Op) -> bool {
    let t = fmt(o, TO);
    let neg = o.imm & 1 != 0;
    each(c, o, |e, f, v| {
        let (a, b) = (e.convert(f, t, v[0]), e.convert(f, t, v[1]));
        let quiet = f.is_nan(v[0]) && f.is_nan(v[1]) && signals(f, v[0]) && !signals(f, v[1]);
        let r = if quiet { a } else { e.mul(t, a, b) };
        if neg && !t.is_nan(r) {
            r ^ t.sign()
        } else {
            r
        }
    })
}

fn signals(f: Fmt, v: u128) -> bool {
    f.is_nan(v) && v >> (f.m - 1) & 1 == 0
}

pub unsafe fn f_convert(c: &mut Cpu, o: &Op) -> bool {
    let t = fmt(o, TO);
    each(c, o, |e, f, v| e.convert(f, t, v[1]))
}

pub unsafe fn f_to_int(c: &mut Cpu, o: &Op) -> bool {
    let (t, s) = (fmt(o, TO), fmt(o, FROM));
    let bits = t.bits();
    let mut e = env(c);
    e.round = Round::Zero;
    let v = get(c, o.b, s, o, UP_B);
    let most = (1i128 << (bits - 1)) - 1;
    let r = match e.to_int(s, v, bits, true, 0) {
        Ok(v) => v,
        Err(Bad::Nan) if v & s.sign() != 0 => -most - 1,
        Err(Bad::TooSmall) => -most - 1,
        Err(_) => most,
    };
    if end(c, &e) {
        return true;
    }
    put(c, o.d, t, o, r as u128 & ((1 << bits) - 1));
    false
}

pub unsafe fn f_from_int(c: &mut Cpu, o: &Op) -> bool {
    let (t, s) = (fmt(o, TO), fmt(o, FROM));
    let v = get(c, o.b, s, o, UP_B);
    let v = if s == S { v as i32 as i128 } else { v as i64 as i128 };
    let mut e = env(c);
    let r = e.from_int(t, v, 0);
    if end(c, &e) {
        return true;
    }
    put(c, o.d, t, o, r);
    false
}

pub unsafe fn f_cmp(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o, FROM);
    let mut e = env(c);
    let r = match e.compare(f, get(c, o.a, f, o, UP_A), get(c, o.b, f, o, UP_B), o.imm & 1 != 0) {
        Some(Ordering::Equal) => 0,
        Some(Ordering::Less) => 1,
        Some(Ordering::Greater) => 2,
        None => 3,
    };
    if o.imm & 2 != 0 {
        e.ex = 0
    }
    if end(c, &e) {
        return true;
    }
    reg!(c, o.d) = r;
    false
}

pub unsafe fn f_move(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o, FROM);
    let v = get(c, o.b, f, o, UP_B);
    c.regs.fcr &= !(FTT | 31);
    let v = match o.imm & 3 {
        0 => v,
        1 => v ^ f.sign(),
        _ => v & !f.sign(),
    };
    put(c, o.d, f, o, v);
    false
}

pub unsafe fn f_madd(c: &mut Cpu, o: &Op) -> bool {
    let (sub, neg) = (o.imm & 1 != 0, o.imm & 2 != 0);
    each(c, o, |e, f, v| {
        let z = if sub && !f.is_nan(v[2]) { v[2] ^ f.sign() } else { v[2] };
        let r = e.fma(f, v[0], v[1], z, [0, 1, 2]);
        if neg && !f.is_nan(r) {
            r ^ f.sign()
        } else {
            r
        }
    })
}

pub unsafe fn f_half(c: &mut Cpu, o: &Op) -> bool {
    let k = o.imm;
    each(c, o, |e, f, v| {
        let r = if k & 8 != 0 {
            e.mul(f, v[0], v[1])
        } else {
            let (x, y) = (Env::default().open(f, v[0]), Env::default().open(f, v[1]));
            let y = Num { neg: y.neg != (k & 1 != 0), ..y };
            let plain = |n: &Num| matches!(n.c, Class::Num | Class::Zero);
            match e.sum(x, y) {
                Some(s) if k & 2 != 0 && plain(&x) && plain(&y) => e.pack(f, Num { e: s.e - 1, ..s }),
                _ if k & 1 != 0 => e.sub(f, v[0], v[1]),
                _ => e.add(f, v[0], v[1]),
            }
        };
        if k & 4 != 0 && !f.is_nan(r) {
            r ^ f.sign()
        } else {
            r
        }
    })
}
