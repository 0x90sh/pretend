//! Floating point (coprocessor 1): single, double, paired single and MIPS-3D.
//!
//! A register is the lower 8 bytes of a vector register. With 32-bit registers (FR = 0) the odd
//! registers are the upper halves of the even ones, so a double is contiguous in both modes.

use super::*;
use crate::arch::vr;
use crate::soft::{ex, Bad, Best, Class, Env, Fmt, Own, Round, D, S};
use crate::vec::VOp;

pub const FIR: u64 = 0x00f3_0000;

const NAN2008: u64 = 1 << 18;
const FS: u64 = 1 << 24;
const PLAIN: u64 = 0x0103_ffff;

pub fn fcsr(r: &Regs) -> u64 {
    let cc = r.r[FCC as usize];
    r.fcr | (cc & 1) << 23 | (cc >> 1 & 127) << 25
}

pub fn set_fcsr(r: &mut Regs, v: u64) {
    r.fcr = v & (PLAIN | 3 << 18);
    r.r[FCC as usize] = v >> 23 & 1 | (v >> 25 & 127) << 1
}

pub fn new_nan(c: &Cpu) -> bool {
    c.regs.fcr & NAN2008 != 0 || c.profile.feat & feat::R6 != 0
}

pub fn rounding(v: u64) -> Round {
    [Round::Even, Round::Zero, Round::Up, Round::Down][v as usize & 3]
}

fn env(c: &Cpu) -> Env {
    let new = new_nan(c);
    let flush = c.regs.fcr & FS != 0;
    let flush_in = flush && c.profile.feat & feat::R6 != 0;
    Env {
        round: rounding(c.regs.fcr),
        own: if new { Own::Top } else { Own::Rest },
        snan_top: !new,
        flush_out: flush,
        flush_in,
        ..Env::default()
    }
}

/// The order of the bits is inexact, underflow, overflow, divide by zero, invalid. A result flushed
/// because of FS reports nothing.
pub fn causes(e: u32) -> u64 {
    ((e & 1) << 4 | (e & 2) << 2 | e & 4 | (e & 8) >> 2 | (e & 16) >> 4) as u64
}

fn done(c: &mut Cpu, e: &Env) -> bool {
    let v = causes(e.ex);
    c.regs.fcr = c.regs.fcr & !(63 << 12) | v << 12;
    if v & c.regs.fcr >> 7 != 0 {
        c.fault = Some(FP_TRAP);
        return true;
    }
    c.regs.fcr |= v << 2;
    false
}

const UP_D: u32 = 8;
const UP_A: u32 = 9;
const UP_B: u32 = 10;
const UP_C: u32 = 11;
const PAIR: i64 = 1 << 12;

unsafe fn get(c: &Cpu, r: u8, f: Fmt, o: &Op, up: u32) -> u128 {
    let v = c.regs.v.get_unchecked(r as usize).0[0];
    (if f == D { v } else { v >> (32 * (o.imm >> up & 1)) & 0xffff_ffff }) as u128
}

unsafe fn put(c: &mut Cpu, r: u8, f: Fmt, o: &Op, v: u128) {
    let d = &mut c.regs.v.get_unchecked_mut(r as usize).0[0];
    if f == D {
        *d = v as u64
    } else {
        let s = 32 * (o.imm >> UP_D & 1);
        *d = *d & !(0xffff_ffff << s) | (v as u64) << s
    }
}

fn fmt(o: &Op) -> Fmt {
    if o.sz == 4 {
        S
    } else {
        D
    }
}

pub fn tiny(f: Fmt, v: u64) -> bool {
    v as u128 & f.inf() == 0 && !f.is_zero(v as u128)
}

/// Computes one value, or both halves of a pair. With the underflow trap enabled, an exact subnormal
/// result traps too (volume I, "Underflow Exception").
#[inline(always)]
unsafe fn each(c: &mut Cpu, o: &Op, mut f: impl FnMut(&mut Env, Fmt, [u128; 3]) -> u128) -> bool {
    let trap = c.regs.fcr >> 8 & 1 != 0;
    some(c, o, |e, t, v| {
        let r = f(e, t, v);
        if trap && tiny(t, r as u64) {
            e.ex |= ex::UNDERFLOW
        }
        r
    })
}

#[inline(always)]
unsafe fn some(c: &mut Cpu, o: &Op, mut f: impl FnMut(&mut Env, Fmt, [u128; 3]) -> u128) -> bool {
    let mut e = env(c);
    if o.imm & PAIR != 0 {
        let v = |r: u8, k: u32| (c.regs.v[r as usize].0[0] >> (32 * k) & 0xffff_ffff) as u128;
        let r = [0, 1].map(|k| f(&mut e, S, [v(o.a, k), v(o.b, k), v(o.c, k)]));
        if done(c, &e) {
            return true;
        }
        c.regs.v[o.d as usize].0[0] = r[0] as u64 | (r[1] as u64) << 32;
        return false;
    }
    let t = fmt(o);
    let v = [get(c, o.a, t, o, UP_A), get(c, o.b, t, o, UP_B), get(c, o.c, t, o, UP_C)];
    let r = f(&mut e, t, v);
    if done(c, &e) {
        return true;
    }
    put(c, o.d, t, o, r);
    false
}

pub unsafe fn f_two(c: &mut Cpu, o: &Op) -> bool {
    match o.imm & 3 {
        0 => each(c, o, |e, f, v| e.add(f, v[0], v[1])),
        1 => each(c, o, |e, f, v| e.sub(f, v[0], v[1])),
        2 => each(c, o, |e, f, v| e.mul(f, v[0], v[1])),
        _ => each(c, o, |e, f, v| e.div(f, v[0], v[1])),
    }
}

const fn one_in(f: Fmt) -> u128 {
    if f.m == 23 {
        0x3f80_0000
    } else {
        0x3ff0_0000_0000_0000
    }
}

pub unsafe fn f_one(c: &mut Cpu, o: &Op) -> bool {
    match o.imm & 7 {
        4 => each(c, o, |e, f, v| e.sqrt(f, v[0])),
        5 => each(c, o, |e, f, v| e.div(f, one_in(f), v[0])),
        _ => each(c, o, |e, f, v| {
            let r = e.sqrt(f, v[0]);
            e.div(f, one_in(f), r)
        }),
    }
}

/// a * b + c. imm: bit 0 subtracts, bit 1 negates the result, bit 2 fuses, in which case bit 0
/// negates the product.
pub unsafe fn f_madd(c: &mut Cpu, o: &Op) -> bool {
    let (sub, neg, once) = (o.imm & 1 != 0, o.imm & 2 != 0, o.imm & 4 != 0);
    each(c, o, |e, f, v| {
        if once {
            let a = if sub && !f.is_nan(v[0]) { v[0] ^ f.sign() } else { v[0] };
            return e.fma(f, a, v[1], v[2], [2, 0, 1]);
        }
        let p = e.mul(f, v[0], v[1]);
        let r = if sub { e.sub(f, p, v[2]) } else { e.add(f, p, v[2]) };
        if neg {
            r ^ f.sign()
        } else {
            r
        }
    })
}

pub unsafe fn f_3d(c: &mut Cpu, o: &Op) -> bool {
    let which = o.imm & 7;
    if which >= 2 {
        return each(c, o, |e, f, v| {
            let p = e.mul(f, v[0], v[1]);
            let r = e.sub(f, p, one_in(f));
            let r = if which == 3 { e.div(f, r, one_in(f) + (1 << f.m)) } else { r };
            r ^ f.sign()
        });
    }
    let mut e = env(c);
    let v = |r: u8, k: u32| (c.regs.v[r as usize].0[0] >> (32 * k) & 0xffff_ffff) as u128;
    let mut two = |r: u8| if which == 0 { e.add(S, v(r, 0), v(r, 1)) } else { e.mul(S, v(r, 0), v(r, 1)) };
    let r = [two(o.b), two(o.a)];
    if done(c, &e) {
        return true;
    }
    c.regs.v[o.d as usize].0[0] = r[0] as u64 | (r[1] as u64) << 32;
    false
}

pub fn test(e: &mut Env, f: Fmt, a: u128, b: u128, cond: u32) -> bool {
    match e.compare(f, a, b, cond & 8 != 0) {
        None => cond & 1 != 0,
        Some(o) => o.is_eq() && cond & 2 != 0 || o.is_lt() && cond & 4 != 0,
    }
}

pub unsafe fn f_cond(c: &mut Cpu, o: &Op) -> bool {
    let mut e = env(c);
    let cond = o.imm as u32 & 15;
    let plain = |f: Fmt, v: u128| if o.imm & 16 != 0 { v & !f.sign() } else { v };
    let r = if o.imm & PAIR != 0 {
        let v = |r: u8, k: u32| plain(S, (c.regs.v[r as usize].0[0] >> (32 * k) & 0xffff_ffff) as u128);
        [0, 1].map(|k| (test(&mut e, S, v(o.a, k), v(o.b, k), cond) as u64) << k).into_iter().sum()
    } else {
        let f = fmt(o);
        test(&mut e, f, plain(f, get(c, o.a, f, o, UP_A)), plain(f, get(c, o.b, f, o, UP_B)), cond) as u64
    };
    if done(c, &e) {
        return true;
    }
    reg!(c, o.d) = r;
    false
}

pub unsafe fn f_cmp(c: &mut Cpu, o: &Op) -> bool {
    let cond = o.imm as u32 & 31;
    some(c, o, |e, f, v| {
        let r = test(e, f, v[0], v[1], cond) != (cond & 16 != 0);
        if r {
            (1u128 << f.bits()) - 1
        } else {
            0
        }
    })
}

pub unsafe fn f_minmax(c: &mut Cpu, o: &Op) -> bool {
    let (max, size) = (o.imm & 1 != 0, o.imm & 2 != 0);
    some(c, o, |e, f, v| e.best(f, v[0], v[1], max, size, Best::Number))
}

pub unsafe fn f_to_int(c: &mut Cpu, o: &Op) -> bool {
    let mut e = env(c);
    if o.imm & 4 != 0 {
        e.round = rounding(o.imm as u64)
    }
    let f = fmt(o);
    let bits = if o.imm & 8 != 0 { 64 } else { 32 };
    let most = (1i128 << (bits - 1)) - 1;
    let v = match e.to_int(f, get(c, o.a, f, o, UP_A), bits, true, 0) {
        Ok(v) => v,
        Err(_) if !new_nan(c) => most,
        Err(Bad::Nan) => 0,
        Err(Bad::TooSmall) => -most - 1,
        Err(Bad::TooBig) => most,
    };
    if done(c, &e) {
        return true;
    }
    put(c, o.d, if bits == 64 { D } else { S }, o, v as u128 & ((1 << bits) - 1));
    false
}

pub unsafe fn f_from_int(c: &mut Cpu, o: &Op) -> bool {
    let mut e = env(c);
    if o.imm & PAIR != 0 {
        let v = c.regs.v[o.a as usize].0[0];
        let r = [0, 1].map(|k| e.from_int(S, (v >> (32 * k)) as i32 as i128, 0));
        if done(c, &e) {
            return true;
        }
        c.regs.v[o.d as usize].0[0] = r[0] as u64 | (r[1] as u64) << 32;
        return false;
    }
    let f = fmt(o);
    let v =
        if o.imm & 8 != 0 { get(c, o.a, D, o, UP_A) as i64 as i128 } else { get(c, o.a, S, o, UP_A) as i32 as i128 };
    let r = e.from_int(f, v, 0);
    if done(c, &e) {
        return true;
    }
    put(c, o.d, f, o, r);
    false
}

pub unsafe fn f_round(c: &mut Cpu, o: &Op) -> bool {
    each(c, o, |e, f, v| e.round_int(f, v[0]))
}

pub fn class(f: Fmt, v: u128) -> u32 {
    let n = Env::default().open(f, v);
    let k = match n.c {
        Class::Nan => return 1 << !n.sig as u32,
        Class::Inf => 2,
        Class::Num if v & f.inf() != 0 => 3,
        Class::Num => 4,
        Class::Zero => 5,
    };
    1 << if n.neg { k } else { k + 4 }
}

pub unsafe fn f_class(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let r = class(f, get(c, o.a, f, o, UP_A));
    put(c, o.d, f, o, r as u128);
    false
}

pub unsafe fn f_convert(c: &mut Cpu, o: &Op) -> bool {
    let (to, from) = if o.sz == 4 { (S, D) } else { (D, S) };
    let mut e = env(c);
    let r = e.convert(from, to, get(c, o.a, from, o, UP_A));
    if c.regs.fcr >> 8 & 1 != 0 && tiny(to, r as u64) {
        e.ex |= ex::UNDERFLOW
    }
    if done(c, &e) {
        return true;
    }
    put(c, o.d, to, o, r);
    false
}

pub unsafe fn f_ps(c: &mut Cpu, o: &Op) -> bool {
    let mut e = env(c);
    let v = c.regs.v[o.a as usize].0[0];
    let r = [0, 1]
        .map(|k| e.to_int(S, (v >> (32 * k) & 0xffff_ffff) as u128, 32, true, 0).unwrap_or(0x7fff_ffff) as u32 as u64);
    if done(c, &e) {
        return true;
    }
    c.regs.v[o.d as usize].0[0] = r[0] | r[1] << 32;
    false
}

pub unsafe fn f_pick(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (c.regs.v[o.a as usize].0[0], c.regs.v[o.b as usize].0[0]);
    let r = if reg!(c, o.c) & 7 == 0 {
        a
    } else if reg!(c, o.c) & 7 != 4 {
        return false;
    } else if c.regs.big() {
        a << 32 | b >> 32
    } else {
        b << 32 | a >> 32
    };
    c.regs.v[o.d as usize].0[0] = r;
    false
}

pub unsafe fn cfc1(c: &mut Cpu, o: &Op) -> bool {
    let v = c.regs.fcr;
    let v = match o.imm {
        0 => FIR,
        25 => reg!(c, o.a),
        26 => v & 0x3_f07c,
        28 => v & 0xf83 | v >> 22 & 4,
        _ => fcsr(&c.regs) | if c.profile.feat & feat::R6 != 0 { 3 << 18 } else { 0 },
    };
    reg!(c, o.d) = if c.regs.bits == 32 { v as u32 as u64 } else { v as u32 as i32 as i64 as u64 };
    false
}

pub unsafe fn ctc1(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a);
    let old = c.regs.fcr;
    let r6 = c.profile.feat & feat::R6 != 0;
    let mut cc = reg!(c, FCC);
    let bad = match o.imm {
        25 => 0xffff_ff00,
        26 | 28 if !r6 => 0x7c_0000,
        _ => 0,
    };
    if v as u32 & bad != 0 {
        return false;
    }
    c.regs.fcr = match o.imm {
        25 => {
            cc = v & 255;
            old
        }
        26 => old & !0x3_f07c | v & 0x3_f07c,
        28 => old & !(0xf83 | FS) | v & 0xf83 | (v & 4) << 22,
        _ => {
            cc = v >> 23 & 1 | (v >> 25 & 127) << 1;
            old & !PLAIN | v & PLAIN
        }
    };
    reg!(c, o.d) = if r6 { 0 } else { cc };
    if c.regs.fcr >> 12 & (c.regs.fcr >> 7 | 32) & 63 != 0 {
        c.fault = Some(FP_TRAP);
        return true;
    }
    false
}

const D_AB: u8 = arg::of(arg::VV, arg::V, arg::V, arg::NO);
const D_A: u8 = arg::of(arg::VV, arg::V, arg::NO, arg::NO);
const D_ABC: u8 = arg::of(arg::VV, arg::V, arg::V, arg::V);

fn fr(l: &Lifter) -> bool {
    l.mode & own::FR != 0
}

fn at(l: &Lifter, i: u32) -> (u8, u8) {
    if fr(l) {
        (vr(i as u8), 0)
    } else {
        (vr(i as u8 & !1), i as u8 & 1)
    }
}

fn whole_at(l: &Lifter, i: u32) -> u8 {
    vr(if fr(l) { i as u8 } else { i as u8 & !1 })
}

pub fn unit(l: &mut Lifter) -> bool {
    if l.mode & own::NO_FP != 0 {
        l.raise(why::NO_UNIT);
        return false;
    }
    true
}

fn take(l: &mut Lifter, d: u8, (v, up): (u8, u8)) {
    let o = l.op(K::V, 16, d, v, ZERO);
    (o.v, o.imm) = (VOp::Pextrd as u16, up as i64)
}

fn give(l: &mut Lifter, (v, up): (u8, u8), r: u8) {
    let o = l.op(K::V, 16, v, v, r);
    (o.v, o.imm) = (VOp::Pinsrd as u16, up as i64)
}

fn take8(l: &mut Lifter, d: u8, v: u8) {
    l.from_vec(d, v, false)
}

fn give8(l: &mut Lifter, v: u8, r: u8) {
    let o = l.op(K::V, 16, v, v, r);
    o.v = VOp::Pinsrq as u16
}

fn get_n(l: &mut Lifter, sz: u8, d: u8, i: u32) {
    if sz == 4 {
        take(l, d, at(l, i))
    } else {
        take8(l, d, whole_at(l, i))
    }
}

fn put_n(l: &mut Lifter, sz: u8, i: u32, r: u8) {
    if sz == 4 {
        give(l, at(l, i), r)
    } else {
        give8(l, whole_at(l, i), r)
    }
}

pub fn code_bit(l: &mut Lifter, d: u8, cc: u32) {
    l.opi(K::Shr, 8, d, FCC, cc as i64);
    l.opi(K::And, 8, d, d, 1);
}

fn set_codes(l: &mut Lifter, cc: u32, n: u32) {
    let m = (1i64 << n) - 1;
    l.opi(K::And, 8, T1, FCC, !(m << cc) & 255);
    l.opi(K::Shl, 8, T0, T0, cc as i64);
    l.op(K::Or, 8, FCC, T1, T0);
}

pub fn memory(l: &mut Lifter, op: u32, t: u32, a: u8, imm: i64) -> Done {
    if !unit(l) {
        return Done::Break;
    }
    let sz = if op & 4 == 0 { 4 } else { 8 };
    if op & 8 == 0 {
        let (a, imm) = mem(l, sz, a, imm);
        l.read(sz, false, T0, a, imm);
        put_n(l, sz, t, T0)
    } else {
        let (a, imm) = mem(l, sz, a, imm);
        get_n(l, sz, T0, t);
        l.write(sz, T0, a, imm, T4)
    }
    Done::Next
}

struct Regs3 {
    d: u32,
    a: u32,
    b: u32,
}

fn calc(l: &mut Lifter, f: F, sz: u8, r: &Regs3, two: bool, imm: i64) {
    let one = |l: &Lifter, i: u32, up: u32| {
        if sz == 4 {
            let (v, h) = at(l, i);
            (v, (h as i64) << up)
        } else {
            (whole_at(l, i), 0)
        }
    };
    let ((d, x), (a, y), (b, z)) = (one(l, r.d, UP_D), one(l, r.a, UP_A), one(l, r.b, UP_B));
    let o = l.call(
        f.number(),
        if two { D_AB } else { D_A },
        d,
        a,
        if two { b } else { ZERO },
        imm | x | y | if two { z } else { 0 },
    );
    (o.sz, o.im) = (sz, true)
}

fn change(l: &mut Lifter, f: F, sz: u8, d: (u8, bool), a: (u8, bool), ids: (u32, u32), imm: i64) {
    let one = |l: &Lifter, small: bool, i: u32, up: u32| {
        if small {
            let (v, h) = at(l, i);
            (v, (h as i64) << up)
        } else {
            (whole_at(l, i), 0)
        }
    };
    let ((vd, x), (va, y)) = (one(l, d.1, ids.0, UP_D), one(l, a.1, ids.1, UP_A));
    let o = l.call(f.number(), D_A, vd, va, ZERO, imm | x | y);
    (o.sz, o.im) = (sz, true)
}

pub fn cop1(l: &mut Lifter, p: &Place, w: u32, bad_next: bool) -> Done {
    let (s, t, d, sa, f) = (w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63);
    if !unit(l) {
        return Done::Break;
    }
    let wide = l.word() == 8;
    let new = r6(l);
    let to = cut(l, p.next.wrapping_add(((w as i16 as i64) << p.shift) as u64));
    match s {
        0 => {
            take(l, T0, at(l, d));
            w32(l, wr(t), T0)
        }
        1 if wide => take8(l, wr(t), whole_at(l, d)),
        2 | 6 => {
            if s == 2 {
                l.call(F::cfc1.number(), RR, wr(t), FCC, ZERO, d as i64);
            } else if matches!(d, 25 | 26 | 28 | 31) && !(new && d == 25) {
                let o = l.call(F::ctc1.number(), arg::of(arg::R, arg::R, arg::NO, arg::R), FCC, rd(t), ZERO, d as i64);
                (o.c, o.im) = (FCC, true)
            }
        }
        3 => {
            let (v, _) = at(l, d);
            take(l, T0, (v, 1));
            w32(l, wr(t), T0)
        }
        4 => give(l, at(l, d), rd(t)),
        5 if wide => give8(l, whole_at(l, d), rd(t)),
        7 => {
            let (v, _) = at(l, d);
            give(l, (v, 1), rd(t))
        }
        8 if !new => {
            code_bit(l, COND, t >> 2);
            return branch(l, p, t, to);
        }
        9 | 10 if !new => {
            let (n, cc) = (if s == 9 { 2 } else { 4 }, t >> 2);
            if t & 2 != 0 || cc % n != 0 {
                return invalid(l);
            }
            let m = (1i64 << n) - 1;
            l.opi(K::Shr, 8, T0, FCC, cc as i64);
            l.opi(K::And, 8, T0, T0, m);
            l.is_imm(5, 8, COND, T0, if t & 1 == 1 { 0 } else { m });
            return jump(l, p, Some(COND), to, How::Slot, Flow::Jump, false);
        }
        9 | 13 if new => {
            get_n(l, 4, T0, t);
            if fr(l) {
                take8(l, T0, whole_at(l, t))
            }
            l.opi(K::And, 8, COND, T0, 1);
            if s == 9 {
                l.opi(K::Xor, 8, COND, COND, 1);
            }
            return jump(l, p, Some(COND), to, How::Slot, Flow::Jump, bad_next);
        }
        11 | 15 | 24..=31 => return msa::branch(l, p, s, t, to),
        16 | 17 => return number(l, w),
        20 | 21 => {
            let long = s == 21;
            if long && !fr(l) {
                return invalid(l);
            }
            match f {
                0x20 | 0x21 if t == 0 => {
                    let sz = if f == 0x20 { 4 } else { 8 };
                    if sz == 8 && !fr(l) && sa & 1 != 0 {
                        return invalid(l);
                    }
                    change(l, F::f_from_int, sz, (0, sz == 4), (0, !long), (sa, d), (long as i64) << 3)
                }
                0x26 if !new && t == 0 && !long && fr(l) => {
                    let o = l.call(F::f_from_int.number(), D_A, whole_at(l, sa), whole_at(l, d), ZERO, PAIR);
                    o.im = true
                }
                0..=0x1f if new && (f & 16 == 0 || matches!(f & 7, 1..=3)) => {
                    calc(l, F::f_cmp, if long { 8 } else { 4 }, &Regs3 { d: sa, a: d, b: t }, true, f as i64)
                }
                _ => return invalid(l),
            }
        }
        22 if !new => return pair(l, w),
        _ => return invalid(l),
    }
    Done::Next
}

fn branch(l: &mut Lifter, p: &Place, t: u32, to: u64) -> Done {
    if t & 1 == 0 {
        l.opi(K::Xor, 8, COND, COND, 1);
    }
    jump(l, p, Some(COND), to, if t & 2 != 0 { How::Likely } else { How::Slot }, Flow::Jump, false)
}

fn number(l: &mut Lifter, w: u32) -> Done {
    let (t, s, d, f) = (w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63);
    let sz: u8 = if w >> 21 & 1 == 0 { 4 } else { 8 };
    let new = r6(l);
    // reserved fields are only checked since Release 6
    let z = !new || t == 0;
    let r = Regs3 { d, a: s, b: t };
    let odd = sz == 8 && !fr(l);
    let bad = |all: u32| odd && all & 1 != 0;
    match f {
        0..=3 => {
            if bad(t | s | d) {
                return invalid(l);
            }
            calc(l, F::f_two, sz, &r, true, f as i64)
        }
        4 | 0x15 | 0x16 if z && (f == 4 || !new) => {
            if bad(s | d) {
                return invalid(l);
            }
            calc(l, F::f_one, sz, &r, false, if f == 4 { 4 } else { f as i64 - 0x10 })
        }
        5..=7 if z => {
            if bad(s | d) {
                return invalid(l);
            }
            get_n(l, sz, T0, s);
            let sign = 1i64 << (sz as u32 * 8 - 1);
            match f {
                5 => _ = l.opi(K::And, sz, T0, T0, !sign),
                7 => _ = l.opi(K::Xor, sz, T0, T0, sign),
                _ => {}
            }
            put_n(l, sz, d, T0)
        }
        8..=0xf | 0x24 | 0x25 if z => {
            let long = if f < 16 { f < 12 } else { f == 0x25 };
            if long && !fr(l) || bad(s) {
                return invalid(l);
            }
            let how = if f < 16 { f as i64 & 3 | 4 } else { 0 };
            change(l, F::f_to_int, sz, (0, !long), (0, sz == 4), (d, s), how | (long as i64) << 3)
        }
        0x10 | 0x14 | 0x17 if new => {
            get_n(l, sz, T0, s);
            get_n(l, sz, T1, t);
            if f == 0x10 {
                get_n(l, sz, T2, d);
                l.opi(K::And, 8, T2, T2, 1);
                l.pick(8, T0, T2, T1, T0)
            } else {
                l.opi(K::And, 8, T2, T1, 1);
                let (yes, no) = if f == 0x14 { (ZERO, T0) } else { (T0, ZERO) };
                l.pick(8, T0, T2, yes, no)
            }
            put_n(l, sz, d, T0)
        }
        0x11..=0x13 if !new => {
            if bad(s | d) {
                return invalid(l);
            }
            get_n(l, sz, T0, s);
            get_n(l, sz, T1, d);
            match f {
                0x11 => {
                    code_bit(l, T2, t >> 2);
                    let (yes, no) = if t & 1 == 1 { (T0, T1) } else { (T1, T0) };
                    l.pick(8, T0, T2, yes, no)
                }
                0x12 => l.pick(l.word(), T2, rd(t), T1, T0),
                _ => l.pick(l.word(), T2, rd(t), T0, T1),
            }
            if f != 0x11 {
                l.is_imm(4, l.word(), T2, rd(t), 0);
                let (yes, no) = if f == 0x12 { (T0, T1) } else { (T1, T0) };
                l.pick(8, T0, T2, yes, no)
            }
            put_n(l, sz, d, T0)
        }
        0x18 | 0x19 if new => {
            let one = |l: &Lifter, i: u32, up: u32| {
                if sz == 4 {
                    let (v, h) = at(l, i);
                    (v, (h as i64) << up)
                } else {
                    (whole_at(l, i), 0)
                }
            };
            let ((vd, x), (va, y), (vb, z)) = (one(l, d, UP_D), one(l, s, UP_A), one(l, t, UP_B));
            let o = l.call(F::f_madd.number(), D_ABC, vd, va, vb, 4 | f as i64 & 1 | x | y | z | x << 3);
            (o.sz, o.c, o.im) = (sz, vd, true)
        }
        0x1a if new && t == 0 => calc(l, F::f_round, sz, &r, false, 0),
        0x1b if new && t == 0 => calc(l, F::f_class, sz, &r, false, 0),
        0x1c..=0x1f if new => calc(l, F::f_minmax, sz, &r, true, (f as i64 >> 1 & 1) | (f as i64 & 1) << 1),
        0x1c | 0x1f if !new && fr(l) => calc(l, F::f_3d, sz, &r, true, if f == 0x1c { 2 } else { 3 }),
        0x1d | 0x1e if !new && fr(l) => calc(l, F::f_one, sz, &r, false, if f == 0x1d { 5 } else { 6 }),
        0x20 | 0x21 if z && (f == 0x20) != (sz == 4) => {
            if !fr(l) && (if sz == 4 { d } else { s }) & 1 != 0 {
                return invalid(l);
            }
            change(l, F::f_convert, if sz == 4 { 8 } else { 4 }, (0, sz == 8), (0, sz == 4), (d, s), 0)
        }
        0x26 if !new && sz == 4 && fr(l) => join(l, d, (s, 0), (t, 0)),
        0x30..=0x3f if !new => {
            if bad(s | t) {
                return invalid(l);
            }
            condition(l, sz, s, t, f as i64 & 15 | (d as i64 & 1) << 4, d >> 2)
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn condition(l: &mut Lifter, sz: u8, s: u32, t: u32, imm: i64, cc: u32) {
    let one = |l: &Lifter, i: u32, up: u32| {
        if sz == 4 {
            let (v, h) = at(l, i);
            (v, (h as i64) << up)
        } else {
            (whole_at(l, i), 0)
        }
    };
    let ((a, y), (b, z)) = (one(l, s, UP_A), one(l, t, UP_B));
    let o = l.call(F::f_cond.number(), crate::arch::RVV, T0, a, b, imm | y | z);
    (o.sz, o.im) = (sz, true);
    set_codes(l, cc, 1)
}

fn join(l: &mut Lifter, d: u32, up: (u32, u8), low: (u32, u8)) {
    take(l, T0, (vr(up.0 as u8), up.1));
    take(l, T1, (vr(low.0 as u8), low.1));
    l.opi(K::Shl, 8, T0, T0, 32);
    l.op(K::Or, 8, T0, T0, T1);
    give8(l, vr(d as u8), T0)
}

fn pair(l: &mut Lifter, w: u32) -> Done {
    let (t, s, d, f) = (w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63);
    if !fr(l) {
        return invalid(l);
    }
    let (vd, va, vb) = (vr(d as u8), vr(s as u8), vr(t as u8));
    let call = |l: &mut Lifter, f: F, two: bool, imm: i64| {
        l.call(f.number(), if two { D_AB } else { D_A }, vd, va, if two { vb } else { ZERO }, imm | PAIR).im = true
    };
    match f {
        0..=2 => call(l, F::f_two, true, f as i64),
        5..=7 => {
            take8(l, T0, va);
            const SIGNS: i64 = 0x8000_0000_8000_0000u64 as i64;
            match f {
                5 => _ = l.opi(K::And, 8, T0, T0, !SIGNS),
                7 => _ = l.opi(K::Xor, 8, T0, T0, SIGNS),
                _ => {}
            }
            give8(l, vd, T0)
        }
        0x11 => {
            let cc = t >> 2;
            if cc & 1 != 0 {
                return invalid(l);
            }
            let on = t & 1 == 1;
            for h in 0..2 {
                take(l, T0, (va, h));
                take(l, T1, (vd, h));
                code_bit(l, T2, cc + h as u32);
                let (yes, no) = if on { (T0, T1) } else { (T1, T0) };
                l.pick(8, if h == 0 { T3 } else { T0 }, T2, yes, no)
            }
            l.opi(K::Shl, 8, T0, T0, 32);
            l.op(K::Or, 8, T0, T0, T3);
            give8(l, vd, T0)
        }
        0x12 | 0x13 => {
            take8(l, T0, va);
            take8(l, T1, vd);
            let word = l.word();
            l.is_imm(4, word, T2, rd(t), 0);
            let (yes, no) = if f == 0x12 { (T0, T1) } else { (T1, T0) };
            l.pick(8, T0, T2, yes, no);
            give8(l, vd, T0)
        }
        0x18 | 0x1a => call(l, F::f_3d, true, if f == 0x18 { 0 } else { 1 }),
        0x1c | 0x1f => call(l, F::f_3d, true, if f == 0x1c { 2 } else { 3 }),
        0x1d | 0x1e => call(l, F::f_one, false, if f == 0x1d { 5 } else { 6 }),
        0x20 | 0x28 => {
            take(l, T0, (va, (f == 0x20) as u8));
            give(l, (vd, 0), T0)
        }
        0x24 => call(l, F::f_ps, false, 0),
        0x2c..=0x2f => join(l, d, (s, (f >> 1 & 1) as u8), (t, (f & 1) as u8)),
        0x30..=0x3f if d >> 2 & 1 == 0 => {
            let o =
                l.call(F::f_cond.number(), crate::arch::RVV, T0, va, vb, f as i64 & 15 | (d as i64 & 1) << 4 | PAIR);
            o.im = true;
            set_codes(l, d >> 2, 2)
        }
        _ => return invalid(l),
    }
    Done::Next
}

pub fn cop1x(l: &mut Lifter, w: u32) -> Done {
    let (r, t, s, d, f) = (w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63);
    if !unit(l) {
        return Done::Break;
    }
    let word = l.word();
    match f {
        0 | 1 | 5 | 8 | 9 | 0xd => {
            let sz = if f & 5 == 0 { 4 } else { 8 };
            if f & 7 == 5 && !fr(l) {
                return invalid(l);
            }
            let i = if f & 8 == 0 { d } else { s };
            if sz == 8 && !fr(l) && i & 1 != 0 {
                return invalid(l);
            }
            l.op(K::Lea, word, TA, rd(r), rd(t));
            if f & 7 == 5 {
                l.opi(K::And, word, TA, TA, !7);
            } else if !loose(l) {
                l.check_aligned(TA, sz)
            }
            if f & 8 == 0 {
                l.read(sz, false, T0, TA, 0);
                put_n(l, sz, d, T0)
            } else {
                get_n(l, sz, T0, s);
                l.write(sz, T0, TA, 0, T4)
            }
        }
        0xf => {}
        0x1e if fr(l) => {
            let o = l.call(
                F::f_pick.number(),
                arg::of(arg::VV, arg::V, arg::V, arg::R),
                vr(d as u8),
                vr(s as u8),
                vr(t as u8),
                0,
            );
            o.c = rd(r)
        }
        0x20.. => {
            let sz = match f & 7 {
                0 => 4,
                1 | 6 => 8,
                _ => return invalid(l),
            };
            let two = f & 7 == 6;
            if two && !fr(l) || sz == 8 && !fr(l) && (r | t | s | d) & 1 != 0 {
                return invalid(l);
            }
            let one = |l: &Lifter, i: u32, up: u32| {
                if sz == 4 {
                    let (v, h) = at(l, i);
                    (v, (h as i64) << up)
                } else {
                    (whole_at(l, i), 0)
                }
            };
            let ((vd, x), (va, y), (vb, z), (vc, u)) =
                (one(l, d, UP_D), one(l, s, UP_A), one(l, t, UP_B), one(l, r, UP_C));
            let o = l.call(
                F::f_madd.number(),
                D_ABC,
                vd,
                va,
                vb,
                f as i64 >> 3 & 3 | x | y | z | u | if two { PAIR } else { 0 },
            );
            (o.sz, o.c, o.im) = (sz, vc, true)
        }
        _ => return invalid(l),
    }
    Done::Next
}
