//! Binary floating point: 32 and 64-bit numbers in one register, 128-bit numbers in two. Hexadecimal
//! and decimal floating point are recognized but not implemented.

use super::*;
use crate::soft::{ex, Bad, Env, Fmt, Round, D, Q, S};

/// The implemented bits, from the left: masks, flags, data exception code, decimal and binary
/// rounding mode.
const FPC: u64 = 0xfcfc_ff77;

fn valid_fpc(v: u64) -> bool {
    v as u32 as u64 & !FPC == 0 && !matches!(v & 7, 4..=6)
}

fn usual(c: &Cpu) -> Round {
    match c.regs.fcr & 7 {
        0 => Round::Even,
        1 => Round::Zero,
        2 => Round::Up,
        3 => Round::Down,
        _ => Round::Odd,
    }
}

pub(super) fn rounding(c: &Cpu, m: u32) -> Round {
    match m & 7 {
        0 => usual(c),
        1 => Round::Away,
        3 => Round::Odd,
        4 => Round::Even,
        5 => Round::Zero,
        6 => Round::Up,
        _ => Round::Down,
    }
}

pub(super) fn known_rounding(m: u32) -> bool {
    matches!(m, 0 | 1 | 3..=7)
}

pub(super) fn env(c: &Cpu, round: Round) -> Env {
    let f = c.regs.fcr;
    Env {
        round,
        tiny_before: true,
        loose: f & 0x0800_0000 == 0 && f & 0x8_0000 != 0,
        up: f >> 27 & 31 != 0,
        ..Env::default()
    }
}

fn reversed(e: u32) -> u64 {
    (0..5).fold(0, |v, i| v | (e as u64 >> i & 1) << (4 - i))
}

/// Records the exceptions of an instruction. If one of them is enabled, the instruction has no
/// effect besides reporting the reason.
pub(super) fn note(c: &mut Cpu, e: u32) -> Res {
    if e & ex::FIVE == 0 {
        return Ok(());
    }
    let new = reversed(e);
    let hit = new & c.regs.fcr >> 27;
    if hit != 0 {
        let inexact = if e & ex::INEXACT == 0 {
            0
        } else if e & ex::UP != 0 {
            0xc
        } else {
            8
        };
        let dxc = match () {
            _ if hit & 16 != 0 => 0x80,
            _ if hit & 8 != 0 => 0x40,
            _ if hit & 4 != 0 => 0x20 | inexact,
            _ if hit & 2 != 0 => 0x10 | inexact,
            _ => inexact,
        };
        c.regs.fcr = c.regs.fcr & !0xff00 | (dxc as u64) << 8;
        return Err(data(dxc));
    }
    c.regs.fcr |= new << 19;
    Ok(())
}

fn done(c: &mut Cpu, r: Res) -> bool {
    match r {
        Ok(()) => false,
        Err(f) => fail(c, f),
    }
}

pub unsafe fn set_fpc(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a);
    let r = match o.imm {
        0 if valid_fpc(v) => {
            c.regs.fcr = v as u32 as u64;
            Ok(())
        }
        // SFASR signals the flags recorded so far under the new masks
        3 if valid_fpc(v) => {
            let old = c.regs.fcr >> 19 & 31;
            c.regs.fcr = v as u32 as u64 | old << 19;
            let hit = old & v >> 27;
            let inexact = if old & 1 != 0 { 8 } else { 0 };
            let dxc = match () {
                _ if hit & 16 != 0 => 0x83,
                _ if hit & 8 != 0 => 0x43,
                _ if hit & 4 != 0 => 0x23 | inexact,
                _ if hit & 2 != 0 => 0x13 | inexact,
                _ if hit != 0 => 0x0b,
                _ => 0,
            };
            if dxc != 0 {
                c.regs.fcr = c.regs.fcr & !0xff00 | (dxc as u64) << 8;
                Err(data(dxc))
            } else {
                Ok(())
            }
        }
        1 if v as u8 & 0xf8 == 0 && !matches!(v & 7, 4..=6) => {
            c.regs.fcr = c.regs.fcr & !7 | v & 7;
            Ok(())
        }
        2 => {
            c.regs.fcr = c.regs.fcr & !0x70 | (v & 7) << 4;
            Ok(())
        }
        _ => Err(SPEC),
    };
    done(c, r)
}

pub(super) fn float_control(l: &mut Lifter, i: I) -> Done {
    let e = l.rs(i);
    match i.b(8, 8) {
        0x9c => {
            l.call(F::get_fpc.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), T0, 0, 0, 0);
            l.store_to(4, T0, e)
        }
        0x9d => {
            l.load_from(4, false, T0, e);
            l.call(F::set_fpc.number(), arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, T0, ZERO, 0).im = true
        }
        0xbd => {
            l.load_from(4, false, T0, e);
            l.call(F::set_fpc.number(), arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, T0, ZERO, 3).im = true
        }
        op => {
            let at = l.whole(e, TA);
            let at = if op == 0x99 { l.opi(K::And, 8, T0, at, 3).d } else { at };
            l.call(
                F::set_fpc.number(),
                arg::of(arg::NO, arg::R, arg::NO, arg::NO),
                ZERO,
                at,
                ZERO,
                if op == 0xb9 { 2 } else { 1 },
            )
            .im = true
        }
    }
    Done::Next
}

pub unsafe fn get_fpc(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = c.regs.fcr;
    false
}

fn fmt(o: &Op) -> Fmt {
    if o.sz == 4 {
        S
    } else {
        D
    }
}

fn take(c: &Cpu, r: u8, f: Fmt) -> u128 {
    let v = c.regs.v[r as usize].0[1];
    if f == D {
        v as u128
    } else {
        (v >> 32) as u128
    }
}

fn give(c: &mut Cpu, r: u8, f: Fmt, v: u128) {
    let d = &mut c.regs.v[r as usize].0[1];
    *d = if f == D { v as u64 } else { *d as u32 as u64 | (v as u64) << 32 }
}

fn take_pair(c: &Cpu, r: u8) -> u128 {
    (c.regs.v[r as usize].0[1] as u128) << 64 | c.regs.v[r as usize + 2].0[1] as u128
}

fn give_pair(c: &mut Cpu, r: u8, v: u128) {
    c.regs.v[r as usize].0[1] = (v >> 64) as u64;
    c.regs.v[r as usize + 2].0[1] = v as u64
}

pub(super) fn class_cc(f: Fmt, v: u128) -> u64 {
    if f.is_nan(v) {
        3
    } else if f.is_zero(v) {
        0
    } else {
        2 - (v & f.sign() != 0) as u64
    }
}

pub unsafe fn fp_two(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let round = usual(c);
    let mut e = env(c, round);
    let (a, b) = (take(c, o.a, f), take(c, o.b, f));
    let v = match o.imm {
        0 => e.add(f, a, b),
        1 => e.sub(f, a, b),
        2 => e.mul(f, a, b),
        3 => e.div(f, a, b),
        _ => {
            let (a, b) = (e.widened(S, D, a), e.widened(S, D, b));
            e.mul(D, a, b)
        }
    };
    if let Err(f) = note(c, e.ex) {
        return fail(c, f);
    }
    give(c, o.d, if o.imm == 4 { D } else { f }, v);
    false
}

trait Widen {
    fn widened(&mut self, from: Fmt, to: Fmt, v: u128) -> u128;
}

impl Widen for Env {
    fn widened(&mut self, from: Fmt, to: Fmt, v: u128) -> u128 {
        if from.is_nan(v) {
            let neg = if v & from.sign() != 0 { to.sign() } else { 0 };
            return neg | to.inf() | (v & (from.sign() - 1) & !from.inf()) << (to.m - from.m);
        }
        Env::default().convert(from, to, v)
    }
}

pub unsafe fn fp_one(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let round = usual(c);
    let mut e = env(c, round);
    let a = take(c, o.a, f);
    let v = if o.imm == 0 { e.sqrt(f, a) } else { e.convert(f, f, a) };
    if let Err(f) = note(c, e.ex) {
        return fail(c, f);
    }
    give(c, o.d, f, v);
    false
}

/// a * b + d. An invalid product (infinity times zero) takes precedence over a quiet NaN in d.
pub(super) fn fused(e: &mut Env, f: Fmt, a: u128, b: u128, d: u128) -> u128 {
    let never = f.is_inf(a) && f.is_zero(b) || f.is_zero(a) && f.is_inf(b);
    if never && f.is_nan(d) && d >> (f.m - 1) & 1 == 1 {
        return e.mul(f, a, b);
    }
    e.fma(f, a, b, d, [0, 1, 2])
}

pub unsafe fn fp_fma(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let round = usual(c);
    let mut e = env(c, round);
    let d = take(c, o.d, f);
    let d = if o.imm == 1 && !f.is_nan(d) { d ^ f.sign() } else { d };
    let v = fused(&mut e, f, take(c, o.a, f), take(c, o.b, f), d);
    if let Err(f) = note(c, e.ex) {
        return fail(c, f);
    }
    give(c, o.d, f, v);
    false
}

pub(super) fn order_cc(o: Option<std::cmp::Ordering>) -> u64 {
    match o {
        Some(std::cmp::Ordering::Equal) => 0,
        Some(std::cmp::Ordering::Less) => 1,
        Some(std::cmp::Ordering::Greater) => 2,
        None => 3,
    }
}

pub unsafe fn fp_compare(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let mut e = env(c, Round::Even);
    let r = order_cc(e.compare(f, take(c, o.a, f), take(c, o.b, f), o.imm == 1));
    if let Err(f) = note(c, e.ex) {
        return fail(c, f);
    }
    reg!(c, o.d) = r;
    false
}

pub(super) fn class_bit(f: Fmt, v: u128) -> u64 {
    let e = v & f.inf();
    let k = match () {
        _ if f.is_zero(v) => 0,
        _ if f.is_nan(v) && v >> (f.m - 1) & 1 == 1 => 4,
        _ if f.is_nan(v) => 5,
        _ if f.is_inf(v) => 3,
        _ if e == 0 => 2,
        _ => 1,
    };
    0x800 >> (2 * k) >> (v & f.sign() != 0) as u32
}

pub unsafe fn fp_class(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    reg!(c, o.d) = (class_bit(f, take(c, o.a, f)) & reg!(c, o.b) != 0) as u64;
    false
}

pub(super) fn to_whole(e: &mut Env, f: Fmt, v: u128, bits: u32, signed: bool) -> (u64, u64) {
    let least = if signed { 1u64 << (bits - 1) } else { 0 };
    let most = if signed { least - 1 } else { !0 >> (64 - bits) };
    match e.to_int(f, v, bits, signed, 0) {
        Ok(n) => (n as u64 & !0 >> (64 - bits), class_cc(f, v)),
        Err(Bad::TooBig) => (most, 3),
        Err(_) => (least, 3),
    }
}

const QUIET: i64 = 16;
const UNSIGNED: i64 = 32;
const WIDE: i64 = 64;

pub unsafe fn fp_to_int(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let round = rounding(c, o.imm as u32);
    let mut e = env(c, round);
    let (v, cc) = to_whole(&mut e, f, take(c, o.a, f), if o.imm & WIDE != 0 { 64 } else { 32 }, o.imm & UNSIGNED == 0);
    if o.imm & QUIET != 0 {
        e.ex &= !ex::INEXACT
    }
    if let Err(f) = note(c, e.ex) {
        return fail(c, f);
    }
    c.regs.fsr = cc;
    reg!(c, o.d) = v;
    false
}

pub unsafe fn take_cc(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = std::mem::take(&mut c.regs.fsr);
    false
}

fn whole_of(c: &Cpu, r: u8, how: i64) -> i128 {
    let v = c.regs.r[r as usize];
    match (how & WIDE != 0, how & UNSIGNED != 0) {
        (true, true) => v as i128,
        (true, false) => v as i64 as i128,
        (false, true) => v as u32 as i128,
        (false, false) => v as i32 as i128,
    }
}

pub unsafe fn fp_from_int(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let round = rounding(c, o.imm as u32);
    let mut e = env(c, round);
    let v = e.from_int(f, whole_of(c, o.a, o.imm), 0);
    if o.imm & QUIET != 0 {
        e.ex &= !ex::INEXACT
    }
    if let Err(f) = note(c, e.ex) {
        return fail(c, f);
    }
    give(c, o.d, f, v);
    false
}

pub unsafe fn fp_convert(c: &mut Cpu, o: &Op) -> bool {
    let from = fmt(o);
    let to = if from == S { D } else { S };
    let round = rounding(c, o.imm as u32);
    let mut e = env(c, round);
    let v = e.convert(from, to, take(c, o.a, from));
    if o.imm & QUIET != 0 {
        e.ex &= !ex::INEXACT
    }
    if let Err(f) = note(c, e.ex) {
        return fail(c, f);
    }
    give(c, o.d, to, v);
    false
}

pub unsafe fn fp_round(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let round = rounding(c, o.imm as u32);
    let mut e = env(c, round);
    let v = e.round_int(f, take(c, o.a, f));
    if o.imm & QUIET != 0 {
        e.ex &= !ex::INEXACT
    }
    if let Err(f) = note(c, e.ex) {
        return fail(c, f);
    }
    give(c, o.d, f, v);
    false
}

pub unsafe fn fp_ext(c: &mut Cpu, o: &Op) -> bool {
    let r = extended(c, o);
    done(c, r)
}

fn extended(c: &mut Cpu, o: &Op) -> Res {
    let (op, how) = (o.imm as u8, o.imm >> 8);
    let round = rounding(c, how as u32);
    let mut e = env(c, round);
    let quiet = |e: &mut Env| {
        if how & QUIET != 0 {
            e.ex &= !ex::INEXACT
        }
    };
    let v = match op {
        0x05 => e.convert(D, Q, take(c, o.a, D)),
        0x06 => e.convert(S, Q, take(c, o.a, S)),
        0x07 => {
            let (a, b) = (e.widened(D, Q, take(c, o.d, D)), e.widened(D, Q, take(c, o.a, D)));
            e.mul(Q, a, b)
        }
        0x16 => e.sqrt(Q, take_pair(c, o.a)),
        0x40..=0x43 => {
            let a = take_pair(c, o.a);
            let v = match op {
                0x40 => a & !Q.sign(),
                0x41 => a | Q.sign(),
                0x42 => e.convert(Q, Q, a),
                _ => a ^ Q.sign(),
            };
            note(c, e.ex)?;
            set_cc(&mut c.regs, class_cc(Q, v));
            v
        }
        0x45 | 0x46 => {
            let to = if op == 0x45 { D } else { S };
            let v = e.convert(Q, to, take_pair(c, o.a));
            quiet(&mut e);
            note(c, e.ex)?;
            give(c, o.d, to, v);
            return Ok(());
        }
        0x47 => {
            let v = e.round_int(Q, take_pair(c, o.a));
            quiet(&mut e);
            v
        }
        0x48 | 0x49 => {
            let cc = order_cc(e.compare(Q, take_pair(c, o.d), take_pair(c, o.a), op == 0x48));
            note(c, e.ex)?;
            set_cc(&mut c.regs, cc);
            return Ok(());
        }
        0x4a..=0x4d => {
            let (a, b) = (take_pair(c, o.d), take_pair(c, o.a));
            let v = match op {
                0x4a => e.add(Q, a, b),
                0x4b => e.sub(Q, a, b),
                0x4c => e.mul(Q, a, b),
                _ => e.div(Q, a, b),
            };
            note(c, e.ex)?;
            if op < 0x4c {
                set_cc(&mut c.regs, class_cc(Q, v))
            }
            v
        }
        0x92 | 0x96 | 0xa2 | 0xa6 => e.from_int(Q, whole_of(c, o.a, how), 0),
        0x9a | 0x9e | 0xaa | 0xae => {
            let (v, cc) =
                to_whole(&mut e, Q, take_pair(c, o.a), if how & WIDE != 0 { 64 } else { 32 }, how & UNSIGNED == 0);
            quiet(&mut e);
            note(c, e.ex)?;
            let d = &mut c.regs.r[o.d as usize];
            if how & WIDE != 0 {
                *d = v
            } else {
                put_low(d, v as u32)
            }
            set_cc(&mut c.regs, cc);
            return Ok(());
        }
        _ => {
            let hit = class_bit(Q, take_pair(c, o.d)) & c.regs.r[o.b as usize] != 0;
            set_cc(&mut c.regs, hit as u64);
            return Ok(());
        }
    };
    note(c, e.ex)?;
    give_pair(c, o.d, v);
    Ok(())
}

const VV_V: u8 = arg::of(arg::VV, arg::V, arg::V, arg::NO);
const VV_: u8 = arg::of(arg::VV, arg::V, arg::NO, arg::NO);
const M: u8 = V0;

impl Lifter {
    pub(super) fn load_float(&mut self, sz: u8, d: u8, e: Ea) {
        self.load_from(sz, false, T0, e);
        self.put_float(sz, d, T0)
    }

    fn store_float(&mut self, sz: u8, v: u8, e: Ea) {
        self.get_float(sz, T0, v);
        self.store_to(sz, T0, e)
    }

    pub(super) fn put_float(&mut self, sz: u8, d: u8, r: u8) {
        let (k, n) = if sz == 8 { (VOp::Pinsrq, 1) } else { (VOp::Pinsrd, 3) };
        self.vec(k, d, d, r, n);
    }

    pub(super) fn get_float(&mut self, sz: u8, d: u8, v: u8) {
        let (k, n) = if sz == 8 { (VOp::Pextrq, 1) } else { (VOp::Pextrd, 3) };
        self.vec(k, d, v, ZERO, n);
    }

    fn fp(&mut self, f: F, how: u8, sz: u8, d: u8, a: u8, b: u8, imm: i64) {
        let o = self.call(f.number(), how, d, a, b, imm);
        (o.sz, o.im) = (sz, true)
    }

    fn cc_float(&mut self, sz: u8, v: u8) {
        self.get_float(sz, T0, v);
        let inf = if sz == 8 { 0x7ffu64 << 53 } else { 0xff << 24 };
        self.opi(K::Shl, sz, T1, T0, 1);
        self.is_imm(4, sz, C0, T1, 0);
        self.is_imm(7, sz, C3, T1, inf as i64);
        self.is_imm(12, sz, T2, T0, 0);
        self.op(K::Or, 1, T3, C0, C3);
        self.is(7, 1, C1, T2, T3);
        self.op(K::Or, 1, T3, T3, T2);
        self.opi(K::Xor, 1, C2, T3, 1);
    }

    pub(super) fn cc_waits(&mut self) {
        self.call(F::take_cc.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), T0, 0, 0, 0);
        self.cc_from(T0)
    }

    fn fp_cc(&mut self, f: F, sz: u8, a: u8, b: u8, imm: i64) {
        self.fp(f, super::super::RVV, sz, T0, a, b, imm);
        self.cc_from(T0)
    }
}

fn pair(r: u8) -> bool {
    r & 2 == 0
}

pub(super) fn float(l: &mut Lifter, i: I) -> Done {
    let (r1, r2) = (i.r1(), i.r2());
    match i.b(0, 8) {
        0x28 => l.vec(VOp::Shufpd, r1, r1, r2, 2),
        0x38 => {
            l.get_float(4, T0, r2);
            l.put_float(4, r1, T0)
        }
        0x68 | 0x78 => {
            let e = l.rx(i);
            l.load_float(if i.b(0, 8) == 0x68 { 8 } else { 4 }, r1, e)
        }
        0x60 | 0x70 => {
            let e = l.rx(i);
            l.store_float(if i.b(0, 8) == 0x60 { 8 } else { 4 }, r1, e)
        }
        0xb3 => return with_registers(l, i),
        0xed => return with_memory(l, i),
        0x61..=0x66 => return invalid(l),
        _ => return Done::NoRule,
    }
    Done::Next
}

fn arithmetic(l: &mut Lifter, op: u32, r1: u8, r2: u8, r3: u8) -> bool {
    let sz = if op & 0x10 != 0 { 8 } else { 4 };
    match op {
        0x04 => l.fp(F::fp_convert, VV_, 4, r1, r2, ZERO, 0),
        0x08 | 0x18 | 0x09 | 0x19 => l.fp_cc(F::fp_compare, sz, r1, r2, (op & 1 == 0) as i64),
        0x0a | 0x1a | 0x0b | 0x1b => {
            l.fp(F::fp_two, VV_V, sz, r1, r1, r2, (op & 1) as i64);
            l.cc_float(sz, r1)
        }
        0x17 | 0x1c => l.fp(F::fp_two, VV_V, if op == 0x17 { 4 } else { 8 }, r1, r1, r2, 2),
        0x0c => l.fp(F::fp_two, VV_V, 4, r1, r1, r2, 4),
        0x0d | 0x1d => l.fp(F::fp_two, VV_V, sz, r1, r1, r2, 3),
        0x0e | 0x1e | 0x0f | 0x1f => l.fp(F::fp_fma, VV_V, sz, r1, r3, r2, (op & 1) as i64),
        0x14 | 0x15 => l.fp(F::fp_one, VV_, if op == 0x14 { 4 } else { 8 }, r1, r2, ZERO, 0),
        _ => return false,
    }
    true
}

fn with_registers(l: &mut Lifter, i: I) -> Done {
    let op = i.b(8, 8);
    let (r1, r2, m3, m4) = (i.b(24, 4) as u8, i.b(28, 4) as u8, i.b(16, 4), i.b(20, 4));
    let sz = if op & 0x10 != 0 { 8 } else { 4 };
    let conv = |wide: bool| {
        (m3 as i64)
            | if m4 & 4 != 0 { QUIET } else { 0 }
            | if op & 15 < 4 || op & 15 > 0xb { UNSIGNED } else { 0 }
            | if wide { WIDE } else { 0 }
    };
    let ext = |l: &mut Lifter, how: i64| big(l, F::fp_ext, r1, r2, ZERO, op as i64 | how << 8);
    match op {
        0x0e | 0x0f | 0x1e | 0x1f => {
            arithmetic(l, op, i.b(16, 4) as u8, r2, r1);
        }
        0x04 | 0x08..=0x0d | 0x14 | 0x15 | 0x17..=0x1d => {
            arithmetic(l, op, r1, r2, 0);
        }
        0x00 | 0x01 | 0x03 | 0x10 | 0x11 | 0x13 => {
            sign(l, op & 3, sz, r1, r2);
            l.cc_float(sz, r1)
        }
        0x02 | 0x12 => {
            l.fp(F::fp_one, VV_, sz, r1, r2, ZERO, 1);
            l.cc_float(sz, r1)
        }
        0x05 | 0x06 | 0x07 if !pair(r1) => return spec(l),
        0x05..=0x07 => return ext(l, 0),
        0x16 | 0x40..=0x43 | 0x48..=0x4d if !pair(r1) || !pair(r2) => return spec(l),
        0x16 | 0x40..=0x43 | 0x48..=0x4d => return ext(l, 0),
        0x44..=0x47 | 0x57 | 0x5f if !known_rounding(m3) => return spec(l),
        0x44 => l.fp(F::fp_convert, VV_, 8, r1, r2, ZERO, conv(false)),
        0x45..=0x47 if !pair(r1) || !pair(r2) => return spec(l),
        0x45..=0x47 => return ext(l, conv(false) & (15 | QUIET)),
        0x57 | 0x5f => l.fp(F::fp_round, VV_, if op == 0x57 { 4 } else { 8 }, r1, r2, ZERO, conv(false)),
        0x65 if !pair(r1) || !pair(r2) => return spec(l),
        0x65 => {
            l.get_float(8, T0, r2);
            l.get_float(8, T1, r2 + 2);
            l.put_float(8, r1, T0);
            l.put_float(8, r1 + 2, T1)
        }
        0x70 | 0x71 | 0x73 => sign(l, op & 3, 8, r1, r2),
        0x72 => {
            l.get_float(8, T0, r2);
            l.get_float(8, T1, i.b(16, 4) as u8);
            l.opi(K::And, 8, T0, T0, i64::MAX);
            l.opi(K::And, 8, T1, T1, i64::MIN);
            l.op(K::Or, 8, T0, T0, T1);
            l.put_float(8, r1, T0)
        }
        0x74 => l.put_float(4, r1, ZERO),
        0x75 => l.put_float(8, r1, ZERO),
        0x76 if !pair(r1) => return spec(l),
        0x76 => {
            l.put_float(8, r1, ZERO);
            l.put_float(8, r1 + 2, ZERO)
        }
        0x84 | 0x85 => {
            l.call(
                F::set_fpc.number(),
                arg::of(arg::NO, arg::R, arg::NO, arg::NO),
                ZERO,
                r1,
                ZERO,
                if op == 0x84 { 0 } else { 3 },
            )
            .im = true
        }
        0x8c => {
            l.call(F::get_fpc.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), T0, 0, 0, 0);
            l.low(r1, T0)
        }
        0x90..=0xae if op & 3 != 3 && op & 0xf != 0xf => {
            let wide = op >= 0xa0;
            if !known_rounding(m3) {
                return spec(l);
            }
            let how = conv(wide);
            match op & 15 {
                0 | 1 | 4 | 5 => l.fp(
                    F::fp_from_int,
                    arg::of(arg::VV, arg::R, arg::NO, arg::NO),
                    if op & 1 == 0 { 4 } else { 8 },
                    r1,
                    r2,
                    ZERO,
                    how,
                ),
                2 | 6 if !pair(r1) => return spec(l),
                0xa | 0xe if !pair(r2) => return spec(l),
                2 | 6 | 0xa | 0xe => return ext(l, how),
                _ => {
                    l.fp(F::fp_to_int, super::super::RV, if op & 1 == 0 { 4 } else { 8 }, T0, r2, ZERO, how);
                    l.result(if wide { 8 } else { 4 }, r1, T0);
                    l.cc_waits()
                }
            }
        }
        0xc1 => l.put_float(8, r1, r2),
        0xcd => l.get_float(8, r1, r2),
        0x24 => {
            l.get_float(4, T0, r2);
            l.opi(K::Shl, 8, T0, T0, 32);
            l.put_float(8, r1, T0)
        }
        0x25
        | 0x26
        | 0x2e
        | 0x2f
        | 0x36..=0x3f
        | 0x50
        | 0x51
        | 0x53
        | 0x58
        | 0x59
        | 0x5b
        | 0x60..=0x63
        | 0x66
        | 0x67
        | 0x69
        | 0x77
        | 0x7f => return Done::NoRule,
        0xb4..=0xb6 | 0xb8..=0xba | 0xc4..=0xc6 | 0xc8..=0xca | 0xd0..=0xff => return Done::NoRule,
        _ => return invalid(l),
    }
    Done::Next
}

fn sign(l: &mut Lifter, how: u32, sz: u8, d: u8, a: u8) {
    let s = if sz == 8 { i64::MIN } else { 0x8000_0000 };
    l.get_float(sz, T0, a);
    match how {
        0 => l.opi(K::And, sz, T0, T0, !s).d = T0,
        1 => l.opi(K::Or, sz, T0, T0, s).d = T0,
        _ => l.opi(K::Xor, sz, T0, T0, s).d = T0,
    }
    l.put_float(sz, d, T0)
}

fn with_memory(l: &mut Lifter, i: I) -> Done {
    let (op, r1) = (i.b(40, 8), i.r1());
    match op {
        0x04..=0x0f | 0x14 | 0x15 | 0x17..=0x1f => {
            let e = l.rx(i);
            let sz = if op & 0x10 != 0 && op != 0x14 && op != 0x17 || matches!(op, 0x05 | 0x07) { 8 } else { 4 };
            if (5..=7).contains(&op) && !pair(r1) {
                return spec(l);
            }
            l.load_float(sz, M, e);
            match op {
                5..=7 => return big(l, F::fp_ext, r1, M, ZERO, op as i64),
                0x0e | 0x0f | 0x1e | 0x1f => arithmetic(l, op, i.b(32, 4) as u8, M, r1),
                _ => arithmetic(l, op, r1, M, 0),
            };
        }
        0x10..=0x12 => {
            if op == 0x12 && !pair(r1) {
                return spec(l);
            }
            let e = l.rx(i);
            let at = l.whole(e, TA);
            if op == 0x12 {
                return big(l, F::fp_ext, r1, ZERO, at, 0xff);
            }
            l.call(F::fp_class.number(), arg::of(arg::R, arg::V, arg::R, arg::NO), T0, r1, at, 0).sz =
                if op == 0x10 { 4 } else { 8 };
            l.is_imm(4, 1, C0, T0, 0);
            l.op(K::Mov, 1, C1, T0, ZERO);
            l.movi(C2, 0);
            l.movi(C3, 0)
        }
        0x24 => {
            let e = l.rx(i);
            l.load_from(4, false, T0, e);
            l.opi(K::Shl, 8, T0, T0, 32);
            l.put_float(8, r1, T0)
        }
        0x64 | 0x65 => {
            let e = l.rxy(i);
            l.load_float(if op == 0x65 { 8 } else { 4 }, r1, e)
        }
        0x66 | 0x67 => {
            let e = l.rxy(i);
            l.store_float(if op == 0x67 { 8 } else { 4 }, r1, e)
        }
        0x25
        | 0x26
        | 0x2e
        | 0x2f
        | 0x34
        | 0x35
        | 0x37..=0x3f
        | 0x40
        | 0x41
        | 0x48
        | 0x49
        | 0x50
        | 0x51
        | 0x54
        | 0x55
        | 0x58
        | 0x59
        | 0xa8..=0xaf => return Done::NoRule,
        _ => return invalid(l),
    }
    Done::Next
}
