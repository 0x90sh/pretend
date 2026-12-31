//! TriCore floating point: single precision, denormal operands count as zero.

use super::regs::PSW;
use crate::cpu::Cpu;
use crate::ir::Op;
use crate::soft::{ex, Class, Env, Num, Own, Pick, Round, S};
use std::cmp::Ordering;

pub mod f {
    pub const ADD: i64 = 0;
    pub const SUB: i64 = 1;
    pub const MUL: i64 = 2;
    pub const DIV: i64 = 3;
    pub const MADD: i64 = 4;
    pub const MSUB: i64 = 5;
    pub const CMP: i64 = 6;
    pub const QSEED: i64 = 7;
    pub const TO_INT: i64 = 8;
    pub const FROM_INT: i64 = 12;
    pub const TO_Q: i64 = 14;
    pub const FROM_Q: i64 = 16;
}

const FX: u64 = 1 << 26;

pub unsafe fn float(c: &mut Cpu, o: &Op) -> bool {
    let reg = |i: u8| c.regs.r[i as usize] as u32;
    let (a, b, z, psw) = (reg(o.a), reg(o.b), reg(o.c), c.regs.sys[PSW]);
    let round = [Round::Even, Round::Up, Round::Down, Round::Zero][psw as usize >> 24 & 3];
    let mut e = Env {
        round,
        pick: Pick::Default,
        own: Own::Top,
        flush_in: true,
        flush_out: true,
        tiny_before: true,
        ..Env::default()
    };
    let v = calc(&mut e, o.imm, a, b, z);
    let on = |k: u32| (e.ex & k != 0) as u64;
    let bad = on(ex::INVALID);
    let x = if bad == 1 { 0 } else { on(ex::INEXACT | ex::OUT_FLUSHED) };
    let (big, zero, tiny) = (on(ex::OVERFLOW), on(ex::DIVZERO), on(ex::UNDERFLOW | ex::OUT_FLUSHED));
    let any = bad | x | big | zero | tiny;
    c.regs.sys[PSW] = psw | x * FX;
    c.regs.r[o.d as usize] = v as u64 | (any << 31 | bad << 30 | big << 29 | zero << 28 | tiny << 27) << 32;
    false
}

fn nan(e: &mut Env, all: &[u32]) -> bool {
    let is = |v: &&u32| *v << 1 > 0xff00_0000;
    if all.iter().filter(is).any(|v| v >> 22 & 1 == 0) {
        e.ex |= ex::INVALID
    }
    all.iter().any(|v| is(&v))
}

fn calc(e: &mut Env, op: i64, a: u32, b: u32, c: u32) -> u32 {
    const NAN: u32 = 0x7fc0_0000;
    let (x, y, z) = (a as u128, b as u128, c as u128);
    let operands: &[u32] = match op {
        f::ADD..=f::DIV | f::CMP => &[a, b],
        f::MADD | f::MSUB => &[a, b, c],
        f::FROM_INT.. => &[],
        _ => &[a],
    };
    if nan(e, operands) {
        return match op {
            f::CMP => 8 | tiny(a) << 4 | tiny(b) << 5,
            f::ADD..=f::QSEED => NAN,
            _ => {
                e.ex |= ex::INVALID;
                0
            }
        };
    }
    let kind = |e: &Env, v: u128, n: u32| if e.ex & ex::INVALID != 0 { NAN | n } else { v as u32 };
    match op {
        f::ADD => {
            let v = e.add(S, x, y);
            kind(e, v, 1)
        }
        f::SUB => {
            let v = e.sub(S, x, y);
            kind(e, v, 1)
        }
        f::MUL => {
            let v = e.mul(S, x, y);
            kind(e, v, 2)
        }
        f::DIV => {
            let v = e.div(S, x, y);
            kind(e, v, 8)
        }
        f::MADD | f::MSUB => {
            let zero = |v: u32| v << 1 < 0x0100_0000;
            let inf = |v: u32| v << 1 == 0xff00_0000;
            let n = if zero(a) && inf(b) || inf(a) && zero(b) { 2 } else { 1 };
            let v = e.fma(S, if op == f::MSUB { x ^ S.sign() } else { x }, y, z, [2, 0, 1]);
            kind(e, v, n)
        }
        f::CMP => {
            // CMP.F is the only operation that does not flush denormals
            e.flush_in = false;
            let r = e.compare(S, x, y, false);
            tiny(a) << 4
                | tiny(b) << 5
                | match r {
                    Some(Ordering::Less) => 1,
                    Some(Ordering::Equal) => 2,
                    Some(Ordering::Greater) => 4,
                    None => 8,
                }
        }
        f::QSEED => seed(e, a),
        f::FROM_INT => e.from_int(S, a as i32 as i128, 0) as u32,
        13 => e.from_int(S, a as i128, 0) as u32,
        f::FROM_Q => e.from_int(S, a as i32 as i128, 31 - exponent(b)) as u32,
        _ => {
            let n = e.open(S, x);
            let (signed, scale) = if op >= f::TO_Q { (true, 31 - exponent(b)) } else { (op & 1 == 0, 0) };
            if if op >= f::TO_Q { op & 1 != 0 } else { op & 2 != 0 } {
                e.round = Round::Zero
            }
            whole(e, n, signed, scale)
        }
    }
}

fn exponent(b: u32) -> i32 {
    (b as i32) << 23 >> 23
}

fn tiny(v: u32) -> u32 {
    (v << 1 != 0 && v << 1 < 0x0100_0000) as u32
}

fn whole(e: &mut Env, n: Num, signed: bool, scale: i32) -> u32 {
    // unsigned conversions reject every negative input, even one that would round to zero
    if !signed && n.neg && n.c != Class::Zero {
        e.ex |= ex::INVALID;
        return 0;
    }
    match e.whole(&n, 32, signed, scale) {
        Ok(v) => v as u32,
        Err(_) => {
            e.ex = ex::INVALID;
            match (signed, n.neg) {
                (true, false) => 0x7fff_ffff,
                (true, true) => 0x8000_0000,
                _ => !0,
            }
        }
    }
}

fn seed(e: &mut Env, a: u32) -> u32 {
    let (neg, exp, m) = (a >> 31, a >> 23 & 0xff, a & 0x7f_ffff);
    if exp == 0 {
        return neg << 31 | 0x7f80_0000;
    }
    if neg == 1 {
        e.ex |= ex::INVALID;
        return 0x7fc0_0004;
    }
    if exp == 255 {
        return 0;
    }
    let odd = exp & 1 == 0;
    let mid = (1.0 + (2 * (m >> 18) + 1) as f64 / 64.0) * if odd { 2.0 } else { 1.0 };
    // the table has 179 here, the only entry that is not the nearest number
    let digits = (256.0 / mid.sqrt()).round() as u32 - (mid == 2.03125) as u32;
    let half = (exp as i32 - 127 - odd as i32) / 2;
    ((126 - half) as u32) << 23 | (digits - 128) << 16 | (1 - (m >> 17 & 1)) << 15
}

/// UPDFL: bits 8 to 15 of a select the PSW flags to change, bits 0 to 7 hold their new values.
pub unsafe fn float_flags(c: &mut Cpu, o: &Op) -> bool {
    let a = c.regs.r[o.a as usize] as u32;
    let m = (a >> 8 & 0xff) << 24;
    let v = super::regs::psw(&c.regs);
    super::regs::set_psw(&mut c.regs, v & !m | a << 24 & m);
    false
}
