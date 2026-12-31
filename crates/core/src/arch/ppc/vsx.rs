//! Vector-scalar instructions, Book I chapter 7, and the 128-bit floating point of version 3.0.
//! Registers 0 to 31 are the upper halves of the engine's registers, 32 to 63 (v0 to v31) the lower
//! ones.

use super::fpu::{
    compared, env, from_int, get_num, kind, narrow, note, order, point_call, round, set_num, test_div, test_root,
    to_int, v, widen, work, A, FPRF, VE,
};
use super::vmx::{b16, d2, h8, half, of_b, of_d, of_h, of_w, put_half, q, vop, w4, LOW, VV2, VV3};
use super::*;
use crate::soft::{ex, Class, Fmt, Round, D, H, Q, S};
use crate::vec::VOp;

const X: u8 = V0;
const Y: u8 = V0 + 1;
const Z: u8 = V0 + 2;

fn places(d: u32, a: u32, b: u32, c: u32, at: u32) -> i64 {
    let low = |i: u32, n: u32| if i >= 32 { 1 << (at + n) } else { 0 };
    low(d, 0) | low(a, 1) | low(b, 2) | low(c, 3)
}

fn call(l: &mut Lifter, f: F, r: [u32; 4], imm: i64) {
    let imm = imm | places(r[0], r[1], r[2], r[3], LOW);
    point_call(l, f, VV3, v(r[0] & 31), v(r[1] & 31), v(r[2] & 31), imm).c = v(r[3] & 31);
}

fn scalar(l: &mut Lifter, f: F, r: [u32; 4], imm: i64) {
    let imm = imm | places(r[0], r[1], r[2], r[3], 12);
    point_call(l, f, VV3, v(r[0] & 31), v(r[1] & 31), v(r[2] & 31), imm).c = v(r[3] & 31);
}

fn answer(l: &mut Lifter, f: F, d: u8, a: u32, b: u32, imm: i64, at: u32) {
    let imm = imm | places(0, a, b, 0, at);
    point_call(l, f, arg::of(arg::R, arg::V, arg::V, arg::NO), d, v(a & 31), v(b & 31), imm);
}

fn load(l: &mut Lifter, i: u32, t: u8) -> u8 {
    if i >= 32 {
        return v(i - 32);
    }
    perm(l, t, v(i), v(i), 0x81);
    t
}

fn perm(l: &mut Lifter, d: u8, a: u8, b: u8, imm: i64) {
    let o = l.op(K::V, 32, d, a, b);
    (o.v, o.c, o.imm) = (VOp::Perm128 as u16, a, imm)
}

fn target(i: u32) -> u8 {
    if i >= 32 {
        v(i - 32)
    } else {
        X
    }
}

fn keep(l: &mut Lifter, i: u32) {
    if i < 32 {
        perm(l, v(i), v(i), X, 0x20)
    }
}

fn plain(l: &mut Lifter, k: VOp, d: u32, a: u32, b: u32, imm: i64) {
    let x = load(l, a, X);
    let y = if a == b { x } else { load(l, b, Y) };
    vop(l, k, target(d), x, y, imm);
    keep(l, d)
}

macro_rules! put {
    ($c:expr, $o:expr, $v:expr) => {{
        let v = $v;
        put_half($c, $o.d, $o.imm >> LOW & 1 != 0, v)
    }};
}

/// Arithmetic on all elements. imm: [`A`], bit 4: double precision, bits 8 and 9: the operand order
/// of multiply-add (1: d is the addend, 2: d is a factor).
pub unsafe fn x_arith(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, d) = (q!(c, o, a), q!(c, o, b), q!(c, o, d));
    let k = A::of(o.imm);
    let (x, y, z) = match o.imm >> 8 & 3 {
        1 => (a, b, d),
        2 => (a, d, b),
        _ => (a, b, 0),
    };
    let f = if o.imm >> 4 & 1 != 0 { D } else { S };
    each(c, o, f, |fcr, i| {
        let e = |v: u128| v >> (i * f.bits()) & (f.sign() * 2 - 1);
        let r = work(fcr, k, f, f, e(x), e(y), e(z));
        (r.v, r.ex, r.keep)
    })
}

unsafe fn each(c: &mut Cpu, o: &Op, to: Fmt, f: impl Fn(u64, u32) -> (u128, u32, bool)) -> bool {
    let fcr = c.regs.fcr;
    let (mut r, mut x, mut stays) = (0, 0, false);
    for i in 0..128 / to.bits() {
        let (v, e, k) = f(fcr, i);
        r |= v << (i * to.bits());
        x |= e;
        stays |= k
    }
    if !stays {
        put!(c, o, r)
    }
    x != 0 && note(c, x, None)
}

pub unsafe fn x_two(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (q!(c, o, a), q!(c, o, b));
    let xo = o.imm as u32 & 255;
    let f = if matches!(xo, 192 | 200 | 208 | 216) { S } else { D };
    let one = xo < 192;
    let fcr = c.regs.fcr;
    if one {
        let (v, e, k) = best(fcr, f, xo, a >> 64, b >> 64);
        if !k {
            put!(c, o, v << 64)
        }
        return note(c, e, None);
    }
    each(c, o, f, |fcr, i| {
        let e = |v: u128| v >> (i * f.bits()) & (f.sign() * 2 - 1);
        best(fcr, f, xo, e(a), e(b))
    })
}

fn best(fcr: u64, f: Fmt, xo: u32, a: u128, b: u128) -> (u128, u32, bool) {
    let mut e = env(fcr);
    let (x, y) = (e.open(f, a), e.open(f, b));
    let (nx, ny) = (x.c == Class::Nan, y.c == Class::Nan);
    let snan = if x.sig || y.sig { ex::INVALID | ex::SNAN } else { 0 };
    let quiet = |v: u128| v | 1 << (f.m - 1);
    let frac = f.sign() - 1 - f.inf();
    let max = xo & 8 == 0;
    let less = |zeros: bool| match crate::soft::Env::order(&x, &y) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Equal => zeros && x.neg && !y.neg,
        _ => false,
    };
    let (v, ex) = match xo {
        176 | 208 | 240 => (a & f.sign() | b & (f.sign() - 1), 0),
        216 | 248 => (a & (f.sign() | frac) | (b & ((1 << f.e) - 1)) << f.m, 0),
        128 | 136 => {
            let first =
                !nx && !ny && if max { !less(false) && crate::soft::Env::order(&x, &y).is_gt() } else { less(false) };
            (if first { a } else { b }, snan)
        }
        144 | 152 => (
            if nx {
                a
            } else if ny {
                b
            } else if less(true) != max {
                a
            } else {
                b
            },
            snan,
        ),
        _ => {
            let v = if x.sig {
                quiet(a)
            } else if y.sig {
                if nx {
                    a
                } else {
                    quiet(b)
                }
            } else if nx && !ny {
                b
            } else if ny {
                a
            } else if less(true) != max {
                a
            } else {
                b
            };
            (v, snan)
        }
    };
    (v, ex, ex != 0 && fcr & VE != 0)
}

pub unsafe fn x_cmp(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (q!(c, o, a), q!(c, o, b));
    let xo = o.imm as u32 & 255;
    let how = xo >> 3 & 3;
    let f = if xo & 0x60 == 0x40 { S } else { D };
    let one = |fcr: u64, x: u128, y: u128| {
        let mut e = env(fcr);
        let r = e.compare(f, x, y, how != 0);
        // the comparison is not invalid again if the signaling NaN was already reported and that
        // exception is enabled
        if e.ex & ex::SNAN != 0 && fcr & VE != 0 {
            e.ex &= !ex::COMPARE
        }
        let yes = r.is_some_and(|r| match how {
            0 => r.is_eq(),
            1 => r.is_gt(),
            _ => r.is_ge(),
        });
        (if yes { f.sign() * 2 - 1 } else { 0 }, e.ex, e.ex != 0 && fcr & VE != 0)
    };
    if xo < 64 {
        let (v, e, k) = one(c.regs.fcr, a >> 64, b >> 64);
        if !k {
            put!(c, o, v << 64)
        }
        return note(c, e, None);
    }
    each(c, o, f, |fcr, i| {
        let e = |v: u128| v >> (i * f.bits()) & (f.sign() * 2 - 1);
        one(fcr, e(a), e(b))
    })
}

pub unsafe fn x_test(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (q!(c, o, a), q!(c, o, b));
    let xo = o.imm as u32 & 0x1ff;
    let f = if matches!(xo, 93 | 170) { S } else { D };
    let mut r = 8;
    for i in 0..128 / f.bits() {
        let e = |v: u128| v >> (i * f.bits()) & (f.sign() * 2 - 1);
        r |= if xo < 128 { test_div(f, e(a), e(b)) } else { test_root(f, e(b)) }
    }
    reg!(c, o.d) = r;
    false
}

fn class(f: Fmt, v: u128) -> u32 {
    let neg = v & f.sign() != 0;
    let m = v & (f.sign() - 1);
    if m > f.inf() {
        64
    } else if m == f.inf() {
        32 >> neg as u32
    } else if m == 0 {
        8 >> neg as u32
    } else if m >> f.m == 0 {
        2 >> neg as u32
    } else {
        0
    }
}

pub unsafe fn x_class(c: &mut Cpu, o: &Op) -> bool {
    let (b, m) = (q!(c, o, b), o.imm as u32 & 127);
    let how = o.imm >> 8 & 3;
    let mut r = 0;
    let (k, neg) = if how == 2 {
        (class(Q, b), b >> 127 != 0)
    } else {
        let v = (b >> 64) as u64;
        let mut k = class(D, v as u128);
        let e = v >> 52 & 0x7ff;
        if how == 1 {
            if k == 0 && e < 897 {
                k = 2 >> (v >> 63)
            }
            if e != 0x7ff && widen(narrow(v)) != v || e == 0x7ff && v << 35 != 0 {
                r |= 1
            }
        }
        (k, v >> 63 != 0)
    };
    let r = r | (neg as u64) << 3 | ((k & m != 0) as u64) << 1;
    reg!(c, o.d) = r;
    compared(c, 0, r)
}

pub unsafe fn x_classes(c: &mut Cpu, o: &Op) -> bool {
    let (b, m) = (q!(c, o, b), o.imm as u32 & 127);
    let f = if o.imm >> 8 & 1 != 0 { D } else { S };
    each(c, o, f, |_, i| {
        let v = b >> (i * f.bits()) & (f.sign() * 2 - 1);
        (if class(f, v) & m != 0 { f.sign() * 2 - 1 } else { 0 }, 0, false)
    })
}

pub unsafe fn x_one(c: &mut Cpu, o: &Op) -> bool {
    let b = q!(c, o, b);
    let (xo, n) = (o.imm as u32 & 0x1ff, o.imm as u32 >> 12 & 31);
    let fcr = c.regs.fcr;
    let (dw, words) = (d2(b), w4(b));
    // narrower results are placed in the upper half of their element and repeated in the lower one
    let twice = |v: u32| (v as u64) << 32 | v as u64;
    let v = match xo {
        137 | 153 | 169 | 185 | 171 | 201 | 217 | 233 | 249 | 235 => {
            let f = if xo < 192 { S } else { D };
            let how = if xo & 2 != 0 { 5 } else { (xo >> 4 & 7) - if f == S { 0 } else { 4 } };
            let how = if how < 4 { how & 3 } else { how };
            let how = if xo & 2 != 0 { 5 } else { how };
            return each(c, o, f, |fcr, i| {
                let r = round(fcr, f, b >> (i * f.bits()) & (f.sign() * 2 - 1), how);
                (r.v, r.ex, r.keep)
            });
        }
        136 | 152 => {
            return each(c, o, S, |fcr, i| {
                int(to_int(fcr, S, b >> (32 * i) & 0xffff_ffff, if xo == 136 { 6 } else { 4 }), 32)
            })
        }
        456 | 472 => {
            return each(c, o, D, |fcr, i| {
                int(to_int(fcr, D, b >> (64 * i) & u64::MAX as u128, if xo == 456 { 7 } else { 5 }), 64)
            })
        }
        392 | 408 => {
            return each(c, o, D, |fcr, i| {
                int(to_int(fcr, S, words[2 - 2 * i as usize] as u128, if xo == 392 { 7 } else { 5 }), 64)
            })
        }
        200 | 216 => {
            return each(c, o, D, |fcr, i| {
                let (v, e, k) = to_int(fcr, D, dw[1 - i as usize] as u128, if xo == 200 { 6 } else { 4 });
                (twice(v as u32) as u128, e, k)
            })
        }
        72 | 88 | 328 | 344 => {
            let how = 4 | if xo & 16 == 0 { 2 } else { 0 } | if xo > 256 { 1 } else { 0 };
            let (v, e, k) = to_int(fcr, D, dw[0] as u128, how);
            if !k {
                put!(c, o, ((if xo > 256 { v } else { twice(v as u32) }) as u128) << 64)
            }
            let keep = fcr & FPRF;
            return note(c, e, Some(keep | if e & ex::INEXACT != 0 { 1 << 17 } else { 0 }));
        }
        168 | 184 => {
            return each(c, o, S, |fcr, i| {
                res(from_int(
                    fcr,
                    S,
                    if xo == 168 { words[3 - i as usize] as i128 } else { words[3 - i as usize] as i32 as i128 },
                ))
            })
        }
        488 | 504 => {
            return each(c, o, D, |fcr, i| {
                res(from_int(
                    fcr,
                    D,
                    if xo == 488 { dw[1 - i as usize] as i128 } else { dw[1 - i as usize] as i64 as i128 },
                ))
            })
        }
        232 | 248 => {
            return each(c, o, D, |fcr, i| {
                res(from_int(
                    fcr,
                    D,
                    if xo == 232 {
                        words[2 - 2 * i as usize] as i128
                    } else {
                        words[2 - 2 * i as usize] as i32 as i128
                    },
                ))
            })
        }
        424 | 440 => {
            return each(c, o, D, |fcr, i| {
                let r = from_int(
                    fcr,
                    S,
                    if xo == 424 { dw[1 - i as usize] as i128 } else { dw[1 - i as usize] as i64 as i128 },
                );
                (twice(r.v as u32) as u128, r.ex, false)
            })
        }
        265 => {
            let r = work(fcr, A::To, D, S, dw[0] as u128, 0, 0);
            if !r.keep {
                put!(c, o, (twice(r.v as u32) as u128) << 64)
            }
            return note(c, r.ex, Some(if r.keep { fcr & FPRF } else { about(r.ex) | kind(S, r.v) }));
        }
        329 => {
            let r = work(fcr, A::To, S, D, words[0] as u128, 0, 0);
            if !r.keep {
                put!(c, o, r.v << 64)
            }
            return note(c, r.ex, Some(if r.keep { fcr & FPRF } else { kind(D, r.v) }));
        }
        393 => {
            return each(c, o, D, |fcr, i| {
                let r = work(fcr, A::To, D, S, dw[1 - i as usize] as u128, 0, 0);
                (twice(r.v as u32) as u128, r.ex, r.keep)
            })
        }
        457 => return each(c, o, D, |fcr, i| res(work(fcr, A::To, S, D, words[2 - 2 * i as usize] as u128, 0, 0))),
        267 => (twice(narrow(dw[0])) as u128) << 64,
        331 => (widen(words[0]) as u128) << 64,
        347 if n == 16 => {
            let r = work(fcr, A::To, H, D, b >> 64 & 0xffff, 0, 0);
            if !r.keep {
                put!(c, o, r.v << 64)
            }
            return note(c, r.ex, Some(if r.keep { fcr & FPRF } else { kind(D, r.v) }));
        }
        347 => {
            let r = work(fcr, A::To, D, H, dw[0] as u128, 0, 0);
            if !r.keep {
                put!(c, o, r.v << 64)
            }
            return note(c, r.ex, Some(if r.keep { fcr & FPRF } else { about(r.ex) | kind(H, r.v) }));
        }
        475 => match n {
            0 => of_d(dw.map(|v| v >> 52 & 0x7ff)),
            1 => of_d(dw.map(|v| v & ((1 << 52) - 1) | if matches!(v >> 52 & 0x7ff, 0 | 0x7ff) { 0 } else { 1 << 52 })),
            8 => of_w(words.map(|v| v >> 23 & 255)),
            9 => of_w(words.map(|v| v & 0x7f_ffff | if matches!(v >> 23 & 255, 0 | 255) { 0 } else { 1 << 23 })),
            7 => of_h(h8(b).map(u16::swap_bytes)),
            15 => of_w(words.map(u32::swap_bytes)),
            23 => of_d(dw.map(u64::swap_bytes)),
            31 => b.swap_bytes(),
            24 => return each(c, o, S, |fcr, i| res(work(fcr, A::To, H, S, b >> (32 * i) & 0xffff, 0, 0))),
            _ => return each(c, o, S, |fcr, i| res(work(fcr, A::To, S, H, b >> (32 * i) & 0xffff_ffff, 0, 0))),
        },
        345 => (b >> 64 & (1 << 63) - 1) << 64,
        361 => (b >> 64 | 1 << 63) << 64,
        377 => (b >> 64 ^ 1 << 63) << 64,
        409 => b & !SIGNS,
        425 => b | SIGNS,
        441 => b ^ SIGNS,
        473 => b & !SIGNS2,
        489 => b | SIGNS2,
        505 => b ^ SIGNS2,
        _ => 0,
    };
    put!(c, o, v);
    false
}

const SIGNS: u128 = 0x8000_0000_8000_0000_8000_0000_8000_0000;
const SIGNS2: u128 = 1 << 127 | 1 << 63;
fn about(x: u32) -> u64 {
    if x & ex::INEXACT == 0 {
        0
    } else {
        1 << 17 | if x & ex::UP != 0 { 1 << 18 } else { 0 }
    }
}

fn int(v: (u64, u32, bool), bits: u32) -> (u128, u32, bool) {
    (v.0 as u128 & ((1 << bits) - 1), v.1, v.2)
}

fn res(r: fpu::Res) -> (u128, u32, bool) {
    (r.v, r.ex, r.keep)
}

const ONES: [u32; 45] = [
    137, 153, 169, 185, 171, 201, 217, 233, 249, 235, 136, 152, 456, 472, 392, 408, 200, 216, 72, 88, 328, 344, 168,
    184, 488, 504, 232, 248, 424, 440, 265, 329, 393, 457, 267, 331, 345, 361, 377, 409, 425, 441, 473, 489, 505,
];

pub unsafe fn x_part(c: &mut Cpu, o: &Op) -> bool {
    let (at, n) = (reg!(c, o.a), (reg!(c, o.b) >> 56).min(16) as usize);
    let mut v = [0; 16];
    if let Err(f) = c.read(at, &mut v[..n]) {
        return bad(c, f);
    }
    let x = if c.regs.big() || o.imm & 1 != 0 { of_b(v) } else { u128::from_le_bytes(v) };
    put!(c, o, x);
    false
}

pub unsafe fn x_store_part(c: &mut Cpu, o: &Op) -> bool {
    let (at, n) = (reg!(c, o.a), (reg!(c, o.b) >> 56).min(16) as usize);
    let x = q!(c, o, d);
    let v = if c.regs.big() || o.imm & 1 != 0 { b16(x) } else { x.to_le_bytes() };
    match c.write(at, &v[..n]) {
        Ok(()) => false,
        Err(f) => bad(c, f),
    }
}

pub unsafe fn x_quad(c: &mut Cpu, o: &Op) -> bool {
    let (a, b, d) = (half(c, o.a, true), half(c, o.b, true), half(c, o.d, true));
    let (xo, n) = (o.imm as u32 & 0x3ff, o.imm as u32 >> 12 & 31);
    let fcr = c.regs.fcr & !(1 << 63) | (o.imm as u64 >> 10 & 1) << 63;
    let r = match xo {
        4 => work(fcr, A::Add, Q, Q, a, b, 0),
        516 => work(fcr, A::Sub, Q, Q, a, b, 0),
        36 => work(fcr, A::Mul, Q, Q, a, b, 0),
        548 => work(fcr, A::Div, Q, Q, a, b, 0),
        388 => work(fcr, A::Madd, Q, Q, a, b, d),
        420 => work(fcr, A::Msub, Q, Q, a, b, d),
        452 => work(fcr, A::Nmadd, Q, Q, a, b, d),
        484 => work(fcr, A::Nmsub, Q, Q, a, b, d),
        804 => work(fcr, A::Sqrt, Q, Q, b, 0, 0),
        5 | 37 => {
            let how = match n {
                0 => 0,
                4 => 6,
                5..=7 => n - 4,
                _ => 4,
            };
            if xo == 5 {
                round(fcr & !(1 << 63), Q, b, how | (o.imm as u32 >> 10 & 1) << 3)
            } else {
                let mut e = env(fcr & !(1 << 63));
                if how != 4 {
                    e.round = [Round::Away, Round::Zero, Round::Up, Round::Down, Round::Even, Round::Even, Round::Even]
                        [how as usize]
                }
                fpu::Res { v: e.convert(Q, crate::soft::X, b) << 49, ex: e.ex, keep: false }
            }
        }
        836 => match n {
            22 => work(fcr, A::To, D, Q, b >> 64, 0, 0),
            20 => {
                let r = work(fcr, A::To, Q, D, b, 0, 0);
                if !r.keep {
                    put_half(c, o.d, true, r.v << 64)
                }
                return note(c, r.ex, Some(if r.keep { fcr & FPRF } else { about(r.ex) | kind(D, r.v) }));
            }
            2 => from_int(fcr, Q, (b >> 64) as i128),
            10 => from_int(fcr, Q, (b >> 64) as i64 as i128),
            11 => from_int(fcr, Q, b as i128),
            _ => {
                let how = 4 | if n & 8 == 0 { 2 } else { 0 } | (n >> 4) as i64;
                let (v, e, k) = to_int(fcr, Q, b, how);
                let v = if n & 16 == 0 && n & 8 == 0 { v as u32 as u64 } else { v };
                if !k {
                    put_half(c, o.d, true, (v as u128) << 64)
                }
                return note(c, e, Some(fcr & FPRF | about(e)));
            }
        },
        _ => return bad(c, Fault::Invalid),
    };
    if !r.keep {
        put_half(c, o.d, true, r.v)
    }
    note(c, r.ex, Some(if r.keep { fcr & FPRF } else { about(r.ex) | kind(Q, r.v) }))
}

pub unsafe fn x_quad_cmp(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (half(c, o.a, true), half(c, o.b, true));
    if o.imm == 164 {
        let e = |v: u128| v >> 112 & 0x7fff;
        let v = if Q.is_nan(a) || Q.is_nan(b) { 1 } else { order(e(a), e(b)) };
        reg!(c, o.d) = v;
        return compared(c, 0, v);
    }
    let mut e = env(c.regs.fcr);
    let r = e.compare(Q, a, b, o.imm == 132);
    if e.ex & ex::SNAN != 0 && c.regs.fcr & VE != 0 {
        e.ex &= !ex::COMPARE
    }
    let v = r.map_or(1, |r| {
        if r.is_lt() {
            8
        } else if r.is_gt() {
            4
        } else {
            2
        }
    });
    reg!(c, o.d) = v;
    compared(c, e.ex, v)
}

pub unsafe fn x_quad_parts(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (half(c, o.a, true), half(c, o.b, true));
    const TOP: u128 = 1 << 127;
    let frac = (1u128 << 112) - 1;
    let v = match o.imm {
        100 => a & TOP | b & !TOP,
        868 => a & (TOP | frac) | (b >> 64 & 0x7fff) << 112,
        0x400 => b & !TOP,
        0x408 => b | TOP,
        0x410 => b ^ TOP,
        0x402 => (b >> 112 & 0x7fff) << 64,
        _ => b & frac | if matches!(b >> 112 & 0x7fff, 0 | 0x7fff) { 0 } else { 1 << 112 },
    };
    put_half(c, o.d, true, v);
    false
}

pub fn vector_scalar(l: &mut Lifter, w: Word, op: u32) -> Done {
    if op != 60 {
        let ds = w.si() & !3;
        return match (op, w.0 & 3) {
            (57, 0) => fpu::pair(l, w, false, Err(ds)),
            (61, 0) => fpu::pair(l, w, true, Err(ds)),
            (57, 2) => one_number(l, w.d() + 32, w, ZERO, ds, 8, false, false),
            (57, 3) => one_number(l, w.d() + 32, w, ZERO, ds, 4, true, false),
            (61, 2) => one_number(l, w.d() + 32, w, ZERO, ds, 8, false, true),
            (61, 3) => one_number(l, w.d() + 32, w, ZERO, ds, 4, true, true),
            (61, _) => whole_vector(l, w.d() | (w.0 & 8) << 2, w, ZERO, w.si() & !15, Order::Own, w.0 & 4 != 0),
            _ => invalid(l),
        };
    }
    let (t, a, b, c) = (w.d() | (w.0 & 1) << 5, w.a() | (w.0 & 4) << 3, w.b() | (w.0 & 2) << 4, w.c() | (w.0 & 8) << 2);
    let bf = cr(w.d() >> 2);
    if w.0 >> 4 & 3 == 3 {
        let (x, y, z) = (load(l, a, X), load(l, b, Y), load(l, c, Z));
        vop(l, VOp::And, V0 + 3, y, z, 0);
        vop(l, VOp::Andn, V0 + 4, z, x, 0);
        vop(l, VOp::Or, target(t), V0 + 3, V0 + 4, 0);
        keep(l, t);
        return Done::Next;
    }
    let xo = w.0 >> 3 & 255;
    let low = xo & 7;
    if low == 5 && matches!(xo >> 4, 13 | 15) {
        let m = (w.0 >> 6 & 1) << 6 | (w.0 >> 2 & 1) << 5 | w.a();
        call(l, F::x_classes, [t, b, b, b], m as i64 | if xo >> 4 == 15 { 1 << 8 } else { 0 });
        return Done::Next;
    }
    if matches!(low, 0 | 1 | 2 | 3) || xo & 0x9f == 0x1a || low == 2 {
        match (low, xo) {
            (0, 0..=127) => {
                let k = [A::Add, A::Sub, A::Mul, A::Div][xo as usize >> 3 & 3];
                match xo >> 5 {
                    0 => scalar(l, F::f_arith, [t, a, b, b], k as i64 | 1 << 8),
                    1 => scalar(l, F::f_arith, [t, a, b, b], k as i64),
                    n => call(l, F::x_arith, [t, a, b, b], k as i64 | if n == 3 { 16 } else { 0 }),
                }
                return Done::Next;
            }
            (0, 128 | 136 | 144 | 152 | 160 | 168 | 176 | 192 | 200 | 208 | 216 | 224 | 232 | 240 | 248) => {
                call(l, F::x_two, [t, a, b, b], xo as i64);
                return Done::Next;
            }
            (1, _) => {
                let k = [A::Madd, A::Msub, A::Nmadd, A::Nmsub][(xo >> 4 & 1 | xo >> 6 & 2) as usize];
                let m = xo >> 3 & 1 != 0;
                match xo >> 5 & 3 {
                    n @ (0 | 1) => {
                        let (y, z) = if m { (t, b) } else { (b, t) };
                        scalar(l, F::f_fma, [t, a, y, z], k as i64 | if n == 0 { 1 << 8 } else { 0 })
                    }
                    n => call(
                        l,
                        F::x_arith,
                        [t, a, b, b],
                        k as i64 | if n == 3 { 16 } else { 0 } | if m { 2 } else { 1 } << 8,
                    ),
                }
                return Done::Next;
            }
            (3, 3 | 11 | 19) => {
                call(l, F::x_cmp, [t, a, b, b], xo as i64);
                return Done::Next;
            }
            (3, 35 | 43 | 59) => {
                answer(l, F::f_cmp, bf, a, b, [0, 1, 0, 2][(xo as usize - 35) >> 3], 12);
                return Done::Next;
            }
            (3, _) if xo & 0x7f >= 67 && xo & 0x7f != 91 && xo & 0x7f != 123 => {
                call(l, F::x_cmp, [t, a, b, b], (xo & 127) as i64);
                if xo > 127 {
                    let o =
                        l.call(F::v_all.number(), arg::of(arg::R, arg::V, arg::NO, arg::NO), cr(6), v(t & 31), ZERO, 0);
                    o.imm = places(0, t, 0, 0, LOW);
                }
                return Done::Next;
            }
            _ => {}
        }
        match xo {
            2 | 34 | 66 | 98 => plain(l, VOp::Alignr, t, a, b, 16 - 4 * (xo as i64 >> 5)),
            10 | 42 | 74 | 106 => plain(l, VOp::Shufpd, t, b, a, !(xo as i64 >> 5) & 3),
            18 => plain(l, VOp::Unpckhdq, t, b, a, 0),
            50 => plain(l, VOp::Unpckldq, t, b, a, 0),
            26 | 58 => call(l, F::v_perm, [t, a, t, b], (xo == 58) as i64),
            130 => plain(l, VOp::And, t, a, b, 0),
            138 => plain(l, VOp::Andn, t, b, a, 0),
            146 if a == b => {
                let x = load(l, a, X);
                if t >= 32 {
                    vop(l, VOp::Mov, target(t), x, x, 0)
                } else if x != X {
                    perm(l, v(t), v(t), x, 0x20)
                } else {
                    keep(l, t)
                }
            }
            146 => plain(l, VOp::Or, t, a, b, 0),
            154 => plain(l, VOp::Xor, t, a, b, 0),
            162 | 170 | 178 | 186 => {
                let (x, y) = (load(l, a, X), load(l, b, Y));
                vop(l, VOp::Eqb, Z, Z, Z, 0);
                match xo {
                    170 => {
                        vop(l, VOp::Xor, V0 + 3, y, Z, 0);
                        vop(l, VOp::Or, target(t), x, V0 + 3, 0)
                    }
                    _ => {
                        vop(l, [VOp::Or, VOp::Or, VOp::And, VOp::Xor][(xo as usize - 162) >> 3], V0 + 3, x, y, 0);
                        vop(l, VOp::Xor, target(t), V0 + 3, Z, 0)
                    }
                }
                keep(l, t)
            }
            _ => return vsx_one(l, w, t, b),
        }
        return Done::Next;
    }
    vsx_one(l, w, t, b)
}

fn vsx_one(l: &mut Lifter, w: Word, t: u32, b: u32) -> Done {
    let xo = w.0 >> 2 & 0x1ff;
    let n = w.a();
    match xo {
        61 | 93 | 125 | 189 | 221 | 253 => return invalid(l),
        122 | 123 | 186 | 187 | 250 | 251 => {
            let a = w.a() | (w.0 & 4) << 3;
            let bf = cr(w.d() >> 2);
            if xo < 128 {
                answer(l, F::f_test, bf, a, b, 0, 12)
            } else {
                answer(l, F::x_test, bf, a, b, (xo >> 1) as i64, LOW)
            }
        }
        106 => answer(l, F::f_test, cr(w.d() >> 2), b, b, 1, 12),
        170 | 234 => answer(l, F::x_test, cr(w.d() >> 2), b, b, xo as i64, LOW),
        10 | 26 | 74 | 90 | 11 | 75 => {
            let k = if xo & 1 != 0 {
                A::Sqrt
            } else if xo & 16 != 0 {
                A::Re
            } else {
                A::Rsqrte
            };
            scalar(l, F::f_arith, [t, b, b, b], k as i64 | if xo < 64 { 1 << 8 } else { 0 })
        }
        138 | 154 | 202 | 218 | 139 | 203 => {
            let k = if xo & 1 != 0 {
                A::Sqrt
            } else if xo & 16 != 0 {
                A::Re
            } else {
                A::Rsqrte
            };
            call(l, F::x_arith, [t, b, b, b], k as i64 | if xo > 192 { 16 } else { 0 })
        }
        73 | 89 | 105 | 121 | 107 => {
            scalar(l, F::f_round, [t, b, b, b], if xo == 107 { 5 } else { (xo as i64 - 73) >> 4 })
        }
        281 => scalar(l, F::f_arith, [t, b, b, b], A::To as i64 | 1 << 8),
        360 | 376 | 296 | 312 => {
            scalar(l, F::f_from_int, [t, b, b, b], (xo & 16 == 0) as i64 | if xo < 320 { 1 << 8 } else { 0 })
        }
        180 if w.0 >> 19 & 3 == 0 && w.0 & 2 == 0 => {
            let x = (w.0 >> 11 & 255) as u64;
            if x == 0 {
                vop(l, VOp::Xor, target(t), X, X, 0)
            } else {
                l.movi(T0, x * 0x0101_0101_0101_0101);
                l.to_vec(X, T0);
                vop(l, VOp::Dupq, target(t), X, X, 0)
            }
            keep(l, t)
        }
        164 => {
            let x = load(l, b, X);
            vop(l, VOp::Shufd, target(t), x, x, (3 - (n & 3) as i64) * 0x55);
            keep(l, t)
        }
        165 | 181 => {
            let k = if xo == 165 { 653 } else { 909 };
            if n > 12 {
                return invalid(l);
            }
            call(l, F::v_two, [t, b, b, b], k | (n as i64) << 12)
        }
        347 if n < 2 && l.bits == 64 => {
            get_num(l, T0, b);
            let d = g(w.d());
            l.opi(K::Shr, 8, T1, T0, 52);
            l.opi(K::And, 8, T1, T1, 0x7ff);
            if n == 0 {
                l.op(K::Mov, 8, d, T1, ZERO);
            } else {
                l.opi(K::Add, 8, T1, T1, 1);
                l.opi(K::And, 8, T1, T1, 0x7fe);
                l.is_imm(5, 8, T1, T1, 0);
                l.opi(K::And, 8, T0, T0, (1 << 52) - 1);
                l.opi(K::Shl, 8, T1, T1, 52);
                l.op(K::Or, 8, d, T0, T1);
            }
        }
        459 if w.0 & 2 == 0 && l.bits == 64 => {
            let (a, b) = (g(w.a()), g(w.b()));
            l.opi(K::And, 8, T0, a, !(0x7ff << 52));
            l.opi(K::And, 8, T1, b, 0x7ff);
            l.opi(K::Shl, 8, T1, T1, 52);
            l.op(K::Or, 8, T0, T0, T1);
            set_num(l, t, T0)
        }
        298 | 362 => {
            let m = w.0 >> 16 & 127;
            answer(l, F::x_class, cr(w.d() >> 2), b, b, m as i64 | if xo == 298 { 1 << 8 } else { 0 }, LOW)
        }
        475 if n == 31 => {
            let x = load(l, b, X);
            vop(l, VOp::Revb, target(t), x, x, 0);
            keep(l, t)
        }
        475 if n == 23 => {
            let x = load(l, b, X);
            vop(l, VOp::Revb, X, x, x, 0);
            vop(l, VOp::Shufd, target(t), X, X, 0x4e);
            keep(l, t)
        }
        347 if matches!(n, 16 | 17) => call(l, F::x_one, [t, b, b, b], xo as i64 | (n as i64) << 12),
        475 if matches!(n, 0 | 1 | 7 | 8 | 9 | 15 | 24 | 25) => {
            call(l, F::x_one, [t, b, b, b], xo as i64 | (n as i64) << 12)
        }
        _ if ONES.contains(&xo) => call(l, F::x_one, [t, b, b, b], xo as i64),
        _ => return invalid(l),
    }
    Done::Next
}

#[derive(Clone, Copy, PartialEq)]
enum Order {
    Own,
    Dwords,
    Words,
    Halves,
    Bytes,
}

fn whole_vector(l: &mut Lifter, t: u32, w: Word, b: u8, imm: i64, how: Order, store: bool) -> Done {
    let turn = l.big() || how == Order::Bytes;
    let own = !turn && how == Order::Own;
    let shuffle = |l: &mut Lifter, d: u8, x: u8| match how {
        _ if turn => vop(l, VOp::Revb, d, x, x, 0),
        Order::Dwords => vop(l, VOp::Shufd, d, x, x, 0x4e),
        Order::Words => vop(l, VOp::Shufd, d, x, x, 0x1b),
        _ => {
            vop(l, VOp::Shufd, d, x, x, 0x4e);
            vop(l, VOp::Shuflw, d, d, d, 0x1b);
            vop(l, VOp::Shufhw, d, d, d, 0x1b)
        }
    };
    let a = g0(w.a());
    if store {
        let mut x = load(l, t, X);
        if !own {
            shuffle(l, X, x);
            x = X
        }
        let o = l.op(K::VStore, 16, x, a, b);
        (o.c, o.imm) = (16, imm);
        return Done::Next;
    }
    let o = l.op(K::VLoad, 16, if own { target(t) } else { X }, a, b);
    (o.c, o.imm) = (16, imm);
    if !own {
        shuffle(l, target(t), X)
    }
    keep(l, t);
    Done::Next
}

#[allow(clippy::too_many_arguments)]
fn one_number(l: &mut Lifter, t: u32, w: Word, b: u8, imm: i64, n: u8, single: bool, store: bool) -> Done {
    let a = g0(w.a());
    let low = places(t, t, 0, 0, 12);
    if store {
        if single {
            l.call(F::f_to_single.number(), arg::of(arg::R, arg::V, arg::NO, arg::NO), T0, v(t & 31), ZERO, low);
        } else {
            get_num(l, T0, t)
        }
        l.write_at(n, T0, a, b, 0, imm, T4);
        return Done::Next;
    }
    l.read_at(n, false, T0, a, b, 0, imm);
    if single {
        l.call(F::f_of_single.number(), arg::of(arg::VV, arg::R, arg::NO, arg::NO), v(t & 31), T0, ZERO, low);
    } else {
        set_num(l, t, T0)
    }
    Done::Next
}

pub fn vsx_memory(l: &mut Lifter, w: Word) -> Done {
    if l.bits == 32 && matches!(w.xo(), 51 | 179 | 307 | 435) {
        return invalid(l);
    }
    let t = w.d() | (w.0 & 1) << 5;
    let (a, b) = (g(w.a()), g(w.b()));
    match w.xo() {
        524 => return one_number(l, t, w, b, 0, 4, true, false),
        588 => return one_number(l, t, w, b, 0, 8, false, false),
        652 => return one_number(l, t, w, b, 0, 4, true, true),
        716 => return one_number(l, t, w, b, 0, 8, false, true),
        12 => return one_number(l, t, w, b, 0, 4, false, false),
        140 => return one_number(l, t, w, b, 0, 4, false, true),
        781 => return one_number(l, t, w, b, 0, 1, false, false),
        813 => return one_number(l, t, w, b, 0, 2, false, false),
        909 => return one_number(l, t, w, b, 0, 1, false, true),
        941 => return one_number(l, t, w, b, 0, 2, false, true),
        76 => {
            l.read_at(4, true, T0, g0(w.a()), b, 0, 0);
            set_num(l, t, T0)
        }
        268 | 300 => return whole_vector(l, t, w, b, 0, Order::Own, false),
        396 => return whole_vector(l, t, w, b, 0, Order::Own, true),
        844 => return whole_vector(l, t, w, b, 0, Order::Dwords, false),
        972 => return whole_vector(l, t, w, b, 0, Order::Dwords, true),
        780 => return whole_vector(l, t, w, b, 0, Order::Words, false),
        908 => return whole_vector(l, t, w, b, 0, Order::Words, true),
        812 => return whole_vector(l, t, w, b, 0, Order::Halves, false),
        940 => return whole_vector(l, t, w, b, 0, Order::Halves, true),
        876 => return whole_vector(l, t, w, b, 0, Order::Bytes, false),
        1004 => return whole_vector(l, t, w, b, 0, Order::Bytes, true),
        332 | 364 => {
            let n = if w.xo() == 332 { 8 } else { 4 };
            l.read_at(n, false, T0, g0(w.a()), b, 0, 0);
            l.to_vec(X, T0);
            vop(l, if n == 8 { VOp::Dupq } else { VOp::Dupd }, target(t), X, X, 0);
            keep(l, t)
        }
        269 | 301 | 397 | 429 => {
            let store = w.xo() > 384;
            let imm = (w.xo() >> 5 & 1) as i64 | places(t, 0, 0, 0, LOW);
            let f = if store { F::x_store_part } else { F::x_part };
            l.call_big(f.number(), v(t & 31), g0(w.a()), b, imm);
        }
        n @ (13 | 45 | 77 | 109) => {
            l.read_at(1 << (n >> 5), false, T0, g0(w.a()), b, 0, 0);
            l.to_vec(X, T0);
            if t >= 32 {
                vop(l, VOp::Mov, target(t), X, X, 0)
            }
            keep(l, t)
        }
        n @ (141 | 173 | 205 | 237) => {
            low_half(l, T0, t);
            l.write_at(1 << (n >> 5 & 3), T0, g0(w.a()), b, 0, 0, T4)
        }
        51 => get_num(l, a, t),
        307 => low_half(l, a, t),
        115 => {
            get_num(l, T0, t);
            l.op(K::Mov, 4, a, T0, ZERO);
        }
        179 => set_num(l, t, a),
        211 => {
            l.op(K::Sext32, 8, T0, a, ZERO);
            set_num(l, t, T0)
        }
        243 => {
            l.op(K::Mov, 4, T0, a, ZERO);
            set_num(l, t, T0)
        }
        435 => {
            l.to_vec(X, b);
            let o = l.op(K::V, 16, X, X, g0(w.a()));
            (o.v, o.imm) = (VOp::Pinsrq as u16, 1);
            if t >= 32 {
                vop(l, VOp::Mov, target(t), X, X, 0)
            }
            keep(l, t)
        }
        403 => {
            l.op(K::Mov, 4, T0, a, ZERO);
            l.to_vec(X, T0);
            vop(l, VOp::Dupd, target(t), X, X, 0);
            keep(l, t)
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn low_half(l: &mut Lifter, d: u8, i: u32) {
    let o = l.op(K::V, 32, d, v(i & 31), ZERO);
    (o.v, o.imm) = (VOp::Getq as u16, if i < 32 { 2 } else { 0 });
}

pub fn quad_point(l: &mut Lifter, w: Word) -> Done {
    let (d, a, b) = (v(w.d()), v(w.a()), v(w.b()));
    let odd = (w.0 as i64 & 1) << 10;
    let xo = w.xo();
    let n = w.a();
    let quad = |l: &mut Lifter, imm: i64| {
        point_call(l, F::x_quad, VV2, d, a, b, imm);
        Done::Next
    };
    let cmp = arg::of(arg::R, arg::V, arg::V, arg::NO);
    match xo {
        4 | 36 | 388 | 420 | 452 | 484 | 516 | 548 => quad(l, xo as i64 | odd),
        804 if n == 27 => quad(l, xo as i64 | odd),
        804 if matches!(n, 0 | 2 | 8 | 16 | 18) => {
            l.call(F::x_quad_parts.number(), VV2, d, b, b, 0x400 | n as i64);
            Done::Next
        }
        836 if matches!(n, 1 | 2 | 9 | 10 | 11 | 17 | 20 | 22 | 25) => {
            quad(l, xo as i64 | (n as i64) << 12 | if n == 20 { odd } else { 0 })
        }
        100 | 868 => {
            l.call(F::x_quad_parts.number(), VV2, d, a, b, xo as i64);
            Done::Next
        }
        132 | 644 | 164 => {
            point_call(l, F::x_quad_cmp, cmp, cr(w.d() >> 2), a, b, xo as i64);
            Done::Next
        }
        708 => {
            let m = w.0 >> 16 & 127;
            l.call(F::x_class.number(), cmp, cr(w.d() >> 2), b, b, m as i64 | 2 << 8 | 15 << LOW);
            Done::Next
        }
        _ if matches!(xo & 255, 5 | 37) && n & 1 == 0 && matches!(xo >> 8, 1 | 2) => invalid(l),
        _ if matches!(xo & 255, 5 | 37) => {
            quad(l, xo as i64 & 255 | odd | ((n as i64 & 1) << 2 | xo as i64 >> 8) << 12)
        }
        _ => dpd::decimal(l, w, 63),
    }
}
