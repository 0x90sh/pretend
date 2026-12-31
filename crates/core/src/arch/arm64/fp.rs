//! Floating point helpers, following the FP functions of the "Shared pseudocode" in the manual. The
//! layout of imm is described in `simd`.

use super::lanes::{at, get, half, put, set, sized, B};
use crate::cpu::Cpu;
use crate::ir::Op;
use crate::soft::{ex, Bad, Best, Class, Env, Fmt, Num, Pick, Round, BF, D, H, S};
use std::cmp::Ordering;

macro_rules! reg {
    ($c:expr, $i:expr) => {
        $c.regs.r[$i as usize]
    };
}

const FZ16: u64 = 1 << 19;
const FZ: u64 = 1 << 24;
const DN: u64 = 1 << 25;
const AHP: u64 = 1 << 26;

const fn fmt(es: usize) -> Fmt {
    match es {
        2 => H,
        4 => S,
        _ => D,
    }
}

#[inline(always)]
fn env(c: &Cpu, f: Fmt) -> Env {
    let r = &c.regs;
    let flush = r.fcr & if f.m == H.m { FZ16 } else { FZ } != 0;
    Env {
        round: [Round::Even, Round::Up, Round::Down, Round::Zero][r.fcr as usize >> 22 & 3],
        pick: if r.fcr & DN != 0 { Pick::Default } else { Pick::SnanFirst },
        tiny_before: true,
        flush_in: flush,
        flush_out: flush,
        loose: r.fpe & ex::INEXACT != 0,
        ..Env::default()
    }
}

#[inline(always)]
fn done(c: &mut Cpu, e: Env, f: Fmt) -> bool {
    c.regs.fpe |= e.ex & (ex::FIVE | ex::OUT_FLUSHED | if f.m == H.m { 0 } else { ex::IN_FLUSHED });
    false
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Two {
    Add,
    Sub,
    Mul,
    Div,
    Mulx,
    Abd,
    Nmul,
    Max,
    Min,
    MaxNum,
    MinNum,
    Recps,
    Rsqrts,
}

const TWOS: [Two; 13] = [
    Two::Add,
    Two::Sub,
    Two::Mul,
    Two::Div,
    Two::Mulx,
    Two::Abd,
    Two::Nmul,
    Two::Max,
    Two::Min,
    Two::MaxNum,
    Two::MinNum,
    Two::Recps,
    Two::Rsqrts,
];

fn two(o: &Op) -> Two {
    TWOS[o.imm as usize >> 4 & 15]
}

#[inline(always)]
fn calc(e: &mut Env, f: Fmt, k: Two, a: u128, b: u128) -> u128 {
    match k {
        Two::Add => e.add(f, a, b),
        Two::Sub => e.sub(f, a, b),
        Two::Mul => e.mul(f, a, b),
        Two::Div => e.div(f, a, b),
        Two::Abd => e.sub(f, a, b) & !f.sign(),
        Two::Nmul => e.mul(f, a, b) ^ f.sign(),
        Two::Max => e.best(f, a, b, true, false, Best::Nan),
        Two::Min => e.best(f, a, b, false, false, Best::Nan),
        Two::MaxNum => e.best(f, a, b, true, false, Best::Number),
        Two::MinNum => e.best(f, a, b, false, false, Best::Number),
        Two::Mulx | Two::Recps | Two::Rsqrts => {
            let (x, y) = (e.open(f, if k == Two::Mulx { a } else { a ^ f.sign() }), e.open(f, b));
            if x.c == Class::Nan || y.c == Class::Nan {
                return e.nan_of(f, &[x, y]);
            }
            let special = matches!((x.c, y.c), (Class::Inf, Class::Zero) | (Class::Zero, Class::Inf));
            match k {
                Two::Mulx if special => Env::zero(f, x.neg != y.neg) | e.pack(f, Env::number(2, 0)),
                Two::Mulx => {
                    let p = Env::product(&x, &y).unwrap();
                    e.pack(f, p)
                }
                _ => {
                    let (n, scale) = if k == Two::Recps { (2, 0) } else { (3, 1) };
                    let s =
                        if special { Env::number(n, 0) } else { e.product_sum(&x, &y, &Env::number(n, 0)).unwrap() };
                    e.pack(f, Num { e: s.e - scale, ..s })
                }
            }
        }
    }
}

#[inline(always)]
fn each_two<const N: usize>(c: &mut Cpu, o: &Op, k: Two) -> bool {
    let f = fmt(N);
    let mut e = env(c, f);
    let (x, y) = (get(c, o.a), get(c, o.b));
    let mut r = [0; 16];
    for i in 0..o.sz as usize / N {
        set::<N>(&mut r, i, calc(&mut e, f, k, at::<N>(&x, i) as u128, at::<N>(&y, i) as u128) as u64)
    }
    put(c, o, r);
    done(c, e, f)
}

pub unsafe fn f_two(c: &mut Cpu, o: &Op) -> bool {
    sized!(o.imm, each_two(c, o, two(o)))
}

pub unsafe fn f_pair(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
        let (f, k, n) = (fmt(N), two(o), o.sz as usize / N);
        let mut e = env(c, f);
        let (x, y) = (get(c, o.a), get(c, o.b));
        let mut r = [0; 16];
        for i in 0..n {
            let (v, p) = if i < n.div_ceil(2) { (&x, i) } else { (&y, i - n / 2) };
            set::<N>(&mut r, i, calc(&mut e, f, k, at::<N>(v, 2 * p) as u128, at::<N>(v, 2 * p + 1) as u128) as u64)
        }
        put(c, o, r);
        done(c, e, f)
    }
    sized!(o.imm, go(c, o))
}

pub unsafe fn f_across(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
        let (f, k) = (fmt(N), two(o));
        let mut e = env(c, f);
        let mut x = get(c, o.a);
        let mut n = o.sz as usize / N;
        while n > 1 {
            n /= 2;
            for i in 0..n {
                let v = calc(&mut e, f, k, at::<N>(&x, 2 * i) as u128, at::<N>(&x, 2 * i + 1) as u128);
                set::<N>(&mut x, i, v as u64)
            }
        }
        put(c, &Op { sz: N as u8, ..*o }, x);
        done(c, e, f)
    }
    sized!(o.imm, go(c, o))
}

/// z + x * y. An invalid product takes precedence over a quiet NaN in z.
#[inline(always)]
fn mul_add(e: &mut Env, f: Fmt, x: u128, y: u128, z: u128) -> u128 {
    let v = e.fma(f, x, y, z, [2, 0, 1]);
    if e.ex & ex::INF_MUL_ZERO != 0 {
        e.ex &= !ex::INF_MUL_ZERO;
        if f.is_nan(z) && z >> (f.m - 1) & 1 == 1 {
            return e.default_nan(f);
        }
    }
    v
}

pub unsafe fn f_fused(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
        let f = fmt(N);
        let mut e = env(c, f);
        let (x, y, z) = (get(c, o.a), get(c, o.b), get(c, o.c));
        let turn = |bit: u32| if o.imm >> bit & 1 == 1 { f.sign() } else { 0 };
        let (tx, tz) = (turn(4), turn(5));
        let mut r = [0; 16];
        for i in 0..o.sz as usize / N {
            set::<N>(
                &mut r,
                i,
                mul_add(&mut e, f, at::<N>(&x, i) as u128 ^ tx, at::<N>(&y, i) as u128, at::<N>(&z, i) as u128 ^ tz)
                    as u64,
            )
        }
        put(c, o, r);
        done(c, e, f)
    }
    sized!(o.imm, go(c, o))
}

pub unsafe fn f_long_fused(c: &mut Cpu, o: &Op) -> bool {
    let (x, y, mut z) = (get(c, o.a), get(c, o.b), get(c, o.d));
    let (mut e, mut small) = (env(c, S), env(c, H));
    let n = o.sz as usize / 4;
    let from = if o.imm >> 5 & 1 == 1 { n } else { 0 };
    let turn = if o.imm >> 4 & 1 == 1 { H.sign() } else { 0 };
    for i in 0..n {
        let (a, b) =
            (small.open(H, at::<2>(&x, from + i) as u128 ^ turn), small.open(H, at::<2>(&y, from + i) as u128));
        let s = e.open(S, at::<4>(&z, i) as u128);
        let none = matches!((a.c, b.c), (Class::Inf, Class::Zero) | (Class::Zero, Class::Inf));
        let v = if none && (s.c != Class::Nan || !s.sig) {
            e.ex |= ex::INVALID;
            e.default_nan(S)
        } else if [a, b, s].iter().any(|n| n.c == Class::Nan) {
            e.nan_of(S, &[s, a, b])
        } else {
            match e.product_sum(&a, &b, &s) {
                Some(n) => e.pack(S, n),
                None => {
                    e.ex |= ex::INVALID;
                    e.default_nan(S)
                }
            }
        };
        set::<4>(&mut z, i, v as u64)
    }
    put(c, o, z);
    done(c, e, S)
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum One {
    Sqrt,
    /// Rounds to an integer. From bit 8 on the rounding mode (7: FPCR), from bit 12 on: 1 reports
    /// inexact, 2 and 3 also report results that do not fit into 32 or 64 bits.
    Round,
    Recpx,
}

fn round_of(e: &mut Env, how: i64) {
    if let Some(r) = [Round::Even, Round::Up, Round::Down, Round::Zero, Round::Away].get(how as usize) {
        e.round = *r
    }
}

pub unsafe fn f_one(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
        let (f, k) = (fmt(N), [One::Sqrt, One::Round, One::Recpx][o.imm as usize >> 4 & 3]);
        let mut e = env(c, f);
        let x = get(c, o.a);
        if k == One::Round {
            round_of(&mut e, o.imm >> 8 & 7)
        }
        let mut r = [0; 16];
        for i in 0..o.sz as usize / N {
            let v = at::<N>(&x, i) as u128;
            let v = match (k, o.imm >> 12 & 3) {
                (One::Sqrt, _) => e.sqrt(f, v),
                (One::Recpx, _) => {
                    let n = e.open(f, v);
                    if n.c == Class::Nan {
                        e.nan_of(f, &[n])
                    } else {
                        let field = v >> f.m & (f.inf() >> f.m);
                        v & f.sign() | if field == 0 { f.inf() - (1 << f.m) } else { f.inf() ^ field << f.m }
                    }
                }
                (_, 0) => {
                    let old = e.ex & ex::INEXACT;
                    let v = e.round_int(f, v);
                    e.ex = e.ex & !ex::INEXACT | old;
                    v
                }
                (_, 1) => e.round_int(f, v),
                (_, n) => {
                    let bits = 16 << (n - 1);
                    match e.to_int(f, v, bits, true, 0) {
                        Ok(0) => v & f.sign(),
                        Ok(v) => e.from_int(f, v, 0),
                        Err(_) => e.from_int(f, -(1i128 << (bits - 1)), 0),
                    }
                }
            };
            set::<N>(&mut r, i, v as u64)
        }
        put(c, o, r);
        done(c, e, f)
    }
    sized!(o.imm, go(c, o))
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Test {
    Equal,
    Greater,
    GreaterEqual,
    SizeGreater,
    SizeGreaterEqual,
}

/// All bits of a lane are set where the comparison holds. Bit 8: compare with 0, bit 9: swap the
/// operands.
pub unsafe fn f_compare(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
        let f = fmt(N);
        let k = [Test::Equal, Test::Greater, Test::GreaterEqual, Test::SizeGreater, Test::SizeGreaterEqual]
            [o.imm as usize >> 4 & 7];
        let mut e = env(c, f);
        let (x, y) = (get(c, o.a), if o.imm >> 8 & 1 == 1 { [0; 16] } else { get(c, o.b) });
        let size = if matches!(k, Test::SizeGreater | Test::SizeGreaterEqual) { !f.sign() } else { !0 };
        let mut r = [0; 16];
        for i in 0..o.sz as usize / N {
            let (mut a, mut b) = (at::<N>(&x, i) as u128 & size, at::<N>(&y, i) as u128 & size);
            if o.imm >> 9 & 1 == 1 {
                (a, b) = (b, a)
            }
            let yes = match e.compare(f, a, b, k != Test::Equal) {
                Some(Ordering::Equal) => !matches!(k, Test::Greater | Test::SizeGreater),
                Some(Ordering::Greater) => k != Test::Equal,
                _ => false,
            };
            set::<N>(&mut r, i, if yes { !0 } else { 0 })
        }
        put(c, o, r);
        done(c, e, f)
    }
    sized!(o.imm, go(c, o))
}

/// Sets general register d to the NZCV flags of a comparison. Bit 4: every NaN is invalid, bit 5:
/// compare with 0, bit 6: use bits 8 to 11 as the flags if register c is 0.
pub unsafe fn f_flags(c: &mut Cpu, o: &Op) -> bool {
    if o.imm >> 6 & 1 == 1 && reg!(c, o.c) == 0 {
        reg!(c, o.d) = o.imm as u64 >> 8 & 15;
        return false;
    }
    let (f, m) = (fmt(o.imm as usize & 15), crate::cpu::mask(o.imm as u8 & 15));
    let mut e = env(c, f);
    let (a, b) =
        (c.regs.v[o.a as usize].0[0] & m, if o.imm >> 5 & 1 == 1 { 0 } else { c.regs.v[o.b as usize].0[0] & m });
    reg!(c, o.d) = match e.compare(f, a as u128, b as u128, o.imm >> 4 & 1 == 1) {
        Some(Ordering::Less) => 8,
        Some(Ordering::Equal) => 6,
        Some(Ordering::Greater) => 2,
        None => 3,
    };
    done(c, e, f)
}

#[derive(Clone, Copy)]
pub struct Whole {
    pub to: u8,
    pub u: bool,
    pub scale: u8,
    pub round: u8,
    pub reg: bool,
}

impl Whole {
    pub fn imm(self, es: u8) -> i64 {
        es as i64
            | (self.to as i64) << 4
            | (self.u as i64) << 8
            | (self.reg as i64) << 9
            | (self.round as i64) << 10
            | (self.scale as i64) << 16
    }

    fn of(o: &Op) -> Whole {
        let v = o.imm;
        Whole {
            to: v as u8 >> 4,
            u: v >> 8 & 1 == 1,
            reg: v >> 9 & 1 == 1,
            round: (v >> 10 & 7) as u8,
            scale: (v >> 16) as u8,
        }
    }
}

pub unsafe fn f_to_int(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
        let (f, k) = (fmt(N), Whole::of(o));
        let mut e = env(c, f);
        round_of(&mut e, k.round as i64);
        let x = get(c, o.a);
        let bits = k.to as u32 * 8;
        let mut one = |v: u64| match e.to_int(f, v as u128, bits, !k.u, k.scale as i32) {
            Ok(v) => v as u64,
            Err(Bad::Nan) => 0,
            Err(Bad::TooSmall) => {
                if k.u {
                    0
                } else {
                    (-1i64 as u64) << (bits - 1)
                }
            }
            Err(Bad::TooBig) => crate::cpu::mask(k.to) >> !k.u as u32,
        };
        if k.reg {
            reg!(c, o.d) = one(at::<N>(&x, 0)) & crate::cpu::mask(k.to)
        } else {
            let mut r = [0; 16];
            (0..o.sz as usize / N).for_each(|i| set::<N>(&mut r, i, one(at::<N>(&x, i))));
            put(c, o, r)
        }
        done(c, e, f)
    }
    sized!(o.imm, go(c, o))
}

pub unsafe fn f_from_int(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
        let (f, k) = (fmt(N), Whole::of(o));
        let mut e = env(c, f);
        let mut one = |v: u64| {
            let v = v & crate::cpu::mask(k.to);
            e.from_int(f, if k.u { v as i128 } else { crate::cpu::sext(v, k.to) as i128 }, k.scale as i32) as u64
        };
        let mut r = [0; 16];
        if k.reg {
            set::<N>(&mut r, 0, one(reg!(c, o.a)))
        } else {
            let x = get(c, o.a);
            (0..o.sz as usize / N).for_each(|i| set::<N>(&mut r, i, one(at::<N>(&x, i))))
        }
        put(c, o, r);
        done(c, e, f)
    }
    sized!(o.imm, go(c, o))
}

/// FJCVTZS: the lower 32 bits of the integer, as in JavaScript. Bit 32 is set if the conversion is
/// exact.
pub unsafe fn f_js(c: &mut Cpu, o: &Op) -> bool {
    let mut e = env(c, D);
    let v = c.regs.v[o.a as usize].0[0];
    let n = e.open(D, v as u128);
    let mut same = false;
    let mut r = 0u32;
    match n.c {
        Class::Zero => same = v == 0,
        Class::Num => {
            let whole = if n.e < 0 || n.e >= 127 { 0 } else { n.m >> (127 - n.e) };
            let rest = n.e < 0 || n.e < 127 && n.m << (n.e + 1) != 0;
            r = if n.neg { (whole as u32).wrapping_neg() } else { whole as u32 };
            if n.e > 31 || whole > if n.neg { 1 << 31 } else { (1 << 31) - 1 } {
                e.ex |= ex::INVALID
            } else if rest {
                e.ex |= ex::INEXACT
            } else {
                same = true
            }
        }
        _ => e.ex |= ex::INVALID,
    }
    reg!(c, o.d) = r as u64 | (same as u64) << 32;
    done(c, e, D)
}

fn convert(c: &Cpu, e: &mut Env, from: Fmt, to: Fmt, v: u128) -> u128 {
    let flush = c.regs.fcr & FZ != 0;
    (e.flush_in, e.flush_out) = (flush && from != H, flush && to != H);
    let other = c.regs.fcr & AHP != 0;
    if other && from == H && v & H.inf() == H.inf() {
        // the alternative half format has no infinity and no NaN, but one more exponent value
        let m = (v & 0x3ff | 0x400) << 117;
        return e.pack(to, Num { neg: v & H.sign() != 0, c: Class::Num, e: 16, m, sig: false });
    }
    if !other || to != H {
        return e.convert(from, to, v);
    }
    let n = e.open(from, v);
    let sign = Env::zero(H, n.neg);
    match n.c {
        Class::Nan => {
            e.ex |= ex::INVALID;
            sign
        }
        Class::Num if n.e <= 16 => {
            let up = (n.e - 14).max(0);
            let r = e.close(H, n.neg, n.e - up, n.m) & !H.sign();
            let r = r + ((up as u128) << H.m);
            if r >> 15 != 0 {
                e.ex = e.ex & !ex::INEXACT | ex::INVALID;
                return sign | 0x7fff;
            }
            sign | r
        }
        Class::Zero => sign,
        _ => {
            e.ex |= ex::INVALID;
            sign | 0x7fff
        }
    }
}

pub unsafe fn f_convert(c: &mut Cpu, o: &Op) -> bool {
    let (from, to) = (fmt(o.imm as usize & 15), fmt(o.imm as usize >> 4));
    let mut e = env(c, from);
    let v = c.regs.v[o.a as usize].0[0] & crate::cpu::mask(o.imm as u8 & 15);
    let r = convert(c, &mut e, from, to, v as u128);
    put(c, o, r.to_le_bytes());
    done(c, e, S)
}

pub unsafe fn f_long(c: &mut Cpu, o: &Op) -> bool {
    let x = get(c, o.a);
    let half = o.imm as usize & 15 == 2;
    let mut e = env(c, S);
    let mut r = [0; 16];
    let from = if o.imm >> 4 & 1 == 1 { 1 } else { 0 };
    if half {
        (0..4).for_each(|i| set::<4>(&mut r, i, convert(c, &mut e, H, S, at::<2>(&x, from * 4 + i) as u128) as u64))
    } else {
        (0..2).for_each(|i| set::<8>(&mut r, i, convert(c, &mut e, S, D, at::<4>(&x, from * 2 + i) as u128) as u64))
    }
    put(c, o, r);
    done(c, e, S)
}

pub unsafe fn f_narrow(c: &mut Cpu, o: &Op) -> bool {
    let (x, old) = (get(c, o.a), get(c, o.d));
    let mut e = env(c, S);
    if o.imm >> 5 & 1 == 1 {
        e.round = Round::Odd
    }
    let mut r = [0; 8];
    if o.imm as usize & 15 == 2 {
        for i in 0..4 {
            let v = convert(c, &mut e, S, H, at::<4>(&x, i) as u128) as u16;
            r[2 * i..2 * i + 2].copy_from_slice(&v.to_le_bytes())
        }
    } else {
        for i in 0..o.sz as usize / 4 {
            let v = convert(c, &mut e, D, S, at::<8>(&x, i) as u128) as u32;
            r[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes())
        }
    }
    half(c, o, o.imm >> 4 & 1 == 1, old, r);
    done(c, e, S)
}

fn reciprocal(a: u32) -> u32 {
    ((1 << 19) / (2 * a + 1)).div_ceil(2)
}

fn root(a: u32) -> u32 {
    let a = if a < 256 { 2 * a + 1 } else { (a | 1) * 2 };
    let mut b = 512;
    while a * (b + 1) * (b + 1) < 1 << 28 {
        b += 1
    }
    b.div_ceil(2)
}

fn estimate(e: &mut Env, f: Fmt, v: u128, of_root: bool) -> u128 {
    let n = e.open(f, v);
    let (bias, top) = ((1i32 << (f.e - 1)) - 1, |m: u128, n: u32| (m >> (127 - n)) as u32);
    match n.c {
        Class::Nan => return e.nan_of(f, &[n]),
        Class::Zero => {
            e.ex |= ex::DIVZERO;
            return Env::infinity(f, n.neg);
        }
        _ if of_root && n.neg => {
            e.ex |= ex::INVALID;
            return e.default_nan(f);
        }
        Class::Inf => return Env::zero(f, n.neg),
        _ => {}
    }
    if of_root {
        let field = n.e + bias;
        let a = if field & 1 == 0 { top(n.m, 8) } else { top(n.m, 7) };
        let exp = (3 * bias - 1 - field) >> 1;
        return (exp as u128) << f.m | (root(a) as u128 & 255) << (f.m - 8);
    }
    if n.e < -bias - 1 {
        e.ex |= ex::OVERFLOW | ex::INEXACT;
        let far = match e.round {
            Round::Even => true,
            Round::Up => !n.neg,
            Round::Down => n.neg,
            _ => false,
        };
        return if far { Env::infinity(f, n.neg) } else { Env::zero(f, n.neg) | f.max() };
    }
    if e.flush_out && n.e >= bias - 1 {
        e.ex |= ex::OUT_FLUSHED;
        return Env::zero(f, n.neg);
    }
    let m = (reciprocal(top(n.m, 8)) as u128 & 255) << (f.m - 8);
    let exp = bias - 1 - n.e;
    Env::zero(f, n.neg)
        | match exp {
            0 => 1 << (f.m - 1) | m >> 1,
            -1 => 1 << (f.m - 2) | m >> 2,
            _ => (exp as u128) << f.m | m,
        }
}

pub unsafe fn f_estimate(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
        let f = fmt(N);
        let mut e = env(c, f);
        let x = get(c, o.a);
        let mut r = [0; 16];
        (0..o.sz as usize / N)
            .for_each(|i| set::<N>(&mut r, i, estimate(&mut e, f, at::<N>(&x, i) as u128, o.imm >> 4 & 1 == 1) as u64));
        put(c, o, r);
        done(c, e, f)
    }
    sized!(o.imm, go(c, o))
}

pub unsafe fn estimate_int(c: &mut Cpu, o: &Op) -> bool {
    let (x, of_root) = (get(c, o.a), o.imm >> 4 & 1 == 1);
    let mut r = [0; 16];
    for i in 0..o.sz as usize / 4 {
        let v = at::<4>(&x, i) as u32;
        let a = v >> 23;
        let v = match (of_root, a) {
            (false, 256..) => reciprocal(a) << 23,
            (true, 128..) => root(a) << 23,
            _ => !0,
        };
        set::<4>(&mut r, i, v as u64)
    }
    put(c, o, r);
    false
}

pub unsafe fn f_cadd(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
        let f = fmt(N);
        let mut e = env(c, f);
        let (x, y) = (get(c, o.a), get(c, o.b));
        let mut r = [0; 16];
        let far = (o.imm >> 4 & 1) as usize;
        for i in 0..o.sz as usize / N {
            let v = at::<N>(&y, i ^ 1) as u128 ^ if i & 1 == far { f.sign() } else { 0 };
            set::<N>(&mut r, i, e.add(f, at::<N>(&x, i) as u128, v) as u64)
        }
        put(c, o, r);
        done(c, e, f)
    }
    sized!(o.imm, go(c, o))
}

pub unsafe fn f_cmla(c: &mut Cpu, o: &Op) -> bool {
    fn go<const N: usize>(c: &mut Cpu, o: &Op) -> bool {
        let f = fmt(N);
        let mut e = env(c, f);
        let (x, y, z) = (get(c, o.a), get(c, o.b), get(c, o.d));
        let turn = o.imm as usize >> 4 & 3;
        let mut r = [0; 16];
        for i in 0..o.sz as usize / N {
            let (pair, part) = (i & !1, i & 1);
            let minus = [[false, false], [true, false], [true, true], [false, true]][turn][part];
            let a = at::<N>(&x, pair + (turn & 1)) as u128;
            let b = at::<N>(&y, pair + (part ^ turn & 1)) as u128 ^ if minus { f.sign() } else { 0 };
            set::<N>(&mut r, i, mul_add(&mut e, f, a, b, at::<N>(&z, i) as u128) as u64)
        }
        put(c, o, r);
        done(c, e, f)
    }
    sized!(o.imm, go(c, o))
}

pub unsafe fn bf_convert(c: &mut Cpu, o: &Op) -> bool {
    let mut e = env(c, S);
    let v = e.convert(S, BF, c.regs.v[o.a as usize].0[0] as u32 as u128);
    put(c, o, v.to_le_bytes());
    done(c, e, S)
}

pub unsafe fn bf_narrow(c: &mut Cpu, o: &Op) -> bool {
    let (x, old) = (get(c, o.a), get(c, o.d));
    let mut e = env(c, S);
    let mut r = [0; 8];
    (0..4).for_each(|i| {
        r[2 * i..2 * i + 2].copy_from_slice(&(e.convert(S, BF, at::<4>(&x, i) as u128) as u16).to_le_bytes())
    });
    half(c, o, o.imm >> 4 & 1 == 1, old, r);
    done(c, e, S)
}

/// The fixed rules of BFDOT and BFMMLA regardless of FPCR: round to odd, flush subnormals, default
/// NaN, no exceptions reported.
fn plain() -> Env {
    Env { round: Round::Odd, pick: Pick::Default, tiny_before: true, flush_in: true, flush_out: true, ..Env::default() }
}

fn far(e: &mut Env, v: u128) -> u32 {
    let v = if e.ex & ex::OVERFLOW != 0 { v & S.sign() | S.inf() } else { v };
    e.ex = 0;
    v as u32
}

fn bf_sum(s: u32, a: [u64; 2], b: [u64; 2]) -> u32 {
    let e = &mut plain();
    let p = |e: &mut Env, i: usize| {
        let v = e.mul(S, (a[i] as u128) << 16, (b[i] as u128) << 16);
        far(e, v)
    };
    let (x, y) = (p(e, 0), p(e, 1));
    let t = e.add(S, x as u128, y as u128);
    let t = far(e, t);
    let t = e.add(S, s as u128, t as u128);
    far(e, t)
}

fn pair_at(v: &B, i: usize) -> [u64; 2] {
    [at::<2>(v, 2 * i), at::<2>(v, 2 * i + 1)]
}

pub unsafe fn bf_dot(c: &mut Cpu, o: &Op) -> bool {
    let (x, y, mut z) = (get(c, o.a), get(c, o.b), get(c, o.d));
    for i in 0..o.sz as usize / 4 {
        let v = bf_sum(at::<4>(&z, i) as u32, pair_at(&x, i), pair_at(&y, i));
        set::<4>(&mut z, i, v as u64)
    }
    put(c, o, z);
    false
}

pub unsafe fn bf_mmla(c: &mut Cpu, o: &Op) -> bool {
    let (x, y, mut z) = (get(c, o.a), get(c, o.b), get(c, o.d));
    for i in 0..4 {
        let (row, column) = (i / 2 * 2, i % 2 * 2);
        let v = (0..2).fold(at::<4>(&z, i) as u32, |s, k| bf_sum(s, pair_at(&x, row + k), pair_at(&y, column + k)));
        set::<4>(&mut z, i, v as u64)
    }
    put(c, o, z);
    false
}

pub unsafe fn bf_long(c: &mut Cpu, o: &Op) -> bool {
    let (x, y, mut z) = (get(c, o.a), get(c, o.b), get(c, o.d));
    let mut e = env(c, S);
    let odd = (o.imm >> 4 & 1) as usize;
    for i in 0..4 {
        let v = |v: &B| (at::<2>(v, 2 * i + odd) as u128) << 16;
        let r = mul_add(&mut e, S, v(&x), v(&y), at::<4>(&z, i) as u128);
        set::<4>(&mut z, i, r as u64)
    }
    put(c, o, z);
    done(c, e, S)
}
