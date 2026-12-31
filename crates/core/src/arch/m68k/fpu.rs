//! Coprocessor instructions (line F): the floating point of the 68881, 68882, 68040 and 68060 with
//! 80-bit registers, and the 64-bit ColdFire unit.
//!
//! Functions that the 68040 leaves to software, such as sine, are computed directly.

use super::math::{self, Bad};
use super::*;
use crate::arch::{vr, RV, VVV};
use crate::soft::{ex, Class, Env, Fmt, Num, Own, Round, D, S};
use std::cmp::Ordering;

const SIGN: u128 = 1 << 79;
const INF: u128 = 0x7fff << 64;
pub(super) const OWN_NAN: u128 = 0x7fff << 64 | u64::MAX as u128;
const LONG: Fmt = Fmt { e: 15, m: 63 };
const SHORT: Fmt = Fmt { e: 15, m: 23 };

mod exc {
    pub const BSUN: u32 = 0x8000;
    pub const SNAN: u32 = 0x4000;
    pub const OPERR: u32 = 0x2000;
    pub const OVFL: u32 = 0x1000;
    pub const UNFL: u32 = 0x800;
    pub const DZ: u32 = 0x400;
    pub const INEX: u32 = 0x200;
    pub const IDE: u32 = 0x100;
}

pub(super) fn put(r: &mut Regs, i: usize, v: u128) {
    r.v[i] = crate::cpu::V([v as u64, (v >> 64) as u64 & 0xffff, 0, 0])
}

pub(super) fn get(r: &Regs, i: u8) -> u128 {
    let v = &r.v[i as usize].0;
    v[0] as u128 | (v[1] as u128 & 0xffff) << 64
}

/// Unlike in the Intel format, an exponent of 0 is one less than an exponent of 1.
fn open(v: u128) -> Num {
    let mut n = Env::default().open_x(v);
    if n.c == Class::Num && v & INF == 0 {
        n.e -= 1
    }
    n
}

fn close(env: &mut Env, f: Fmt, neg: bool, e: i32, m: u128) -> u128 {
    let low = (e < 0) as i32;
    let v = env.close(f, neg, e + low, m);
    let (field, digits) = ((v >> f.m) as u32 & 0x7fff, (v & ((1 << f.m) - 1)) << (63 - f.m));
    let sign = if neg { SIGN } else { 0 };
    match field {
        0x7fff => sign | INF,
        0 => sign | digits,
        _ => sign | ((field as i32 - low) as u128) << 64 | 1 << 63 | digits,
    }
}

fn widen(f: Fmt, v: u128) -> u128 {
    let env = &mut Env::default();
    let n = env.open(f, v);
    let sign = if n.neg { SIGN } else { 0 };
    match n.c {
        Class::Zero => sign,
        Class::Inf => sign | INF,
        Class::Nan => sign | INF | 1 << 63 | n.m >> 65,
        Class::Num => close(env, LONG, n.neg, n.e, n.m),
    }
}

fn narrow(v: u128) -> u64 {
    let n = open(v);
    let env = &mut Env { round: Round::Zero, ..Env::default() };
    match n.c {
        Class::Nan => ((n.neg as u128) << 63 | 0x7ff << 52 | n.m >> 76) as u64,
        _ => env.pack(D, n) as u64,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum To {
    X,
    S,
    D,
    /// FSGLMUL and FSGLDIV: single precision with the exponent range of the registers.
    Short,
}

struct Unit {
    env: Env,
    exc: u32,
    to: To,
    cold: bool,
    on: u32,
}

impl Unit {
    fn new(c: &Cpu) -> Unit {
        let f = c.profile.feat;
        let cold = f != 0 && f & feat::M68 == 0;
        let fpcr = c.regs.fcr as u32;
        let round = [Round::Even, Round::Zero, Round::Down, Round::Up][(fpcr >> 4 & 3) as usize];
        let to = match fpcr >> 6 & 3 {
            _ if cold => {
                if fpcr >> 6 & 1 == 1 {
                    To::S
                } else {
                    To::D
                }
            }
            1 => To::S,
            2 => To::D,
            _ => To::X,
        };
        Unit {
            env: Env { round, own: Own::Ones, tiny_before: true, ..Env::default() },
            exc: 0,
            to,
            cold,
            on: fpcr & 0xff00,
        }
    }

    fn open(&mut self, v: u128) -> Num {
        let n = open(v);
        if self.cold && n.c == Class::Num && n.e < -1022 {
            self.instead(exc::IDE);
            return Num { c: Class::Zero, ..n };
        }
        n
    }

    fn instead(&mut self, why: u32) {
        self.exc |= if self.on & why == 0 { why | exc::INEX } else { why }
    }

    fn wrong(&mut self) -> u128 {
        self.exc |= exc::OPERR;
        OWN_NAN
    }

    /// The first NaN among the operands, with the destination taking precedence.
    fn nan(&mut self, all: &[(u128, &Num)]) -> Option<u128> {
        let is = |n: &Num| n.c == Class::Nan;
        let (v, _) = all.iter().find(|x| is(x.1))?;
        if self.cold {
            self.exc |= exc::SNAN;
            return Some(OWN_NAN);
        }
        if all.iter().any(|x| is(x.1) && x.1.sig) {
            self.exc |= exc::SNAN
        }
        Some(v | 1 << 62)
    }

    fn result(&mut self, n: Num) -> u128 {
        let sign = if n.neg { SIGN } else { 0 };
        match n.c {
            Class::Zero => return sign,
            Class::Inf | Class::Nan => return sign | INF,
            Class::Num => {}
        }
        let (f, least) = match self.to {
            To::X => (LONG, -16383),
            To::S => (S, -126),
            To::D => (D, -1022),
            To::Short => (SHORT, -16383),
        };
        let exact = n.m << (f.m + 1) == 0;
        let tiny = n.e < least;
        if tiny {
            self.exc |= exc::UNFL;
            if self.cold {
                self.instead(exc::UNFL);
                let away = matches!((self.env.round, n.neg), (Round::Up, false) | (Round::Down, true));
                return sign | if away { widen(f, 1 << f.m) } else { 0 };
            }
        }
        let v = match f {
            _ if f.e == 15 => close(&mut self.env, f, n.neg, n.e, n.m),
            _ => {
                let v = self.env.close(f, n.neg, n.e, n.m);
                widen(f, v)
            }
        };
        if self.env.ex & ex::OVERFLOW != 0 && exact && !self.cold {
            self.env.ex &= !ex::INEXACT
        }
        v
    }

    fn number(&mut self, n: Option<Num>) -> u128 {
        match n {
            Some(n) => self.result(n),
            None => self.wrong(),
        }
    }

    fn integer(&mut self, x: Num) -> Num {
        if x.c != Class::Num || x.e >= 63 {
            return x;
        }
        let v = self.env.whole(&x, 100, true, 0).unwrap_or(0);
        Num { neg: x.neg, ..Env::number(v, 0) }
    }

    fn calc(&mut self, op: u32, dst: u128, src: u128) -> (u128, Option<u32>) {
        if op & 0x40 != 0 {
            self.to = if op & 4 != 0 { To::D } else { To::S }
        }
        let one = |v| (v, None);
        let op = match op {
            0x40 | 0x44 => 0,
            0x41 | 0x45 => 4,
            0x58..=0x6c => op & 0x3b,
            _ => op,
        };
        let y = self.open(src);
        if op < 0x20 || op & 0x38 == 0x30 {
            if let Some(v) = self.nan(&[(src, &y)]) {
                return one(v);
            }
            return one(self.monadic(op, y));
        }
        let x = self.open(dst);
        if let Some(v) = self.nan(&[(dst, &x), (src, &y)]) {
            return one(v);
        }
        one(match op {
            0x22 => {
                let n = self.env.sum(x, y);
                self.number(n)
            }
            0x28 => {
                let n = self.env.sum(x, Num { neg: !y.neg, ..y });
                self.number(n)
            }
            0x23 => self.number(Env::product(&x, &y)),
            0x27 => {
                self.to = To::Short;
                let cut = |n: Num| Num { m: n.m >> 104 << 104, ..n };
                self.number(Env::product(&cut(x), &cut(y)))
            }
            0x20 | 0x24 => {
                if op == 0x24 {
                    self.to = To::Short
                }
                let n = self.env.ratio(&x, &y, true).ok();
                self.number(n)
            }
            0x21 | 0x25 => {
                let (n, q) = match (x.c, y.c) {
                    (Class::Inf, _) | (_, Class::Zero) => return one(self.wrong()),
                    (Class::Zero, _) | (_, Class::Inf) => (x, 0),
                    _ => rest(x, y, op == 0x25),
                };
                return (self.result(n), Some(q | ((x.neg != y.neg) as u32) << 7));
            }
            _ => match (x.c, y.c) {
                (_, Class::Inf) => self.wrong(),
                (Class::Num, Class::Num) => {
                    let mut env = Env { round: Round::Zero, ..self.env };
                    let by = env.whole(&y, 17, true, 0).unwrap_or(if y.neg { -70_000 } else { 70_000 });
                    self.result(Num { e: x.e + by as i32, ..x })
                }
                _ => self.result(x),
            },
        })
    }

    fn monadic(&mut self, op: u32, x: Num) -> u128 {
        match op {
            0 => self.result(x),
            1 | 3 => {
                if op == 3 {
                    self.env.round = Round::Zero
                }
                let n = self.integer(x);
                self.to = if self.cold { To::D } else { To::X };
                self.result(n)
            }
            4 => self.number(Env::root(&x, true)),
            0x18 => self.result(Num { neg: false, ..x }),
            0x1a => self.result(Num { neg: !x.neg, ..x }),
            0x1e | 0x1f if x.c == Class::Inf => self.wrong(),
            0x1e | 0x1f if x.c == Class::Zero => self.result(x),
            0x1e => self.result(math::whole(x.e as i64)),
            0x1f => self.result(Num { e: 0, ..x }),
            _ => match math::eval(op, x) {
                Ok(n) => self.result(n),
                Err(Bad::Operand) => self.wrong(),
                Err(Bad::Pole(neg)) => {
                    self.exc |= exc::DZ;
                    if neg {
                        SIGN | INF
                    } else {
                        INF
                    }
                }
            },
        }
    }

    fn done(&self, c: &mut Cpu, cc: Option<u32>) -> bool {
        let mut e = self.exc;
        for (from, to) in
            [(ex::DIVZERO, exc::DZ), (ex::OVERFLOW, exc::OVFL), (ex::UNDERFLOW, exc::UNFL), (ex::INEXACT, exc::INEX)]
        {
            if self.env.ex & from != 0 {
                e |= to
            }
        }
        report(c, e, cc)
    }
}

fn report(c: &mut Cpu, e: u32, cc: Option<u32>) -> bool {
    let mut s = c.regs.fsr as u32 & !0xff00 | e;
    if let Some(cc) = cc {
        s = s & 0xff_ffff | cc
    }
    let f = c.profile.feat;
    let cold = f != 0 && f & feat::M68 == 0;
    let any = |m: u32| e & m != 0;
    // the accrued exceptions: invalid, overflow, underflow, divide by zero, inexact
    let sum = [
        any(exc::BSUN | exc::SNAN | exc::OPERR),
        any(exc::OVFL),
        any(exc::UNFL) && any(exc::INEX),
        any(exc::DZ),
        any(exc::INEX) || !cold && any(exc::IDE | exc::OVFL),
    ];
    for (i, on) in sum.into_iter().enumerate() {
        s |= (on as u32) << (7 - i)
    }
    c.regs.fsr = s as _;
    let on = e & c.regs.fcr as u32;
    if on == 0 {
        return false;
    }
    let n = [
        (exc::BSUN, 48),
        (exc::SNAN, 54),
        (exc::OPERR, 52),
        (exc::OVFL, 53),
        (exc::UNFL, 51),
        (exc::DZ, 50),
        (exc::INEX, 49),
        (exc::IDE, if cold { 55 } else { 49 }),
    ];
    let n = n.iter().find(|x| on & x.0 != 0).map_or(49, |x| x.1);
    c.fault = Some(Fault::Trap(n));
    true
}

fn cc_of(v: u128) -> u32 {
    let n = open(v);
    (n.neg as u32) << 27
        | ((n.c == Class::Zero) as u32) << 26
        | ((n.c == Class::Inf) as u32) << 25
        | ((n.c == Class::Nan) as u32) << 24
}

fn rest(x: Num, y: Num, near: bool) -> (Num, u32) {
    let (a, b) = (x.m >> 64, y.m >> 64);
    let mut by = x.e - y.e;
    if by < -1 || by == -1 && !near {
        return (x, 0);
    }
    let (mut r, mut q, b, e) = if by < 0 { (a, 0, b << 1, x.e) } else { (a % b, a / b, b, y.e) };
    while by > 0 {
        let n = by.min(60);
        let t = r << n;
        (q, r) = ((q << n) + t / b, t % b);
        by -= n
    }
    let mut neg = x.neg;
    if near && (2 * r > b || 2 * r == b && q & 1 == 1) {
        (r, q, neg) = (b - r, q + 1, !neg)
    }
    let n = Env::number(r as i128, 63 - e);
    (Num { neg: if r == 0 { x.neg } else { neg }, ..n }, q as u32 & 0x7f)
}

const FL: u32 = 0;
const FS: u32 = 1;
const FX_: u32 = 2;
const FP: u32 = 3;
const FW: u32 = 4;
const FD: u32 = 5;
const FB: u32 = 6;

pub(super) unsafe fn f_in(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a), reg!(c, o.b));
    let whole = |v: i64| {
        let n = math::whole(v);
        if n.c == Class::Zero {
            0
        } else {
            close(&mut Env::default(), LONG, n.neg, n.e, n.m)
        }
    };
    let f = c.profile.feat;
    let v = match o.imm as u32 {
        FL => whole(a as i32 as i64),
        FW => whole(a as i16 as i64),
        FB => whole(a as i8 as i64),
        FS if f != 0 && f & feat::M68 == 0 && a >> 23 & 255 == 0 && a << 41 != 0 => {
            if a >> 31 & 1 == 1 {
                SIGN | 1
            } else {
                1
            }
        }
        FS => widen(S, a as u32 as u128),
        FD => widen(D, a as u128),
        _ => (b as u128 >> 16 & 0xffff) << 64 | a as u128,
    };
    put(&mut c.regs, o.d as usize, v);
    false
}

pub(super) unsafe fn f_out(c: &mut Cpu, o: &Op) -> bool {
    let mut u = Unit::new(c);
    let v = get(&c.regs, o.a);
    let n = u.open(v);
    let kind = o.imm as u32 & 7;
    let r = match kind {
        FS | FD | FX_ => {
            let mut v = match u.nan(&[(v, &n)]) {
                Some(v) => v,
                None => {
                    u.to = [To::S, To::X, To::X, To::X, To::D][kind as usize - 1];
                    u.result(n)
                }
            };
            if kind != FX_ {
                let f = if kind == FS { S } else { D };
                let n = open(v);
                v = match n.c {
                    Class::Nan => (v >> 79) << (f.e + f.m) | f.inf() | n.m >> (128 - f.m),
                    _ => Env::default().pack(f, n),
                }
            }
            if o.imm & 8 != 0 {
                (v >> 64 << 16) as u64
            } else {
                v as u64
            }
        }
        _ => {
            let bits = match kind {
                FL => 32,
                FW => 16,
                _ => 8,
            };
            let v = if n.c == Class::Nan {
                u.nan(&[(v, &n)]);
                if u.cold || !n.sig {
                    u.exc |= exc::OPERR
                }
                if u.cold {
                    -1
                } else {
                    ((v | 1 << 62) as u64 >> (64 - bits)) as i128
                }
            } else {
                match u.env.whole(&n, bits, true, 0) {
                    Ok(v) => v,
                    Err(_) => {
                        u.exc |= exc::OPERR;
                        let top = 1i128 << (bits - 1);
                        if n.neg {
                            -top
                        } else {
                            top - 1
                        }
                    }
                }
            };
            v as u32 as u64 & crate::cpu::mask(bits as u8 / 8)
        }
    };
    if u.done(c, None) {
        return true;
    }
    reg!(c, o.d) = r;
    false
}

pub(super) unsafe fn f_calc(c: &mut Cpu, o: &Op) -> bool {
    let mut u = Unit::new(c);
    let (v, q) = u.calc(o.imm as u32, get(&c.regs, o.a), get(&c.regs, o.b));
    if let Some(q) = q {
        c.regs.fsr = (c.regs.fsr as u32 & !0xff_0000 | q << 16) as _
    }
    if u.done(c, Some(cc_of(v))) {
        return true;
    }
    put(&mut c.regs, o.d as usize, v);
    false
}

pub(super) unsafe fn f_both(c: &mut Cpu, o: &Op) -> bool {
    let (mut u, x) = (Unit::new(c), get(&c.regs, o.a));
    let ((cos, _), (sin, _)) = (u.calc(0x1d, x, x), u.calc(0x0e, x, x));
    if u.done(c, Some(cc_of(sin))) {
        return true;
    }
    put(&mut c.regs, o.imm as usize, cos);
    put(&mut c.regs, o.d as usize, sin);
    false
}

pub(super) unsafe fn f_test(c: &mut Cpu, o: &Op) -> bool {
    let mut u = Unit::new(c);
    let (a, b) = (get(&c.regs, o.a), get(&c.regs, o.b));
    let y = u.open(b);
    let cc = if o.imm == 0 {
        let v = u.nan(&[(b, &y)]).unwrap_or(b);
        if y.c == Class::Zero {
            cc_of(if y.neg { SIGN } else { 0 })
        } else {
            cc_of(v)
        }
    } else {
        let x = u.open(a);
        match u.nan(&[(a, &x), (b, &y)]) {
            Some(v) => cc_of(v),
            None => match Env::order(&x, &y) {
                Ordering::Equal => (x.neg as u32) << 27 | 1 << 26,
                Ordering::Less => 1 << 27,
                Ordering::Greater => 0,
            },
        }
    };
    u.done(c, Some(cc))
}

pub(super) unsafe fn f_const(c: &mut Cpu, o: &Op) -> bool {
    let mut u = Unit::new(c);
    let n = match o.imm {
        0 => math::PI,
        0x0b => math::LOG10_2,
        0x0c => math::E,
        0x0d => math::LOG2_E,
        0x0e => math::LOG10_E,
        0x30 => math::LN2,
        0x31 => math::LN10,
        n @ 0x32..=0x3f => {
            let mut v = math::ten(if n == 0x32 { 0 } else { 1 << (n - 0x33).min(4) });
            for _ in 0..(n - 0x37).max(0) {
                v = Env::product(&v, &v).unwrap_or(v)
            }
            v
        }
        _ => math::whole(0),
    };
    let v = u.result(n);
    if u.done(c, Some(cc_of(v))) {
        return true;
    }
    put(&mut c.regs, o.d as usize, v);
    false
}

pub(super) unsafe fn f_cond(c: &mut Cpu, o: &Op) -> bool {
    let s = c.regs.fsr as u32;
    let (n, z, nan) = (s >> 27 & 1 == 1, s >> 26 & 1 == 1, s >> 24 & 1 == 1);
    // the upper half of the conditions negates the lower half in reverse order
    let opposite = o.imm & 8 != 0;
    let yes = match if opposite { !o.imm & 7 } else { o.imm & 7 } {
        0 => false,
        1 => z,
        2 => !(nan || z || n),
        3 => z || !(nan || n),
        4 => n && !(nan || z),
        5 => z || n && !nan,
        6 => !(nan || z),
        _ => !nan,
    };
    if o.imm & 0x10 != 0 && nan {
        let e = s & 0xff00;
        let old = c.regs.fcr;
        c.regs.fcr = (old as u32 & exc::BSUN) as _;
        let bad = report(c, e | exc::BSUN, None);
        c.regs.fcr = old;
        if bad {
            return true;
        }
    }
    reg!(c, o.d) = (yes != opposite) as u64;
    false
}

pub(super) unsafe fn f_control(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = if o.imm == 0 { c.regs.fcr as u64 } else { c.regs.fsr as u64 };
    false
}

pub(super) unsafe fn f_set_control(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a) as u32;
    if o.imm == 0 {
        c.regs.fcr = (v & 0xfff0) as _
    } else {
        c.regs.fsr = (v & 0x0fff_fff8) as _
    }
    false
}

pub(super) unsafe fn f_movem(c: &mut Cpu, o: &Op) -> bool {
    let (at, which) = (reg!(c, o.a), reg!(c, o.b) as u32 & 255);
    let size = if o.imm & 2 != 0 { 8 } else { 12 };
    let mut b = [0u8; 96];
    let all = &mut b[..which.count_ones() as usize * size];
    let regs = (0..8).filter(|i| which >> i & 1 == 1);
    if o.imm & 1 != 0 {
        for (i, v) in regs.zip(all.chunks_mut(size)) {
            let x = get(&c.regs, i);
            if size == 8 {
                v.copy_from_slice(&narrow(x).to_be_bytes())
            } else {
                v[..2].copy_from_slice(&((x >> 64) as u16).to_be_bytes());
                v[4..].copy_from_slice(&(x as u64).to_be_bytes())
            }
        }
        if let Err(e) = c.write(at, all) {
            c.fault = Some(e);
            return true;
        }
        return c.code_hit || c.noted;
    }
    if let Err(e) = c.read(at, all) {
        c.fault = Some(e);
        return true;
    }
    for (i, v) in regs.zip(all.chunks(size)) {
        let long = |i: usize| u64::from_be_bytes(v[i..i + 8].try_into().unwrap());
        let x = if size == 8 { widen(D, long(0) as u128) } else { (long(0) as u128 >> 48) << 64 | long(4) as u128 };
        put(&mut c.regs, i as usize, x)
    }
    false
}

pub(super) unsafe fn f_restore(c: &mut Cpu, o: &Op) -> bool {
    let (at, mut b) = (reg!(c, o.a), [0; 4]);
    if let Err(e) = c.read(at, &mut b) {
        c.fault = Some(e);
        return true;
    }
    let m60 = c.profile.feat & feat::M60 != 0;
    let size = match b {
        [0, ..] if !m60 || b[2] == 0 => {
            (c.regs.fcr, c.regs.fsr) = (0, 0);
            c.regs.r[FPIAR as usize] = 0;
            (0..8).for_each(|i| put(&mut c.regs, i, OWN_NAN));
            if m60 {
                12
            } else {
                4
            }
        }
        _ if m60 && matches!(b[2], 0x60 | 0xe0) => 12,
        [0x1f | 0x21 | 0x3f | 0x40 | 0x41, n, ..] if !m60 && n & 3 == 0 => n as u64 + 4,
        _ => {
            c.fault = Some(Fault::Trap(14));
            return true;
        }
    };
    reg!(c, o.d) = size;
    false
}

fn known(op: u32, cold: bool) -> bool {
    match op {
        0 | 1 | 3 | 4 | 0x18 | 0x1a | 0x20 | 0x22 | 0x23 | 0x28 | 0x38 | 0x3a => true,
        0x40 | 0x41 | 0x44 | 0x45 | 0x58 | 0x5a | 0x5c | 0x5e | 0x60 | 0x62..=0x64 | 0x66..=0x68 | 0x6c => true,
        2 | 6 | 8..=0xa | 0xc..=0x12 | 0x14..=0x16 | 0x19 | 0x1c..=0x1f | 0x21 | 0x24..=0x27 | 0x30..=0x37 => !cold,
        _ => false,
    }
}

const TO_R: u8 = arg::of(arg::R, arg::NO, arg::NO, arg::NO);
const FROM_R: u8 = arg::of(arg::NO, arg::R, arg::NO, arg::NO);

impl I<'_> {
    pub(super) fn line_f(&mut self, w: u16) -> R<Done> {
        let other = No::Raise(trap(11));
        match w >> 9 & 7 {
            1 if self.has(feat::FPU | feat::CF_FPU) => {
                self.float(w).map_err(|e| if let No::Raise(1) = e { No::Raise(trap(11)) } else { e })
            }
            0 if self.has(feat::M30) && self.l.feat != 0 => Err(No::NoRule),
            2 if w & 0x100 == 0 => {
                let (cold, m) = (!self.has(feat::M68), w >> 3 & 7);
                let ok = if cold {
                    m == 5 && (w >> 6 & 3 != 0 || self.has(feat::CF_B))
                } else {
                    self.has(feat::M40) && m & 3 != 0
                };
                if !ok {
                    return Err(if self.has(feat::M40) { ILLEGAL } else { other });
                }
                self.kernel()?;
                Ok(Done::Next)
            }
            2 if self.has(feat::M40) => {
                let (m60, k) = (self.has(feat::M60), w >> 3 & 31);
                let f = match k {
                    0..=3 => F::forget,
                    9 | 13 if !m60 || self.l.feat == 0 => F::ptest,
                    17 | 25 if m60 => F::plpa,
                    _ => return Err(other),
                };
                self.kernel()?;
                let r = 8 + (w & 7) as u8;
                self.l.call_big(f.number(), if f == F::plpa { r } else { ZERO }, r, ZERO, matches!(k, 9 | 17) as i64);
                Ok(if f == F::forget { Done::Break } else { Done::Next })
            }
            3 if self.has(feat::M40) && w & 0x1c0 == 0 => self.move16(w),
            4 if w == 0xf800 && self.has(feat::M60) => {
                if self.w() != 0x1c0 {
                    return Err(other);
                }
                self.kernel()?;
                let v = self.w();
                let t = self.reg(V::I(v as u32));
                self.l.call_big(F::sr_set.number(), ZERO, t, ZERO, 0).im = true;
                Ok(Done::End(Term::Out(Out::Halt, self.next() as u64), Flow::Jump))
            }
            5 if w & 0x100 != 0 && w >> 6 & 3 != 3 && !self.has(feat::M68) => {
                let sz = 1 << (w >> 6 & 3);
                let e = self.ea(w, sz, MEM_ALT)?;
                self.load(e, sz);
                Ok(Done::Next)
            }
            _ => Err(other),
        }
    }

    fn move16(&mut self, w: u16) -> R<Done> {
        let (r, how) = (w & 7, w >> 3 & 7);
        let (from, to, inc) = match how {
            4 => {
                let x = self.w();
                if x & 0x8fff != 0x8000 {
                    return Err(ILLEGAL);
                }
                let n = x >> 12 & 7;
                (self.a(r), self.a(n), [Some(r), Some(n).filter(|&n| n != r)])
            }
            0..=3 => {
                let at = self.long();
                let t = self.t();
                self.l.movi(t, at as u64);
                let a = self.a(r);
                let inc = [Some(r).filter(|_| how < 2), None];
                if how & 1 == 0 {
                    (a, t, inc)
                } else {
                    (t, a, inc)
                }
            }
            _ => return Err(No::Raise(trap(11))),
        };
        let (s, d, x, y) = (self.t(), self.t(), self.t(), self.t());
        self.opi(K::And, 4, s, from, !15);
        self.opi(K::And, 4, d, to, !15);
        self.l.read(8, false, x, s, 0);
        self.l.read(8, false, y, s, 8);
        self.l.op(K::Probe, 8, ZERO, d, 16);
        let t = self.t();
        self.l.write(8, x, d, 0, t);
        self.l.write(8, y, d, 8, t);
        for n in inc.into_iter().flatten() {
            let (a, t) = (self.a(n), self.t());
            self.l.at(t, a, 16);
            self.set_a(n, t)
        }
        Ok(Done::Next)
    }

    fn f_cond(&mut self, cc: u16) -> R<u8> {
        if cc > 31 {
            return Err(ILLEGAL);
        }
        let t = self.t();
        self.l.call(F::f_cond.number(), TO_R, t, ZERO, ZERO, cc as i64).im = true;
        Ok(t)
    }

    fn float(&mut self, w: u16) -> R<Done> {
        let cold = !self.has(feat::M68);
        match w >> 6 & 7 {
            0 => {
                let x = self.w();
                self.general(w, x)
            }
            1 if !cold => {
                let cc = self.w();
                let (m, r) = (w >> 3 & 7, w & 7);
                match (m, r) {
                    (1, _) => {
                        let from = self.next();
                        let by = self.w() as i16 as u32;
                        let yes = self.f_cond(cc)?;
                        let (n, t, go) = (self.t(), self.t(), self.t());
                        self.opi(K::Sub, 2, n, r as u8, 1);
                        self.mov(8, t, r as u8);
                        self.l.op(K::Merge16, 8, t, n, ZERO);
                        self.l.is_imm(5, 2, go, n, 0xffff);
                        self.l.pick(4, r as u8, yes, r as u8, t);
                        self.opi(K::Xor, 8, n, yes, 1);
                        self.l.op(K::And, 8, go, go, n);
                        Ok(self.jump_if((go, false), from.wrapping_add(by)))
                    }
                    (7, 2..=4) => {
                        for _ in 0..[1, 2, 0][r as usize - 2] {
                            self.w();
                        }
                        let yes = self.f_cond(cc)?;
                        self.l.raise_if(yes, trap(7));
                        Ok(Done::Next)
                    }
                    _ => {
                        let e = self.ea(w, 1, DATA_ALT)?;
                        let (yes, t) = (self.f_cond(cc)?, self.t());
                        self.l.op(K::Neg, 1, t, yes, ZERO);
                        self.store(e, 1, V::R(t));
                        self.keep(e, 1, t);
                        Ok(Done::Next)
                    }
                }
            }
            2 | 3 => {
                let from = self.next();
                let by = if w & 0x40 == 0 { self.w() as i16 as u32 } else { self.long() };
                let to = from.wrapping_add(by);
                match w & 0x3f {
                    0 => Ok(Done::Next),
                    15 => Ok(Done::End(Term::Jump(to as u64), Flow::Jump)),
                    cc => {
                        let yes = self.f_cond(cc)?;
                        Ok(self.jump_if((yes, false), to))
                    }
                }
            }
            4 => {
                self.kernel()?;
                let e = self.ea(w, 4, if cold { IND | OFF } else { IND | DEC | OFF | IDX | ABS })?;
                if cold {
                    return Err(No::NoRule);
                }
                // an idle frame, which differs from the null frame after a reset
                let (first, more) = if self.has(feat::M60) && self.l.feat != 0 {
                    (0x6000, 8)
                } else if self.has(feat::M40) {
                    (0x4100_0000, 0)
                } else {
                    (0x1f18_0000, 24)
                };
                let mut at = self.place(e)?;
                if more != 0 {
                    let t = self.t();
                    let down = if w & 0x38 == 0x20 { more } else { 0 };
                    self.l.at(t, at, -down);
                    at = t;
                    if down != 0 {
                        self.set_a(w & 7, t)
                    }
                    self.l.op(K::Probe, 8, ZERO, at, more as u8 + 4);
                }
                let (v, t) = (self.reg(V::I(first)), self.t());
                self.l.write(4, v, at, 0, t);
                for i in (0..more).step_by(8) {
                    self.l.write(8, ZERO, at, 4 + i, t)
                }
                Ok(Done::Next)
            }
            5 => {
                self.kernel()?;
                let e = self.ea(w, 4, if cold { IND | OFF | 1 << 9 } else { IND | INC | OFF | IDX | ABS | PCR })?;
                if cold {
                    return Err(No::NoRule);
                }
                let (at, n) = (self.place(e)?, self.t());
                self.l.call_big(F::f_restore.number(), n, at, ZERO, 0);
                if w & 0x38 == 0x18 {
                    let t = self.t();
                    self.l.op(K::Add, 4, t, at, n);
                    self.set_a(w & 7, t)
                }
                Ok(Done::Next)
            }
            _ => Err(ILLEGAL),
        }
    }

    fn general(&mut self, w: u16, x: u16) -> R<Done> {
        let cold = !self.has(feat::M68);
        let (kind, d) = (x >> 10 & 7, (x >> 7 & 7) as u8);
        let op = x as u32 & 0x7f;
        let fewer = if cold { DN | IND | INC | DEC | OFF | 1 << 9 } else { !0 };
        match x >> 13 {
            0 => self.calculate(op, d, vr(kind as u8)),
            2 if kind == 7 => {
                self.need(feat::M68)?;
                self.l.movi(FPIAR, self.at as u64);
                self.l
                    .call(F::f_const.number(), arg::of(arg::V, arg::NO, arg::NO, arg::NO), vr(d), ZERO, ZERO, op as i64)
                    .im = true;
                Ok(Done::Next)
            }
            2 => {
                self.allowed(op)?;
                let kind = kind as u32;
                if kind == FP || kind == FX_ && cold {
                    if w & 0x3f != 0x3c {
                        self.ea(w, 12, DATA & !DN)?;
                    }
                    return self.decimal_or(kind);
                }
                let v = self.t();
                let mut hi = ZERO;
                let kinds = if matches!(kind, FX_ | FD) { DATA & !DN } else { DATA };
                let sz = [4, 4, 12, 12, 2, 8, 1][kind as usize];
                if w & 0x3f == 0x3c && sz > 4 && !cold {
                    if sz == 12 {
                        let first = self.long();
                        hi = self.t();
                        self.l.movi(hi, first as u64);
                    }
                    let c = (self.long() as u64) << 32 | self.long() as u64;
                    self.l.movi(v, c);
                } else {
                    match self.ea(w, sz, kinds & fewer)? {
                        e @ Ea::M(..) if sz > 4 => {
                            let at = self.place(e)?;
                            self.even(4, Ea::M(at, ZERO, 0, 0));
                            if sz == 12 {
                                hi = self.t();
                                self.l.read(4, false, hi, at, 0);
                                self.l.read(8, false, v, at, 4)
                            } else {
                                self.l.read(8, false, v, at, 0)
                            }
                        }
                        e => {
                            let from = self.load(e, sz);
                            self.mov(4, v, from)
                        }
                    }
                }
                let t = vr(8);
                self.l.call(F::f_in.number(), arg::of(arg::V, arg::R, arg::R, arg::NO), t, v, hi, kind as i64);
                self.calculate(op, d, t)
            }
            3 => {
                let kind = kind as u32;
                if matches!(kind, FP | 7) || kind == FX_ && cold {
                    self.ea(w, 12, MEM_ALT)?;
                    return self.decimal_or(kind);
                }
                let sz = [4, 4, 12, 12, 2, 8, 1][kind as usize];
                let kinds = if sz > 4 { MEM_ALT } else { DATA_ALT };
                let mut e = self.ea(w, sz, kinds & fewer)?;
                self.l.movi(FPIAR, self.at as u64);
                if let Ea::M(..) = e {
                    let at = self.place(e)?;
                    e = Ea::M(at, ZERO, 0, 0);
                    self.l.op(K::Probe, 8, ZERO, at, sz);
                }
                let v = self.t();
                self.l.call(F::f_out.number(), RV, v, vr(d), ZERO, kind as i64).im = true;
                match e {
                    Ea::M(at, ..) if sz > 4 => {
                        self.even(4, e);
                        let t = self.t();
                        if sz == 12 {
                            let hi = self.t();
                            self.l.call(F::f_out.number(), RV, hi, vr(d), ZERO, kind as i64 | 8).im = true;
                            self.l.write(4, hi, at, 0, t);
                            self.l.write(8, v, at, 4, t)
                        } else {
                            self.l.write(8, v, at, 0, t)
                        }
                    }
                    e => {
                        self.store(e, sz, V::R(v));
                        self.keep(e, sz, v)
                    }
                }
                Ok(Done::Next)
            }
            k @ (4 | 5) => self.controls(w, x, k == 5),
            k @ (6 | 7) => self.f_many(w, x, k == 7),
            _ => Err(ILLEGAL),
        }
    }

    fn decimal_or(&mut self, kind: u32) -> R<Done> {
        if !matches!(kind, FP | 7) || !self.has(feat::M68) {
            Err(ILLEGAL)
        } else if self.l.feat & (feat::M40 | feat::M60) != 0 {
            Err(No::Raise(trap(55)))
        } else {
            Err(No::NoRule)
        }
    }

    fn allowed(&self, op: u32) -> R<()> {
        let cold = !self.has(feat::M68);
        if !known(op, cold) {
            return Err(ILLEGAL);
        }
        if op & 0x40 != 0 {
            self.need(feat::M40 | feat::CF_FPU)
        } else {
            Ok(())
        }
    }

    fn calculate(&mut self, op: u32, d: u8, from: u8) -> R<Done> {
        self.allowed(op)?;
        self.l.movi(FPIAR, self.at as u64);
        let d = vr(d);
        match op {
            0x38 | 0x3a => {
                self.l
                    .call(
                        F::f_test.number(),
                        arg::of(arg::NO, arg::V, arg::V, arg::NO),
                        ZERO,
                        d,
                        from,
                        (op == 0x38) as i64,
                    )
                    .im = true;
            }
            0x30..=0x37 => self.l.call_big(F::f_both.number(), d, from, ZERO, op as i64 & 7).im = true,
            _ => self.l.call(F::f_calc.number(), VVV, d, d, from, op as i64).im = true,
        }
        Ok(Done::Next)
    }

    fn controls(&mut self, w: u16, x: u16, out: bool) -> R<Done> {
        let cold = !self.has(feat::M68);
        let which = x >> 10 & 7;
        let n = which.count_ones() as u8;
        let kinds = match (out, n) {
            (_, 0) => return Err(ILLEGAL),
            (false, 1) => ANY,
            (true, 1) => ALT,
            (false, _) => ANY & !(DN | AN | IMM),
            _ => MEM_ALT,
        };
        let kinds = if which == 1 { kinds } else { kinds & !AN };
        let fewer = if cold { DN | AN | IND | INC | DEC | OFF | 1 << 9 } else { !0 };
        if cold && n > 1 {
            return Err(ILLEGAL);
        }
        let e = self.ea(w, 4 * n, kinds & fewer)?;
        let regs = (0..3).filter(|i| which >> (2 - i) & 1 == 1);
        let mut at = e;
        if let Ea::M(..) = e {
            at = self.fixed(e)?;
            self.even(4, at)
        }
        let step = |e: Ea, i: usize| if let Ea::M(a, ..) = e { Ea::M(a, ZERO, 0, 4 * i as i64) } else { e };
        if out {
            if let Ea::M(a, ..) = at {
                self.l.op(K::Probe, 8, ZERO, a, 4 * n);
            }
            for (i, r) in regs.enumerate() {
                let t = self.t();
                if r == 2 {
                    self.mov(4, t, FPIAR)
                } else {
                    self.l.call(F::f_control.number(), TO_R, t, ZERO, ZERO, r as i64);
                }
                match step(at, i) {
                    Ea::A(_) => self.set_a(w & 7, t),
                    e => {
                        self.store(e, 4, V::R(t));
                        self.keep(e, 4, t)
                    }
                }
            }
            return Ok(Done::Next);
        }
        let all: Vec<_> = regs.enumerate().map(|(i, r)| (r, self.load(step(at, i), 4))).collect();
        for (r, v) in all {
            if r == 2 {
                self.mov(4, FPIAR, v)
            } else {
                self.l.call(F::f_set_control.number(), FROM_R, ZERO, v, ZERO, r as i64);
            }
        }
        Ok(Done::Next)
    }

    fn f_many(&mut self, w: u16, x: u16, out: bool) -> R<Done> {
        let cold = !self.has(feat::M68);
        let (down, live) = (x & 0x1000 == 0, x & 0x800 != 0);
        let size = if cold { 8 } else { 12 };
        let m = w >> 3 & 7;
        let kinds = match out {
            _ if cold => IND | OFF | if out { 0 } else { 1 << 9 },
            true => CONTROL_ALT | DEC,
            false => CONTROL_ALT | INC | PCR,
        };
        // the register list is reversed for predecrement addressing
        if down != (m == 4) || x & 0x700 != 0 || cold && live {
            return Err(ILLEGAL);
        }
        if live && x & 0x8f != 0 {
            return Err(ILLEGAL);
        }
        let list = |v: u8| if down { v } else { v.reverse_bits() };
        let (which, len) = if live {
            let (b, n) = (self.t(), self.t());
            self.l.call(
                F::f_list.number(),
                arg::of(arg::R, arg::R, arg::NO, arg::NO),
                b,
                (x >> 4 & 7) as u8,
                ZERO,
                down as i64,
            );
            self.l.call(F::f_list.number(), arg::of(arg::R, arg::R, arg::NO, arg::NO), n, (x >> 4 & 7) as u8, ZERO, 2);
            (b, Err(n))
        } else {
            let v = list(x as u8);
            (self.reg(V::I(v as u32)), Ok(v.count_ones() as i64 * size))
        };
        let r = w & 7;
        let (at, new) = match m {
            3 | 4 => {
                if kinds >> m & 1 == 0 {
                    return Err(ILLEGAL);
                }
                let (old, t) = (self.a(r), self.t());
                match len {
                    Ok(n) => self.l.at(t, old, if m == 4 { -n } else { n }),
                    Err(n) => {
                        self.l.op(if m == 4 { K::Sub } else { K::Add }, 4, t, old, n);
                    }
                }
                (if m == 4 { t } else { old }, Some(t))
            }
            _ => {
                let e = self.ea(w, 4, kinds)?;
                (self.place(e)?, None)
            }
        };
        self.even(4, Ea::M(at, ZERO, 0, 0));
        self.l.call_big(F::f_movem.number(), ZERO, at, which, out as i64 | (cold as i64) << 1);
        if let Some(t) = new {
            self.set_a(r, t)
        }
        Ok(Done::Next)
    }
}

pub(super) unsafe fn f_list(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a) as u8;
    reg!(c, o.d) = match o.imm {
        0 => v.reverse_bits() as u64,
        1 => v as u64,
        _ => v.count_ones() as u64 * 12,
    };
    false
}
