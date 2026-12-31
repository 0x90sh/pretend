//! Code generation shared by A32 and T32: operands, shifts, flags, arithmetic, loads, stores, jumps
//! and helper calls.

use super::*;
use crate::arch::{RR, RRR};
use crate::cpu::{Cpu, Fault};

macro_rules! reg {
    ($c:expr, $i:expr) => {
        *$c.regs.r.get_unchecked_mut($i as usize)
    };
}

pub(super) use reg;

pub(super) const TF: u8 = T0 + 8;
pub(super) const TR: u8 = T0 + 12;
const TW: u8 = T0 + 7;
const TL: u8 = T0 + 6;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Val {
    N(u32),
    R(u8),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Cy {
    Old,
    N(bool),
    R(u8),
}

/// ALU operations in the order of the A32 opcode field.
#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
pub(super) enum Alu {
    And,
    Eor,
    Sub,
    Rsb,
    Add,
    Adc,
    Sbc,
    Rsc,
    Tst,
    Teq,
    Cmp,
    Cmn,
    Orr,
    Mov,
    Bic,
    Mvn,
    Orn,
}

impl Alu {
    pub fn a32(n: u32) -> Alu {
        use Alu::*;
        [And, Eor, Sub, Rsb, Add, Adc, Sbc, Rsc, Tst, Teq, Cmp, Cmn, Orr, Mov, Bic, Mvn][n as usize & 15]
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Ea {
    pub a: u8,
    pub b: u8,
    pub s: u8,
    pub imm: i64,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Off {
    N(i64),
    R(u8, u8),
}

/// How a value written to r15 selects the instruction set.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum How {
    Bx,
    /// Bit 0 since ARMv5T, unchanged before.
    Load,
    /// Bit 0 since ARMv7 and only in A32, otherwise unchanged.
    Alu,
    Stay,
}

impl Cx<'_> {
    pub fn is_m(&self) -> bool {
        self.l.mode & kind::M != 0
    }

    pub fn kernel(&self) -> bool {
        self.l.mode & mode::KERNEL != 0
    }

    pub fn pc(&self) -> u32 {
        (self.at + if self.t == 1 { 4 } else { 8 }) as u32
    }

    pub fn next(&self) -> u64 {
        (self.at + self.len) as u32 as u64 | self.t
    }

    pub fn r(&mut self, i: u32) -> u8 {
        if i == 15 {
            let pc = self.pc() as u64;
            self.l.movi(TB, pc);
            return TB;
        }
        i as u8
    }

    pub fn undef(&mut self) -> Done {
        if self.c == ZERO {
            self.l.raise(1)
        } else {
            self.l.raise_if(self.c, 1)
        }
        Done::Break
    }

    pub fn cond_of(&mut self, cond: u8) -> (u8, bool) {
        let l = &mut *self.l;
        let r = match cond >> 1 {
            0 => FZ,
            1 => FC,
            2 => FN,
            3 => FV,
            4 => {
                l.opi(K::Xor, 4, TC, FC, 1);
                l.op(K::Or, 4, TC, TC, FZ);
                return (TC, cond & 1 == 0);
            }
            5 => {
                l.op(K::Xor, 4, TC, FN, FV);
                return (TC, cond & 1 == 0);
            }
            _ => {
                l.op(K::Xor, 4, TC, FN, FV);
                l.op(K::Or, 4, TC, TC, FZ);
                return (TC, cond & 1 == 0);
            }
        };
        (r, cond & 1 == 1)
    }

    pub fn when(&mut self, cond: u8) {
        self.cond = cond;
        if cond >= 14 {
            return;
        }
        let (r, not) = self.cond_of(cond);
        self.c = r;
        if not {
            self.l.opi(K::Xor, 4, TC, r, 1);
            self.c = TC
        }
    }

    fn hold(&mut self) {
        if self.c != ZERO && self.c != TC {
            self.l.op(K::Mov, 8, TC, self.c, ZERO);
            self.c = TC
        }
    }

    pub fn flag(&self, f: u8) -> u8 {
        if self.c == ZERO {
            f
        } else {
            TF + f - FN
        }
    }

    pub fn keep(&mut self, all: &[u8]) {
        self.hold();
        if self.c != ZERO {
            for f in all {
                self.l.pick(8, *f, self.c, TF + *f - FN, *f)
            }
        }
    }

    pub fn nz(&mut self, r: u8) {
        let (n, z) = (self.flag(FN), self.flag(FZ));
        self.l.opi(K::Shr, 4, n, r, 31);
        self.l.is_imm(4, 4, z, r, 0)
    }

    pub fn set_nz(&mut self, r: u8) {
        self.nz(r);
        self.keep(&[FN, FZ])
    }

    pub fn out(&self, d: u32) -> u8 {
        if self.c == ZERO && d != 15 {
            d as u8
        } else {
            TR
        }
    }

    pub fn put(&mut self, d: u32, v: u8) -> Done {
        self.put_how(d, v, How::Stay)
    }

    pub fn put_how(&mut self, d: u32, v: u8, how: How) -> Done {
        if d == 15 {
            return self.go(v, how, Flow::Jump);
        }
        let d = d as u8;
        if self.c != ZERO {
            self.l.pick(4, d, self.c, v, d)
        } else if d != v {
            self.l.op(K::Mov, 4, d, v, ZERO);
        }
        Done::Next
    }

    pub fn put_own(&mut self, d: u8, v: u8) {
        if self.c != ZERO {
            self.l.pick(8, d, self.c, v, d)
        } else {
            self.l.op(K::Mov, 8, d, v, ZERO);
        }
    }

    pub fn go(&mut self, v: u8, how: How, flow: Flow) -> Done {
        let next = self.next();
        let changes = match how {
            How::Bx => true,
            How::Load => self.l.feat & feat::NO_V5 == 0,
            How::Alu => self.t == 0 && self.l.feat & feat::NO_V7 == 0,
            How::Stay => false,
        };
        let l = &mut *self.l;
        if changes {
            l.op(K::Mov, 4, NEXT, v, ZERO);
        } else if self.t == 1 {
            l.opi(K::Or, 4, NEXT, v, 1);
        } else {
            l.opi(K::And, 4, NEXT, v, !3);
        }
        if self.c != ZERO {
            l.movi(T0, next);
            l.pick(4, NEXT, self.c, NEXT, T0)
        }
        Done::End(Term::Reg(NEXT), flow)
    }

    /// M profile: EXC_RETURN and FNC_RETURN values end an exception instead of being addresses. Has
    /// to be emitted before anything with a side effect.
    pub fn check_ret(&mut self, v: u8) {
        if self.is_m() {
            self.fun(F::exc_ret, arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, v, ZERO, 0).im = true
        }
    }

    pub fn fun(&mut self, f: F, how: u8, d: u8, a: u8, b: u8, imm: i64) -> &mut Op {
        let c = self.c;
        let o = self.l.call(f.number(), how, d, a, b, imm);
        if c != ZERO {
            o.c = c;
            o.fl |= arg::R << 6
        }
        o
    }

    pub fn big(&mut self, f: F, d: u8, a: u8, b: u8, imm: i64) -> &mut Op {
        let c = self.c;
        let o = self.l.call_big(f.number(), d, a, b, imm);
        o.c = c;
        o
    }

    pub fn shift(&mut self, m: u32, ty: u32, n: u32, carry: bool) -> (Val, Cy) {
        let (t1, t2) = (T1, T2);
        if ty == 0 && n == 0 {
            if m == 15 {
                return (Val::N(self.pc()), Cy::Old);
            }
            return (Val::R(m as u8), Cy::Old);
        }
        let m = self.r(m);
        let l = &mut *self.l;
        let bit = |l: &mut Lifter, n: u32| {
            if carry {
                l.opi(K::Shr, 4, t2, m, n as i64);
                l.opi(K::And, 4, t2, t2, 1);
            }
        };
        match (ty, n) {
            (0, _) => {
                bit(l, 32 - n);
                l.opi(K::Shl, 4, t1, m, n as i64);
            }
            (1, 0) => {
                bit(l, 31);
                return (Val::N(0), if carry { Cy::R(t2) } else { Cy::Old });
            }
            (1, _) => {
                bit(l, n - 1);
                l.opi(K::Shr, 4, t1, m, n as i64);
            }
            (2, _) => {
                let n = if n == 0 { 32 } else { n };
                bit(l, n - 1);
                l.opi(K::Sar, 4, t1, m, n.min(31) as i64);
            }
            (_, 0) => {
                bit(l, 0);
                l.opi(K::Shr, 4, t1, m, 1);
                l.opi(K::Shl, 4, T3, FC, 31);
                l.op(K::Or, 4, t1, t1, T3);
            }
            _ => {
                bit(l, n - 1);
                l.opi(K::Ror, 4, t1, m, n as i64);
            }
        }
        (Val::R(t1), if carry { Cy::R(t2) } else { Cy::Old })
    }

    pub fn shift_reg(&mut self, m: u32, ty: u32, s: u32, carry: bool) -> (Val, Cy) {
        let (m, s) = (self.r(m), self.r(s));
        let l = &mut *self.l;
        let n = T3;
        l.op(K::Mov, 1, n, s, ZERO);
        if ty == 3 {
            l.op(K::Ror, 4, T1, m, n);
            if carry {
                l.opi(K::Shr, 4, T2, T1, 31);
            }
        } else {
            l.is_imm(2, 4, T4, n, 64);
            match ty {
                0 => {
                    l.op(K::Shl, 8, T1, m, n);
                    if carry {
                        l.opi(K::Shr, 8, T2, T1, 32);
                        l.opi(K::And, 4, T2, T2, 1);
                    }
                }
                _ => {
                    let mut m = m;
                    if ty == 2 {
                        l.op(K::Sext32, 8, T0 + 5, m, ZERO);
                        m = T0 + 5;
                        l.movi(T0 + 6, 63);
                        l.pick(8, n, T4, n, T0 + 6);
                    }
                    let k = if ty == 2 { K::Sar } else { K::Shr };
                    if carry {
                        l.opi(K::Shl, 8, T2, m, 1);
                        l.op(k, 8, T2, T2, n);
                        l.opi(K::And, 4, T2, T2, 1);
                    }
                    l.op(k, 8, T1, m, n);
                }
            }
            l.op(K::Mov, 4, T1, T1, ZERO);
            if ty != 2 {
                l.pick(4, T1, T4, T1, ZERO);
                if carry {
                    l.pick(4, T2, T4, T2, ZERO)
                }
            }
        }
        if carry {
            l.pick(4, T2, n, T2, FC)
        }
        (Val::R(T1), if carry { Cy::R(T2) } else { Cy::Old })
    }

    fn calc(&mut self, k: K, d: u8, a: u8, v: Val) -> &mut Op {
        match v {
            Val::N(n) => self.l.opi(k, 4, d, a, n as i32 as i64),
            Val::R(b) => self.l.op(k, 4, d, a, b),
        }
    }

    pub fn in_reg(&mut self, v: Val, t: u8) -> u8 {
        match v {
            Val::N(n) => {
                self.l.movi(t, n as u64);
                t
            }
            Val::R(r) => r,
        }
    }

    fn not(&mut self, v: Val, t: u8) -> Val {
        match v {
            Val::N(n) => Val::N(!n),
            Val::R(r) => {
                self.l.op(K::Not, 4, t, r, ZERO);
                Val::R(t)
            }
        }
    }

    pub fn alu(&mut self, op: Alu, s: bool, d: u32, n: u8, v: Val, carry: Cy) -> Done {
        use Alu::*;
        let keeps = !matches!(op, Tst | Teq | Cmp | Cmn);
        if s && keeps && d == 15 {
            return self.alu_ret(op, n, v, carry);
        }
        let r = if keeps { self.out(d) } else { TR };
        self.alu_to(op, s, r, n, v, carry);
        if keeps {
            self.put_how(d, r, How::Alu)
        } else {
            Done::Next
        }
    }

    fn alu_ret(&mut self, op: Alu, n: u8, v: Val, carry: Cy) -> Done {
        if self.is_m() || !self.kernel() {
            return self.undef();
        }
        if !self.first {
            return Done::Alone;
        }
        self.alu_to(op, false, TR, n, v, carry);
        self.ret_from(TR)
    }

    pub fn ret_from(&mut self, v: u8) -> Done {
        let next = self.next() as i64;
        self.big(F::ret_do, ZERO, v, ZERO, next).im = true;
        self.l.mode = self.before;
        Done::End(Term::Reg(NEXT), Flow::Ret)
    }

    pub fn alu_to(&mut self, op: Alu, s: bool, r: u8, n: u8, v: Val, carry: Cy) {
        use Alu::*;
        match op {
            Sub | Cmp => self.sub(s, r, n, v),
            Rsb => {
                let a = self.in_reg(v, T0 + 5);
                self.sub(s, r, a, Val::R(n))
            }
            Add | Cmn => self.add(s, r, n, v),
            Adc => self.adc(s, r, n, v),
            Sbc => {
                let v = self.not(v, T0 + 5);
                self.adc(s, r, n, v)
            }
            Rsc => {
                let v = self.in_reg(v, T0 + 6);
                let a = self.not(Val::R(n), T0 + 5);
                self.adc(s, r, v, a)
            }
            _ => {
                match (op, v) {
                    (And | Tst, _) => {
                        self.calc(K::And, r, n, v);
                    }
                    (Eor | Teq, _) => {
                        self.calc(K::Xor, r, n, v);
                    }
                    (Orr, _) => {
                        self.calc(K::Or, r, n, v);
                    }
                    (Bic | Orn, _) => {
                        let v = self.not(v, T0 + 5);
                        self.calc(if op == Bic { K::And } else { K::Or }, r, n, v);
                    }
                    (Mov, Val::N(x)) => self.l.movi(r, x as u64),
                    (Mov, Val::R(x)) => {
                        if s || r != x {
                            self.l.op(K::Mov, 4, r, x, ZERO);
                        }
                    }
                    (_, Val::N(x)) => self.l.movi(r, !x as u64),
                    (_, Val::R(x)) => {
                        self.l.op(K::Not, 4, r, x, ZERO);
                    }
                }
                if s {
                    self.nz(r);
                    let f = self.flag(FC);
                    match carry {
                        Cy::Old => return self.keep(&[FN, FZ]),
                        Cy::N(b) => self.l.movi(f, b as u64),
                        Cy::R(t) => {
                            self.l.op(K::Mov, 8, f, t, ZERO);
                        }
                    }
                    self.keep(&[FN, FZ, FC])
                }
            }
        }
    }

    fn add(&mut self, s: bool, r: u8, a: u8, v: Val) {
        if s {
            let (c, o) = (self.flag(FC), self.flag(FV));
            self.calc(K::Carry, c, a, v).c = ZERO;
            self.calc(K::Over, o, a, v).c = ZERO
        }
        self.calc(K::Add, r, a, v);
        if s {
            self.nz(r);
            self.keep(&[FN, FZ, FC, FV])
        }
    }

    fn sub(&mut self, s: bool, r: u8, a: u8, v: Val) {
        if s {
            let c = self.flag(FC);
            self.calc(K::Is, c, a, v).c = 3;
            self.calc(K::Is, T0 + 7, a, v).c = 12
        }
        self.calc(K::Sub, r, a, v);
        if s {
            self.nz(r);
            let (n, o) = (self.flag(FN), self.flag(FV));
            self.l.op(K::Xor, 4, o, n, T0 + 7);
            self.keep(&[FN, FZ, FC, FV])
        }
    }

    fn adc(&mut self, s: bool, r: u8, a: u8, v: Val) {
        if s {
            self.calc(K::Carry, T0 + 7, a, v).c = FC;
            let o = self.flag(FV);
            self.calc(K::Over, o, a, v).c = FC
        }
        self.calc(K::Add, TR, a, v);
        self.l.op(K::Add, 4, r, TR, FC);
        if s {
            self.nz(r);
            let c = self.flag(FC);
            self.l.op(K::Mov, 8, c, T0 + 7, ZERO);
            self.keep(&[FN, FZ, FC, FV])
        }
    }

    pub fn mul(&mut self, s: bool, d: u32, n: u32, m: u32, a: Option<u32>, minus: bool) -> Done {
        let (n, m) = (self.r(n), self.r(m));
        let r = self.out(d);
        let l = &mut *self.l;
        match a {
            None => {
                l.op(K::Mul, 4, r, n, m);
            }
            Some(a) => {
                l.op(K::Mul, 4, T0, n, m);
                let a = self.r(a);
                self.l.op(if minus { K::Sub } else { K::Add }, 4, r, a, T0);
            }
        }
        if s {
            self.set_nz(r)
        }
        self.put(d, r)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mull(&mut self, signed: bool, more: bool, s: bool, lo: u32, hi: u32, n: u32, m: u32) -> Done {
        let (n, m) = (self.r(n), self.r(m));
        self.product(signed, n, m);
        if more {
            self.pair_of(T1, lo, hi);
            self.l.op(K::Add, 8, T0, T0, T1);
        }
        if s {
            let (fnn, fz) = (self.flag(FN), self.flag(FZ));
            self.l.opi(K::Shr, 8, fnn, T0, 63);
            self.l.is_imm(4, 8, fz, T0, 0);
            self.keep(&[FN, FZ])
        }
        self.split(lo, hi, T0)
    }

    fn product(&mut self, signed: bool, n: u8, m: u8) {
        let l = &mut *self.l;
        if signed {
            l.op(K::Sext32, 8, T1, n, ZERO);
            l.op(K::Sext32, 8, T2, m, ZERO);
            l.op(K::Mul, 8, T0, T1, T2);
        } else {
            l.op(K::Mul, 8, T0, n, m);
        }
    }

    pub fn pair_of(&mut self, t: u8, lo: u32, hi: u32) {
        let (lo, hi) = (self.r(lo), self.r(hi));
        self.l.opi(K::Shl, 8, t, hi, 32);
        self.l.op(K::Or, 8, t, t, lo);
    }

    pub fn split(&mut self, lo: u32, hi: u32, t: u8) -> Done {
        self.l.opi(K::Shr, 8, T0 + 5, t, 32);
        self.l.op(K::Mov, 4, T0 + 4, t, ZERO);
        let a = self.put(lo, T0 + 4);
        let b = self.put(hi, T0 + 5);
        if let Done::Next = a {
            b
        } else {
            a
        }
    }

    pub fn umaal(&mut self, lo: u32, hi: u32, n: u32, m: u32) -> Done {
        let (n, m) = (self.r(n), self.r(m));
        self.product(false, n, m);
        let (a, b) = (self.r(lo), self.r(hi));
        self.l.op(K::Add, 8, T0, T0, a);
        self.l.op(K::Add, 8, T0, T0, b);
        self.split(lo, hi, T0)
    }

    fn half(&mut self, t: u8, r: u8, top: bool) {
        if top {
            self.l.op(K::Sext32, 8, t, r, ZERO);
            self.l.opi(K::Sar, 8, t, t, 16);
        } else {
            self.l.op(K::Sext16, 8, t, r, ZERO);
        }
    }

    fn sticky(&mut self, t: u8) {
        if self.c != ZERO {
            self.l.op(K::And, 8, t, t, self.c);
        }
        self.l.op(K::Or, 8, QF, QF, t);
    }

    fn sum_q(&mut self, d: u32) -> Done {
        self.l.op(K::Sext32, 8, T1, T0, ZERO);
        self.l.is(5, 8, T1, T1, T0);
        self.sticky(T1);
        self.l.op(K::Mov, 4, TR, T0, ZERO);
        self.put(d, TR)
    }

    pub fn half_mul(&mut self, d: u32, n: u32, m: u32, a: Option<u32>, x: bool, y: bool) -> Done {
        let (n, m) = (self.r(n), self.r(m));
        self.half(T1, n, x);
        self.half(T2, m, y);
        self.l.op(K::Mul, 8, T0, T1, T2);
        self.plus(d, a)
    }

    pub fn wide_mul(&mut self, d: u32, n: u32, m: u32, a: Option<u32>, y: bool) -> Done {
        let (n, m) = (self.r(n), self.r(m));
        self.l.op(K::Sext32, 8, T1, n, ZERO);
        self.half(T2, m, y);
        self.l.op(K::Mul, 8, T0, T1, T2);
        self.l.opi(K::Sar, 8, T0, T0, 16);
        self.plus(d, a)
    }

    fn plus(&mut self, d: u32, a: Option<u32>) -> Done {
        if let Some(a) = a {
            let a = self.r(a);
            self.l.op(K::Sext32, 8, T1, a, ZERO);
            self.l.op(K::Add, 8, T0, T0, T1);
            return self.sum_q(d);
        }
        self.l.op(K::Mov, 4, TR, T0, ZERO);
        self.put(d, TR)
    }

    pub fn half_mull(&mut self, lo: u32, hi: u32, n: u32, m: u32, x: bool, y: bool) -> Done {
        let (n, m) = (self.r(n), self.r(m));
        self.half(T1, n, x);
        self.half(T2, m, y);
        self.l.op(K::Mul, 8, T0, T1, T2);
        self.pair_of(T1, lo, hi);
        self.l.op(K::Add, 8, T0, T0, T1);
        self.split(lo, hi, T0)
    }

    fn dual(&mut self, n: u32, m: u32, cross: bool, minus: bool) {
        let (n, m) = (self.r(n), self.r(m));
        self.half(T1, n, false);
        self.half(T2, m, cross);
        self.l.op(K::Mul, 8, T0, T1, T2);
        self.half(T1, n, true);
        self.half(T2, m, !cross);
        self.l.op(K::Mul, 8, T1, T1, T2);
        self.l.op(if minus { K::Sub } else { K::Add }, 8, T0, T0, T1);
    }

    pub fn dual_mul(&mut self, d: u32, n: u32, m: u32, a: Option<u32>, cross: bool, minus: bool) -> Done {
        self.dual(n, m, cross, minus);
        if let Some(a) = a {
            let a = self.r(a);
            self.l.op(K::Sext32, 8, T1, a, ZERO);
            self.l.op(K::Add, 8, T0, T0, T1);
        }
        self.sum_q(d)
    }

    pub fn dual_mull(&mut self, lo: u32, hi: u32, n: u32, m: u32, cross: bool, minus: bool) -> Done {
        self.dual(n, m, cross, minus);
        self.pair_of(T1, lo, hi);
        self.l.op(K::Add, 8, T0, T0, T1);
        self.split(lo, hi, T0)
    }

    pub fn top_mul(&mut self, d: u32, n: u32, m: u32, a: Option<u32>, minus: bool, round: bool) -> Done {
        let (n, m) = (self.r(n), self.r(m));
        self.product(true, n, m);
        if let Some(a) = a {
            let a = self.r(a);
            self.l.opi(K::Shl, 8, T1, a, 32);
            self.l.op(if minus { K::Sub } else { K::Add }, 8, T0, T1, T0);
        }
        if round {
            self.l.opi(K::Add, 8, T0, T0, 1 << 31);
        }
        self.l.opi(K::Shr, 8, TR, T0, 32);
        self.put(d, TR)
    }

    pub fn divide(&mut self, signed: bool, d: u32, n: u32, m: u32) -> Done {
        let (n, m, r) = (self.r(n), self.r(m), self.out(d));
        self.l.op(if signed { K::DivS } else { K::DivU }, 4, r, n, m);
        self.put(d, r)
    }

    pub fn choose(&mut self, op: u32, d: u32, n: u32, m: u32, cond: u32) -> Done {
        if cond >= 14 || d == 15 || [d, n, m].contains(&13) {
            return self.undef();
        }
        let zero = |i| if i == 15 { ZERO } else { i as u8 };
        let (n, m) = (zero(n), zero(m));
        match op {
            0 => self.l.op(K::Mov, 4, T1, m, ZERO),
            1 => self.l.opi(K::Add, 4, T1, m, 1),
            2 => self.l.opi(K::Xor, 4, T1, m, 0xffff_ffff),
            _ => self.l.op(K::Sub, 4, T1, ZERO, m),
        };
        if self.c != ZERO {
            self.l.op(K::Mov, 8, T0 + 4, self.c, ZERO);
            self.c = T0 + 4
        }
        let (c, not) = self.cond_of(cond as u8);
        let (yes, no) = if not { (T1, n) } else { (n, T1) };
        self.l.pick(4, TR, c, yes, no);
        self.put(d, TR)
    }

    fn cut_of(&mut self, d: u32) -> Done {
        self.l.opi(K::Shr, 8, T1, T0, 32);
        self.sticky(T1);
        self.l.op(K::Mov, 4, TR, T0, ZERO);
        self.put(d, TR)
    }

    pub fn sat_add(&mut self, d: u32, m: u32, n: u32, minus: bool, twice: bool) -> Done {
        let (m, n) = (self.r(m), self.r(n));
        self.l.call(F::dsat.number(), RRR, T0, m, n, minus as i64 | (twice as i64) << 1);
        self.cut_of(d)
    }

    pub fn sat_to(&mut self, d: u32, v: u8, bits: u32, unsigned: bool, halves: bool) -> Done {
        self.l.call(
            F::sat_reg.number(),
            RR,
            T0,
            v,
            ZERO,
            (bits | (unsigned as u32) << 8 | (halves as u32) << 9) as i64,
        );
        self.cut_of(d)
    }

    /// The 36 parallel additions and subtractions. `kind`: 1 signed, 2 saturating, 3 halving, 5 to 7
    /// the same unsigned.
    pub fn parallel(&mut self, d: u32, n: u32, m: u32, kind: u32, op: u32) -> Done {
        if kind & 3 == 0 || !matches!(op, 0..=4 | 7) {
            return self.undef();
        }
        let (n, m) = (self.r(n), self.r(m));
        self.l.call(F::par.number(), RRR, T0, n, m, (op | kind << 4) as i64);
        if kind & 3 == 1 {
            self.l.opi(K::Shr, 8, T1, T0, 32);
            self.put_own(GE, T1)
        }
        self.l.op(K::Mov, 4, TR, T0, ZERO);
        self.put(d, TR)
    }

    pub fn select(&mut self, d: u32, n: u32, m: u32) -> Done {
        let (n, m, r) = (self.r(n), self.r(m), self.out(d));
        self.l.call(F::sel.number(), arg::of(arg::R, arg::R, arg::R, arg::R), r, n, m, 0).c = GE;
        self.put(d, r)
    }

    pub fn abs_sum(&mut self, d: u32, n: u32, m: u32, a: Option<u32>) -> Done {
        let (n, m, r) = (self.r(n), self.r(m), self.out(d));
        self.l.call(F::usad8.number(), RRR, T0, n, m, 0);
        let a = a.map_or(ZERO, |a| self.r(a));
        self.l.op(K::Add, 4, r, T0, a);
        self.put(d, r)
    }

    pub fn extend_add(&mut self, d: u32, n: Option<u32>, m: u32, rot: u32, ty: u32, unsigned: bool) -> Done {
        let (m, r) = (self.r(m), self.out(d));
        let mut v = m;
        if rot != 0 {
            self.l.opi(K::Ror, 4, T1, m, rot as i64 * 8);
            v = T1
        }
        let n = n.map_or(ZERO, |n| self.r(n));
        if ty == 0 {
            self.l.call(F::sxtb16.number(), RRR, r, n, v, unsigned as i64);
            return self.put(d, r);
        }
        let to = if n == ZERO { r } else { T1 };
        self.l.extend(if ty == 2 { 1 } else { 2 }, !unsigned, to, v);
        if n != ZERO {
            self.l.op(K::Add, 4, r, n, T1);
        }
        self.put(d, r)
    }

    pub fn pack(&mut self, d: u32, n: u32, v: Val, top: bool) -> Done {
        let (n, r) = (self.r(n), self.out(d));
        let v = self.in_reg(v, T0 + 5);
        let (hi, lo) = if top { (n, v) } else { (v, n) };
        self.l.opi(K::And, 4, T0, hi, 0xffff_0000u32 as i32 as i64);
        self.l.op(K::Mov, 2, T1, lo, ZERO);
        self.l.op(K::Or, 4, r, T0, T1);
        self.put(d, r)
    }

    /// 0 REV, 1 REV16, 2 RBIT, 3 REVSH, 4 CLZ.
    pub fn turn(&mut self, d: u32, m: u32, what: u32) -> Done {
        let (m, r) = (self.r(m), self.out(d));
        let l = &mut *self.l;
        match what {
            0 => l.swap(4, r, m),
            1 => {
                l.swap(4, T0, m);
                l.opi(K::Ror, 4, r, T0, 16);
            }
            2 => {
                l.call(F::rbit.number(), RR, r, m, ZERO, 0);
            }
            3 => {
                l.swap(2, T0, m);
                l.extend(2, true, r, T0)
            }
            _ => l.pure(Pure::Lzcnt, 4, r, m, ZERO).fl = 0,
        }
        self.put(d, r)
    }

    pub fn field(&mut self, d: u32, n: u32, lsb: u32, width: u32, signed: bool) -> Done {
        if lsb + width > 32 {
            return self.undef();
        }
        let (n, r) = (self.r(n), self.out(d));
        let l = &mut *self.l;
        if signed {
            l.opi(K::Shl, 4, T0, n, (32 - lsb - width) as i64);
            l.opi(K::Sar, 4, r, T0, (32 - width) as i64);
        } else {
            l.opi(K::Shr, 4, T0, n, lsb as i64);
            l.opi(K::And, 4, r, T0, (((1u64 << width) - 1) as u32) as i32 as i64);
        }
        self.put(d, r)
    }

    pub fn insert(&mut self, d: u32, n: Option<u32>, lsb: u32, msb: u32) -> Done {
        if msb < lsb {
            return self.undef();
        }
        let m = (((1u64 << (msb - lsb + 1)) - 1) as u32) << lsb;
        let (old, r) = (self.r(d), self.out(d));
        if let Some(n) = n {
            let n = self.r(n);
            self.l.opi(K::Shl, 4, T0, n, lsb as i64);
            self.l.opi(K::And, 4, T0, T0, m as i32 as i64);
            self.l.opi(K::And, 4, T1, old, !m as i32 as i64);
            self.l.op(K::Or, 4, r, T1, T0);
        } else {
            self.l.opi(K::And, 4, r, old, !m as i32 as i64);
        }
        self.put(d, r)
    }

    pub fn crc_of(&mut self, d: u32, n: u32, m: u32, size: u32, castagnoli: bool) -> Done {
        if size > 2 {
            return self.undef();
        }
        let (n, m, r) = (self.r(n), self.r(m), self.out(d));
        self.l.call(F::crc.number(), RRR, r, n, m, (1 << size | (castagnoli as u32) << 4) as i64);
        self.put(d, r)
    }

    pub fn flat(&mut self, e: Ea) -> u8 {
        if e.b == ZERO && e.imm == 0 {
            return e.a;
        }
        if e.a == ZERO && e.b == ZERO {
            self.l.movi(TA, e.imm as u32 as u64);
            return TA;
        }
        let o = self.l.op(K::Lea, 4, TA, e.a, e.b);
        (o.c, o.imm) = (e.s, e.imm);
        TA
    }

    pub fn load(&mut self, sz: u8, signed: bool, d: u8, e: Ea) {
        if self.c == ZERO {
            return self.l.read_at(sz, signed, d, e.a, e.b, e.s, e.imm);
        }
        let a = self.flat(e);
        let temp = (T0..T0 + 16).contains(&d);
        let plain = !signed && (sz == 1 || !self.l.big());
        let t = if plain || temp { d } else { T0 + 5 };
        if temp || t != d {
            self.l.movi(t, 0)
        }
        self.l.op(K::LoadIf, sz, t, a, ZERO).c = self.c;
        if self.l.big() && sz > 1 {
            self.l.swap(sz, t, t)
        }
        if signed {
            self.l.extend(sz, true, t, t)
        }
        if t != d {
            self.l.pick(8, d, self.c, t, d)
        }
    }

    pub fn store(&mut self, sz: u8, v: u8, e: Ea) {
        if self.c == ZERO {
            return self.l.write_at(sz, v, e.a, e.b, e.s, e.imm, T4);
        }
        let a = self.flat(e);
        let mut v = v;
        if self.l.big() && sz > 1 {
            self.l.swap(sz, T4, v);
            v = T4
        }
        self.l.op(K::StoreIf, sz, v, a, ZERO).c = self.c
    }

    pub fn ea(&mut self, n: u32, off: Off) -> Ea {
        let (a, more) = if n == 15 { (ZERO, (self.pc() & !3) as i64) } else { (n as u8, 0) };
        match off {
            Off::N(i) => Ea { a, b: ZERO, s: 0, imm: more + i },
            Off::R(b, s) => Ea { a, b, s, imm: more },
        }
    }

    pub fn offset(&mut self, m: u32, ty: u32, n: u32, up: bool) -> Off {
        if up && ty == 0 && n < 4 {
            return Off::R(self.r(m), n as u8);
        }
        match self.shift(m, ty, n, false).0 {
            Val::N(n) => Off::N(if up { n as i64 } else { -(n as i64) }),
            Val::R(r) => {
                if up {
                    return Off::R(r, 0);
                }
                self.l.op(K::Neg, 4, T1, r, ZERO);
                Off::R(T1, 0)
            }
        }
    }

    pub fn index(&mut self, n: u32, off: Off, pre: bool, wb: bool) -> Ea {
        let e = self.ea(n, off);
        if !wb {
            return e;
        }
        let o = self.l.op(K::Lea, 4, TW, e.a, e.b);
        (o.c, o.imm) = (e.s, e.imm);
        if pre {
            Ea { a: TW, b: ZERO, s: 0, imm: 0 }
        } else {
            self.ea(n, Off::N(0))
        }
    }

    pub fn new_base(&mut self, n: u32) {
        if n != 15 {
            self.put(n, TW);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn single(&mut self, load: bool, sz: u8, signed: bool, t: u32, n: u32, off: Off, pre: bool, wb: bool) -> Done {
        let e = self.index(n, off, pre, wb);
        if !load {
            let v = self.r(t);
            self.store(sz, v, e);
            if wb {
                self.new_base(n)
            }
            return Done::Next;
        }
        let d = if t == 15 || wb && t == n { TL } else { t as u8 };
        self.load(sz, signed, d, e);
        if t == 15 {
            self.check_ret(TL)
        }
        if wb {
            self.new_base(n)
        }
        if t == 15 {
            let flow = if n == 13 && wb { Flow::Ret } else { Flow::Jump };
            return self.go(TL, How::Load, flow);
        }
        if d == TL {
            return self.put(t, TL);
        }
        Done::Next
    }

    pub fn as_program(&mut self, n: u32, imm: i64, f: impl FnOnce(&mut Self) -> Done) -> Done {
        if !self.kernel() || self.is_m() {
            return f(self);
        }
        self.l.op(K::Lea, 4, T0, n as u8, ZERO).imm = imm;
        self.big(F::as_user, ZERO, T0, ZERO, 0).c = ZERO;
        let done = f(self);
        self.big(F::as_before, ZERO, ZERO, ZERO, 0).c = ZERO;
        done
    }

    fn join(&mut self, t: u8, first: u8, second: u8) {
        let (lo, hi) = if self.l.big() { (second, first) } else { (first, second) };
        self.l.opi(K::Shl, 8, t, hi, 32);
        self.l.op(K::Or, 8, t, t, lo);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn double(&mut self, load: bool, t: u32, t2: u32, n: u32, off: Off, pre: bool, wb: bool) -> Done {
        let e = self.index(n, off, pre, wb);
        if !load {
            let (a, b) = (self.r(t), self.r(t2));
            self.join(T0, a, b);
            self.store(8, T0, e);
            self.words();
            if wb {
                self.new_base(n)
            }
            return Done::Next;
        }
        self.load(8, false, TL, e);
        self.words();
        let (lo, hi) = if self.l.big() { (t2, t) } else { (t, t2) };
        let done = self.split(lo, hi, TL);
        if wb {
            self.new_base(n)
        }
        done
    }

    #[allow(clippy::too_many_arguments)]
    pub fn multi(&mut self, load: bool, n: u32, list: u32, wb: bool, up: bool, before: bool, back: bool) -> Done {
        let count = list.count_ones() as i64;
        let step = if up { 4 * count } else { -4 * count };
        let from = match (up, before) {
            (true, false) => 0,
            (true, true) => 4,
            (false, false) => step + 4,
            (false, true) => step,
        };
        let mut e = self.ea(n, Off::N(from));
        if self.c != ZERO {
            let a = self.flat(e);
            e = Ea { a, b: ZERO, s: 0, imm: 0 }
        }
        let all: Vec<u32> = (0..16).filter(|i| list >> i & 1 == 1).collect();
        let place = |e: Ea, i: usize| Ea { imm: e.imm + 8 * i as i64, ..e };
        if !load {
            if all.len() > 2 {
                let o = self.l.op(K::Probe, 8, ZERO, e.a, (4 * count) as u8);
                (o.imm, o.im, o.c) = (e.imm, self.c != ZERO, self.c)
            }
            for (i, p) in all.chunks(2).enumerate() {
                let a = self.r(p[0]);
                if let [_, b] = p {
                    let b = self.r(*b);
                    self.join(T0, a, b);
                    self.store_at(8, T0, place(e, i));
                    self.words()
                } else {
                    self.store_at(4, a, place(e, i))
                }
            }
            if wb {
                self.step_base(n, step)
            }
            return Done::Next;
        }
        for (i, p) in all.chunks(2).enumerate() {
            self.load_at(4 * p.len() as u8, T0 + i as u8, place(e, i));
            self.words()
        }
        let big = self.l.big();
        let last = all.len().div_ceil(2) as u8;
        let mut pc = None;
        if list >> 15 & 1 == 1 {
            let t = T0 + last - 1;
            if all.len() % 2 == 0 && !big {
                self.l.opi(K::Shr, 8, TR, t, 32);
            } else {
                self.l.op(K::Mov, 4, TR, t, ZERO);
            }
            self.check_ret(TR);
            pc = Some(TR)
        }
        if wb {
            self.step_base(n, step)
        }
        for (i, r) in all.iter().enumerate().filter(|x| *x.1 != 15) {
            let t = T0 + i as u8 / 2;
            let upper = all.len() as u32 / 2 > i as u32 / 2 && (i % 2 == 1) != big;
            if upper {
                self.l.opi(K::Shr, 8, TF, t, 32);
            } else {
                self.l.op(K::Mov, 4, TF, t, ZERO);
            }
            self.put(*r, TF);
        }
        match pc {
            Some(t) => {
                if back {
                    return self.ret_from(t);
                }
                let flow = if n == 13 { Flow::Ret } else { Flow::Jump };
                self.go(t, How::Load, flow)
            }
            None => Done::Next,
        }
    }

    pub fn words(&mut self) {
        let last = self.l.ops.iter_mut().rev().find(|o| matches!(o.k, K::Load | K::Store | K::LoadIf | K::StoreIf));
        last.unwrap().in_parts(4)
    }

    fn step_base(&mut self, n: u32, step: i64) {
        self.l.op(K::Lea, 4, TF, n as u8, ZERO).imm = step;
        self.put(n, TF);
    }

    fn load_at(&mut self, sz: u8, d: u8, e: Ea) {
        if self.c == ZERO {
            return self.l.read_at(sz, false, d, e.a, e.b, e.s, e.imm);
        }
        self.l.movi(d, 0);
        let c = self.c;
        let o = self.l.op(K::LoadIf, sz, d, e.a, ZERO);
        (o.c, o.imm) = (c, e.imm);
        if self.l.big() {
            self.l.swap(sz, d, d)
        }
    }

    fn store_at(&mut self, sz: u8, v: u8, e: Ea) {
        if self.c == ZERO {
            return self.l.write_at(sz, v, e.a, e.b, e.s, e.imm, T4);
        }
        let mut v = v;
        if self.l.big() {
            self.l.swap(sz, T4, v);
            v = T4
        }
        let c = self.c;
        let o = self.l.op(K::StoreIf, sz, v, e.a, ZERO);
        (o.c, o.imm) = (c, e.imm)
    }

    pub fn aligned(&mut self, a: u8, n: u8) {
        if n < 2 {
            return;
        }
        if self.c == ZERO {
            return self.l.check_aligned(a, n);
        }
        self.l.opi(K::And, 4, T0, a, n as i64 - 1);
        self.l.pick(4, T0, self.c, T0, ZERO);
        self.l.raise_if(T0, 5)
    }

    pub fn load_ex(&mut self, sz: u8, t: u32, t2: u32, n: u32, off: i64, keep: bool) -> Done {
        let e = self.ea(n, Off::N(off));
        let a = self.flat(e);
        self.aligned(a, sz);
        self.l.movi(TL, 0);
        if self.c == ZERO {
            self.l.op(K::Load, sz, TL, a, ZERO);
        } else {
            self.l.op(K::LoadIf, sz, TL, a, ZERO).c = self.c
        }
        if keep {
            self.put_own(RES, a);
            self.put_own(RES_V, TL)
        }
        if self.l.big() && sz > 1 {
            self.l.swap(sz, TL, TL)
        }
        if sz == 8 {
            let (lo, hi) = if self.l.big() { (t2, t) } else { (t, t2) };
            return self.split(lo, hi, TL);
        }
        self.put(t, TL)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_ex(&mut self, sz: u8, d: u32, t: u32, t2: u32, n: u32, off: i64) -> Done {
        let e = self.ea(n, Off::N(off));
        let a = self.flat(e);
        self.aligned(a, sz);
        let mut v = self.r(t);
        if sz == 8 {
            let b = self.r(t2);
            self.join(T0 + 5, v, b);
            v = T0 + 5
        }
        if self.l.big() && sz > 1 {
            self.l.swap(sz, T0 + 5, v);
            v = T0 + 5
        }
        let l = &mut *self.l;
        l.is(4, 8, T1, a, RES);
        if self.c != ZERO {
            l.op(K::And, 8, T1, T1, self.c);
        }
        l.op(K::Mov, 8, T2, RES_V, ZERO);
        l.op(K::LoadIf, sz, T2, a, ZERO).c = T1;
        l.is(4, 8, T3, T2, RES_V);
        l.op(K::And, 8, T3, T3, T1);
        l.op(K::StoreIf, sz, v, a, ZERO).c = T3;
        l.opi(K::Xor, 8, TR, T3, 1);
        self.no_ex();
        self.put(d, TR)
    }

    pub fn no_ex(&mut self) {
        self.l.movi(T0, !0);
        self.put_own(RES, T0)
    }

    pub fn swp(&mut self, sz: u8, t: u32, t2: u32, n: u32) -> Done {
        let (a, v) = (self.r(n), self.r(t2));
        let e = Ea { a, b: ZERO, s: 0, imm: 0 };
        self.load(sz, false, TL, e);
        self.store(sz, v, e);
        self.put(t, TL)
    }
}

pub(super) unsafe fn bad(c: &mut Cpu, f: Fault) -> bool {
    c.fault = Some(f);
    true
}

macro_rules! only {
    ($c:expr, $o:expr) => {
        if $o.c != ZERO && reg!($c, $o.c) == 0 {
            return false;
        }
    };
}

pub(super) use only;

pub(super) unsafe fn exc_ret(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let v = reg!(c, o.a) as u32;
    if v >= 0xff00_0000 && c.regs.sys[M_OWN] == 0 || v | 1 == 0xfeff_ffff {
        return bad(c, Fault::Trap(8));
    }
    false
}

pub(super) unsafe fn rbit(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = (reg!(c, o.a) as u32).reverse_bits() as u64;
    false
}

pub(super) unsafe fn sat_reg(c: &mut Cpu, o: &Op) -> bool {
    let (bits, v) = (o.imm as u32 & 255, reg!(c, o.a) as u32);
    let (lo, hi) =
        if o.imm >> 8 & 1 == 1 { (0, (1i64 << bits) - 1) } else { (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1) };
    let one = |x: i64| (x.clamp(lo, hi), !(lo..=hi).contains(&x));
    reg!(c, o.d) = if o.imm >> 9 & 1 == 1 {
        let (a, qa) = one(v as i16 as i64);
        let (b, qb) = one((v >> 16) as i16 as i64);
        (a as u16 as u32 | (b as u16 as u32) << 16) as u64 | ((qa || qb) as u64) << 32
    } else {
        let (a, q) = one(v as i32 as i64);
        a as u32 as u64 | (q as u64) << 32
    };
    false
}

pub(super) unsafe fn dsat(c: &mut Cpu, o: &Op) -> bool {
    let cut = |v: i64| (v.clamp(i32::MIN as i64, i32::MAX as i64), v != v as i32 as i64);
    let (a, mut b, mut q) = (reg!(c, o.a) as i32 as i64, reg!(c, o.b) as i32 as i64, false);
    if o.imm & 2 != 0 {
        (b, q) = cut(2 * b)
    }
    let (v, more) = cut(if o.imm & 1 == 1 { a - b } else { a + b });
    reg!(c, o.d) = v as u32 as u64 | ((q || more) as u64) << 32;
    false
}

/// imm: operation, and from bit 4 on 1 signed, 2 saturating, 3 halving, plus 4 for unsigned. The GE
/// bits are returned above the result.
pub(super) unsafe fn par(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a) as u32, reg!(c, o.b) as u32);
    let (how, unsigned) = (o.imm >> 4 & 3, o.imm >> 6 & 1 == 1);
    let bytes = o.imm & 4 != 0;
    let bits = if bytes { 8 } else { 16 };
    let part = |v: u32, i: u32| {
        let x = v >> (i * bits) & ((1 << bits) - 1);
        if unsigned {
            x as i32
        } else {
            (x << (32 - bits)) as i32 >> (32 - bits)
        }
    };
    let (mut r, mut ge) = (0, 0);
    for i in 0..32 / bits {
        let (j, minus) = match o.imm & 7 {
            0 | 4 => (i, false),
            3 | 7 => (i, true),
            1 => (1 - i, i == 0),
            _ => (1 - i, i == 1),
        };
        let (x, y) = (part(a, i), part(b, j));
        let v = if minus { x - y } else { x + y };
        let g = if unsigned && !minus { v >> bits != 0 } else { v >= 0 };
        ge |= if !g {
            0
        } else if bytes {
            1 << i
        } else {
            3 << (2 * i)
        };
        let v = match how {
            1 => v,
            2 if unsigned => v.clamp(0, (1 << bits) - 1),
            2 => v.clamp(-1 << (bits - 1), (1 << (bits - 1)) - 1),
            _ => v >> 1,
        };
        r |= (v as u32 & ((1 << bits) - 1)) << (i * bits)
    }
    reg!(c, o.d) = r as u64 | ge << 32;
    false
}

pub(super) unsafe fn sel(c: &mut Cpu, o: &Op) -> bool {
    let g = reg!(c, o.c);
    let m = (0..4).fold(0u32, |m, i| m | if g >> i & 1 == 1 { 255 << (8 * i) } else { 0 }) as u64;
    reg!(c, o.d) = reg!(c, o.a) & m | reg!(c, o.b) & !m;
    false
}

pub(super) unsafe fn usad8(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = ((reg!(c, o.a) as u32).to_le_bytes(), (reg!(c, o.b) as u32).to_le_bytes());
    reg!(c, o.d) = (0..4).map(|i| a[i].abs_diff(b[i]) as u64).sum();
    false
}

pub(super) unsafe fn sxtb16(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a) as u32, reg!(c, o.b) as u32);
    let half = |s: u32| {
        let x = (b >> s) as u8;
        let x = if o.imm == 1 { x as u16 } else { x as i8 as u16 };
        (((a >> s) as u16).wrapping_add(x) as u32) << s
    };
    reg!(c, o.d) = (half(0) | half(16)) as u64;
    false
}

/// imm: size in bytes, bit 4 selects the Castagnoli polynomial.
pub(super) unsafe fn crc(c: &mut Cpu, o: &Op) -> bool {
    let (mut v, n) = (reg!(c, o.a) as u32, o.imm as u32 & 7);
    let p = if o.imm >> 4 & 1 == 1 { 0x82f6_3b78u32 } else { 0xedb8_8320 };
    v ^= reg!(c, o.b) as u32 & crate::cpu::mask(n as u8) as u32;
    for _ in 0..8 * n {
        v = v >> 1 ^ p & (v & 1).wrapping_neg()
    }
    reg!(c, o.d) = v as u64;
    false
}
