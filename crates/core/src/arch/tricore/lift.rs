use super::super::{arg, mode, RR, RRR};
use super::more::{m, number};
use super::regs::*;
use super::{feat, fpu::f, F};
use crate::cpu::reg::*;
use crate::ir::*;
use crate::lift::{Done, Lifter};

pub enum No {
    Raise(i64),
    NoRule,
}

pub type R<T> = Result<T, No>;
pub const ILLEGAL: No = No::Raise(1);
const PRIVILEGE: No = No::Raise(0);
pub const fn trap(class: u32, tin: u32) -> i64 {
    0x1_0000 | number(class, tin) as i64
}

const ODD: No = No::Raise(trap(2, 3));

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum V {
    R(u8),
    I(u32),
}

pub struct I<'a> {
    pub l: &'a mut Lifter,
    pub at: u32,
    pub w: u32,
    len: u32,
    temps: u8,
}

pub fn one(l: &mut Lifter, at: u64, _: usize) -> (u8, Done) {
    let start = l.ops.len();
    let w = u32::from_le_bytes([l.raw[0], l.raw[1], l.raw[2], l.raw[3]]);
    let len = if w & 1 == 1 { 4 } else { 2 };
    let mut i = I { l, at: at as u32, w: if len == 2 { w & 0xffff } else { w }, len, temps: 0 };
    let done = match if len == 2 { i.short() } else { i.long() } {
        Ok(d) => d,
        Err(No::Raise(n)) => {
            l.ops.truncate(start);
            l.raise(n);
            Done::Break
        }
        Err(No::NoRule) => Done::NoRule,
    };
    (len as u8, done)
}

pub fn sext(v: u32, bits: u32) -> u32 {
    ((v << (32 - bits)) as i32 >> (32 - bits)) as u32
}

impl I<'_> {
    pub fn has(&self, f: u64) -> bool {
        self.l.feat == 0 || self.l.feat & f != 0
    }

    pub fn need(&self, f: u64) -> R<()> {
        if self.has(f) {
            Ok(())
        } else {
            Err(ILLEGAL)
        }
    }

    pub fn kernel(&self) -> R<()> {
        if self.l.mode & mode::KERNEL != 0 {
            Ok(())
        } else {
            Err(PRIVILEGE)
        }
    }

    fn user1(&self) -> R<()> {
        if self.l.mode & (mode::KERNEL | USER1) != 0 {
            Ok(())
        } else {
            Err(PRIVILEGE)
        }
    }

    pub fn t(&mut self) -> u8 {
        let t = T0 + self.temps;
        self.temps += 1;
        assert!(t < TA, "an instruction with too many temporaries");
        t
    }

    pub fn bits(&self, at: u32, n: u32) -> u32 {
        self.w >> at & ((1 << n) - 1)
    }

    pub fn s1(&self) -> u8 {
        self.bits(8, 4) as u8
    }

    pub fn s2(&self) -> u8 {
        self.bits(12, 4) as u8
    }

    pub fn s3(&self) -> u8 {
        self.bits(24, 4) as u8
    }

    pub fn d(&self) -> u8 {
        self.bits(28, 4) as u8
    }

    pub fn even(&self, r: u8) -> R<u8> {
        if r & 1 == 0 {
            Ok(r)
        } else {
            Err(ODD)
        }
    }

    pub fn to_a(&self, i: u8) -> R<u8> {
        if self.l.mode & LOCKED != 0 && matches!(i, 0 | 1 | 8 | 9) {
            return Err(No::Raise(trap(1, 7)));
        }
        Ok(a(i))
    }

    fn c9(&self) -> u32 {
        sext(self.bits(12, 9), 9)
    }

    fn u9(&self) -> u32 {
        self.bits(12, 9)
    }

    pub fn next(&self) -> u32 {
        self.at.wrapping_add(self.len)
    }

    pub fn op(&mut self, k: K, sz: u8, d: u8, a: u8, b: V) {
        match b {
            V::R(b) => self.l.op(k, sz, d, a, b),
            V::I(v) => self.l.opi(k, sz, d, a, v as i64),
        };
    }

    pub fn opi(&mut self, k: K, sz: u8, d: u8, a: u8, v: i64) {
        self.l.opi(k, sz, d, a, v);
    }

    pub fn mov(&mut self, sz: u8, d: u8, a: u8) {
        self.l.op(K::Mov, sz, d, a, ZERO);
    }

    pub fn set(&mut self, d: u8, v: V) {
        match v {
            V::R(r) => self.mov(4, d, r),
            V::I(v) => self.l.movi(d, v as u64),
        }
    }

    pub fn reg(&mut self, v: V) -> u8 {
        match v {
            V::R(r) => r,
            V::I(v) => {
                let t = self.t();
                self.l.movi(t, v as u64);
                t
            }
        }
    }

    pub fn both(&mut self, l: u8, h: u8) -> u8 {
        let t = self.t();
        self.opi(K::Shl, 8, t, h, 32);
        self.l.op(K::Or, 8, t, t, l);
        t
    }

    pub fn apart(&mut self, l: u8, h: u8, v: u8) {
        self.mov(4, l, v);
        self.opi(K::Shr, 8, h, v, 32)
    }

    fn pair(&mut self, r: u8) -> R<u8> {
        let r = self.even(r)?;
        Ok(self.both(r, r + 1))
    }

    fn to_pair(&mut self, r: u8, v: u8) {
        self.apart(r, r + 1, v)
    }

    fn av(&mut self, sz: u8, r: u8) {
        self.l.op(K::Lea, sz, AV, r, r);
        self.l.op(K::Xor, sz, AV, AV, r);
        if sz == 8 {
            self.opi(K::Shr, 8, AV, AV, 32)
        }
        self.l.op(K::Or, 8, SAV, SAV, AV);
    }

    fn flags(&mut self, sz: u8, r: u8) {
        self.l.op(K::Or, 8, SV, SV, FV);
        self.av(sz, r)
    }

    fn fits(&mut self, sz: u8, r: u8) {
        self.l.movi(FV, 0);
        self.av(sz, r)
    }

    /// d = the low word of r, with V in bit 32 and AV in bit 63.
    fn take(&mut self, d: u8, r: u8) {
        self.opi(K::Shr, 8, AV, r, 32);
        self.opi(K::And, 8, FV, AV, 1);
        self.l.op(K::Or, 8, SV, SV, FV);
        self.l.op(K::Or, 8, SAV, SAV, AV);
        self.mov(4, d, r)
    }

    fn take_v(&mut self, v: u8) -> u8 {
        let t = self.t();
        self.l.from_vec(t, v, false);
        self.l.from_vec(AV, v, true);
        self.opi(K::And, 8, FV, AV, 1);
        self.l.op(K::Or, 8, SV, SV, FV);
        self.l.op(K::Or, 8, SAV, SAV, AV);
        t
    }

    fn limit(&mut self, sz: u8, d: u8, r: u8) {
        let t = self.t();
        self.opi(K::Sar, sz, t, r, sz as i64 * 8 - 1);
        let edge = self.t();
        self.l.movi(edge, 1 << (sz * 8 - 1));
        self.l.op(K::Xor, sz, t, t, edge);
        self.l.pick(sz, d, FV, t, r)
    }

    fn sum(&mut self, x: u8, y: V, carry: u8) -> u8 {
        let r = self.t();
        self.op(K::Over, 4, FV, x, y);
        self.l.ops.last_mut().unwrap().c = carry;
        self.op(K::Add, 4, r, x, y);
        if carry != ZERO {
            self.l.op(K::Add, 4, r, r, carry);
        }
        r
    }

    fn less(&mut self, x: V, y: V) -> u8 {
        let (r, p, q) = (self.t(), self.t(), self.t());
        let x = self.reg(x);
        self.op(K::Sub, 4, r, x, y);
        self.op(K::Xor, 4, p, x, y);
        self.l.op(K::Xor, 4, q, x, r);
        self.l.op(K::And, 4, p, p, q);
        self.opi(K::Shr, 4, FV, p, 31);
        r
    }

    fn add(&mut self, d: u8, x: u8, y: V) -> R<Done> {
        let r = self.sum(x, y, ZERO);
        self.flags(4, r);
        self.mov(4, d, r);
        Ok(Done::Next)
    }

    fn sub(&mut self, d: u8, x: V, y: V) -> R<Done> {
        let r = self.less(x, y);
        self.flags(4, r);
        self.mov(4, d, r);
        Ok(Done::Next)
    }

    fn sums(&mut self, d: u8, x: V, y: V, up: bool, signed: bool) -> R<Done> {
        let x = self.reg(x);
        let r = if up { self.sum(x, y, ZERO) } else { self.less(V::R(x), y) };
        let t = self.t();
        if signed {
            self.limit(4, t, r)
        } else {
            self.op(if up { K::Carry } else { K::Is }, 4, FV, x, y);
            self.l.ops.last_mut().unwrap().c = if up { ZERO } else { 2 };
            let edge = if up { self.reg(V::I(!0)) } else { ZERO };
            self.l.pick(4, t, FV, edge, r)
        }
        self.flags(4, r);
        self.mov(4, d, t);
        Ok(Done::Next)
    }

    fn carry(&mut self, d: u8, x: u8, y: V, one: V) -> R<Done> {
        let one = self.reg(one);
        let r = self.sum(x, y, one);
        let t = self.t();
        self.op(K::Carry, 4, t, x, y);
        self.l.ops.last_mut().unwrap().c = one;
        self.mov(8, FC, t);
        self.flags(4, r);
        self.mov(4, d, r);
        Ok(Done::Next)
    }

    fn not(&mut self, v: V) -> V {
        match v {
            V::I(v) => V::I(!v),
            V::R(r) => {
                let t = self.t();
                self.l.op(K::Not, 4, t, r, ZERO);
                V::R(t)
            }
        }
    }

    fn distance(&mut self, d: u8, x: u8, y: Option<V>, sat: bool) -> R<Done> {
        let (p, q, neg) = (self.t(), self.t(), self.t());
        self.l.op(K::Sext32, 8, p, x, ZERO);
        match y {
            Some(V::I(v)) => self.opi(K::Sub, 8, p, p, v as i32 as i64),
            Some(V::R(y)) => {
                self.l.op(K::Sext32, 8, q, y, ZERO);
                self.l.op(K::Sub, 8, p, p, q);
            }
            None => {}
        }
        self.l.op(K::Neg, 8, q, p, ZERO);
        self.opi(K::Shr, 8, neg, p, 63);
        self.l.pick(8, p, neg, q, p);
        self.l.is_imm(3, 8, FV, p, 1 << 31);
        self.flags(4, p);
        if sat {
            let most = self.reg(V::I(0x7fff_ffff));
            self.l.pick(4, p, FV, most, p)
        }
        self.mov(4, d, p);
        Ok(Done::Next)
    }

    fn compare(&mut self, n: u32, x: u8, y: V) -> u8 {
        let t = self.t();
        self.op(K::Is, 4, t, x, y);
        self.l.ops.last_mut().unwrap().c = [4, 5, 12, 2, 13, 3][n as usize];
        t
    }

    fn sums_and_conditions(&mut self, op: u32, d: u8, x: u8, y: V, plain: V, back: bool) -> R<Done> {
        let of = |n: u32| if n == 3 || n == 5 { plain } else { y };
        let (p, q) = if back { (y, V::R(x)) } else { (V::R(x), y) };
        match op {
            0 => return self.add(d, x, y),
            2 | 3 => return self.sums(d, V::R(x), y, true, op == 2),
            4 => return self.carry(d, x, y, V::I(0)),
            5 => return self.carry(d, x, y, V::R(FC)),
            8 => return self.sub(d, p, q),
            10 | 11 => return self.sums(d, p, q, false, op == 10),
            14 | 15 => return self.distance(d, x, Some(y), op == 15),
            0x10..=0x15 => {
                let c = self.compare(op - 0x10, x, of(op - 0x10));
                self.mov(8, d, c)
            }
            0x18..=0x1b => {
                let y = if op & 1 == 1 { plain } else { y };
                let (t, y) = (self.t(), self.reg(y));
                self.l.is([12, 2][op as usize & 1], 4, t, x, y);
                if op < 0x1a {
                    self.l.pick(4, d, t, x, y)
                } else {
                    self.l.pick(4, d, t, y, x)
                }
            }
            0x20..=0x25 | 0x27..=0x2c | 0x2f..=0x34 | 0x37..=0x3c => {
                let (n, k) = match op {
                    ..=0x25 => (op - 0x20, K::And),
                    ..=0x2c => (op - 0x27, K::Or),
                    ..=0x34 => (op - 0x2f, K::Xor),
                    _ => (op - 0x37, K::Shl),
                };
                let c = self.compare(n, x, of(n));
                self.gather(k, d, c)
            }
            0x56 | 0x76 => {
                let y = self.reg(y);
                self.l.call(F::packed.number(), RRR, d, x, y, op as i64);
            }
            _ => return Err(ILLEGAL),
        }
        Ok(Done::Next)
    }

    fn gather(&mut self, k: K, d: u8, c: u8) {
        let t = self.t();
        match k {
            K::Shl => {
                self.opi(K::Shl, 4, t, d, 1);
                self.l.op(K::Or, 4, d, t, c);
            }
            K::And => {
                self.opi(K::Or, 4, t, c, 0xffff_fffe);
                self.l.op(K::And, 4, d, d, t);
            }
            _ => {
                self.l.op(k, 4, d, d, c);
            }
        }
    }

    fn logic(&mut self, op: u32, d: u8, x: u8, y: V) -> R<()> {
        let (k, turn) = match op {
            8 => (K::And, false),
            9 => (K::And, true),
            10 => (K::Or, false),
            11 => (K::Or, true),
            12 => (K::Xor, false),
            13 => (K::Xor, true),
            14 | 15 => {
                let y = self.not(y);
                self.op(if op == 14 { K::And } else { K::Or }, 4, d, x, y);
                return Ok(());
            }
            _ => return Err(ILLEGAL),
        };
        self.op(k, 4, d, x, y);
        if turn {
            self.l.op(K::Not, 4, d, d, ZERO);
        }
        Ok(())
    }

    fn shift(&mut self, d: u8, x: u8, n: i32) {
        match n {
            -32 => self.l.movi(d, 0),
            0.. => self.opi(K::Shl, 4, d, x, n as i64),
            _ => self.opi(K::Shr, 4, d, x, -n as i64),
        }
    }

    fn shift_signed(&mut self, d: u8, x: u8, n: i32) {
        let r = self.t();
        if n <= 0 {
            self.opi(K::Sar, 4, r, x, (-n).min(31) as i64);
            let lost = ((1u64 << -n) - 1) as u32;
            self.opi(K::And, 4, FC, x, lost as i64);
            self.l.is_imm(5, 4, FC, FC, 0);
            self.fits(4, r)
        } else {
            self.opi(K::Shl, 4, r, x, n as i64);
            self.opi(K::Shr, 4, FC, x, 32 - n as i64);
            self.l.is_imm(5, 4, FC, FC, 0);
            let t = self.t();
            self.opi(K::Sar, 4, t, r, n as i64);
            self.l.is(5, 4, FV, t, x);
            self.flags(4, r)
        }
        self.mov(4, d, r)
    }

    fn product(&mut self, x: u8, y: V, signed: bool) -> u8 {
        let p = self.t();
        if !signed {
            let y = self.reg(y);
            self.l.op(K::Mul, 8, p, x, y);
            return p;
        }
        self.l.op(K::Sext32, 8, p, x, ZERO);
        match y {
            V::I(v) => self.opi(K::Mul, 8, p, p, v as i32 as i64),
            V::R(y) => {
                let q = self.t();
                self.l.op(K::Sext32, 8, q, y, ZERO);
                self.l.op(K::Mul, 8, p, p, q);
            }
        }
        p
    }

    /// d = z ± x * y, or only the product; with `wide` d and z are pairs. The unsigned 32 bit forms
    /// always saturate.
    #[allow(clippy::too_many_arguments)]
    fn multiply(
        &mut self,
        d: u8,
        z: Option<u8>,
        x: u8,
        y: V,
        minus: bool,
        wide: bool,
        signed: bool,
        sat: bool,
    ) -> R<Done> {
        if wide {
            self.even(d)?;
        }
        let z = match z {
            Some(z) if wide => Some(self.pair(z)?),
            Some(z) if signed => {
                let t = self.t();
                self.l.op(K::Sext32, 8, t, z, ZERO);
                Some(t)
            }
            z => z,
        };
        let p = self.product(x, y, signed);
        let r = self.t();
        if wide {
            match z {
                None => {
                    self.mov(8, r, p);
                    self.l.movi(FV, 0)
                }
                Some(z) => {
                    self.l.op(if minus { K::Sub } else { K::Add }, 8, r, z, p);
                    if !signed {
                        self.l.is(2, 8, FV, if minus { z } else { r }, p)
                    } else if minus {
                        let (s, t) = (self.t(), self.t());
                        self.l.op(K::Xor, 8, s, z, p);
                        self.l.op(K::Xor, 8, t, z, r);
                        self.l.op(K::And, 8, s, s, t);
                        self.opi(K::Shr, 8, FV, s, 63)
                    } else {
                        self.l.op(K::Over, 8, FV, z, p).c = ZERO;
                    }
                }
            }
            self.flags(8, r);
            if sat && signed {
                self.limit(8, r, r)
            } else if sat {
                let edge = self.t();
                self.l.movi(edge, if minus { 0 } else { !0 });
                self.l.pick(8, r, FV, edge, r)
            }
            self.to_pair(d, r);
            return Ok(Done::Next);
        }
        match z {
            None => self.mov(8, r, p),
            Some(z) => {
                self.l.op(if minus { K::Sub } else { K::Add }, 8, r, z, p);
            }
        }
        let t = self.t();
        if signed {
            self.l.op(K::Sext32, 8, t, r, ZERO);
            self.l.is(5, 8, FV, t, r);
            self.flags(4, r);
            if sat {
                self.opi(K::Sar, 8, t, r, 63);
                self.opi(K::Xor, 4, t, t, 0x7fff_ffff);
                self.l.pick(4, r, FV, t, r)
            }
        } else {
            self.opi(K::Shr, 8, t, r, 32);
            self.l.is_imm(5, 8, FV, t, 0);
            self.flags(4, r);
            let edge = if minus { ZERO } else { self.reg(V::I(!0)) };
            self.l.pick(4, r, FV, edge, r)
        }
        self.mov(4, d, r);
        Ok(Done::Next)
    }

    fn fraction(&mut self, d: u8, z: Option<u8>, how: i64) -> R<Done> {
        let kind = how & 0xf0;
        let wide = matches!(kind, m::WORDS | m::SUM | m::FULL_WIDE | m::PART_WIDE | m::HALF_WIDE);
        if wide {
            self.even(d)?;
        }
        let z = match z {
            Some(z) if wide || kind == m::HALVES_WIDE => self.pair(z)?,
            Some(z) => z,
            None => ZERO,
        };
        let n = self.bits(16, 2);
        if n > 1 {
            return Err(ILLEGAL);
        }
        let how = how | n as i64 | if z == ZERO { m::ONLY } else { 0 };
        let (x, y) = (self.s1(), self.s2());
        self.l.call(F::mac.number(), arg::of(arg::V, arg::R, arg::R, arg::R), V0, x, y, how).c = z;
        let r = self.take_v(V0);
        if wide {
            self.to_pair(d, r)
        } else {
            self.mov(4, d, r)
        }
        Ok(Done::Next)
    }

    pub fn short(&mut self) -> R<Done> {
        let op = self.w & 0xff;
        let (x, y) = (self.s1(), self.s2());
        let c4 = sext(y as u32, 4);
        let c8 = self.bits(8, 8);
        let near = self.at.wrapping_add(2 * x as u32);
        match op {
            0 => return self.system16(y),
            0x02 => self.mov(4, x, y),
            0x12 => return self.add(x, 15, V::R(y)),
            0x1a => return self.add(15, x, V::R(y)),
            0x42 => return self.add(x, x, V::R(y)),
            0x92 => return self.add(x, 15, V::I(c4)),
            0x9a => return self.add(15, x, V::I(c4)),
            0xc2 => return self.add(x, x, V::I(c4)),
            0x22 => return self.sums(x, V::R(x), V::R(y), true, true),
            0x52 => return self.sub(x, V::R(15), V::R(y)),
            0x5a => return self.sub(15, V::R(x), V::R(y)),
            0xa2 => return self.sub(x, V::R(x), V::R(y)),
            0x62 => return self.sums(x, V::R(x), V::R(y), false, true),
            0xe2 => return self.multiply(x, None, x, V::R(y), false, false, true, false),
            0x06 => self.shift(x, x, sext(y as u32, 4) as i32),
            0x86 => self.shift_signed(x, x, sext(y as u32, 4) as i32),
            0x16 => self.opi(K::And, 4, 15, 15, c8 as i64),
            0x96 => self.opi(K::Or, 4, 15, 15, c8 as i64),
            0x26 => self.op(K::And, 4, x, x, V::R(y)),
            0xa6 => self.op(K::Or, 4, x, x, V::R(y)),
            0xc6 => self.op(K::Xor, 4, x, x, V::R(y)),
            0x46 if y == 0 => {
                self.l.op(K::Not, 4, x, x, ZERO);
            }
            0x32 => match y {
                0..=3 => self.saturate(x, x, y as u32),
                5 => return self.sub(x, V::I(0), V::R(x)),
                _ => return Err(ILLEGAL),
            },
            0x2a => self.l.pick(4, x, 15, y, x),
            0x6a => self.l.pick(4, x, 15, x, y),
            0xaa | 0xea => {
                let v = self.reg(V::I(c4));
                let (p, q) = if op == 0xaa { (v, x) } else { (x, v) };
                self.l.pick(4, x, 15, p, q)
            }
            0x8a | 0xca => return self.add_if(x, 15, x, V::I(c4), op == 0xca, false),
            0x3a | 0x7a => {
                let c = self.compare(if op == 0x3a { 0 } else { 2 }, x, V::R(y));
                self.mov(8, 15, c)
            }
            0xba | 0xfa => {
                let c = self.compare(if op == 0xba { 0 } else { 2 }, x, V::I(c4));
                self.mov(8, 15, c)
            }
            0x82 => self.set(x, V::I(c4)),
            0xda => self.set(15, V::I(c8)),
            0xd2 => {
                self.need(feat::V16)?;
                let e = self.even(x)?;
                self.set(e, V::I(c4));
                self.set(e + 1, V::I((c4 as i32 >> 31) as u32))
            }
            0x10 | 0x50 | 0x90 | 0xd0 => {
                let d = self.to_a(x)?;
                self.scaled(d, a(y), 15, (op >> 6) as u8)
            }
            0x20 => self.l.at(a(10), a(10), -(c8 as i64)),
            0x30 => {
                let d = self.to_a(x)?;
                self.op(K::Add, 4, d, d, V::R(a(y)))
            }
            0xb0 => {
                let d = self.to_a(x)?;
                self.op(K::Add, 4, d, d, V::I(c4))
            }
            0x40 => {
                let d = self.to_a(x)?;
                self.mov(4, d, a(y))
            }
            0x60 => {
                let d = self.to_a(x)?;
                self.mov(4, d, y)
            }
            0xa0 => {
                let d = self.to_a(x)?;
                self.set(d, V::I(y as u32))
            }
            0x80 => self.mov(4, x, a(y)),
            0x3c => return Ok(self.jump(self.at.wrapping_add(sext(c8, 8) << 1))),
            0x5c => return self.call(V::I(self.at.wrapping_add(sext(c8, 8) << 1))),
            0x6e | 0xee => return Ok(self.jump_if(15, op == 0xee, self.at.wrapping_add(sext(c8, 8) << 1))),
            0x1e | 0x5e | 0x9e | 0xde | 0x3e | 0x7e | 0xbe | 0xfe => {
                if op >= 0x80 {
                    self.need(feat::V16)?
                }
                let v = if op & 0x20 == 0 { V::I(c4) } else { V::R(y) };
                let c = self.compare(0, 15, v);
                return Ok(self.jump_if(c, op & 0x40 == 0, near.wrapping_add((op & 0x80) >> 2)));
            }
            0x76 | 0xf6 => return Ok(self.jump_if(y, op == 0xf6, near)),
            0xbc | 0x7c => return Ok(self.jump_if(a(y), op == 0x7c, near)),
            0x0e | 0xce => {
                let c = self.compare(2, y, V::I(0));
                return Ok(self.jump_if(c, op == 0x0e, near));
            }
            0x4e | 0x8e => {
                let t = self.t();
                self.l.is_imm(14, 4, t, y, 0);
                return Ok(self.jump_if(t, op == 0x8e, near));
            }
            0x2e | 0xae => {
                let t = self.t();
                self.opi(K::And, 4, t, 15, 1 << y);
                return Ok(self.jump_if(t, op == 0xae, near));
            }
            0xfc => return self.repeat(y, near.wrapping_sub(32)),
            0xdc if y == 0 => return Ok(self.jump_to(a(x), Flow::Jump)),
            0xe0 => {
                self.kernel()?;
                self.l.call_big(F::save_lower.number(), ZERO, ZERO, ZERO, c8 as i64);
            }
            _ => return self.load16(op),
        }
        Ok(Done::Next)
    }

    fn scaled(&mut self, d: u8, base: u8, by: u8, shift: u8) {
        self.l.op(K::Lea, 4, d, base, by).c = shift
    }

    fn saturate(&mut self, d: u8, x: u8, kind: u32) {
        let t = self.t();
        let (min, max) = [(-0x80, 0x7f), (0, 0xff), (-0x8000, 0x7fff), (0, 0xffff)][kind as usize];
        let edge = self.reg(V::I(max as u32));
        if kind & 1 == 1 {
            self.l.is(2, 4, t, edge, x);
            self.l.pick(4, d, t, edge, x);
            return;
        }
        self.l.is(12, 4, t, edge, x);
        self.l.pick(4, d, t, edge, x);
        let low = self.reg(V::I(min as u32));
        self.l.is(12, 4, t, d, low);
        self.l.pick(4, d, t, low, d)
    }

    fn add_if(&mut self, d: u8, c: u8, x: u8, y: V, not: bool, minus: bool) -> R<Done> {
        let (v, av) = (self.t(), self.t());
        self.mov(8, v, FV);
        self.mov(8, av, AV);
        let r = if minus { self.less(V::R(x), y) } else { self.sum(x, y, ZERO) };
        let pick = |s: &mut Self, sz: u8, d: u8, yes: u8, no: u8| {
            if not {
                s.l.pick(sz, d, c, no, yes)
            } else {
                s.l.pick(sz, d, c, yes, no)
            }
        };
        pick(self, 8, FV, FV, v);
        self.l.op(K::Lea, 4, AV, r, r);
        self.l.op(K::Xor, 4, AV, AV, r);
        pick(self, 8, AV, AV, av);
        let (sv, sav) = (self.t(), self.t());
        self.l.op(K::Or, 8, sv, SV, FV);
        self.l.op(K::Or, 8, sav, SAV, AV);
        pick(self, 8, SV, sv, SV);
        pick(self, 8, SAV, sav, SAV);
        pick(self, 4, d, r, x);
        Ok(Done::Next)
    }

    fn jump(&self, to: u32) -> Done {
        Done::End(Term::Jump(to as u64), Flow::Jump)
    }

    fn jump_if(&self, r: u8, yes: bool, to: u32) -> Done {
        let (to, next) = (to as u64, self.next() as u64);
        Done::End(if yes { Term::IfReg(r, to, next) } else { Term::IfReg(r, next, to) }, Flow::Jump)
    }

    fn jump_to(&mut self, r: u8, flow: Flow) -> Done {
        let t = self.t();
        self.opi(K::And, 4, t, r, 0xffff_fffe);
        Done::End(Term::Reg(t), flow)
    }

    fn call(&mut self, to: V) -> R<Done> {
        let to = match to {
            V::R(r) => {
                self.opi(K::And, 4, NEXT, r, 0xffff_fffe);
                Term::Reg(NEXT)
            }
            V::I(v) => Term::Jump(v as u64),
        };
        self.l.call_big(F::call.number(), ZERO, ZERO, ZERO, self.next() as i64);
        Ok(Done::End(to, Flow::Call))
    }

    fn link(&mut self, to: V) -> R<Done> {
        let done = match to {
            V::R(r) => self.jump_to(r, Flow::Call),
            V::I(v) => Done::End(Term::Jump(v as u64), Flow::Call),
        };
        self.set(a(11), V::I(self.next()));
        Ok(done)
    }

    fn fast(&mut self, to: V) -> R<Done> {
        self.need(feat::V16)?;
        let (t, sp) = (self.t(), self.t());
        self.stack(sp, -4);
        self.l.write(4, a(11), sp, 0, t);
        self.mov(4, a(10), sp);
        self.link(to)
    }

    fn repeat(&mut self, r: u8, to: u32) -> R<Done> {
        let d = self.to_a(r)?;
        let t = self.t();
        self.mov(4, t, d);
        self.l.at(d, d, -1);
        Ok(self.jump_if(t, true, to))
    }

    fn back(&mut self, rfe: bool) -> R<Done> {
        self.l.call_big(F::ret.number(), NEXT, ZERO, ZERO, rfe as i64).im = true;
        Ok(Done::End(Term::Reg(NEXT), Flow::Ret))
    }

    fn fast_back(&mut self) -> R<Done> {
        self.need(feat::V16)?;
        let t = self.t();
        self.stack(t, 0);
        self.l.read(4, false, t, t, 0);
        let done = self.jump_to(a(11), Flow::Ret);
        self.mov(4, a(11), t);
        self.l.at(a(10), a(10), 4);
        Ok(done)
    }

    fn system16(&mut self, op: u8) -> R<Done> {
        match op {
            0 => Ok(Done::Next),
            7 => self.fast_back(),
            8 => self.back(true),
            9 => self.back(false),
            10 => self.debug(),
            _ => Err(ILLEGAL),
        }
    }

    fn debug(&mut self) -> R<Done> {
        let t = self.t();
        self.l.call(F::core_get.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), t, ZERO, ZERO, DBGSR as i64);
        self.opi(K::And, 4, t, t, 1);
        self.l.raise_if(t, trap(8, 0));
        Ok(Done::Next)
    }

    fn system(&mut self) -> R<Done> {
        let x = self.s1();
        match self.bits(22, 6) {
            0 | 0x12 | 0x13 => {}
            3 => return self.fast_back(),
            4 | 5 => return self.debug(),
            6 => return self.back(false),
            7 => return self.back(true),
            8 => {
                self.l.call_big(F::save_lower.number(), ZERO, ZERO, ZERO, -1);
            }
            9 => {
                self.l.call_big(F::restore_lower.number(), ZERO, ZERO, ZERO, 0);
            }
            op @ (12 | 13) => {
                self.user1()?;
                self.l.call_big(F::enable.number(), ZERO, ZERO, ZERO, (op == 12) as i64);
            }
            14 => {
                self.need(feat::V16)?;
                self.user1()?;
                self.l.call_big(F::enable.number(), ZERO, x, ZERO, 2);
            }
            15 => {
                self.need(feat::V16)?;
                self.user1()?;
                self.l.call_big(F::enable.number(), x, ZERO, ZERO, 0);
            }
            0x14 => self.l.raise_if(FV, trap(5, 1)),
            0x15 => self.l.raise_if(SV, trap(5, 2)),
            0x16 => {
                self.need(feat::V16)?;
                return Ok(Done::End(Term::Out(Out::Halt, self.next() as u64), Flow::Jump));
            }
            _ => return Err(ILLEGAL),
        }
        Ok(Done::Next)
    }

    pub fn long(&mut self) -> R<Done> {
        let op = self.w & 0xff;
        let (d, x, y) = (self.d(), self.s1(), self.s2());
        let c16 = self.bits(12, 16);
        let s16 = sext(c16, 16);
        let by24 = self.at.wrapping_add(sext(self.bits(8, 8) << 16 | self.w >> 16, 24) << 1);
        let to24 = self.bits(12, 4) << 28 | (self.bits(8, 4) << 16 | self.w >> 16) << 1;
        let by15 = self.at.wrapping_add(sext(self.bits(16, 15), 15) << 1);
        let c4 = sext(y as u32, 4);
        let top = self.w >> 31 == 1;
        match op {
            0x1b => return self.add(d, x, V::I(s16)),
            0x9b => return self.add(d, x, V::I(c16 << 16)),
            0x3b => self.set(d, V::I(s16)),
            0xbb => self.set(d, V::I(c16)),
            0x7b => self.set(d, V::I(c16 << 16)),
            0xfb => {
                self.need(feat::V16)?;
                let e = self.even(d)?;
                self.set(e, V::I(s16));
                self.set(e + 1, V::I((s16 as i32 >> 31) as u32))
            }
            0x91 => {
                let d = self.to_a(d)?;
                self.set(d, V::I(c16 << 16))
            }
            0x11 => {
                let d = self.to_a(d)?;
                self.op(K::Add, 4, d, a(x), V::I(c16 << 16))
            }
            0x4d => {
                let i = place(c16 as u16).ok_or(ILLEGAL)?;
                if c16 == 0xfe08 {
                    self.set(d, V::I(self.at))
                } else if i == PSW {
                    self.l.call_big(F::core_get.number(), d, ZERO, ZERO, i as i64);
                } else {
                    self.l.call(
                        F::core_get.number(),
                        arg::of(arg::R, arg::NO, arg::NO, arg::NO),
                        d,
                        ZERO,
                        ZERO,
                        i as i64,
                    );
                }
            }
            0xcd => {
                self.kernel()?;
                let i = place(c16 as u16).ok_or(ILLEGAL)?;
                // PC and the identification registers are read-only
                if !matches!(c16, 0xfe08 | 0xfe18 | 0xfe1c) {
                    self.l.call_big(F::core_set.number(), ZERO, x, ZERO, i as i64).im = i == PSW;
                }
                return Ok(if i == PSW { Done::Break } else { Done::Next });
            }
            0x1d => return Ok(self.jump(by24)),
            0x9d => return Ok(self.jump(to24)),
            0x5d => return self.link(V::I(by24)),
            0xdd => return self.link(V::I(to24)),
            0x6d => return self.call(V::I(by24)),
            0xed => return self.call(V::I(to24)),
            0x61 => return self.fast(V::I(by24)),
            0xe1 => return self.fast(V::I(to24)),
            0x2d => match self.bits(18, 10) {
                0 => return self.call(V::R(a(x))),
                4 => return self.fast(V::R(a(x))),
                8 => return self.link(V::R(a(x))),
                12 => return Ok(self.jump_to(a(x), Flow::Jump)),
                _ => return Err(ILLEGAL),
            },
            0x5f | 0x3f | 0x7f => {
                let c = self.compare(if op == 0x5f { 0 } else { 2 + top as u32 }, x, V::R(y));
                return Ok(self.jump_if(c, if op == 0x5f { !top } else { op == 0x3f }, by15));
            }
            0xdf | 0xbf | 0xff => {
                let v = if op != 0xdf && top { y as u32 } else { c4 };
                let c = self.compare(if op == 0xdf { 0 } else { 2 + top as u32 }, x, V::I(v));
                return Ok(self.jump_if(c, if op == 0xdf { !top } else { op == 0xbf }, by15));
            }
            0x1f | 0x9f => {
                let c = self.compare(1, x, if op == 0x1f { V::R(y) } else { V::I(c4) });
                self.l.at(x, x, if top { -1 } else { 1 });
                return Ok(self.jump_if(c, true, by15));
            }
            0x7d => {
                let c = self.compare(1, a(x), V::R(a(y)));
                return Ok(self.jump_if(c, top, by15));
            }
            0xbd => return Ok(self.jump_if(a(x), top, by15)),
            0x6f | 0xef => {
                let t = self.t();
                self.opi(K::And, 4, t, x, 1 << (y as u32 | (op & 0x80) >> 3));
                return Ok(self.jump_if(t, top, by15));
            }
            0xfd if top => return Ok(self.jump(by15)),
            0xfd => return self.repeat(y, by15),
            0x0b => return self.registers(self.bits(20, 8)),
            0x8b => return self.sums_and_conditions(self.bits(21, 7), d, x, V::I(self.c9()), V::I(self.u9()), true),
            0x0f => return self.logic_registers(self.bits(20, 8)),
            0x8f => {
                let v = self.u9();
                match self.bits(21, 7) {
                    0 => self.shift(d, x, sext(v, 6) as i32),
                    1 => self.shift_signed(d, x, sext(v, 6) as i32),
                    n @ (2 | 0x40 | 0x41) => {
                        let v = self.reg(V::I(v));
                        return self.shifts(n, d, x, v);
                    }
                    7 => {
                        self.need(feat::V162)?;
                        self.l.call(F::shuffle.number(), RR, d, x, ZERO, v as i64);
                    }
                    op => self.logic(op, d, x, V::I(v))?,
                }
            }
            0x01 => return self.addresses(),
            0x87 | 0x07 | 0x47 | 0xc7 | 0x27 | 0xa7 | 0x67 => return self.single_bits(op),
            0x37 | 0xb7 | 0x57 | 0xd7 | 0x17 | 0x97 | 0x77 => return self.fields(op),
            0x2b | 0xab => {
                let y = if op == 0x2b { V::R(y) } else { V::I(self.c9()) };
                let c = self.s3();
                let n = if op == 0x2b { self.bits(20, 4) } else { self.bits(21, 3) };
                match n {
                    0 | 1 => return self.add_if(d, c, x, y, n == 1, false),
                    2 | 3 if op == 0x2b => return self.add_if(d, c, x, y, n == 3, true),
                    4 | 5 => {
                        let y = self.reg(y);
                        let (p, q) = if n == 4 { (x, y) } else { (y, x) };
                        self.l.pick(4, d, c, p, q)
                    }
                    _ => return Err(ILLEGAL),
                }
            }
            0x53 => {
                let (s, u) = (V::I(self.c9()), V::I(self.u9()));
                return match self.bits(21, 7) {
                    1 => self.multiply(d, None, x, s, false, false, true, false),
                    2 => self.multiply(d, None, x, u, false, true, false, false),
                    3 => self.multiply(d, None, x, s, false, true, true, false),
                    4 => self.multiply(d, None, x, u, false, false, false, true),
                    5 => self.multiply(d, None, x, s, false, false, true, true),
                    _ => Err(ILLEGAL),
                };
            }
            0x73 => {
                return match self.bits(16, 12) {
                    0x00a => self.multiply(d, None, x, V::R(y), false, false, true, false),
                    0x068 => self.multiply(d, None, x, V::R(y), false, true, false, false),
                    0x06a => self.multiply(d, None, x, V::R(y), false, true, true, false),
                    0x088 => self.multiply(d, None, x, V::R(y), false, false, false, true),
                    0x08a => self.multiply(d, None, x, V::R(y), false, false, true, true),
                    _ => Err(ILLEGAL),
                }
            }
            0x03 | 0x23 => {
                let (z, minus) = (Some(self.s3()), op == 0x23);
                return match self.bits(16, 8) {
                    0x0a => self.multiply(d, z, x, V::R(y), minus, false, true, false),
                    0x68 => self.multiply(d, z, x, V::R(y), minus, true, false, false),
                    0x6a => self.multiply(d, z, x, V::R(y), minus, true, true, false),
                    0x88 => self.multiply(d, z, x, V::R(y), minus, false, false, true),
                    0x8a => self.multiply(d, z, x, V::R(y), minus, false, true, true),
                    0xe8 => self.multiply(d, z, x, V::R(y), minus, true, false, true),
                    0xea => self.multiply(d, z, x, V::R(y), minus, true, true, true),
                    _ => Err(ILLEGAL),
                };
            }
            0x13 | 0x33 => {
                let (z, minus) = (Some(self.s3()), op == 0x33);
                let (s, u) = (V::I(self.c9()), V::I(self.u9()));
                return match self.bits(21, 3) {
                    1 => self.multiply(d, z, x, s, minus, false, true, false),
                    2 => self.multiply(d, z, x, u, minus, true, false, false),
                    3 => self.multiply(d, z, x, s, minus, true, true, false),
                    4 => self.multiply(d, z, x, u, minus, false, false, true),
                    5 => self.multiply(d, z, x, s, minus, false, true, true),
                    6 => self.multiply(d, z, x, u, minus, true, false, true),
                    7 => self.multiply(d, z, x, s, minus, true, true, true),
                    _ => Err(ILLEGAL),
                };
            }
            0xb3 | 0x83 | 0xa3 | 0xc3 | 0xe3 => return self.halfwords(op),
            0x93 | 0x43 | 0x63 => return self.words(op),
            0x4b => return self.two_operands(),
            0x6b => return self.three_operands(),
            0x0d => return self.system(),
            0x2f if self.bits(20, 8) == 0 => {
                for f in [FV, SV, AV, SAV] {
                    self.l.movi(f, 0)
                }
            }
            0xad => match self.bits(21, 7) {
                0 => {
                    self.kernel()?;
                    self.l.call_big(F::save_lower.number(), ZERO, ZERO, ZERO, self.u9() as i64);
                }
                4 => return Err(No::Raise(trap(6, self.u9() & 0xff))),
                _ => return Err(ILLEGAL),
            },
            0x75 => {
                self.need(feat::MMU)?;
                self.kernel()?;
                return Err(No::NoRule);
            }
            _ => return self.load32(op),
        }
        Ok(Done::Next)
    }

    fn shifts(&mut self, n: u32, d: u8, x: u8, y: u8) -> R<Done> {
        let t = self.t();
        match n {
            0 => self.l.call(F::sh.number(), RRR, d, x, y, 0),
            1 | 2 => {
                self.l.call(if n == 1 { F::sha } else { F::shas }.number(), RRR, t, x, y, 0);
                if n == 1 {
                    self.opi(K::Shr, 8, FC, t, 33);
                    self.opi(K::And, 8, FC, FC, 1)
                }
                self.take(d, t);
                return Ok(Done::Next);
            }
            _ => self.l.call(if n == 0x40 { F::sh_h } else { F::sha_h }.number(), RRR, d, x, y, 0),
        };
        Ok(Done::Next)
    }

    fn registers(&mut self, op: u32) -> R<Done> {
        let (d, x, y) = (self.d(), self.s1(), self.s2());
        match op {
            0x1c | 0x1d => return self.distance(d, y, None, op == 0x1d),
            0x1f => self.mov(4, d, y),
            0x80 | 0x81 => {
                self.need(feat::V16)?;
                let e = self.even(d)?;
                let t = self.t();
                if op == 0x80 {
                    self.opi(K::Sar, 4, t, y, 31)
                } else {
                    self.mov(4, t, x)
                }
                self.mov(4, e, y);
                self.mov(4, e + 1, t)
            }
            0x0c => {
                // C is the carry out of x + !y, not a borrow
                let y = self.not(V::R(y));
                return self.carry(d, x, y, V::I(1));
            }
            0x0d => {
                let y = self.not(V::R(y));
                return self.carry(d, x, y, V::R(FC));
            }
            0x90 | 0x92 | 0x93 => {
                let c = self.compare(op & 3, x, V::R(y));
                self.l.op(K::Neg, 4, d, c, ZERO);
            }
            0x5e | 0x5f | 0x7e | 0x7f => self.saturate(d, x, (op & 0x20) >> 4 | op & 1),
            0x50 | 0x52 | 0x53 | 0x58..=0x5b | 0x70 | 0x72 | 0x73 | 0x78..=0x7b => {
                self.l.call(F::packed.number(), RRR, d, x, y, op as i64);
            }
            0x40 | 0x48 | 0x4e | 0x60 | 0x62 | 0x63 | 0x68 | 0x6a | 0x6b | 0x6e | 0x6f => {
                let t = self.t();
                self.l.call(F::packed.number(), RRR, t, x, y, op as i64);
                self.take(d, t)
            }
            0x5c | 0x7c | 0x7d => {
                let t = self.t();
                self.l.call(F::packed.number(), RRR, t, y, ZERO, op as i64);
                self.take(d, t)
            }
            _ => return self.sums_and_conditions(op, d, x, V::R(y), V::R(y), false),
        }
        Ok(Done::Next)
    }

    fn logic_registers(&mut self, op: u32) -> R<Done> {
        let (d, x, y) = (self.d(), self.s1(), self.s2());
        match op {
            0 | 1 | 2 | 0x40 | 0x41 => return self.shifts(op, d, x, y),
            0x1b..=0x1d | 0x7c..=0x7e => {
                let (f, kind) = if op < 0x40 { (F::lead, op) } else { (F::lead_h, op - 1) };
                let kind = [2, 0, 1][(kind & 7) as usize - 3];
                self.l.call(f.number(), RR, d, x, ZERO, kind);
            }
            _ => self.logic(op, d, x, V::R(y))?,
        }
        Ok(Done::Next)
    }

    fn addresses(&mut self) -> R<Done> {
        let (d, x, y) = (self.d(), self.s1(), self.s2());
        let c = match self.bits(20, 8) {
            0x00 => {
                let d = self.to_a(d)?;
                self.mov(4, d, a(y));
                return Ok(Done::Next);
            }
            0x01 | 0x02 => {
                let (d, k) = (self.to_a(d)?, if self.bits(20, 8) == 1 { K::Add } else { K::Sub });
                self.op(k, 4, d, a(x), V::R(a(y)));
                return Ok(Done::Next);
            }
            0x4c => {
                self.mov(4, d, a(y));
                return Ok(Done::Next);
            }
            0x63 => {
                let d = self.to_a(d)?;
                self.mov(4, d, y);
                return Ok(Done::Next);
            }
            0x60 => {
                let (d, n) = (self.to_a(d)?, self.bits(16, 2) as u8);
                self.scaled(d, a(y), x, n);
                return Ok(Done::Next);
            }
            0x62 => {
                let (d, t) = (self.to_a(d)?, self.t());
                self.opi(K::Sar, 4, t, x, 3);
                self.op(K::Add, 4, d, a(y), V::R(t));
                self.opi(K::And, 4, d, d, 0xffff_fffc);
                return Ok(Done::Next);
            }
            n @ 0x40..=0x43 => self.compare([0, 1, 3, 5][n as usize & 3], a(x), V::R(a(y))),
            n @ (0x48 | 0x49) => self.compare(n & 1, a(x), V::I(0)),
            _ => return Err(ILLEGAL),
        };
        self.mov(8, d, c);
        Ok(Done::Next)
    }

    fn single_bits(&mut self, op: u32) -> R<Done> {
        let (d, x, y) = (self.d(), self.s1(), self.s2());
        let (px, py, n) = (self.bits(16, 5) as i64, self.bits(23, 5) as i64, self.bits(21, 2));
        let (p, q) = (self.t(), self.t());
        self.opi(K::Shr, 4, q, y, py);
        if op == 0x67 {
            if n > 1 {
                return Err(ILLEGAL);
            }
            if n == 1 {
                self.l.op(K::Not, 4, q, q, ZERO);
            }
            self.opi(K::And, 4, q, q, 1);
            self.opi(K::Shl, 4, q, q, px);
            self.opi(K::And, 4, p, x, !(1u32 << px) as i64);
            self.l.op(K::Or, 4, d, p, q);
            return Ok(Done::Next);
        }
        self.opi(K::Shr, 4, p, x, px);
        let (k, turn) = if op & 0x7f == 0x07 && op == 0x07 || op == 0xa7 {
            [(K::And, true), (K::Or, false), (K::Xor, true), (K::Xor, false)][n as usize]
        } else {
            [(K::And, false), (K::Or, false), (K::Or, true), (K::And, false)][n as usize]
        };
        if op != 0x07 && op != 0xa7 && n == 3 || (op == 0x07 || op == 0xa7) && n == 1 {
            self.l.op(K::Not, 4, q, q, ZERO);
        }
        self.l.op(k, 4, p, p, q);
        if turn {
            self.l.op(K::Not, 4, p, p, ZERO);
        }
        self.opi(K::And, 4, p, p, 1);
        match op {
            0x47 => self.gather(K::And, d, p),
            0xc7 => self.gather(K::Or, d, p),
            0x27 | 0xa7 => self.gather(K::Shl, d, p),
            _ => self.mov(8, d, p),
        }
        Ok(Done::Next)
    }

    fn fields(&mut self, op: u32) -> R<Done> {
        let (d, x, y) = (self.d(), self.s1(), self.s2());
        let (width, n) = (self.bits(16, 5), self.bits(21, 2));
        let v = if op & 0x80 != 0 { V::I(y as u32) } else { V::R(y) };
        match op {
            0x77 if n == 0 => {
                match self.bits(23, 5) as i64 {
                    0 => self.mov(4, d, x),
                    p => {
                        let (s, t) = (self.t(), self.t());
                        self.opi(K::Shl, 4, s, x, p);
                        self.opi(K::Shr, 4, t, y, 32 - p);
                        self.l.op(K::Or, 4, d, s, t);
                    }
                }
                return Ok(Done::Next);
            }
            0x37 | 0xb7 => {
                let p = self.bits(23, 5);
                if p + width > 32 || width == 0 && n > 1 {
                    return Err(ILLEGAL);
                }
                let mask = (((1u64 << width) - 1) << p) as u32;
                match n {
                    0 => {
                        let (s, t) = (self.t(), self.t());
                        match v {
                            V::I(v) => self.l.movi(s, (v << p & mask) as u64),
                            V::R(r) => {
                                self.opi(K::Shl, 4, s, r, p as i64);
                                self.opi(K::And, 4, s, s, mask as i64)
                            }
                        }
                        self.opi(K::And, 4, t, x, !mask as i64);
                        self.l.op(K::Or, 4, d, t, s);
                    }
                    1 => {
                        let e = self.even(d)?;
                        match v {
                            V::I(v) => self.l.movi(e, (v << p) as u64),
                            V::R(r) => self.opi(K::Shl, 4, e, r, p as i64),
                        }
                        self.l.movi(e + 1, mask as u64)
                    }
                    _ if op == 0xb7 => return Err(ILLEGAL),
                    2 => {
                        let t = self.t();
                        self.opi(K::Shl, 4, t, x, (32 - p - width) as i64);
                        self.opi(K::Sar, 4, d, t, 32 - width as i64)
                    }
                    _ => {
                        self.opi(K::Shr, 4, d, x, p as i64);
                        self.opi(K::And, 4, d, d, ((1u64 << width) - 1) as i64)
                    }
                }
                return Ok(Done::Next);
            }
            0x57 | 0xd7 => {
                let (n, p) = (self.bits(21, 3), self.t());
                if n > 3 || op == 0xd7 && n > 1 || width == 0 && n > 1 {
                    return Err(ILLEGAL);
                }
                let s3 = self.s3();
                self.opi(K::And, 4, p, s3, 31);
                if width > 1 {
                    let t = self.t();
                    self.l.is_imm(3, 4, t, p, 33 - width as i64);
                    self.l.raise_if(t, 1)
                }
                let ones = ((1u64 << width) - 1) as u32;
                if n > 1 {
                    self.op(K::Shr, 4, d, x, V::R(p));
                    if n == 3 {
                        self.opi(K::And, 4, d, d, ones as i64)
                    } else if width < 32 {
                        self.opi(K::Shl, 4, d, d, 32 - width as i64);
                        self.opi(K::Sar, 4, d, d, 32 - width as i64)
                    }
                    return Ok(Done::Next);
                }
                let (mask, v, s) = (self.reg(V::I(ones)), self.reg(v), self.t());
                self.op(K::Shl, 4, mask, mask, V::R(p));
                self.op(K::Shl, 4, s, v, V::R(p));
                if n == 1 {
                    let e = self.even(d)?;
                    self.mov(4, e, s);
                    self.mov(4, e + 1, mask)
                } else {
                    let t = self.t();
                    self.l.op(K::And, 4, s, s, mask);
                    self.l.op(K::Not, 4, mask, mask, ZERO);
                    self.l.op(K::And, 4, t, x, mask);
                    self.l.op(K::Or, 4, d, t, s);
                }
                return Ok(Done::Next);
            }
            _ => {}
        }
        let e = self.s3();
        match (op, self.bits(21, 3)) {
            (0x17, 4) => {
                let (t, p) = (self.both(y, x), self.t());
                self.opi(K::And, 4, p, e, 31);
                self.op(K::Shl, 8, t, t, V::R(p));
                self.opi(K::Shr, 8, d, t, 32)
            }
            (0x17, n @ (2 | 3)) => {
                let e = self.even(e)?;
                let o =
                    self.l.call(F::extract.number(), arg::of(arg::R, arg::R, arg::R, arg::R), d, x, e, (n == 2) as i64);
                (o.c, o.im) = (e + 1, true)
            }
            (0x17 | 0x97, 0) => {
                let (e, v) = (self.pair(e)?, self.reg(v));
                let o = self.l.call(F::insert.number(), arg::of(arg::R, arg::R, arg::R, arg::R), d, x, v, 0);
                (o.c, o.im) = (e, true)
            }
            _ => return Err(ILLEGAL),
        }
        Ok(Done::Next)
    }

    fn halfwords(&mut self, op: u32) -> R<Done> {
        let n = if op == 0xb3 { self.bits(18, 10) } else { self.bits(18, 6) };
        let sat = if n & 0x20 != 0 { m::LIMIT } else { 0 };
        let kind = match n >> 2 & 7 {
            3 => m::HALVES,
            6 => m::WORDS,
            7 => m::SUM,
            _ => return Err(ILLEGAL),
        };
        let sign = match op {
            0xa3 => m::MINUS1 | m::MINUS0,
            0xc3 => m::MINUS0,
            0xe3 => m::MINUS1,
            _ => 0,
        };
        if op == 0xb3 && n > 0x1f {
            return Err(ILLEGAL);
        }
        let z = (op != 0xb3).then(|| self.s3());
        self.fraction(self.d(), z, kind | sat | sign | ((n & 3) << 2) as i64)
    }

    fn words(&mut self, op: u32) -> R<Done> {
        let n = if op == 0x93 { self.bits(18, 10) } else { self.bits(18, 6) };
        if op == 0x93 && n > 0x1b {
            return Err(ILLEGAL);
        }
        let sat = if n & 0x20 != 0 { m::LIMIT } else { 0 };
        let sel = ((n & 1) << 2) as i64;
        let sign = if op == 0x63 { m::MINUS1 | m::MINUS0 } else { 0 };
        let kind = match n & 0x1f {
            2 => m::FULL,
            0 | 1 => m::PART | sel,
            4 | 5 => m::HALF | sel,
            6 | 7 => m::HALF_ROUND | sel,
            0x1b => m::FULL_WIDE,
            0x18 | 0x19 => m::PART_WIDE | sel,
            0x1c | 0x1d => m::HALF_WIDE | sel,
            0x1e => m::HALVES_WIDE,
            _ => return Err(ILLEGAL),
        };
        let z = (op != 0x93).then(|| self.s3());
        self.fraction(self.d(), z, kind | sat | sign)
    }

    fn float(&mut self, d: u8, x: u8, y: u8, z: u8, how: i64) -> R<Done> {
        let (r, t) = (self.t(), self.t());
        self.l.call(F::float.number(), arg::of(arg::R, arg::R, arg::R, arg::R), r, x, y, how).c = z;
        self.mov(4, d, r);
        self.opi(K::Shr, 8, r, r, 59);
        // FS, FI, FV, FZ, FU from bit 4 down take the places of C, V, SV, AV, SAV
        self.opi(K::Shr, 8, FC, r, 4);
        for (f, from) in [(FV, 3), (SV, 2)] {
            self.opi(K::Shr, 8, t, r, from);
            self.opi(K::And, 8, t, t, 1);
            self.l.op(K::Or, 8, f, f, t);
        }
        for (f, to) in [(AV, 30), (SAV, 31)] {
            self.opi(K::Shl, 8, t, r, to);
            self.l.op(K::Or, 8, f, f, t);
        }
        Ok(Done::Next)
    }

    fn two_operands(&mut self) -> R<Done> {
        let (d, x, y) = (self.d(), self.s1(), self.s2());
        let op = self.bits(20, 8);
        let plain = |s: &mut Self, f: F, imm: i64| {
            s.l.call(f.number(), RRR, d, x, y, imm);
            Ok(Done::Next)
        };
        match op {
            0x00 => self.float(d, x, y, ZERO, f::CMP),
            0x04 => self.float(d, x, y, ZERO, f::MUL),
            0x05 => self.float(d, x, y, ZERO, f::DIV),
            0x10 => self.float(d, x, ZERO, ZERO, f::TO_INT),
            0x12 => self.float(d, x, ZERO, ZERO, f::TO_INT + 1),
            0x13 | 0x17 => {
                self.need(feat::V131)?;
                self.float(d, x, ZERO, ZERO, f::TO_INT + 2 + (op == 0x17) as i64)
            }
            0x11 => self.float(d, x, y, ZERO, f::TO_Q),
            0x18 => {
                self.need(feat::V131)?;
                self.float(d, x, y, ZERO, f::TO_Q + 1)
            }
            0x14 => self.float(d, x, ZERO, ZERO, f::FROM_INT),
            0x16 => self.float(d, x, ZERO, ZERO, f::FROM_INT + 1),
            0x15 => self.float(d, x, y, ZERO, f::FROM_Q),
            0x19 => self.float(d, x, ZERO, ZERO, f::QSEED),
            0x0c => {
                self.l.call_big(F::float_flags.number(), ZERO, x, ZERO, 0).im = true;
                Ok(Done::Break)
            }
            0x24 | 0x25 => {
                self.need(feat::V162)?;
                Err(No::NoRule)
            }
            0x01 => plain(self, F::bmerge, 0),
            0x02 => plain(self, F::parity, 0),
            0x22 => {
                self.need(feat::V162)?;
                plain(self, F::popcnt, 0)
            }
            0x03 | 0x06 | 0x07 => {
                self.need(if op == 3 { feat::V161 } else { feat::V162 })?;
                plain(self, F::crc32, [20, 0, 0, 1, 4][op as usize - 3])
            }
            0x08 | 0x09 => {
                let (e, t) = (self.even(d)?, self.t());
                self.l.call(if op == 8 { F::unpack } else { F::bsplit }.number(), RR, t, x, ZERO, 0);
                self.to_pair(e, t);
                Ok(Done::Next)
            }
            0x0a | 0x1a | 0x2a | 0x3a | 0x4a | 0x5a | 0x20 | 0x21 => {
                let how = match op {
                    0x20 => 9,
                    0x21 => 8,
                    _ => (op as i64 >> 5 & 3) << 1 | op as i64 >> 4 & 1,
                };
                if how & 8 != 0 {
                    self.need(feat::V16)?
                }
                let e = self.even(d)?;
                self.l.call(F::divide.number(), arg::of(arg::V, arg::R, arg::R, arg::NO), V0, x, y, how);
                let r = self.take_v(V0);
                self.to_pair(e, r);
                Ok(Done::Next)
            }
            _ => Err(ILLEGAL),
        }
    }

    fn three_operands(&mut self) -> R<Done> {
        let (d, z, x, y) = (self.d(), self.s3(), self.s1(), self.s2());
        let op = self.bits(20, 4);
        match op {
            2 => self.float(d, z, x, ZERO, f::ADD),
            3 => self.float(d, z, x, ZERO, f::SUB),
            6 => self.float(d, x, y, z, f::MADD),
            7 => self.float(d, x, y, z, f::MSUB),
            0 => {
                let (z, t) = (self.pair(z)?, self.t());
                self.l.call(F::pack.number(), arg::of(arg::R, arg::R, arg::R, arg::R), t, z, x, 0).c = FC;
                self.mov(4, d, t);
                Ok(Done::Next)
            }
            1 => {
                self.need(feat::V162)?;
                Err(No::NoRule)
            }
            8..=0xb | 0xd..=0xf => {
                let e = self.even(d)?;
                let (z, t) = (self.pair(z)?, self.t());
                let (f, how) = match op {
                    0xd => (F::div_adjust, 0),
                    0xe | 0xf => (F::div_step, op as i64 & 1),
                    _ => (F::best, op as i64 & 3),
                };
                self.l.call(f.number(), RRR, t, z, y, how);
                self.to_pair(e, t);
                Ok(Done::Next)
            }
            _ => Err(ILLEGAL),
        }
    }
}
