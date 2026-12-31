use super::lift::*;
use super::regs::*;
use super::{feat, F};
use crate::cpu::reg::*;
use crate::ir::*;
use crate::lift::Done;

#[derive(Clone, Copy, PartialEq)]
enum T {
    B(bool),
    H(bool),
    W,
    D,
    A,
    Da,
    Q,
}
use T::*;
impl T {
    fn size(self) -> u8 {
        match self {
            B(_) => 1,
            H(_) | Q => 2,
            W | A => 4,
            D | Da => 8,
        }
    }

    fn step(self) -> u8 {
        match self {
            B(_) => 1,
            H(_) | Q | W | D => 2,
            A | Da => 4,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum How {
    Post,
    Pre,
    Short,
    Reverse,
    Ring,
}

struct Place {
    at: Vec<(u8, i64)>,
    part: u8,
    new: Option<(u8, u8)>,
}

const KINDS: [T; 9] = [B(true), B(false), H(true), H(false), W, D, A, Da, Q];

impl I<'_> {
    fn place(&mut self, how: How, b: u8, off: u32, t: T) -> R<Place> {
        let (size, step) = (t.size(), t.step());
        let base = a(b);
        match how {
            How::Short => {
                self.aligned(base, off, step);
                Ok(Place { at: vec![(base, off as i32 as i64)], part: size, new: None })
            }
            How::Post | How::Pre => {
                let (d, n) = (self.to_a(b)?, self.t());
                self.l.at(n, base, off as i32 as i64);
                let at = if how == How::Pre { n } else { base };
                self.aligned(at, 0, step);
                Ok(Place { at: vec![(at, 0)], part: size, new: Some((d, n)) })
            }
            How::Reverse | How::Ring => {
                let b = self.even(b)?;
                let (d, more) = (self.to_a(b + 1)?, a(b + 1));
                let (i, n) = (self.t(), self.t());
                self.opi(K::And, 4, i, more, 0xffff);
                if how == How::Reverse {
                    let at = self.t();
                    self.l.op(K::Lea, 4, at, base, i);
                    self.aligned(at, 0, step);
                    self.l.call(F::turned.number(), crate::arch::RR, n, more, ZERO, 0);
                    return Ok(Place { at: vec![(at, 0)], part: size, new: Some((d, n)) });
                }
                let len = self.t();
                self.opi(K::Shr, 4, len, more, 16);
                let part = size.min(step);
                let mut at = vec![];
                for k in (0..size).step_by(part as usize) {
                    let r = self.t();
                    if k == 0 {
                        self.l.op(K::Lea, 4, r, base, i);
                    } else {
                        self.l.at(r, i, k as i64);
                        self.l.op(K::RemU, 4, r, r, len);
                        self.l.op(K::Lea, 4, r, base, r);
                    }
                    self.aligned(r, 0, step);
                    at.push((r, 0))
                }
                let (up, neg) = (self.t(), self.t());
                self.l.at(i, i, off as i32 as i64);
                self.l.is_imm(12, 4, neg, i, 0);
                self.l.op(K::Add, 4, up, i, len);
                self.l.op(K::RemU, 4, i, i, len);
                self.l.pick(4, i, neg, up, i);
                self.opi(K::And, 4, i, i, 0xffff);
                self.opi(K::Shl, 4, len, len, 16);
                self.l.op(K::Or, 4, n, i, len);
                Ok(Place { at, part, new: Some((d, n)) })
            }
        }
    }

    fn aligned(&mut self, r: u8, off: u32, step: u8) {
        if step == 1 {
            return;
        }
        let mut at = r;
        if off & (step as u32 - 1) != 0 {
            at = self.t();
            self.l.at(at, r, off as i64)
        }
        self.l.check_aligned(at, step)
    }

    pub fn stack(&mut self, d: u8, off: i64) {
        self.l.at(d, a(10), off);
        self.l.check_aligned(d, 4)
    }

    fn fixed(&mut self, to: u32, t: T) -> R<Place> {
        if to & (t.step() as u32 - 1) != 0 {
            let at = self.t();
            self.l.movi(at, to as u64);
            self.l.check_aligned(at, t.step())
        }
        Ok(Place { at: vec![(ZERO, to as i64)], part: t.size(), new: None })
    }

    fn update(&mut self, p: &Place) {
        if let Some((d, n)) = p.new {
            self.mov(4, d, n)
        }
    }

    fn ends(&mut self, r: u8, t: T, write: bool) -> R<(u8, u8)> {
        Ok(match t {
            D => {
                let r = self.even(r)?;
                (r, r + 1)
            }
            Da => {
                let r = self.even(r)?;
                if write {
                    self.to_a(r)?;
                }
                (a(r), a(r + 1))
            }
            A if write => (self.to_a(r)?, ZERO),
            A => (a(r), ZERO),
            _ => (r, ZERO),
        })
    }

    fn load(&mut self, r: u8, t: T, p: Place) -> R<Done> {
        let (l, h) = self.ends(r, t, true)?;
        let signed = matches!(t, B(true) | H(true));
        let (at, off) = p.at[0];
        if p.at.len() == 1 && t.size() < 8 && !p.new.is_some_and(|(d, _)| d == l) {
            self.l.read(t.size(), signed, l, at, off);
            if t == Q {
                self.opi(K::Shl, 4, l, l, 16)
            }
            self.update(&p);
            return Ok(Done::Next);
        }
        let v = self.t();
        self.l.read(p.part, signed, v, at, off);
        if p.at.len() > 1 {
            let x = self.t();
            for (i, (at, off)) in p.at.iter().enumerate().skip(1) {
                self.l.read(p.part, false, x, *at, *off);
                self.opi(K::Shl, 8, x, x, i as i64 * 8 * p.part as i64);
                self.l.op(K::Or, 8, v, v, x);
            }
        }
        // the loaded value wins when a register is both base and destination
        self.update(&p);
        if t.size() == 8 {
            self.apart(l, h, v)
        } else {
            self.mov(4, l, v)
        }
        Ok(Done::Next)
    }

    fn store(&mut self, r: u8, t: T, p: Place) -> R<Done> {
        let (l, h) = self.ends(r, t, false)?;
        let v = match t {
            _ if t.size() == 8 => self.both(l, h),
            Q => {
                let v = self.t();
                self.opi(K::Shr, 4, v, l, 16);
                v
            }
            _ => l,
        };
        let x = self.t();
        if p.at.len() > 1 {
            for (at, off) in &p.at {
                self.l.op(K::Probe, 8, ZERO, *at, p.part).imm = *off;
            }
        }
        for (i, (at, off)) in p.at.iter().enumerate() {
            let mut part = v;
            if i > 0 {
                self.opi(K::Shr, 8, x, v, i as i64 * 8 * p.part as i64);
                part = x
            }
            self.l.write(p.part, part, *at, *off, x)
        }
        self.update(&p);
        Ok(Done::Next)
    }

    fn exchange(&mut self, op: u32, r: u8, p: Place) -> R<Done> {
        if op > 1 {
            self.need(feat::V161)?
        }
        let r = if op > 0 { self.even(r)? } else { r };
        let (old, new, x) = (self.t(), self.t(), self.t());
        let (at, off) = p.at[0];
        self.l.read(4, false, old, at, off);
        match op {
            0 => self.mov(4, new, r),
            3 => {
                self.l.is(4, 4, x, old, r + 1);
                self.l.pick(4, new, x, r, old)
            }
            _ => {
                self.l.op(K::Xor, 4, new, r, old);
                self.l.op(K::And, 4, new, new, r + 1);
                self.l.op(K::Xor, 4, new, new, old);
            }
        }
        self.l.write(4, new, at, off, x);
        self.update(&p);
        if op != 1 {
            self.mov(4, r, old)
        }
        Ok(Done::Next)
    }

    fn context(&mut self, how: i64, p: Place) -> R<Done> {
        let (at, t) = (p.at[0], self.t());
        self.l.at(t, at.0, at.1);
        self.l.call_big(F::context.number(), ZERO, t, ZERO, how);
        Ok(Done::Next)
    }

    pub fn load16(&mut self, op: u32) -> R<Done> {
        let (x, y) = (self.s1(), self.s2());
        let t = [B(false), W, H(true), A][op as usize >> 6];
        let (r, b, off) = match op & 0x3f {
            0x04 | 0x24 => {
                let p = self.place(How::Post, y, t.size() as u32, t)?;
                return if op & 0x20 == 0 { self.load(x, t, p) } else { self.store(x, t, p) };
            }
            0x14 | 0x34 => (x, y, 0),
            0x08 | 0x28 => (x, 15, y as u32),
            0x0c | 0x2c => (15, y, x as u32),
            0x18 | 0x38 if op & 0x40 != 0 => (15, 10, self.bits(8, 8)),
            _ => return Err(ILLEGAL),
        };
        let p = self.place(How::Short, b, off * t.size() as u32, t)?;
        if op & 0x20 == 0 {
            self.load(r, t, p)
        } else {
            self.store(r, t, p)
        }
    }

    pub fn load32(&mut self, op: u32) -> R<Done> {
        let (r, b) = (self.s1(), self.s2());
        let off10 = sext(self.bits(28, 4) << 6 | self.bits(16, 6), 10);
        let off16 = sext(self.bits(22, 6) << 10 | self.bits(28, 4) << 6 | self.bits(16, 6), 16);
        let off18 = self.bits(22, 4) << 10 | self.bits(28, 4) << 6 | self.bits(16, 6);
        let fixed = (b as u32) << 28 | off18;
        match op {
            0x09 | 0x89 | 0x49 | 0x29 | 0xa9 | 0x69 => {
                let n = self.bits(22, 6);
                let how = match (op & 0x20 != 0, n >> 4) {
                    (false, 0) => How::Post,
                    (false, 1) => How::Pre,
                    (false, 2) => How::Short,
                    (true, 0) => How::Reverse,
                    (true, 1) => How::Ring,
                    _ => return Err(ILLEGAL),
                };
                self.based(op, n & 15, how, off10)
            }
            0x19 | 0x59 | 0x99 | 0x39 | 0x79 | 0xb9 | 0xc9 | 0xb5 | 0xe9 | 0xf9 => {
                let (t, store) = match op {
                    0x19 => (W, false),
                    0x59 => (W, true),
                    0x99 => (A, false),
                    0x39 => (B(false), false),
                    0x79 => (B(true), false),
                    0xb9 => (H(false), false),
                    0xc9 => (H(true), false),
                    0xb5 => (A, true),
                    0xe9 => (B(false), true),
                    _ => (H(false), true),
                };
                if !matches!(op, 0x19 | 0x59 | 0x99) {
                    self.need(feat::V16)?
                }
                let p = self.place(How::Short, b, off16, t)?;
                if store {
                    self.store(r, t, p)
                } else {
                    self.load(r, t, p)
                }
            }
            0xd9 => {
                let d = self.to_a(r)?;
                self.l.at(d, a(b), off16 as i32 as i64);
                Ok(Done::Next)
            }
            0x05 | 0x85 | 0x45 | 0x25 | 0xa5 | 0x65 => {
                let n = self.bits(26, 2) as usize;
                let t = match op {
                    0x05 | 0x25 => KINDS[n],
                    0x85 | 0xa5 => KINDS[4 + n],
                    _ if n == 0 => Q,
                    _ => return Err(ILLEGAL),
                };
                if op == 0x25 && n & 1 == 1 {
                    return Err(ILLEGAL);
                }
                let p = self.fixed(fixed, t)?;
                if op & 0x20 != 0 {
                    self.store(r, t, p)
                } else {
                    self.load(r, t, p)
                }
            }
            0xc5 => {
                let d = self.to_a(r)?;
                let to = match self.bits(26, 2) {
                    0 => fixed,
                    1 => {
                        self.need(feat::V162)?;
                        ((b as u32) << 14 | off18) << 14
                    }
                    _ => return Err(ILLEGAL),
                };
                self.set(d, V::I(to));
                Ok(Done::Next)
            }
            0xd5 if self.bits(26, 2) == 0 => {
                let (t, x, bit) = (self.t(), self.t(), 1 << (r & 7));
                self.l.read(1, false, t, ZERO, fixed as i64);
                if r & 8 != 0 {
                    self.opi(K::Or, 1, t, t, bit)
                } else {
                    self.opi(K::And, 1, t, t, !bit & 0xff)
                }
                self.l.write(1, t, ZERO, fixed as i64, x);
                Ok(Done::Next)
            }
            0xe5 if self.bits(26, 2) < 2 => {
                let p = self.fixed(fixed, A)?;
                self.exchange(self.bits(26, 2), r, p)
            }
            0x15 => {
                let p = self.fixed(fixed, B(false))?;
                self.context(self.bits(26, 2) as i64, p)
            }
            _ => Err(ILLEGAL),
        }
    }

    fn based(&mut self, op: u32, n: u32, how: How, off: u32) -> R<Done> {
        let (r, b) = (self.s1(), self.s2());
        match op & 0xdf {
            0x09 => {
                let t = *KINDS.get(n as usize).ok_or(ILLEGAL)?;
                let p = self.place(how, b, off, t)?;
                self.load(r, t, p)
            }
            0x89 if n > 9 => {
                // CACHEA and CACHEI: there is no cache, so only the base changes
                let index = matches!(n, 10 | 11 | 15);
                if index {
                    self.need(feat::V131)?
                }
                if index && op != 0x89 {
                    return Err(ILLEGAL);
                }
                if matches!(n, 10 | 14) {
                    self.kernel()?
                }
                let p = self.place(how, b, off, B(false))?;
                self.update(&p);
                Ok(Done::Next)
            }
            0x89 => {
                let t = *KINDS.get(n as usize).ok_or(ILLEGAL)?;
                if matches!(t, B(false) | H(false)) {
                    return Err(ILLEGAL);
                }
                let p = self.place(how, b, off, t)?;
                self.store(r, t, p)
            }
            _ if n < 4 => {
                let p = self.place(how, b, off, A)?;
                self.exchange(n, r, p)
            }
            _ if op == 0x49 && how == How::Short && n == 8 => {
                let d = self.to_a(r)?;
                self.l.at(d, a(b), off as i32 as i64);
                Ok(Done::Next)
            }
            _ if op == 0x49 && how == How::Short && n < 8 => {
                let p = self.place(how, b, off, B(false))?;
                self.context([2, 3, 0, 1][n as usize & 3], p)
            }
            _ => Err(ILLEGAL),
        }
    }
}
