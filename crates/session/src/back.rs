//! Where the bytes of a value were before one instruction. Its operations are followed backwards for
//! each byte on its own, so that partial registers, register pairs and moved blocks give the right
//! answer or none.

use crate::origin::Target;
use pretend_core::arch::uses::{self, How, Spot};
use pretend_core::cpu::{reg, Seen};
use pretend_core::interp::Observer;
use pretend_core::ir::{arg, Help, Op, K};
use pretend_core::vec::wide::{self, Own, What};
use pretend_core::vec::VOp;
use pretend_core::{Cpu, Regs};
use pretend_os::machine::Watcher;

#[derive(Default)]
pub struct Once {
    ops: Vec<Did>,
    big: bool,
    bits: u32,
}

struct Did {
    o: Op,
    seen: Vec<Seen>,
    regs: Option<Box<Regs>>,
    kept: bool,
}

impl Observer for Once {
    fn before(&mut self, c: &mut Cpu, o: &Op) {
        (self.big, self.bits) = (c.regs.big(), c.regs.bits);
        let regs = matches!(o.k, K::Big | K::Fn | K::Selz).then(|| Box::new(c.regs.clone()));
        let o = regs.as_ref().map_or(*o, |r| uses::really(c, r, o));
        self.ops.push(Did { o, seen: vec![], regs, kept: false })
    }

    fn after(&mut self, c: &mut Cpu, _: &Op, seen: &[Seen]) {
        let d = self.ops.last_mut().unwrap();
        d.seen = seen.to_vec();
        if let Some(old) = d.regs.as_ref().filter(|_| d.o.k == K::Fn) {
            let i = d.o.d as usize;
            d.kept = if d.o.args()[0] == arg::R { old.r[i] == c.regs.r[i] } else { old.v[i] == c.regs.v[i] }
        }
    }
}

impl Watcher for Once {
    const SEES: bool = false;
}

#[derive(Debug, PartialEq)]
pub enum Before {
    Same,
    Target(Target, Option<(u64, u64)>),
    Constant(u64, Option<(u64, u64)>),
    Calculated,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Byte {
    At(Spot, u8),
    Const(u8),
    Sign,
    Lost,
    Either(u8, u8, u8),
}
use Byte::*;

fn mem(at: u64, i: usize) -> Byte {
    At(Spot::Mem(at.wrapping_add(i as u64)), 0)
}

fn r(i: u8, k: usize) -> Byte {
    if i == reg::ZERO {
        Const(0)
    } else {
        At(Spot::R(i), k as u8)
    }
}

impl Did {
    fn back(&self, b: Byte) -> Byte {
        let At(spot, k) = b else { return b };
        let (o, k) = (&self.o, k as usize);
        match (spot, o.k) {
            (_, K::Big) => self.big(spot, k),
            (Spot::Mem(at), _) => {
                let Some(n) = self.seen.iter().rposition(|s| s.write && at.wrapping_sub(s.at) < s.len as u64) else {
                    return b;
                };
                let i = (at - self.seen[n].at) as usize;
                match o.k {
                    K::Store | K::StoreIf => r(o.d, i),
                    K::VStore => At(Spot::V(o.d), i as u8),
                    K::Help if o.help() == Help::Str => match n.checked_sub(1).map(|n| self.seen[n]) {
                        Some(s) if !s.write => mem(s.at, i),
                        _ => r(reg::RAX, i),
                    },
                    _ => Lost,
                }
            }
            (_, K::Help) => {
                if matches!(o.help(), Help::Aligned | Help::Raise) {
                    b
                } else {
                    Lost
                }
            }
            (Spot::R(d), _) if d == o.d => self.general(b, k),
            (Spot::V(d), K::Fn) if wide::form(o).is_some() => self.wide(b, d, k),
            (Spot::V(d), _) if d == o.d => self.vector(b, k),
            _ => b,
        }
    }

    fn general(&self, b: Byte, k: usize) -> Byte {
        let (o, sz) = (&self.o, self.o.sz as usize);
        let from = |n: usize| if k < n { r(o.a, k) } else { b };
        match o.k {
            K::Store | K::VStore | K::StoreIf | K::Probe | K::Fl | K::SetFl | K::VLoad => b,
            K::V if !o.vop().info().to_gpr => b,
            K::V => {
                let n = match o.vop() {
                    VOp::Pextrb => 1,
                    VOp::Pextrw => 2,
                    VOp::Pextrd => 4,
                    VOp::Pextrq => 8,
                    _ => return Lost,
                };
                if k < n {
                    At(Spot::V(o.a), ((o.imm as usize * n) & 15) as u8 + k as u8)
                } else {
                    Const(0)
                }
            }
            K::Fn if o.args()[0] != arg::R || self.skipped() => b,
            K::LoadIf if self.seen.is_empty() => b,
            K::Load | K::LoadIf => match self.seen.first() {
                Some(s) if k < s.len as usize => mem(s.at, k),
                Some(_) => Const(0),
                None => Lost,
            },
            K::Movi => Const((o.imm >> (8 * k)) as u8),
            K::Mov if k < sz => r(o.a, k),
            K::Add | K::Or | K::Xor if o.im && o.a == reg::ZERO && k < sz => Const((o.imm >> (8 * k)) as u8),
            K::Add | K::Or | K::Xor | K::Sub if o.im && o.imm == 0 && k < sz => r(o.a, k),
            K::And if o.im && k < sz => match (o.imm >> (8 * k)) as u8 {
                0 => Const(0),
                0xff => r(o.a, k),
                _ => Lost,
            },
            K::Shl | K::Shr if o.im && k < sz && o.imm & 7 == 0 => {
                let n = (o.imm as usize & (8 * sz - 1)) / 8;
                match if o.k == K::Shl { k.checked_sub(n) } else { Some(k + n).filter(|k| *k < sz) } {
                    Some(k) => r(o.a, k),
                    None => Const(0),
                }
            }
            K::Lea if o.b == reg::ZERO && o.imm == 0 && k < sz => r(o.a, k),
            K::Lea if o.b == reg::ZERO && o.a == reg::ZERO && k < sz => Const((o.imm >> (8 * k)) as u8),
            K::Or | K::Add | K::Xor if !o.im && o.a == reg::ZERO && k < sz => r(o.b, k),
            K::Or | K::Add | K::Xor | K::Sub if !o.im && o.b == reg::ZERO && k < sz => r(o.a, k),
            K::Or if !o.im && k < sz => Either(o.a, o.b, k as u8),
            K::Sext8 | K::Sext16 | K::Sext32 if k < sz => {
                let n = 1 << (o.k as u8 - K::Sext8 as u8);
                if k < n {
                    r(o.a, k)
                } else {
                    Sign
                }
            }
            K::Merge8 => from(1),
            K::Merge16 => from(2),
            K::Merge32 => from(4),
            K::Merge8h => {
                if k == 1 {
                    r(o.a, 0)
                } else {
                    b
                }
            }
            K::High8 => {
                if k == 0 {
                    r(o.a, 1)
                } else {
                    Const(0)
                }
            }
            K::Bswap if k < sz => r(o.a, sz - 1 - k),
            // a conditional instruction keeps the old value if its condition is not met; where it
            // selects one of two others, the condition is part of the answer
            K::Selz => match self.picked() {
                Some((i, other)) if i == o.d || other == o.d => {
                    if k < sz {
                        r(i, k)
                    } else {
                        Const(0)
                    }
                }
                _ => Lost,
            },
            _ if k >= sz && o.is_int() => Const(0),
            _ => Lost,
        }
    }

    fn vector(&self, b: Byte, k: usize) -> Byte {
        let o = &self.o;
        let above = |n: usize| if n <= k && o.sz == 16 && o.fl & 1 == 0 && k >= 16 { b } else { Const(0) };
        match o.k {
            K::VLoad => match self.seen.first() {
                Some(s) if k < s.len as usize => mem(s.at, k),
                Some(s) => above(s.len as usize),
                None => Lost,
            },
            K::V => {
                let i = o.vop().info();
                if i.to_gpr || i.mm_d || i.flags && !matches!(o.vop(), VOp::Pcmpistrm | VOp::Pcmpestrm) {
                    return b;
                }
                let part = |n: usize, whole: bool| {
                    let at = if whole { (o.imm as usize * n) & 15 } else { 0 };
                    match k.checked_sub(at).filter(|k| *k < n) {
                        Some(k) => r(o.b, k),
                        None if whole && k < 16 => At(Spot::V(o.a), k as u8),
                        None => above(16),
                    }
                };
                match o.vop() {
                    VOp::Mov if k < o.sz as usize => At(Spot::V(o.a), k as u8),
                    VOp::Mov => above(o.sz as usize),
                    VOp::Fromd => part(4, false),
                    VOp::Fromq => part(8, false),
                    VOp::Pinsrb => part(1, true),
                    VOp::Pinsrw => part(2, true),
                    VOp::Pinsrd => part(4, true),
                    VOp::Pinsrq => part(8, true),
                    _ => Lost,
                }
            }
            K::Fn if o.args()[0] >= arg::V && !self.skipped() => Lost,
            _ => b,
        }
    }

    /// The 512-bit unit, whose operations write both halves of a register.
    fn wide(&self, b: Byte, d: u8, k: usize) -> Byte {
        let (o, up) = (&self.o, reg::VECS as u8);
        let (Some(f), high) = (wide::form(o), d >= up) else { return b };
        if d % up != o.d || o.args()[0] == arg::R {
            return b;
        }
        let from = |r: u8| At(Spot::V(r), k as u8);
        let end = f.lanes(o.sz as usize) * f.n as usize;
        match f.what {
            What::Own(Own::Clear) if !high => b,
            What::Own(Own::Clear | Own::Upper) if high => Const(0),
            What::Own(Own::Upper) => from(o.b + up),
            What::Own(Own::Join) => from(if high { o.b } else { o.a }),
            _ if !f.one && k + if high { 32 } else { 0 } >= end => Const(0),
            What::V(VOp::Mov) if f.cast == 0 && o.args()[3] == arg::NO => from(if high { o.b + up } else { o.b }),
            _ => Lost,
        }
    }

    fn skipped(&self) -> bool {
        self.kept && self.o.args()[3] == arg::R && self.regs.as_ref().is_some_and(|r| uses::skipped(&self.o, r))
    }

    fn picked(&self) -> Option<(u8, u8)> {
        let (o, zero) = (&self.o, self.regs.as_ref()?.r[self.o.c as usize] == 0);
        Some(if zero { (o.a, o.b) } else { (o.b, o.a) })
    }

    fn big(&self, spot: Spot, k: usize) -> Byte {
        let b = At(spot, k as u8);
        let Some(regs) = self.regs.as_ref().filter(|r| !uses::skipped(&self.o, r)) else { return b };
        let wrote = |b: Byte| matches!(b, At(Spot::Mem(at), _) if self.seen.iter().any(|s| s.write && at.wrapping_sub(s.at) < s.len as u64));
        let Some(u) = uses::uses(&self.o) else {
            return if wrote(b) || !matches!(spot, Spot::Mem(_)) { Lost } else { b };
        };
        let list = if u.moves { uses::moves(&self.o, regs, &self.seen) } else { None };
        let mut now = b;
        for m in list.iter().flatten().rev() {
            let At(spot, k) = now else { break };
            let i = match (m.to.spot, spot) {
                (Spot::Mem(to), Spot::Mem(at)) => at.wrapping_sub(to),
                (to, s) if to == s => (k as u64).wrapping_sub(m.to.from as u64),
                _ => continue,
            };
            if i >= m.to.n as u64 || m.how == How::Index {
                continue;
            }
            let i = match m.how {
                _ if m.also => return Lost,
                How::Mixed => return Lost,
                How::Turned => m.to.n as usize - 1 - i as usize,
                _ => i as usize,
            };
            now = match m.from.spot {
                Spot::Mem(at) => mem(at, i),
                Spot::R(from) => r(from, m.from.from as usize + i),
                s => At(s, m.from.from + i as u8),
            }
        }
        let known = now != b || list.is_some() && !u.writes.iter().any(|p| p.spot == spot);
        if known || !wrote(b) && !u.writes.iter().any(|p| p.spot == spot) {
            now
        } else {
            Lost
        }
    }
}

const NUMBER: usize = 8;

impl Once {
    fn back(&self, mut b: Byte, n: usize) -> Byte {
        for i in (0..n).rev() {
            b = self.ops[i].back(b);
            if let Either(x, y, k) = b {
                return match (self.back(r(x, k as usize), i), self.back(r(y, k as usize), i)) {
                    (Const(0), b) | (b, Const(0)) => b,
                    (a, b) if a == b => a,
                    _ => Lost,
                };
            }
        }
        match b {
            At(Spot::R(_), 4..) if self.bits <= 32 => Const(0),
            b => b,
        }
    }

    pub fn before(&self, t: &Target) -> Before {
        let start: Vec<Byte> = match *t {
            Target::Mem(a, n) => (0..n as usize).map(|i| mem(a, i)).collect(),
            Target::Reg(x, s, n) => (0..n as usize).map(|i| r(x, s as usize / 8 + i)).collect(),
            Target::Vec(x, at, n) => (0..n).map(|i| At(Spot::V(x), at + i)).collect(),
            Target::Aside(x, at, n) => (0..n).map(|i| At(Spot::Sys(x), at + i)).collect(),
            Target::Flags => return Before::Calculated,
        };
        let mut v: Vec<Byte> = start.iter().map(|b| self.back(*b, self.ops.len())).collect();
        for b in &mut v {
            let temporary = matches!(b, At(Spot::V(i), _) if (reg::V0..reg::V16).contains(&(*i % reg::VECS as u8)));
            if temporary || matches!(b, At(Spot::R(reg::T0..=31 | reg::NEXT) | Spot::State(_), _)) {
                *b = Lost
            }
        }
        let new: Vec<bool> = v.iter().zip(&start).map(|(a, b)| a != b).collect();
        let Some(first) = new.iter().position(|n| *n) else { return Before::Same };
        let n = new[first..].iter().take_while(|n| **n).count();
        let mut v = &v[first..first + n];
        let memory = matches!(t, Target::Mem(..));
        if v.iter().all(|b| matches!(b, Const(_))) {
            let bytes: Vec<u8> = v.iter().map(|b| if let Const(x) = b { *x } else { 0 }).collect();
            let f = |s: u64, b: &u8| s << 8 | *b as u64;
            let value = if memory && self.big { bytes.iter().fold(0, f) } else { bytes.iter().rev().fold(0, f) };
            let long = n > NUMBER && bytes.iter().any(|b| *b != 0);
            return if long {
                Before::Calculated
            } else {
                Before::Constant(value, (n < start.len()).then_some((first as u64, n as u64)))
            };
        }
        let all = v.len() == start.len();
        while !memory && matches!(v.last(), Some(Const(0) | Sign)) {
            v = &v[..v.len() - 1]
        }
        let Some(At(spot, k)) = v.first().copied() else { return Before::Calculated };
        let place = |i: usize| match spot {
            Spot::Mem(at) => mem(at, i),
            s => At(s, (k as usize + i) as u8),
        };
        let run = v.iter().enumerate().take_while(|(i, b)| **b == place(*i)).count();
        let turned = |i: usize| match spot {
            Spot::Mem(at) => mem(at.wrapping_sub(i as u64), 0),
            s => At(s, k.wrapping_sub(i as u8)),
        };
        let other = if self.big && memory != matches!(spot, Spot::Mem(_)) {
            v.iter().enumerate().take_while(|(i, b)| **b == turned(*i)).count()
        } else {
            0
        };
        let run = run.max(other);
        if run < v.len() && (run == 1 || v[run..].iter().any(|b| !matches!(b, At(..)))) {
            return Before::Calculated;
        }
        let low = if other == run && run > 1 { run - 1 } else { 0 };
        let part = (!all || run < v.len()).then_some((first as u64, run as u64));
        match spot {
            Spot::Mem(at) => Before::Target(Target::Mem(at - low as u64, run as u64), part),
            Spot::R(x) => Before::Target(Target::Reg(x, 8 * (k - low as u8), run as u8), part),
            Spot::V(x) => Before::Target(Target::Vec(x, k - low as u8, run as u8), part),
            Spot::Sys(x) => Before::Target(Target::Aside(x, k - low as u8, run as u8), part),
            _ => Before::Calculated,
        }
    }
}
