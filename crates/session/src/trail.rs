//! Where the constants in registers and memory were read from, and which of them decided where the
//! program went. The way of input is followed elsewhere, this is about the program's own data.

use crate::names::Own;
use pretend_core::arch::WIDE_MEM;
use pretend_core::code::{Block, FxMap};
use pretend_core::cpu::{reg, Seen};
use pretend_core::interp::Observer;
use pretend_core::ir::{arg, Op, Term, K};
use pretend_core::vec::wide;
use pretend_core::Cpu;
use pretend_os::machine::{Flow, Watcher};
use pretend_os::Machine;

/// In memory: written by the program, and nothing is known about the value.
const WRITTEN: u32 = 1;
const MOST_MARKS: usize = 8_000_000;
const MOST_EVENTS: usize = 800_000;

#[derive(Clone, Copy, Default, Debug)]
pub struct Read {
    pub at: u64,
    pub pc: u64,
    pub len: u8,
}

const KEPT: usize = 8;

/// The last reads a value was made from, the newest first, and the label of the address of the
/// newest one.
#[derive(Clone, Copy, Default, Debug)]
struct Mark {
    /// Numbers in the list of all reads, where 0 is none.
    reads: [u32; KEPT],
    via: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Turn {
    pub at: u64,
    pub pc: u64,
    pub to: u64,
    pub label: u32,
    /// A jump to an address from a register or from memory.
    pub free: bool,
}

pub struct Trail {
    reads: Vec<Read>,
    marks: Vec<Mark>,
    same: FxMap<(u32, u32), u32>,
    regs: [u32; reg::COUNT],
    vecs: [u32; reg::VECS],
    flags: u32,
    mem: FxMap<u64, Box<[u32; 4096]>>,
    pub turns: Vec<Turn>,
    /// Bytes of constant data that were read, one bit each.
    pub constants: FxMap<u64, Box<[u64; 64]>>,
    own: Own,
    at: u64,
    pc: u64,
    mine: bool,
    old: [u32; 3],
    asks: Vec<u64>,
    next: usize,
    pub told: Vec<(u64, u64, u32)>,
}

impl Trail {
    pub fn new(own: Own, asks: Vec<u64>) -> Trail {
        Trail {
            reads: vec![Read::default()],
            marks: vec![Mark::default(); 2],
            same: FxMap::default(),
            regs: [0; reg::COUNT],
            vecs: [0; reg::VECS],
            flags: 0,
            mem: FxMap::default(),
            turns: vec![],
            constants: FxMap::default(),
            own,
            at: 0,
            pc: 0,
            mine: false,
            old: [0; 3],
            asks,
            next: 0,
            told: vec![],
        }
    }

    /// Jumps as moment, place, target and the address of the data that decided about each.
    #[cfg(test)]
    pub fn of_jumps(list: &[(u64, u64, u64, u64)], len: u8) -> Trail {
        let mut t = Trail::new(Own::default(), vec![]);
        for &(at, pc, to, data) in list {
            t.reads.push(Read { at: data, pc: pc - 4, len });
            let mut m = Mark::default();
            m.reads[0] = t.reads.len() as u32 - 1;
            t.marks.push(m);
            t.turns.push(Turn { at, pc, to, label: t.marks.len() as u32 - 1, free: true })
        }
        t
    }

    /// The reads a value was made from, the newest first.
    pub fn reads(&self, label: u32) -> impl Iterator<Item = Read> + '_ {
        self.marks[label as usize].reads.iter().filter(|r| **r != 0).map(|r| self.reads[*r as usize])
    }

    /// The label of the address of the newest read.
    pub fn via(&self, label: u32) -> u32 {
        self.marks[label as usize].via
    }

    pub fn full(&self) -> bool {
        self.marks.len() >= MOST_MARKS || self.turns.len() >= MOST_EVENTS
    }

    fn join(&mut self, a: u32, b: u32) -> u32 {
        let (a, b) = (a.max(b), a.min(b));
        if b <= WRITTEN || a == b {
            return if a > WRITTEN { a } else { 0 };
        }
        if let Some(r) = self.same.get(&(a, b)) {
            return *r;
        }
        let (x, y) = (self.marks[a as usize], self.marks[b as usize]);
        let mut m = Mark { via: if x.reads[0] >= y.reads[0] { x.via } else { y.via }, ..Mark::default() };
        // both lists are sorted, and the same place counts once
        let (mut i, mut j, mut n) = (0, 0, 0);
        while n < KEPT {
            let next = |k: usize, l: &[u32; KEPT]| l.get(k).copied().unwrap_or(0);
            let (p, q) = (next(i, &x.reads), next(j, &y.reads));
            let r = p.max(q);
            if r == 0 {
                break;
            }
            i += (p == r) as usize;
            j += (q == r) as usize;
            if !m.reads[..n].iter().any(|k| self.reads[*k as usize].at == self.reads[r as usize].at) {
                m.reads[n] = r;
                n += 1
            }
        }
        let r = if m.reads == x.reads {
            a
        } else {
            self.marks.push(m);
            self.marks.len() as u32 - 1
        };
        if self.same.len() > 1 << 20 {
            self.same.clear()
        }
        self.same.insert((a, b), r);
        r
    }

    fn label(&self, at: u64) -> u32 {
        self.mem.get(&(at >> 12)).map_or(0, |p| p[at as usize & 4095])
    }

    fn write(&mut self, at: u64, len: u64, label: u32) {
        for i in 0..len {
            let a = at.wrapping_add(i);
            self.mem.entry(a >> 12).or_insert_with(|| vec![0; 4096].into_boxed_slice().try_into().unwrap())
                [a as usize & 4095] = label.max(WRITTEN)
        }
    }

    fn read(&mut self, at: u64, len: u64, via: u32) -> u32 {
        match self.label(at) {
            // a table that the program made itself still shows what its index was made from
            l if l == 0 || l == WRITTEN && via > WRITTEN => {
                for i in 0..if l == 0 { len } else { 0 } {
                    let a = at.wrapping_add(i);
                    let p = self.constants.entry(a >> 12).or_insert_with(|| Box::new([0; 64]));
                    p[a as usize >> 6 & 63] |= 1 << (a & 63)
                }
                let mut reads = [0; KEPT];
                reads[0] = self.reads.len() as u32;
                self.reads.push(Read { at, pc: self.pc, len: len as u8 });
                self.marks.push(Mark { reads, via });
                self.marks.len() as u32 - 1
            }
            WRITTEN => 0,
            l => l,
        }
    }

    fn set(&mut self, r: u8, label: u32) {
        if r != reg::ZERO {
            self.regs[r as usize] = label
        }
    }

    fn of(&self, r: u8) -> u32 {
        self.regs.get(r as usize).copied().unwrap_or(0)
    }

    fn vec(&self, r: u8) -> u32 {
        self.vecs.get(r as usize).copied().unwrap_or(0)
    }

    fn turn(&mut self, to: u64, label: u32, free: bool) {
        if label > WRITTEN && self.mine && self.turns.len() < MOST_EVENTS {
            self.turns.push(Turn { at: self.at, pc: self.pc, to, label, free })
        }
    }
}

impl Observer for Trail {
    fn insn(&mut self, c: &mut Cpu, _: &Block, n: usize) -> bool {
        (self.at, self.pc) = (c.icount + n as u64, c.regs.at());
        self.mine = self.own.has(self.pc);
        while self.asks.get(self.next).is_some_and(|a| *a < self.at) {
            self.next += 1
        }
        self.full()
    }

    fn before(&mut self, c: &mut Cpu, o: &Op) {
        self.old = [self.of(o.a), self.of(o.b), self.of(o.c)];
        if self.asks.get(self.next) == Some(&self.at) {
            for (r, l) in [(o.a, self.old[0]), (o.b, self.old[1])] {
                if l > WRITTEN {
                    self.told.push((self.at, c.regs.r[r as usize % reg::COUNT], l))
                }
            }
        }
    }

    fn after(&mut self, _: &mut Cpu, o: &Op, seen: &[Seen]) {
        let [a, b, c] = self.old;
        let b = if o.im && !matches!(o.k, K::Lea | K::Load | K::Store) { 0 } else { b };
        match o.k {
            K::Movi => self.set(o.d, 0),
            K::Load | K::LoadIf | K::VLoad => {
                let via = self.join(a, if o.k == K::LoadIf { 0 } else { b });
                let Some(s) = seen.first() else { return };
                let l = self.read(s.at, s.len as u64, via);
                if o.k == K::VLoad {
                    self.vecs[o.d as usize] = l
                } else {
                    self.set(o.d, l)
                }
            }
            K::Store | K::StoreIf | K::VStore => {
                let l = if o.k == K::VStore { self.vec(o.d) } else { self.of(o.d) };
                seen.iter().for_each(|s| self.write(s.at, s.len as u64, l))
            }
            K::Probe => {}
            K::Fl => {
                if o.fl != 0 {
                    let (l, d) = (self.join(a, b), self.of(o.d));
                    self.flags = self.join(l, d)
                }
            }
            K::SetFl => self.flags = self.join(self.flags, a),
            K::GetFl | K::Setcc => self.set(o.d, self.flags),
            K::Merge8 | K::Merge8h | K::Merge16 | K::Merge32 => {
                let l = self.join(self.of(o.d), a);
                self.set(o.d, l)
            }
            K::Fn if wide::clears(o) => {}
            K::V | K::Fn => {
                let mut l = if o.k == K::Fn && o.args()[0] == arg::VV { self.vec(o.d) } else { 0 };
                for (r, how) in [o.a, o.b, o.c].into_iter().zip(&o.args()[1..]) {
                    let own = if o.k == K::Fn && *how == arg::R { self.of(r) } else { self.vec(r) };
                    l = self.join(l, own)
                }
                let to_gpr = if o.k == K::V { o.vop().info().to_gpr } else { o.args()[0] == arg::R };
                if to_gpr {
                    self.set(o.d, l)
                } else if (o.d as usize) < reg::VECS {
                    self.vecs[o.d as usize] = l
                }
                if o.k == K::V && o.vop().info().flags {
                    self.flags = l
                }
            }
            K::Big if o.v == WIDE_MEM => {
                let mut l = 0;
                for s in seen {
                    if s.write {
                        self.write(s.at, s.len as u64, self.vec(o.d))
                    } else {
                        l = self.read(s.at, s.len as u64, l);
                        self.vecs[o.d as usize] = l
                    }
                }
            }
            K::Help | K::Big => {
                let mut l = 0;
                for s in seen {
                    if s.write {
                        self.write(s.at, s.len as u64, l)
                    } else {
                        l = self.read(s.at, s.len as u64, 0)
                    }
                }
            }
            _ => {
                let mut l = self.join(a, b);
                if matches!(o.k, K::Selz | K::Pure | K::Carry | K::Over) {
                    l = self.join(l, c)
                }
                if matches!(o.k, K::Cmov | K::Adc | K::Sbb | K::Rcl | K::Rcr) {
                    l = self.join(l, self.flags)
                }
                self.set(o.d, l);
                if o.fl != 0 {
                    self.flags = l
                }
            }
        }
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        match b.term {
            Term::Cond(cc, yes, no) => self.turn(if c.regs.cond(cc) { yes } else { no }, self.flags, false),
            Term::IfReg(r, yes, no) => self.turn(if c.regs.r[r as usize] == 0 { yes } else { no }, self.of(r), false),
            Term::Reg(r) => self.turn(c.regs.r[r as usize], self.of(r), true),
            _ => {}
        }
    }
}

impl Watcher for Trail {
    fn system(&mut self, m: &mut Machine, seen: &[Seen], flows: &[Flow]) {
        self.regs = [0; reg::COUNT];
        self.vecs = [0; reg::VECS];
        self.flags = 0;
        seen.iter().filter(|s| s.write).for_each(|s| self.write(s.at, s.len as u64, 0));
        flows.iter().filter(|f| f.into).for_each(|f| self.write(f.at, f.len.min(1 << 20), 0));
        self.own.loaded(m)
    }
}
