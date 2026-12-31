//! Sets a run aside in the middle of an instruction, so that an observer can start another one on
//! the same processor.

use crate::arch::mode;
use crate::cpu::reg::{NEXT, T0, V0};
use crate::cpu::{Cpu, Fault, Regs, Seen, V};

pub struct Temps {
    r: [u64; 16],
    v: [V; 8],
    high: [V; 8],
    next: u64,
}

impl Temps {
    pub fn of(r: &Regs) -> Temps {
        Temps {
            r: std::array::from_fn(|i| r.r[T0 as usize + i]),
            v: std::array::from_fn(|i| r.v[V0 as usize + i]),
            high: std::array::from_fn(|i| r.high.get(V0 as usize + i)),
            next: r.r[NEXT as usize],
        }
    }

    pub fn back(&self, r: &mut Regs) {
        r.r[T0 as usize..][..16].copy_from_slice(&self.r);
        r.v[V0 as usize..][..8].copy_from_slice(&self.v);
        self.high.iter().enumerate().for_each(|(i, v)| r.high.set(V0 as usize + i, *v));
        r.r[NEXT as usize] = self.next
    }
}

pub struct Paused {
    temps: Temps,
    pc: u64,
    slot: u16,
    icount: u64,
    limit: u64,
    pass: bool,
    again: bool,
    midway: bool,
    fault: Option<Fault>,
    seen: Option<Vec<Seen>>,
    answers: Vec<u64>,
    bytes: Vec<u8>,
    part: u8,
    used: usize,
    told: u32,
    had: u32,
    telling: bool,
    close: bool,
    held: (bool, u64),
}

impl Cpu {
    pub fn set_aside(&mut self) -> Paused {
        let o = &mut self.outside;
        let p = Paused {
            temps: Temps::of(&self.regs),
            pc: self.regs.pc,
            slot: self.regs.mode & mode::DELAY,
            icount: self.icount,
            limit: self.limit,
            pass: self.pass,
            again: self.again,
            midway: self.midway,
            fault: self.fault.take(),
            seen: self.seen.take(),
            answers: std::mem::take(&mut o.answers),
            bytes: std::mem::take(&mut o.bytes),
            part: std::mem::take(&mut o.part),
            used: o.used,
            told: std::mem::take(&mut o.told),
            had: o.had,
            telling: o.telling,
            close: std::mem::take(&mut o.close),
            held: o.held(),
        };
        o.hold((false, 0));
        p
    }

    pub fn take_up(&mut self, p: Paused) {
        p.temps.back(&mut self.regs);
        self.regs.mode = self.regs.mode & !mode::DELAY | p.slot;
        (self.regs.pc, self.icount, self.limit, self.pass, self.again) = (p.pc, p.icount, p.limit, p.pass, p.again);
        (self.fault, self.seen, self.midway) = (p.fault, p.seen, p.midway);
        self.code_hit = true;
        let o = &mut self.outside;
        (o.answers, o.bytes, o.part, o.used) = (p.answers, p.bytes, p.part, p.used);
        (o.told, o.had, o.telling, o.close) = (p.told, p.had, p.telling, p.close);
        o.hold(p.held)
    }

    pub fn runs(&self) -> u32 {
        self.depth
    }

    pub fn broken_off(&mut self, runs: u32) {
        self.depth = runs;
        (self.fault, self.seen) = (None, None);
        let o = &mut self.outside;
        o.answers.clear();
        (o.told, o.close, o.telling) = (0, false, false);
        o.hold((false, 0));
        if let Some(a) = &mut self.asks {
            a.on = false
        }
    }
}
