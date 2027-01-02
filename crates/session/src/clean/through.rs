//! Functions that do nothing but lead to a library, although hidden code decides where they go, and places
//! in ordinary code that use an import in the same way.

use super::scene::{within, Scene};
use super::seen::thread_of;
use crate::brake::Brake;
use pretend_core::code::Block;
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::Op;
use pretend_core::mem::{PAGE, R, W};
use pretend_core::Cpu;
use pretend_keep::Keep;
use pretend_os::machine::{Stop, Watcher};
use pretend_os::Snap;
use pretend_recover::Area;
use std::collections::{BTreeMap, BTreeSet};

const MOST_FUNCTIONS: usize = 4096;
const MOST_STEPS: u64 = 1_000_000;
/// For all functions of a program together.
const MOST_ALL: u64 = 60_000_000;
const STACK_PAGES: u64 = 32;
/// Words of a place that may hold the address of its import.
const MOST_READS: usize = 64;
/// Words from the return address on that have to stay.
const WORDS: u64 = 9;
/// Vector registers that may hold arguments.
const VECTORS: usize = 8;

/// How far libraries move for a try.
const ASIDE: u64 = 0x40;
/// The flags that instructions leave for later ones.
const FLAGS: u32 = 0xcd5;

/// What a place does with an import.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Form {
    Call,
    Jump,
    /// Puts its address into a register.
    Load(u8),
}

/// A place in ordinary code that uses an import through hidden code.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub struct Site {
    /// The function of the library.
    pub to: u64,
    pub form: Form,
    /// How many bytes the place has.
    pub len: u32,
}

impl Site {
    /// The instruction that does the same through a slot, and where the address of the slot belongs.
    pub fn code(&self, wide: bool) -> (Vec<u8>, u32) {
        let mut b = match self.form {
            Form::Call => vec![0xff, 0x15],
            Form::Jump => vec![0xff, 0x25],
            Form::Load(r) if wide => vec![0x48 | r >> 3 << 2, 0x8b, (r & 7) << 3 | 5],
            Form::Load(0) => vec![0xa1],
            Form::Load(r) => vec![0x8b, r << 3 | 5],
        };
        let at = b.len();
        b.resize(at + 4, 0);
        b.resize(b.len().max(self.len as usize), 0x90);
        (b, at as u32)
    }
}

/// Waits until a library is reached or, with `back`, until the code goes on behind a place.
struct Arrive<'a, const SEES: bool> {
    s: &'a Scene,
    thread: u64,
    back: (u64, u64),
    to: Option<u64>,
    /// The own stack, and what else was read.
    stack: (u64, u64),
    reads: BTreeSet<u64>,
    wrote: bool,
}

impl<const SEES: bool> Observer for Arrive<'_, SEES> {
    const OPS: bool = SEES;
    // with this on, single operations are not shown
    const BLOCKS: bool = !SEES;

    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        if n > 0 {
            return false;
        }
        let there = self.s.area(b.pc) == Area::Library || b.pc >= self.back.0 && b.pc < self.back.1;
        if thread_of(c) != self.thread || !there {
            return false;
        }
        self.to = Some(b.pc);
        true
    }

    fn after(&mut self, c: &mut Cpu, _: &Op, seen: &[Seen]) {
        let word = c.regs.bits / 8;
        for x in seen.iter().filter(|x| x.at < self.stack.0 || x.at >= self.stack.1) {
            self.wrote |= x.write;
            if !x.write && x.len as u32 == word && self.reads.len() < MOST_READS {
                self.reads.insert(x.at);
            }
        }
    }
}

impl<const SEES: bool> Watcher for Arrive<'_, SEES> {}

/// A state in which every register and every word of the stack can be told from the others.
fn mark(n: u64, wide: bool) -> u64 {
    0x5a00_0000 + n * 0x0101_0107 + if wide { n << 52 | 0x123 << 32 } else { 0 }
}

/// Where a run of a place ended.
struct Reached {
    site: Site,
    reads: BTreeSet<u64>,
    wrote: bool,
}

impl Scene {
    /// Runs all functions whose code is hidden until they reach a library, and returns those that
    /// arrive there with everything their caller passed on, and with the function they lead to.
    pub fn find_through(&self, base: &Snap, brake: &Brake) -> BTreeMap<u64, u64> {
        let mut left = MOST_ALL;
        let mut out = BTreeMap::new();
        let mut list: Vec<(u64, u64)> = self.functions().filter(|f| self.leaves(f.0).is_some()).collect();
        // those that take the least room have the least code of their own
        list.sort_by_key(|f| (f.1 - f.0, f.0));
        for (at, _) in list.into_iter().take(MOST_FUNCTIONS) {
            if left == 0 || brake.on() {
                break;
            }
            let mut m = crate::acts::machine(base, false, brake);
            let from = m.cpu.icount;
            if let Some(to) = self.leads(&mut m, at, from + MOST_STEPS.min(left)) {
                out.insert(at, to);
            }
            left = left.saturating_sub(m.cpu.icount - from)
        }
        out
    }

    /// Gives every register and the stack a value of its own, and goes to a place.
    fn ready(&self, m: &mut pretend_os::Machine, at: u64) -> Option<u64> {
        let wide = self.bits == 64;
        let word = self.word();
        let page = (m.cpu.regs.sp() & !(PAGE - 1)).checked_sub(PAGE)?;
        let sp = page + 0x800 - word as u64;
        for p in (0..STACK_PAGES).filter_map(|n| page.checked_sub(n * PAGE)) {
            if m.cpu.mem.prot(p).is_none_or(|b| b & (R | W) != R | W) {
                m.cpu.mem.map_zero(p, PAGE, R | W)
            }
        }
        m.cpu.flush();
        for n in (0..if wide { 16 } else { 8 }).filter(|n| *n != 4) {
            m.cpu.regs.r[n] = mark(n as u64, wide)
        }
        for n in 0..VECTORS {
            m.cpu.regs.v[n].0 = [mark(n as u64 + 20, wide); 4]
        }
        m.cpu.regs.r[4] = sp;
        for n in 0..WORDS {
            m.cpu.poke(sp + n * word as u64, &self.passed(at, n).to_le_bytes()[..word]);
        }
        m.cpu.regs.pc = at;
        m.cpu.regs.set_eflags(0x202);
        Some(sp)
    }

    /// The words on the stack of a try. The function may calculate with the address where it has to go
    /// back to, so that one is real.
    fn passed(&self, at: u64, n: u64) -> u64 {
        if n == 0 {
            at
        } else {
            mark(n + 40, self.bits == 64)
        }
    }

    /// Runs until it arrives somewhere, and tells where.
    fn go<const SEES: bool>(&self, m: &mut pretend_os::Machine, end: u64, a: &mut Arrive<SEES>) -> Option<u64> {
        while a.to.is_none() {
            m.pass = true;
            match m.run_watched(end, a) {
                Stop::Asked => {}
                Stop::Break | Stop::Event | Stop::Watch { .. } | Stop::Ticks(_) if m.cpu.icount < end => {}
                _ => return None,
            }
        }
        a.to
    }

    /// The registers that do not have their value any more.
    fn lost(&self, m: &pretend_os::Machine) -> Vec<usize> {
        let wide = self.bits == 64;
        let all = (0..if wide { 16 } else { 8 }).filter(|n| *n != 4);
        all.filter(|n| m.cpu.regs.r[*n] != mark(*n as u64, wide)).collect()
    }

    /// Whether the vector registers and what was on the stack from `sp` on are as before.
    fn keeps_rest(&self, m: &mut pretend_os::Machine, at: u64, sp: u64) -> bool {
        let (wide, word) = (self.bits == 64, self.word());
        (0..VECTORS).all(|n| m.cpu.regs.v[n].0[..2] == [mark(n as u64 + 20, wide); 2])
            && (0..WORDS).all(|n| self.word_there(m, sp + n * word as u64) == Some(self.passed(at, n)))
    }

    fn word_there(&self, m: &mut pretend_os::Machine, at: u64) -> Option<u64> {
        let mut b = [0; 8];
        let word = self.word();
        (m.cpu.mem.peek(at, &mut b[..word]) == word).then(|| u64::from_le_bytes(b))
    }

    /// Registers that a function may destroy and that hold no argument.
    fn free(&self) -> &'static [usize] {
        match (self.bits == 64, self.windows) {
            (true, true) => &[0, 10, 11],
            (true, false) => &[10, 11],
            _ => &[0],
        }
    }

    fn leads(&self, m: &mut pretend_os::Machine, at: u64, end: u64) -> Option<u64> {
        let sp = self.ready(m, at)?;
        let mut a = Arrive::<false> {
            s: self,
            thread: thread_of(&m.cpu),
            back: (0, 0),
            to: None,
            stack: (0, 0),
            reads: BTreeSet::new(),
            wrote: false,
        };
        let to = self.go(m, end, &mut a)?;
        let kept = m.cpu.regs.sp() == sp && self.lost(m).iter().all(|n| self.free().contains(n));
        (kept && self.is_exported(to) && self.keeps_rest(m, at, sp)).then_some(to)
    }

    /// Places in ordinary code where a call, a jump or the address of an import comes from hidden code.
    /// What stands there does not matter, only what it does: nothing else may change, a second clock may
    /// not matter, and the function has to follow one word in memory, as it does when the library moves.
    pub fn find_sites(&self, base: &Snap, brake: &Brake) -> BTreeMap<u64, Site> {
        let called: BTreeSet<u64> = self.bodies.bodies.values().flat_map(|b| b.calls.iter().copied()).collect();
        let mut list: Vec<(bool, u64)> = vec![];
        // what is left of a hidden function counts as hidden, but such places in it still run
        for (from, to, _) in self.code.iter().filter(|r| r.2 != Area::Library && self.is_inside(r.0)) {
            let mut b = vec![0; (to - from) as usize];
            let n = self.mem.peek(*from, &mut b);
            for i in (0..n.saturating_sub(4)).filter(|i| b[*i] & 0xfe == 0xe8) {
                let far = i32::from_le_bytes(b[i + 1..i + 5].try_into().unwrap()) as i64;
                let to = (from + i as u64 + 5).wrapping_add_signed(far);
                let to = if self.bits == 32 { to as u32 as u64 } else { to };
                if !within(&self.hidden, to) || within(&self.guards, from + i as u64) {
                    continue;
                }
                let new = !called.contains(&to);
                // a register that hidden code wants to use may be saved right before
                let push = |n: usize| i >= n && b[i - 1] & 0xf8 == 0x50 && (n == 1 || b[i - n] == 0x41);
                let ways = [(self.bits == 64 && push(2), 2), (push(1), 1), (true, 0)];
                list.extend(ways.iter().filter(|w| w.0).map(|w| (new, from + i as u64 - w.1)))
            }
        }
        // what is known to be a call comes first
        list.sort_unstable();
        list.dedup();
        let mut left = MOST_ALL;
        let mut out: BTreeMap<u64, Site> = BTreeMap::new();
        for (_, at) in list {
            if left == 0 || brake.on() {
                break;
            }
            let near = out.range(..at + 8).next_back().is_some_and(|x| x.0 + x.1.len as u64 > at);
            if near || self.through.contains_key(&at) || self.known.contains_key(&at) {
                continue;
            }
            if let Some(x) = self.site(base, at, &mut left, brake) {
                out.insert(at, x);
            }
        }
        out
    }

    fn site(&self, base: &Snap, at: u64, left: &mut u64, brake: &Brake) -> Option<Site> {
        let mut run = |change: &dyn Fn(&mut pretend_os::Machine)| {
            let mut m = crate::acts::machine(base, false, brake);
            change(&mut m);
            let from = m.cpu.icount;
            let r = self.reach(&mut m, at, from + MOST_STEPS.min(*left));
            *left = left.saturating_sub(m.cpu.icount - from);
            r
        };
        let first = run(&|_| {})?;
        let good = first.site;
        if first.wrote || !self.is_exported(good.to) || good.code(self.bits == 64).0.len() > good.len as usize {
            return None;
        }
        let clock = run(&|m| {
            m.cpu.profile.tsc0 = m.cpu.profile.tsc0.wrapping_add(0x9e37_79b9_7f4a);
            m.cpu.profile.rng ^= 0x9e37_79b9_7f4a_7c15
        });
        if clock?.site != good {
            return None;
        }
        // the address may be there as it is, or with a number added or mixed in
        let word = self.word();
        let follows =
            |x: u64,
             how: fn(u64, u64) -> u64,
             run: &mut dyn FnMut(&dyn Fn(&mut pretend_os::Machine)) -> Option<Reached>| {
                let r = run(&|m| {
                    if let Some(old) = self.word_there(m, x) {
                        m.cpu.poke(x, &how(old, ASIDE).to_le_bytes()[..word]);
                    }
                });
                r.is_some_and(|r| r.site == Site { to: how(good.to, ASIDE), ..good })
            };
        let moves = first
            .reads
            .iter()
            .any(|x| follows(*x, |a, b| a.wrapping_add(b), &mut run) || follows(*x, |a, b| a ^ b, &mut run));
        moves.then_some(good)
    }

    /// How many bytes a place has that jumps away: its own, and filling behind them.
    fn jump_at(&self, at: u64) -> u32 {
        let mut b = [0; 8];
        let n = self.mem.peek(at, &mut b);
        let own = match b[0] {
            0x41 => 7,
            0x50..=0x57 => 6,
            _ => 5,
        };
        (own + b[own..n.max(own)].iter().take_while(|b| matches!(b, 0xcc | 0x90)).count()) as u32
    }

    /// What a place does, if that is one of the three forms and nothing else.
    fn reach(&self, m: &mut pretend_os::Machine, at: u64, end: u64) -> Option<Reached> {
        let word = self.word() as u64;
        let sp = self.ready(m, at)?;
        let page = sp & !(PAGE - 1);
        let mut a = Arrive::<true> {
            s: self,
            thread: thread_of(&m.cpu),
            back: (at + 5, at + 9),
            to: None,
            stack: (page.saturating_sub((STACK_PAGES - 1) * PAGE), sp + WORDS * word),
            reads: BTreeSet::new(),
            wrote: false,
        };
        let to = self.go(m, end, &mut a)?;
        let (lost, now) = (self.lost(m), m.cpu.regs.sp());
        if !self.keeps_rest(m, at, sp) {
            return None;
        }
        let site = if to >= at + 5 && to < at + 9 {
            // everything counts here: the code goes on with it
            let [r] = lost[..] else { return None };
            let same = now == sp && m.cpu.regs.eflags() as u32 & FLAGS == 0;
            same.then(|| Site { to: m.cpu.regs.r[r], form: Form::Load(r as u8), len: (to - at) as u32 })?
        } else {
            if !lost.iter().all(|n| self.free().contains(n)) {
                return None;
            }
            let behind = self.word_there(m, now)?;
            match sp.wrapping_sub(now) {
                0 => Site { to, form: Form::Jump, len: self.jump_at(at) },
                n if n == word && behind > at + 5 && behind < at + 9 => {
                    Site { to, form: Form::Call, len: (behind - at) as u32 }
                }
                _ => return None,
            }
        };
        Some(Reached { site, reads: a.reads, wrote: a.wrote })
    }
}
