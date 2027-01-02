//! Which registers a function gives back. What its callers read after the call decides, in the run and
//! in the code around: the convention alone does not tell a result from a value that was left over.

use super::abi::{conv, library};
use super::guess::{guess, has_go, is_go, Guess};
use super::scene::{within, Scene};
use super::seen::Trail;
use super::uses::Uses;
use crate::golang;
use iced_x86::{Decoder, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, Register, UsedRegister};
use pretend_core::cpu::Cpu;
use pretend_keep::Keep;
use pretend_recover::{effective, Area};
use pretend_ssa::abi::Conv;
use pretend_ssa::{Abi, Call, End, Func, Op, Part, RegSet, Spot, To, Ty, Val};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Instructions after a call that are looked at.
const MOST_AFTER: usize = 400;
const MOST_CALLERS: usize = 64;
const MOST_SITES: usize = 200;
const LONGEST_CALLER: u64 = 1 << 16;
/// Functions further up that are looked at because they may hand a result on, and calls of each.
const MOST_HANDED: usize = 16;
/// Instructions after a call that are followed in the run, also in what the caller calls next. The comparison
/// with the original looks at as many.
const MOST_FOLLOWED: usize = 2000;
/// The same with those of other threads, for which the caller may wait.
const MOST_LATER: u64 = 20_000;

/// The code around a call.
pub trait Around {
    fn bits(&self) -> u32;
    fn conv(&self) -> Conv;
    /// Whether some of the code comes from Go. Its functions keep fewer registers and give back more.
    fn is_go(&self) -> bool {
        false
    }
    fn bytes(&self, at: u64) -> &[u8];
    fn is_hidden(&self, at: u64) -> bool;
    /// The convention of the function that an instruction calls, with the parameters that some code reads,
    /// and those that only go on to functions that are not known.
    fn called(&self, i: &Instruction) -> Option<(Abi, RegSet)>;
}

impl Around for Scene {
    fn bits(&self) -> u32 {
        self.bits
    }

    fn conv(&self) -> Conv {
        if self.is_go() {
            Conv::SysV64
        } else {
            conv(self.bits, self.windows)
        }
    }

    fn is_go(&self) -> bool {
        has_go(self)
    }

    fn bytes(&self, at: u64) -> &[u8] {
        self.bodies.bytes(at, 15)
    }

    fn is_hidden(&self, at: u64) -> bool {
        self.area(at) == Area::Hidden
    }

    fn called(&self, i: &Instruction) -> Option<(Abi, RegSet)> {
        let to = match i.flow_control() {
            FlowControl::Call => i.near_branch_target(),
            _ if i.is_ip_rel_memory_operand() => i.ip_rel_memory_address(),
            _ if i.memory_base() == Register::None && i.memory_index() == Register::None => i.memory_displacement64(),
            _ => return None,
        };
        let name = self.import_name(to).or_else(|| self.import_name(self.slot_for(to)?));
        if let Some((l, n)) = name {
            return library(&l, &n, self.bits, self.windows).map(|a| (a, RegSet::default()));
        }
        match guess(self, to) {
            Guess::Sure(h) if self.area(to) == Area::Program => {
                let (mut a, unread) = (h.abi(self.conv()), h.unread());
                a.more |= !unread.is_empty();
                a.params.retain(|p| !unread.has(p.at));
                Some((a, unread))
            }
            _ => None,
        }
    }
}

/// Whether a register holds results in some convention.
fn may_be_result(s: &impl Around, at: Spot) -> bool {
    matches!(at, Spot::Reg(0 | 2) | Spot::Vec(0 | 1)) || s.is_go() && golang::GIVES.has(at)
}

fn spot_of(r: Register) -> Option<Spot> {
    let n = r.full_register().number() as u8;
    if r.is_gpr() {
        Some(Spot::Reg(n))
    } else if r.is_xmm() || r.is_ymm() || r.is_zmm() {
        Some(Spot::Vec(n))
    } else {
        None
    }
}

/// What the code after a call reads of the registers that the call may have changed.
#[derive(Clone, Default, PartialEq, Eq, Debug, Keep)]
pub struct Reads {
    pub all: BTreeSet<Spot>,
    /// Those that only go on to a call with an unknown convention, in the same register. They may as
    /// well be left over there.
    pub passed: BTreeSet<Spot>,
}

impl Reads {
    fn add(&mut self, more: &Reads) {
        let sure = |a: &Reads, s: &Spot| a.all.contains(s) && !a.passed.contains(s);
        let passed = self.passed.union(&more.passed).copied().collect::<BTreeSet<Spot>>();
        self.passed = passed.into_iter().filter(|s| !sure(self, s) && !sure(more, s)).collect();
        self.all.extend(&more.all)
    }

    /// Doubts what is read of the later results of Go if nothing reads the one before it. The first two are often
    /// read alone, as the parts of an error.
    fn keep_order(&mut self, sure: &BTreeSet<Spot>) {
        let general: Vec<Spot> = golang::REGS.iter().map(|n| Spot::Reg(*n as u8)).collect();
        for order in [general, (0..15).map(Spot::Vec).collect()] {
            for k in 2..order.len() {
                let (last, one) = (order[k - 1], order[k]);
                let is_read = sure.contains(&last) || self.all.contains(&last) && !self.passed.contains(&last);
                if !is_read && self.all.contains(&one) {
                    self.passed.insert(one);
                }
            }
        }
    }
}

/// Follows what a caller does with the registers that a call may have changed.
pub struct After {
    open: BTreeSet<Spot>,
    /// Lowest bytes that have a new value since the call.
    new: BTreeMap<Spot, usize>,
    /// Without those that are only passed on.
    pub read: BTreeSet<Spot>,
    passed: BTreeSet<Spot>,
    left: usize,
    /// Numbers that the caller itself has on the x87 stack.
    own: i32,
    /// In the run, their values are also followed through the next call.
    values: Option<Box<Uses>>,
    /// The number of the last instruction in the run that counts, once it was entered.
    end: Option<u64>,
    /// The instructions of the caller up to its next call are over.
    done: bool,
}

impl std::fmt::Debug for After {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_tuple("After").field(&self.reads()).finish()
    }
}

impl After {
    /// The call may have left a `number` on the x87 stack.
    pub fn new(s: &impl Around, number: bool) -> After {
        let (keeps, n) =
            (if s.is_go() { golang::KEEPS } else { s.conv().keeps() }, if s.bits() == 64 { 16 } else { 8 });
        let all = (0..n).filter(|n| *n != 4).map(Spot::Reg).chain((0..n).map(Spot::Vec));
        let open = all.filter(|x| !keeps.has(*x)).chain(number.then_some(Spot::St(0))).collect();
        let (new, read, passed) = (BTreeMap::new(), BTreeSet::new(), BTreeSet::new());
        After { open, new, read, passed, left: MOST_AFTER, own: 0, values: None, end: None, done: false }
    }

    /// The same up to here, for another way through code that does not run.
    fn again(&self) -> After {
        let (open, new) = (self.open.clone(), self.new.clone());
        let (read, passed) = (self.read.clone(), self.passed.clone());
        After { open, new, read, passed, values: None, ..*self }
    }

    pub fn reads(&self) -> Reads {
        let used = self.values.iter().flat_map(|u| u.found.keys());
        let read: BTreeSet<Spot> = self.read.iter().chain(used).copied().collect();
        Reads { all: &read | &self.passed, passed: &self.passed - &read }
    }

    /// Takes the next instruction. Returns whether the one after it matters as well.
    fn see(&mut self, s: &impl Around, i: &Instruction) -> bool {
        // hidden code puts all registers away, whether it needs them or not
        if self.left == 0 || i.is_invalid() || s.is_hidden(i.ip()) {
            return false;
        }
        self.left -= 1;
        if matches!(i.mnemonic(), Mnemonic::Vzeroupper | Mnemonic::Vzeroall) {
            return true;
        }
        let mut info = InstructionInfoFactory::new();
        let list: Vec<_> = info.info(i).used_registers().to_vec();
        let only_written = sets_a_constant(i);
        for u in &list {
            let Some(at) = spot_of(u.register()).filter(|at| self.open.contains(at)) else { continue };
            let reads = matches!(
                u.access(),
                OpAccess::Read | OpAccess::ReadWrite | OpAccess::CondRead | OpAccess::ReadCondWrite
            );
            let spared = only_written
                || is_low(u.register()) && self.new.get(&at).is_some_and(|n| u.register().size() <= *n)
                || i.mnemonic() == Mnemonic::Push && !may_be_result(s, at)
                || u.access() == OpAccess::ReadWrite && keeps_the_rest(i, u.register());
            if reads && !spared {
                self.open.remove(&at);
                self.read.insert(at);
            }
        }
        for u in &list {
            // a write of 1 or 2 bytes leaves the rest of the register as it was
            let whole = u.register().size() >= 4 && !keeps_the_rest(i, u.register());
            // only a search in the number 0 leaves the old value there, and nothing relies on that
            let finds = matches!(i.mnemonic(), Mnemonic::Bsf | Mnemonic::Bsr) && u.access() == OpAccess::CondWrite;
            let writes = u.access() == OpAccess::Write || finds || only_written && u.access() == OpAccess::ReadWrite;
            match spot_of(u.register()) {
                Some(at) if whole && writes => drop(self.open.remove(&at)),
                Some(at) if writes && is_low(u.register()) => {
                    let n = self.new.entry(at).or_default();
                    *n = u.register().size().max(*n)
                }
                _ => {}
            }
        }
        self.see_number(i, &list);
        match i.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => {
                self.passes(s, i);
                false
            }
            FlowControl::Next
            | FlowControl::ConditionalBranch
            | FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::Return => !self.open.is_empty(),
            _ => false,
        }
    }

    /// Whether an instruction takes the number that the call left.
    fn see_number(&mut self, i: &Instruction, used: &[UsedRegister]) {
        if !self.open.contains(&Spot::St(0)) {
            return;
        }
        let reads = |u: &UsedRegister| {
            let r = u.register();
            u.access() != OpAccess::Write && r.is_st() && r.number() as i32 == self.own
        };
        let x87 = i.fpu_stack_increment_info();
        if used.iter().any(reads) {
            self.read.insert(Spot::St(0));
        }
        self.own -= x87.increment();
        let lost = x87.conditional() || x87.writes_top() && x87.increment() == 0;
        if self.read.contains(&Spot::St(0)) || lost || self.own < 0 || used.iter().any(|u| u.register().is_mm()) {
            self.open.remove(&Spot::St(0));
        }
    }

    /// The next call reads its arguments and destroys the other registers.
    fn passes(&mut self, s: &impl Around, i: &Instruction) {
        let (c, called) = (s.conv(), s.called(i));
        let may = |at: Spot| match at {
            Spot::Reg(n) => c.regs().contains(&n),
            Spot::Vec(n) => n < if c == Conv::Win64 { 4 } else { 8 } && s.bits() == 64,
            _ => false,
        };
        let takes = |a: &Abi, at: Spot| a.params.iter().any(|p| p.at == at);
        // a function with a variable number of arguments puts all away that may hold one
        let any = |a: &Abi| c == Conv::SysV64 && !s.is_go() && takes(a, Spot::Reg(0));
        let open = std::mem::take(&mut self.open);
        for at in open {
            match &called {
                Some((a, _)) if takes(a, at) && may_be_result(s, at) && !any(a) => drop(self.read.insert(at)),
                Some((_, unread)) if unread.has(at) && may_be_result(s, at) => drop(self.passed.insert(at)),
                Some((a, _)) if !a.more && !any(a) || !may(at) => {}
                None if !may(at) => {}
                _ => drop(self.open.insert(at)),
            }
        }
    }

    /// The same for a program that runs. A value also counts as read if a function that the caller calls next
    /// uses it. Returns whether more has to be seen.
    pub fn step(&mut self, s: &Scene, c: &mut Cpu, at: u64) -> bool {
        if self.end.is_none() {
            let sp = c.regs.sp();
            let stack = c.mem.region(sp).map_or((sp, sp), |g| (g.start, g.end));
            let all = self.open.iter().copied().filter(|x| *x != Spot::St(0));
            self.values = Some(Box::new(Uses::new(c, all, stack, MOST_FOLLOWED)));
            self.end = Some(c.icount.saturating_add(MOST_LATER))
        }
        // hidden code works with all registers that it puts away
        let ends = s.is_hidden(at) || self.is_late(c);
        if !self.done && !ends {
            let mut b = [0; 15];
            let n = c.peek(at, &mut b);
            self.done = !self.see(s, &effective(s.bits, &b[..n], at))
        }
        let goes_on = !ends && self.values.as_mut().is_some_and(|u| u.step(c, at));
        if !goes_on {
            let used = self.values.take();
            self.read.extend(used.iter().flat_map(|u| u.found.keys()))
        }
        !ends && (!self.done || goes_on)
    }

    /// Whether the run went on for too long. It also has to be asked while other threads run.
    pub fn is_late(&self, c: &Cpu) -> bool {
        self.end.is_some_and(|n| c.icount > n)
    }
}

/// Whether a register is the lowest 1 or 2 bytes of another one.
fn is_low(r: Register) -> bool {
    r.size() < 4 && !matches!(r, Register::AH | Register::CH | Register::DH | Register::BH)
}

/// `xor eax, eax`, `sbb eax, eax`, `or eax, -1` and `and eax, 0` do not need the old value.
pub(super) fn sets_a_constant(i: &Instruction) -> bool {
    let same = i.op_count() == 2 && i.op0_register() != Register::None && i.op0_register() == i.op1_register();
    let number = |n: u64| {
        let width = i.op0_register().size() as u32 * 8;
        i.op_count() == 2
            && i.op0_register() != Register::None
            && i.op1_register() == Register::None
            && i.try_immediate(1).is_ok_and(|v| width > 0 && (v ^ n) << (64 - width.min(64)) == 0)
    };
    match i.mnemonic() {
        Mnemonic::Sbb | Mnemonic::Xor | Mnemonic::Sub => same,
        Mnemonic::Or => number(u64::MAX),
        Mnemonic::And => number(0),
        _ => false,
    }
}

/// Whether an instruction only counts as a reader of its target because it leaves the upper part of
/// the vector alone.
pub(super) fn keeps_the_rest(i: &Instruction, r: Register) -> bool {
    use Mnemonic::*;
    r == i.op0_register()
        && r != i.op1_register()
        && matches!(
            i.mnemonic(),
            Cvtsi2sd
                | Cvtsi2ss
                | Cvtss2sd
                | Cvtsd2ss
                | Sqrtsd
                | Sqrtss
                | Rcpss
                | Rsqrtss
                | Roundsd
                | Roundss
                | Movlps
                | Movlpd
        )
}

/// What the known callers of a function do with the registers after the call.
#[derive(Default, Debug)]
pub struct Callers {
    pub calls: usize,
    pub read: BTreeMap<Spot, usize>,
    /// Registers that some caller passes on to a function that is not known.
    passed: BTreeSet<Spot>,
    /// Registers that matter to a caller and that the code of the function leaves alone on every way.
    kept: RegSet,
    /// The function comes from Go.
    go: bool,
}

impl Callers {
    /// A register that every caller only passes on is a result if it may hold a number for the next
    /// function, and no caller reads the other result.
    fn new(all: &[Reads], c: Conv, go: bool) -> Callers {
        let passed = all.iter().flat_map(|r| &r.passed).copied().collect();
        let mut out = Callers { calls: all.len(), passed, go, ..Callers::default() };
        let mut add = |s: &Spot| *out.read.entry(*s).or_default() += 1;
        all.iter().for_each(|r| r.all.difference(&r.passed).for_each(&mut add));
        let whole = out.read.contains_key(&Spot::Reg(0));
        let is_number = |s: &Spot| match c {
            _ if go => false,
            Conv::SysV64 => matches!(s, Spot::Vec(_)),
            _ => *s == Spot::Vec(0) && !whole,
        };
        let mut add = |s: &Spot| *out.read.entry(*s).or_default() += 1;
        all.iter().for_each(|r| r.passed.iter().filter(|s| is_number(s)).for_each(&mut add));
        out
    }

    /// Of a function: from the run, from the code around, and from callers that were recovered.
    pub fn of(s: &Scene, at: u64, trails: &[Arc<Trail>], lifted: &[Reads]) -> Callers {
        let run = trails.iter().filter_map(|t| t.after.as_ref()).map(|a| a.reads());
        let go = is_go(s, at);
        let code = if go { in_go(s, at) } else { sites(s, at).into_iter().map(|x| after_site(s, x.0)).collect() };
        let all: Vec<Reads> = run.chain(lifted.iter().cloned()).chain(code).collect();
        let mut out = Callers::new(&all, s.conv(), go);
        let usual = |x: &Spot| matches!(x, Spot::Reg(0) | Spot::Vec(0) | Spot::St(_));
        let other: RegSet = out.read.keys().copied().filter(|x| !usual(x)).collect();
        let wanted = if go { other.either(golang::KEEPS) } else { other };
        if !wanted.is_empty() {
            if let Guess::Sure(h) = guess(s, at) {
                out.kept = h.keeps.without(h.gives).both(wanted)
            }
        }
        out
    }

    /// Registers that callers read although the function does not give them back.
    pub fn missing(&self, f: &Func) -> Vec<Spot> {
        let given = |s: Spot| f.abi.keeps.has(s) || self.kept.has(s) || f.abi.rets.iter().any(|p| p.at == s);
        // the number may also be one of the caller, but code without any only passes on what it gets
        let passes = !f.calls.is_empty() && f.insts.iter().all(|i| i.ty != Ty::F80);
        self.read.keys().copied().filter(|s| !given(*s) && (*s != Spot::St(0) || passes)).collect()
    }
}

/// What the code around the calls of a function of Go reads. Its results are in the first registers of a fixed
/// order, and a caller that ends with `return f()` leaves all of them where they are for its own callers.
fn in_go(s: &Scene, at: u64) -> Vec<Reads> {
    let mut up: BTreeMap<u64, BTreeSet<Spot>> = BTreeMap::new();
    let one = |up: &mut BTreeMap<u64, BTreeSet<Spot>>, a: After, (behind, from): (u64, u64)| {
        let (reads, back) = follow(s, a, behind);
        if !back.is_empty() {
            up.entry(from).or_default().extend(back)
        }
        reads
    };
    let mut all: Vec<Reads> = sites(s, at).into_iter().map(|x| one(&mut up, After::new(s, false), x)).collect();
    let (mut seen, mut more) = (BTreeMap::<u64, BTreeSet<Spot>>::new(), Reads::default());
    while let Some((f, open)) = up.pop_first() {
        let known = seen.entry(f).or_default();
        let new = &open - &*known;
        if new.is_empty() {
            continue;
        }
        known.extend(&new);
        let mut calls = if seen.len() > MOST_HANDED { vec![] } else { sites(s, f) };
        if calls.is_empty() || calls.len() > MOST_HANDED {
            // a caller that is not looked at may use all of it
            more.add(&Reads { all: new.clone(), passed: new.clone() })
        }
        calls.truncate(MOST_HANDED);
        for x in calls {
            let a = After { open: new.clone(), ..After::new(s, false) };
            more.add(&one(&mut up, a, x))
        }
    }
    let sure: BTreeSet<Spot> = all.iter().flat_map(|r| &r.all - &r.passed).collect();
    more.keep_order(&sure);
    if let Some(last) = all.last_mut() {
        last.add(&more)
    }
    // a register that a call destroyed on the way to an end is no result, whatever is read there
    if let Guess::Sure(h) = guess(s, at) {
        let can = h.gives.either(h.keeps);
        for r in &mut all {
            r.all.retain(|x| can.has(*x));
            r.passed.retain(|x| can.has(*x))
        }
    }
    all
}

/// The addresses behind the calls of a function in the code that can be read, with the function around each.
fn sites(s: &Scene, at: u64) -> Vec<(u64, u64)> {
    let mut out = vec![];
    let callers = s.bodies.bodies.iter().filter(|b| b.1.calls.contains(&at) && !within(&s.hidden, *b.0));
    for (from, b) in callers.take(MOST_CALLERS) {
        let long = b.end.saturating_sub(*from).min(LONGEST_CALLER);
        for i in &mut Decoder::with_ip(s.bits, s.bodies.bytes(*from, long as usize), *from, 0) {
            if i.flow_control() == FlowControl::Call && i.near_branch_target() == at {
                out.push((i.next_ip(), *from))
            }
        }
    }
    out.truncate(MOST_SITES);
    out
}

/// What the code from an address on reads on any way.
fn after_site(s: &impl Around, at: u64) -> Reads {
    follow(s, After::new(s, true), at).0
}

/// The same with some registers, and those that may hold results of the function around it at one of its ends.
fn follow(s: &impl Around, a: After, at: u64) -> (Reads, BTreeSet<Spot>) {
    let (mut work, mut seen, mut read) = (vec![(at, a)], BTreeSet::new(), Reads::default());
    let (mut left, mut back) = (MOST_AFTER, BTreeSet::new());
    while let Some((mut at, mut a)) = work.pop() {
        while left > 0 && seen.insert((at, a.open.clone(), a.own)) {
            left -= 1;
            let i = effective(s.bits(), s.bytes(at), at);
            if !a.see(s, &i) {
                break;
            }
            match i.flow_control() {
                FlowControl::Next => at = i.next_ip(),
                FlowControl::UnconditionalBranch => at = i.near_branch_target(),
                FlowControl::ConditionalBranch => {
                    work.push((i.near_branch_target(), a.again()));
                    at = i.next_ip()
                }
                FlowControl::Return => {
                    back.extend(a.open.iter().copied().filter(|x| may_be_result(s, *x)));
                    break;
                }
                _ => break,
            }
        }
        read.add(&a.reads())
    }
    (read, back)
}

/// The registers that a recovered function uses of the results of a call.
pub fn read_in(f: &Func, at: u64) -> Option<Reads> {
    if !f.calls.iter().any(|c| c.to == To::Code(at)) {
        return None;
    }
    let mut from: BTreeMap<Val, BTreeSet<Spot>> = BTreeMap::new();
    super::each(f, |v| {
        if let (Op::Get(n), Some(Op::Call(c))) = (f.op(v), f.args(v).first().map(|c| f.op(*c))) {
            let c = &f.calls[c as usize];
            if let (true, Some(p)) = (c.to == To::Code(at), c.abi.rets.get(n as usize)) {
                from.entry(v).or_default().insert(p.at);
            }
        }
    });
    let mut goes: BTreeMap<Val, Vec<Val>> = BTreeMap::new();
    for e in f.blocks.iter().flat_map(|b| b.end.edges()) {
        f.block(e.to).params.iter().zip(&e.args).for_each(|(p, v)| goes.entry(*v).or_default().push(*p))
    }
    let mut work: Vec<Val> = from.keys().copied().collect();
    while let Some(v) = work.pop() {
        for p in goes.get(&v).into_iter().flatten() {
            let (all, there) = (from[&v].clone(), from.entry(*p).or_default());
            let n = there.len();
            there.extend(all);
            if there.len() > n {
                work.push(*p)
            }
        }
    }
    let mut out = Reads::default();
    let mut read = |v: Val, same: Option<Spot>| {
        let Some(all) = from.get(&v) else { return };
        let passed = all.iter().copied().filter(|s| Some(*s) == same).collect();
        out.add(&Reads { all: all.clone(), passed })
    };
    let call = |c: u32, read: &mut dyn FnMut(Val, Option<Spot>)| {
        let c = &f.calls[c as usize];
        let (to, args) = c.args.split_at(c.args.len().saturating_sub(c.abi.params.len()));
        to.iter().for_each(|v| read(*v, None));
        args.iter().zip(&c.abi.params).for_each(|(v, p)| read(*v, Some(p.at).filter(|_| c.abi.more)))
    };
    super::each(f, |v| match f.op(v) {
        Op::Call(c) => call(c, &mut read),
        _ => f.args(v).iter().for_each(|a| read(*a, None)),
    });
    for b in &f.blocks {
        match &b.end {
            End::If(v, ..) | End::Switch(v, ..) => read(*v, None),
            End::Ret(l) => l.iter().for_each(|v| read(*v, None)),
            End::Lost(v, l) => std::iter::once(v).chain(l.iter().map(|x| &x.1)).for_each(|v| read(*v, None)),
            End::Tail(c) => call(*c, &mut read),
            _ => {}
        }
    }
    Some(out)
}

/// The convention of a function with more registers that it has to give back.
pub fn with(a: &Abi, more: &[Spot], bits: u32) -> Abi {
    let mut a = a.clone();
    let word = if bits == 64 { Ty::I64 } else { Ty::I32 };
    let ty = |at: &Spot| match at {
        Spot::Vec(_) => Ty::V128,
        Spot::St(_) => Ty::F80,
        _ => word,
    };
    a.rets.extend(more.iter().map(|at| Part { at: *at, ty: ty(at) }));
    a
}

/// A function often leaves values in several registers, but only one of them is its result. Leaves
/// out those that no caller reads, and says so. What it does not touch although it may is kept for its callers.
pub fn settle(f: &mut Func, c: &Callers) {
    let read = |s: Spot| c.read.get(&s).copied().unwrap_or(0);
    let has = |f: &Func, s: Spot| f.abi.rets.iter().any(|p| p.at == s);
    let (whole, real) = (Spot::Reg(0), Spot::Vec(0));
    let why =
        if c.calls > 0 { format!("none of the {} reads it", calls(c.calls)) } else { "no caller is known".into() };
    // a number on the stack of x87 is always a result, every caller has to remove it
    let float = has(f, Spot::St(0));
    let sure = float || read(whole) > 0 || read(real) == 0;
    for (out, other) in [(real, float || has(f, whole)), (whole, float || !sure && has(f, real))] {
        if has(f, out) && other && read(out) == 0 {
            leave_out(f, out, &why)
        }
    }
    if c.go {
        settle_go(f, c, &why)
    }
    let given: RegSet = f.abi.rets.iter().map(|p| p.at).collect();
    f.abi.keeps = f.abi.keeps.either(c.kept.without(given));
    if let Some(from) = passed_on(f, whole).filter(|_| read(whole) == 0) {
        f.notes.push(format!(
            "it is not certain that this function gives something back. {whole} holds what the function called at {from:#x} leaves there: {why}"
        ))
    }
}

/// Changes against the convention of the platform look like results. In Go most of them are none: some
/// registers never hold one, and the others are read by a caller.
fn settle_go(f: &mut Func, c: &Callers, why: &str) {
    f.notes.retain(|n| !(n.starts_with("changes ") && n.ends_with(" which the convention keeps")));
    let mut open = vec![];
    for at in f.abi.rets.iter().map(|p| p.at).collect::<Vec<Spot>>() {
        if matches!(at, Spot::Reg(0) | Spot::Vec(0) | Spot::St(_)) || c.read.contains_key(&at) {
            continue;
        }
        let (may, noted) = (golang::GIVES.has(at), f.notes.len());
        if may && (c.calls == 0 || c.passed.contains(&at)) {
            open.push(at.to_string());
            continue;
        }
        leave_out(f, at, why);
        if !may {
            f.notes.truncate(noted)
        }
    }
    if !open.is_empty() {
        let why = if c.calls > 0 { "nothing shows where the value goes after a call" } else { why };
        let what = if open.len() == 1 { "is a result" } else { "are results" };
        f.notes.push(format!("it is not certain that {} {what}: {why}", open.join(", ")))
    }
}

/// The call with an unknown convention that leaves a result, if every end only passes on what one left.
fn passed_on(f: &Func, out: Spot) -> Option<u64> {
    let i = f.abi.rets.iter().position(|p| p.at == out)?;
    let of = |c: &Call, n: usize| c.abi.more && c.abi.rets.get(n).is_some_and(|p| p.at == out);
    let mut from = None;
    for b in &f.blocks {
        let (at, open) = match &b.end {
            End::Tail(c) => (b.from, of(&f.calls[*c as usize], i)),
            End::Ret(l) => match l.get(i).map(|v| (f.op(*v), f.args(*v).first(), f.inst(*v).from)) {
                Some((Op::Get(n), Some(c), at)) => match f.op(*c) {
                    Op::Call(c) => (at, of(&f.calls[c as usize], n as usize)),
                    _ => return None,
                },
                _ => return None,
            },
            _ => continue,
        };
        if !open {
            return None;
        }
        from = from.or(Some(at))
    }
    from
}

fn leave_out(f: &mut Func, out: Spot, why: &str) {
    let Some(i) = f.abi.rets.iter().position(|p| p.at == out) else { return };
    f.abi.rets.remove(i);
    for b in 0..f.blocks.len() {
        match &mut f.blocks[b].end {
            End::Ret(l) if i < l.len() => drop(l.remove(i)),
            End::Tail(c) => {
                let c = *c as usize;
                f.calls[c].abi.rets.retain(|p| p.at != out)
            }
            _ => {}
        }
    }
    f.notes.push(format!("{out} holds a value at the end too. It does not count as a result: {why}"));
}

fn calls(n: usize) -> String {
    crate::say::some(n as u64, "known call")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};
    use crate::session::Session;
    use pretend_ssa::{Edge, Effects, ENTRY};
    use serde_json::json;

    /// All parameters of a function with an unknown convention in it are only passed on.
    struct Alone<'a>(&'a [u8], u32, Option<Abi>, bool);

    impl Around for Alone<'_> {
        fn bits(&self) -> u32 {
            self.1
        }

        fn conv(&self) -> Conv {
            conv(self.1, self.3)
        }

        fn bytes(&self, at: u64) -> &[u8] {
            self.0.get(at as usize - 0x1000..).unwrap_or(&[])
        }

        fn is_hidden(&self, _: u64) -> bool {
            false
        }

        fn called(&self, _: &Instruction) -> Option<(Abi, RegSet)> {
            let (mut a, mut unread) = (self.2.clone()?, RegSet::default());
            for p in a.params.extract_if(.., |_| a.more) {
                unread.add(p.at)
            }
            Some((a, unread))
        }
    }

    /// The same in a Go program.
    struct Goes<'a>(Alone<'a>);

    impl Around for Goes<'_> {
        fn bits(&self) -> u32 {
            self.0.bits()
        }

        fn conv(&self) -> Conv {
            self.0.conv()
        }

        fn is_go(&self) -> bool {
            true
        }

        fn bytes(&self, at: u64) -> &[u8] {
            self.0.bytes(at)
        }

        fn is_hidden(&self, at: u64) -> bool {
            self.0.is_hidden(at)
        }

        fn called(&self, i: &Instruction) -> Option<(Abi, RegSet)> {
            self.0.called(i)
        }
    }

    fn reads(code: &[u8], bits: u32) -> BTreeSet<Spot> {
        after_site(&Alone(code, bits, None, true), 0x1000).all
    }

    /// Runs code with 64 bits that begins at 0x401000 and calls 0x401040, and gives what its caller does then.
    fn ran(parts: &[(usize, &[u8])]) -> (Engine, Session, Arc<Scene>, Callers) {
        let mut code = vec![0xcc; 0x80];
        parts.iter().for_each(|(at, b)| code[*at..*at + b.len()].copy_from_slice(b));
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        s.arrivals(tip, &[0x401040], 1).unwrap();
        let first = s.clean.seen.all[&0x401040][0].clone();
        let t = s.trail_of(&scene, &first).unwrap();
        let c = Callers::of(&scene, 0x401040, &[t], &[]);
        (e, s, scene, c)
    }

    /// xor edi, edi; mov eax, 60; syscall
    const EXIT: &[u8] = &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 5];

    #[test]
    fn a_result_that_only_the_next_function_uses_is_found() {
        // call 0x401040; call 0x401060
        let calls = [0xe8, 0x3b, 0, 0, 0, 0xe8, 0x56, 0, 0, 0];
        // mov ecx, 7; mov eax, 1; ret
        let gives = [0xb9, 7, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3];
        // push rcx; pop rdx; lea eax, [rdx + 1]; ret
        let uses = [0x51, 0x5a, 0x8d, 0x42, 1, 0xc3];
        let (_e, mut s, scene, c) = ran(&[(0, &calls), (10, EXIT), (0x40, &gives), (0x60, &uses)]);
        assert_eq!(c.read.keys().copied().collect::<Vec<Spot>>(), [Spot::Reg(1)]);
        assert!(c.kept.is_empty());
        let l = s.lifted(&scene, 0x401040).unwrap();
        assert!(l.f.abi.rets.iter().any(|p| p.at == Spot::Reg(1)), "{:?}", l.f.abi);
        assert_eq!(s.checked(&l, 0).unwrap().bad, None);
        // push rcx; pop rdx; ret only moves it
        let (.., c) = ran(&[(0, &calls), (10, EXIT), (0x40, &gives), (0x60, &[0x51, 0x5a, 0xc3])]);
        assert!(c.read.is_empty(), "{c:?}")
    }

    #[test]
    fn a_register_that_the_function_leaves_alone_is_kept() {
        // mov r8d, 5; call 0x401040; lea eax, [r8 + rax]
        let calls = [0x41, 0xb8, 5, 0, 0, 0, 0xe8, 0x35, 0, 0, 0, 0x41, 0x8d, 0x04, 0];
        // lea eax, [rdi + 1]; ret
        let (_e, mut s, scene, c) = ran(&[(0, &calls), (15, EXIT), (0x40, &[0x8d, 0x47, 1, 0xc3])]);
        assert_eq!(c.read.keys().copied().collect::<Vec<Spot>>(), [Spot::Reg(0), Spot::Reg(8)]);
        assert_eq!(c.kept, RegSet::of(Spot::Reg(8)));
        let l = s.lifted(&scene, 0x401040).unwrap();
        assert_eq!(l.f.abi.rets.iter().map(|p| p.at).collect::<Vec<Spot>>(), [Spot::Reg(0)]);
        assert!(l.f.abi.keeps.has(Spot::Reg(8)) && !l.f.abi.keeps.has(Spot::Reg(9)));
        assert_eq!(s.checked(&l, 0).unwrap().bad, None);
        // a caller that waits for other threads does not keep the run going
        let mut a = After::new(&*scene, false);
        assert!(a.step(&scene, &mut s.m.cpu, 0x401000) && !a.is_late(&s.m.cpu));
        s.m.cpu.icount += MOST_LATER + 1;
        assert!(a.is_late(&s.m.cpu) && !a.step(&scene, &mut s.m.cpu, 0x401040))
    }

    #[test]
    fn go_gives_back_values_in_every_register_for_arguments() {
        let (rcx, rbx, rdi, r12) = (Spot::Reg(1), Spot::Reg(3), Spot::Reg(7), Spot::Reg(12));
        let abi = Abi { params: [rcx, rbx].map(|at| Part { at, ty: Ty::I64 }).to_vec(), ..Abi::default() };
        // mov rax, rdi; call the next function; ret
        let code = [0x48, 0x89, 0xf8, 0xe8, 0, 0, 0, 0, 0xc3];
        let of = || Alone(&code, 64, Some(abi.clone()), false);
        assert_eq!(after_site(&of(), 0x1000).all, [rdi].into());
        let all = after_site(&Goes(of()), 0x1000);
        assert_eq!(all.all, [rcx, rbx, rdi].into());
        // rax, rbx and r12 have another value at the end
        let after = |list: &[Reads]| {
            let mut f = Func::new(0x1000, 64);
            f.abi.rets = with(&Abi::default(), &[Spot::Reg(0), rbx, r12], 64).rets;
            let l = (0..3).map(|_| f.new_param(ENTRY, Ty::I64)).collect();
            f.block_mut(ENTRY).end = End::Ret(l);
            f.notes.push("changes rbx, r12, which the convention keeps".into());
            settle(&mut f, &Callers::new(list, Conv::SysV64, true));
            assert!(!f.notes.iter().any(|n| n.contains("r12")), "{:?}", f.notes);
            let is_open = f.notes.iter().any(|n| n.starts_with("it is not certain that rbx is a result: "));
            (f.abi.rets.iter().map(|p| p.at).collect::<Vec<Spot>>(), is_open)
        };
        assert_eq!(after(&[all]), (vec![Spot::Reg(0), rbx], false));
        assert_eq!(after(&[]), (vec![Spot::Reg(0), rbx], true));
        assert_eq!(after(&[Reads::default()]), (vec![Spot::Reg(0)], false));
        let open = Reads { all: [rbx].into(), passed: [rbx].into() };
        assert_eq!(after(&[open]), (vec![Spot::Reg(0), rbx], true))
    }

    #[test]
    fn what_a_caller_reads_is_found() {
        // mov ebx, eax; ret
        assert_eq!(reads(&[0x89, 0xc3, 0xc3], 64), [Spot::Reg(0)].into());
        // or eax, -1; cvtsi2sd xmm0, eax; ret
        assert_eq!(reads(&[0x83, 0xc8, 0xff, 0xf2, 0x0f, 0x2a, 0xc0, 0xc3], 64), [].into());
        // test ecx, ecx is a read, push ecx only makes room
        assert_eq!(reads(&[0x51, 0xc3], 32), [].into());
        assert_eq!(reads(&[0x85, 0xc9, 0xc3], 32), [Spot::Reg(1)].into());
        // mov al, 1; mov [rsp+28h], al; ret, and with eax
        assert_eq!(reads(&[0xb0, 1, 0x88, 0x44, 0x24, 0x28, 0xc3], 64), [].into());
        assert_eq!(reads(&[0xb0, 1, 0x89, 0x44, 0x24, 0x28, 0xc3], 64), [Spot::Reg(0)].into());
        // je +2; mov eax, edx; ret
        assert_eq!(reads(&[0x74, 0x02, 0x89, 0xd0, 0xc3], 32), [Spot::Reg(2)].into());
    }

    #[test]
    fn a_register_that_only_goes_on_to_an_open_call_is_not_read() {
        let (rax, rdx) = (Spot::Reg(0), Spot::Reg(2));
        let of = |at: Spot, more: bool| {
            let mut f = Func::new(0x1000, 32);
            let part = |at| Part { at, ty: Ty::I32 };
            let mut call = |to, abi: Abi, args: Vec<Val>| {
                f.calls.push(Call { to: To::Code(to), abi, args, sp: 0, effects: Effects::ALL });
                let c = f.new_inst(Op::Call(f.calls.len() as u32 - 1), Ty::I32, &[], 0);
                f.block_mut(ENTRY).insts.push(c);
                c
            };
            let c = call(0x2000, Abi { rets: vec![part(rax), part(rdx)], ..Abi::default() }, vec![]);
            let v = f.new_inst(Op::Get(1), Ty::I32, &[c], 0);
            f.block_mut(ENTRY).insts.push(v);
            // the value goes through another block first
            let b = f.new_block(0);
            let p = f.new_param(b, Ty::I32);
            f.block_mut(ENTRY).end = End::Jump(Edge { to: b, args: vec![v] });
            let abi = Abi { params: vec![part(at)], more, ..Abi::default() };
            f.calls.push(Call { to: To::Code(0x3000), abi, args: vec![p], sp: 0, effects: Effects::ALL });
            let c = f.new_inst(Op::Call(1), Ty::I32, &[], 0);
            f.block_mut(b).insts.push(c);
            f.block_mut(b).end = End::Ret(vec![]);
            read_in(&f, 0x2000).unwrap()
        };
        let count = |r: &Reads, c| {
            let c = Callers::new(std::slice::from_ref(r), c, false);
            c.read.into_keys().collect::<Vec<_>>()
        };
        assert_eq!(count(&of(rdx, true), Conv::Cdecl), []);
        // a known argument, and one that was moved there
        for r in [of(rdx, false), of(Spot::Reg(1), true)] {
            assert_eq!(count(&r, Conv::Cdecl), [rdx])
        }
    }

    #[test]
    fn a_number_goes_on_as_the_first_argument() {
        let (rax, xmm0) = (Spot::Reg(0), Spot::Vec(0));
        let abi = Abi { params: vec![Part { at: xmm0, ty: Ty::V128 }], more: true, ..Abi::default() };
        // call the next function, without and with mov ebx, eax before it
        let of = |code: &[u8]| after_site(&Alone(code, 64, Some(abi.clone()), true), 0x1000);
        let (only, both) = (of(&[0xe8, 0, 0, 0, 0, 0xc3]), of(&[0x89, 0xc3, 0xe8, 0, 0, 0, 0, 0xc3]));
        let count = |r: &[Reads], c| Callers::new(r, c, false).read.into_keys().collect::<Vec<_>>();
        assert_eq!(count(&[only.clone()], Conv::Win64), [xmm0]);
        assert_eq!(count(&[only.clone(), both.clone()], Conv::Win64), [rax]);
        assert_eq!(count(&[both.clone()], Conv::SysV64), [rax, xmm0]);
        // the comparison only sees what is really read
        let mut a = After::new(&Alone(&[], 64, Some(abi.clone()), true), false);
        for code in [&[0x89, 0xc3][..], &[0xe8, 0, 0, 0, 0]] {
            let i = Decoder::with_ip(64, code, 0x1000, 0).decode();
            a.see(&Alone(&[], 64, Some(abi.clone()), true), &i);
        }
        assert_eq!((&a.read, a.reads()), (&[rax].into(), both));
        let sure = Reads { passed: BTreeSet::new(), ..only.clone() };
        let mut all = only;
        all.add(&sure);
        assert_eq!(all, sure)
    }

    #[test]
    fn arguments_of_the_next_call_are_read() {
        let (rax, rdx, r8) = (Spot::Reg(0), Spot::Reg(2), Spot::Reg(8));
        let next = |l: &[Spot]| {
            let abi = Abi { params: l.iter().map(|s| Part { at: *s, ty: Ty::I64 }).collect(), ..Abi::default() };
            after_site(&Alone(&[0xe8, 0, 0, 0, 0, 0xc3], 64, Some(abi), false), 0x1000).all
        };
        assert_eq!(next(&[rdx, r8]), [rdx].into());
        // printf in a static program
        assert_eq!(next(&[rax, rdx, r8]), [].into());
    }

    #[test]
    fn numbers_on_x87_are_results() {
        let reads = |code: &[u8]| self::reads(code, 32).contains(&Spot::St(0));
        // fstp [eax]; ret
        assert!(reads(&[0xdd, 0x18, 0xc3]));
        // fld1; faddp; ret
        assert!(reads(&[0xd9, 0xe8, 0xde, 0xc1, 0xc3]));
        // fld1; fstp [eax]; ret
        assert!(!reads(&[0xd9, 0xe8, 0xdd, 0x18, 0xc3]));
        // call the next function; fstp [eax]; ret
        assert!(!reads(&[0xe8, 0, 0, 0, 0, 0xdd, 0x18, 0xc3]));
        // fninit; fstp [eax]; ret
        assert!(!reads(&[0xdb, 0xe3, 0xdd, 0x18, 0xc3]));
        let c = Callers { calls: 1, read: [(Spot::St(0), 1)].into(), ..Callers::default() };
        let mut f = Func::new(0x1000, 32);
        assert_eq!(c.missing(&f), []);
        let abi = Abi::default();
        f.calls.push(pretend_ssa::Call { to: To::Code(0x2000), abi, args: vec![], sp: 0, effects: Default::default() });
        assert_eq!(c.missing(&f), [Spot::St(0)]);
        f.new_param(pretend_ssa::ENTRY, Ty::F80);
        assert_eq!(c.missing(&f), [])
    }

    #[test]
    fn one_of_two_results_is_left_out() {
        let two = || {
            let mut f = Func::new(0x1000, 64);
            f.abi.rets = with(&Abi::default(), &[Spot::Reg(0), Spot::Vec(0)], 64).rets;
            let (a, b) = (f.new_param(pretend_ssa::ENTRY, Ty::I64), f.new_param(pretend_ssa::ENTRY, Ty::V128));
            f.block_mut(pretend_ssa::ENTRY).end = End::Ret(vec![a, b]);
            f
        };
        let after = |list: &[&[Spot]]| {
            let all = list.iter().map(|l| Reads { all: l.iter().copied().collect(), passed: BTreeSet::new() });
            let c = Callers::new(&all.collect::<Vec<_>>(), Conv::Win64, false);
            let mut f = two();
            settle(&mut f, &c);
            (f.abi.rets.iter().map(|p| p.at).collect::<Vec<_>>(), f.notes.join(" "))
        };
        let (rax, xmm0) = (Spot::Reg(0), Spot::Vec(0));
        assert_eq!(after(&[]).0, [rax]);
        assert!(after(&[]).1.contains("no caller is known"));
        assert_eq!(after(&[&[rax], &[]]).0, [rax]);
        assert_eq!(after(&[&[xmm0], &[]]).0, [xmm0]);
        assert_eq!(after(&[&[xmm0], &[rax]]), (vec![rax, xmm0], String::new()));
        let mut f = two();
        f.abi.rets[0] = Part { at: Spot::St(0), ty: Ty::F80 };
        settle(&mut f, &Callers::default());
        assert_eq!(f.abi.rets, [Part { at: Spot::St(0), ty: Ty::F80 }]);
        // the function ends with one that is not known
        let mut f = Func::new(0x1000, 64);
        f.abi.rets = with(&Abi::default(), &[rax], 64).rets;
        let abi = Abi { more: true, ..f.abi.clone() };
        f.calls.push(Call { to: To::Value, abi, args: vec![], sp: 0, effects: Effects::ALL });
        f.block_mut(ENTRY).end = End::Tail(0);
        for (list, sure) in [(vec![], false), (vec![Reads { all: [rax].into(), passed: BTreeSet::new() }], true)] {
            let mut f = f.clone();
            settle(&mut f, &Callers::new(&list, Conv::Win64, false));
            assert_eq!(f.notes.iter().any(|n| n.contains("not certain")), !sure, "{:?}", f.notes);
            assert_eq!(f.abi.rets[0].at, rax)
        }
    }
}
