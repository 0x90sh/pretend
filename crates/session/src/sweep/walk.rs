//! Follows one function with made-up arguments, and comes back for the side of each condition that
//! did not run.

use super::text::{self, Text};
use crate::expr;
use crate::known::Reader;
use iced_x86::{
    ConditionCode, Decoder, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};
use pretend_core::code::{Block, FxMap, FxSet};
use pretend_core::cpu::{flags_of, mask, reg, Access, Exit, Fault, Fk};
use pretend_core::interp::Observer;
use pretend_core::ir::{Flow, Term};
use pretend_core::mem::{Back, Mem, Why, PAGE, R, SHARED_KEY, W, X};
use pretend_core::{Cpu, Regs};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::rc::Rc;
use std::sync::atomic::Ordering;

/// Instructions for one function with everything that it calls.
pub const MOST_STEPS: u64 = 50_000_000;
/// Instructions without a new place or a new side of a condition after which a way is not followed
/// any more. Behind a forced condition there are fewer, above all in code that an earlier way came to,
/// where many ways have to share what is left for the function.
const MOST_STALE: u64 = 1_000_000;
const MOST_STALE_FORCED: u64 = 100_000;
const MOST_KNOWN: std::ops::RangeInclusive<u64> = 5_000..=30_000;
/// Instructions of one called function.
const MOST_INSIDE: u64 = 400_000;
/// A called function that failed so often is not tried again.
const MOST_TRIES: u8 = 2;
/// Ways that wait at the same time, and the pages that they hold.
const MOST_WAITING: usize = 4096;
const MOST_HELD: usize = 16 << 10;
/// Pages that one way can use, and those of them that were not there before.
pub const MOST_PAGES: u64 = 4096;
const MOST_MADE: u32 = 256;
const MOST_CALLS: usize = 1024;
const MOST_TEXTS: usize = 256;
/// Entries of a jump table that are tried.
const MOST_CASES: u64 = 512;
/// Blocks between the check of a number and the jump that uses it.
const NEAR: u32 = 4;
/// Jumps from a stub to the function that it stands for.
const MOST_HOPS: u32 = 4;
/// Arguments of a function without a prototype.
const ARGS: usize = 4;

/// What all functions of a sweep have in common.
pub struct Ground<'a> {
    pub reader: &'a Reader,
    pub module: (u64, u64),
    /// All other modules, sorted.
    pub others: Vec<(u64, u64)>,
    /// The functions of the module with their ends.
    pub starts: BTreeMap<u64, u64>,
    pub regs: &'a Regs,
    pub mem: &'a Mem,
    /// Where the made-up arguments point to, and what calls that were left out return.
    pub args: Vec<u64>,
    pub result: u64,
    /// The return address, which has no memory.
    pub back: u64,
    /// The stack, without what is above the return address.
    pub stack: (u64, u64),
}

pub fn within(list: &[(u64, u64)], at: u64) -> bool {
    let i = list.partition_point(|r| r.0 <= at);
    i > 0 && at < list[i - 1].1
}

impl Ground<'_> {
    fn is_other(&self, at: u64) -> bool {
        within(&self.others, at)
    }

    /// The function of the module around an address.
    fn around(&self, at: u64) -> Option<(u64, u64)> {
        self.starts.range(..=at).next_back().map(|f| (*f.0, *f.1)).filter(|f| at < f.1)
    }

    /// Whether an address can be the start of a function that is not known yet.
    pub fn is_new(&self, at: u64) -> bool {
        let code = self.mem.prot(at).is_some_and(|p| p & X != 0);
        at >= self.module.0 && at < self.module.1 && code && self.around(at).is_none()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum How {
    Direct,
    /// Through a place in memory with a fixed address, such as an import.
    Slot,
    Calculated,
}

pub struct Call {
    pub to: u64,
    pub how: How,
    /// The number of a system call that the function makes itself.
    pub system: Option<u32>,
    pub args: Vec<(usize, &'static str, Text)>,
    /// How many conditions were turned around before it.
    pub forced: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Stack,
    Argument(usize),
    Result,
}

pub struct Seen {
    pub at: u64,
    pub place: Place,
    pub text: Text,
    pub forced: u32,
}

/// Why a call was left out.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Skip {
    System,
    Long,
    Failed,
}

/// How many ways did not come to an end, by the reason.
#[derive(Clone, Copy, Default, Debug)]
pub struct Ends {
    pub back: u64,
    pub looped: u64,
    pub crashed: u64,
    pub lost: u64,
    pub full: u64,
}

#[derive(Default)]
pub struct Found {
    pub at: u64,
    pub conditions: usize,
    pub sides: usize,
    pub calls: BTreeMap<(u64, u64), Call>,
    pub texts: Vec<Seen>,
    /// Calls that were left out at least once, by the place behind them.
    pub skipped: BTreeMap<u64, Skip>,
    pub ends: Ends,
    /// The function does not end by itself, or needed more instructions than one gets.
    pub cut: bool,
    /// Sides, calls or texts that found no room.
    pub dropped: u64,
    /// Calls to an address without code.
    pub nowhere: BTreeSet<u64>,
    /// Instructions that the processor does not have yet.
    pub unknown: BTreeSet<u64>,
    /// Targets of direct calls inside of the module.
    pub leads: BTreeSet<u64>,
    pub made: u64,
}

/// The run was stopped from outside.
pub struct Stopped;

enum Test {
    Flags(u8),
    /// `jrcxz` and `jecxz`, with the bytes of the register.
    Zero(u8),
}

struct Condition {
    at: u64,
    test: Test,
    /// The comparison before it, if its operands are still the same.
    by: Option<Instruction>,
    jump: bool,
}

struct Plan {
    bytes: Box<[u8]>,
    /// The general registers that it writes, as bits.
    sets: u16,
    conditions: Vec<Condition>,
}

fn nibble(c: ConditionCode) -> Option<u8> {
    (c != ConditionCode::None).then(|| c as u8 - 1)
}

impl Plan {
    fn read(pc: u64, bytes: &[u8]) -> Plan {
        let mut conditions = vec![];
        let mut by: Option<Instruction> = None;
        let mut info = InstructionInfoFactory::new();
        let mut sets = 0;
        for i in &mut Decoder::with_ip(64, bytes, pc, 0) {
            let jump = i.flow_control() == FlowControl::ConditionalBranch;
            let test = match i.mnemonic() {
                Mnemonic::Jrcxz => Some(Test::Zero(8)),
                Mnemonic::Jecxz => Some(Test::Zero(4)),
                Mnemonic::Loop | Mnemonic::Loope | Mnemonic::Loopne => None,
                _ => nibble(i.condition_code()).map(Test::Flags),
            };
            if let Some(test) = test {
                let by = by.filter(|_| matches!(test, Test::Flags(_)));
                conditions.push(Condition { at: i.ip(), test, by, jump })
            }
            let used = info.info(&i).used_registers().iter();
            let written = used.filter(|u| !matches!(u.access(), OpAccess::Read | OpAccess::CondRead));
            let written: Vec<Register> = written.map(|u| u.register().full_register()).collect();
            sets |= written.iter().filter(|r| r.is_gpr()).fold(0, |n, r| n | 1u16 << (r.number() & 15));
            let writes = |b: &Instruction| {
                let reads = [b.op0_register(), b.op1_register(), b.memory_base(), b.memory_index()];
                reads.iter().any(|r| *r != Register::None && written.contains(&r.full_register()))
            };
            if matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
                by = Some(i)
            } else if i.rflags_modified() != 0 || by.as_ref().is_some_and(writes) {
                by = None
            }
        }
        Plan { bytes: bytes.into(), sets, conditions }
    }
}

impl Condition {
    fn holds(&self, r: &Regs) -> bool {
        match self.test {
            Test::Flags(c) => r.cond(c),
            Test::Zero(n) => r.r[reg::RCX as usize] & mask(n) == 0,
        }
    }

    /// Changes registers so that it comes out the other way.
    fn turn(&self, r: &mut Regs) {
        match self.test {
            Test::Zero(_) => r.r[reg::RCX as usize] = self.holds(r) as u64,
            Test::Flags(c) => {
                let (now, holds) = (r.arith(), r.cond(c));
                let bits = [pretend_core::cpu::ZF, 1, 0x80, 0x800, 4];
                // the fewest flags that do it, zero before carry
                let mut ways: Vec<u32> = (1..32).collect();
                ways.sort_by_key(|w| w.count_ones());
                for w in ways {
                    let change = bits.iter().enumerate().filter(|b| w >> b.0 & 1 == 1).fold(0, |n, b| n | b.1);
                    r.set_arith(now ^ change);
                    if r.cond(c) != holds {
                        return;
                    }
                }
            }
        }
    }

    /// For the check of a number against the size of a table: the number of entries.
    fn entries(&self) -> Option<u64> {
        let (Test::Flags(c), Some(b)) = (&self.test, &self.by) else { return None };
        let n = (b.mnemonic() == Mnemonic::Cmp && is_number(b.op1_kind())).then(|| b.immediate(1))?;
        let n = match c >> 1 {
            1 => n,
            3 => n.checked_add(1)?,
            _ => return None,
        };
        (self.jump && (2..=MOST_CASES).contains(&n)).then_some(n)
    }
}

fn is_number(k: OpKind) -> bool {
    !matches!(k, OpKind::Register | OpKind::Memory) && k >= OpKind::Immediate8
}

/// What a comparison looks at.
#[derive(Clone, Copy)]
enum Target {
    Reg(usize, u8),
    Mem(u64, u8),
}

fn register(r: &Regs, x: Register) -> Option<(usize, u8)> {
    let high = matches!(x, Register::AH | Register::BH | Register::CH | Register::DH);
    (x.is_gpr() && !high).then(|| (x.full_register().number(), x.size() as u8)).filter(|k| k.0 < r.r.len())
}

fn target(r: &Regs, i: &Instruction) -> Option<Target> {
    match i.op0_kind() {
        OpKind::Register => {
            register(r, i.op0_register()).filter(|k| k.0 != reg::RSP as usize).map(|k| Target::Reg(k.0, k.1))
        }
        OpKind::Memory => {
            let value = |x: Register, _: usize, _: usize| match x {
                Register::FS => Some(r.r[reg::FSB as usize]),
                Register::GS => Some(r.r[reg::GSB as usize]),
                x if x.is_segment_register() => Some(0),
                x => register(r, x).map(|k| r.r[k.0] & mask(k.1)),
            };
            let at = i.virtual_address(0, 0, value)?;
            Some(Target::Mem(at, i.memory_size().size() as u8)).filter(|_| i.memory_size().size() <= 8)
        }
        _ => None,
    }
}

impl Target {
    fn size(&self) -> u8 {
        match self {
            Target::Reg(_, n) | Target::Mem(_, n) => *n,
        }
    }

    /// Sets the value. Memory has to wait until the machine is there.
    fn set(&self, r: &mut Regs, v: u64) -> Option<(u64, u8, u64)> {
        match *self {
            Target::Mem(at, n) => Some((at, n, v)),
            Target::Reg(k, n) => {
                let keep = if n < 4 { r.r[k] & !mask(n) } else { 0 };
                r.r[k] = keep | v & mask(n);
                None
            }
        }
    }
}

/// A value for the left side of a comparison with which a condition holds or not.
fn solve(r: &Regs, i: &Instruction, size: u8, c: u8, want: bool, pointer: u64) -> Option<u64> {
    let right = match i.op1_kind() {
        OpKind::Register => register(r, i.op1_register()).map(|k| r.r[k.0])?,
        OpKind::Memory => return None,
        _ => i.immediate(1),
    } & mask(size);
    let same = i.op0_kind() == OpKind::Register && i.op0_register() == i.op1_register();
    let test = i.mnemonic() == Mnemonic::Test;
    let top = 1u64 << (8 * size as u32 - 1);
    let tries = match (test, same) {
        (true, true) if size == 8 => [0, pointer, top],
        (true, true) => [0, 1, top],
        (true, false) => [0, right, right & right.wrapping_neg()],
        (false, true) => return None,
        (false, false) => [right, right.wrapping_add(1), right.wrapping_sub(1)],
    };
    let holds = |a: u64| {
        let f = match test {
            true => flags_of(Fk::Logic as u64 | (size as u64) << 8, 0, 0, if same { a } else { a & right }),
            false => flags_of(Fk::Sub as u64 | (size as u64) << 8, a, right, a.wrapping_sub(right) & mask(size)),
        };
        pretend_core::cpu::cond_bits(f, c)
    };
    tries.into_iter().map(|a| a & mask(size)).find(|a| holds(*a) == want)
}

/// The state in which a way begins.
struct Way {
    regs: Box<Regs>,
    mem: Mem,
    poke: Option<(u64, u8, u64)>,
    side: Option<(u64, bool)>,
    /// The number in front of the condition that begins it, if that is the check of one against the
    /// size of a table.
    table: Option<(Target, u64)>,
    /// It is there for one entry of a jump table.
    case: bool,
    made: u32,
}

/// A number that was checked against the size of a table.
struct Bound {
    regs: Box<Regs>,
    mem: Mem,
    made: u32,
    target: Target,
    entries: u64,
    forced: u32,
    age: u32,
}

impl Bound {
    fn new(regs: &Regs, mem: Mem, made: u32, (target, entries): (Target, u64), forced: u32) -> Bound {
        let mut regs = Box::new(regs.clone());
        // below the size, whichever instruction asks for it
        regs.set_arith(pretend_core::cpu::CF);
        Bound { regs, mem, made, target, entries, forced, age: 0 }
    }
}

enum Event {
    Call {
        site: u64,
        to: u64,
    },
    Looped,
    /// Nothing new can follow.
    Ends,
}

enum End {
    Back,
    Looped,
    Crashed,
    Lost,
    Full,
    Over,
}

pub struct Walk<'a> {
    g: &'a Ground<'a>,
    at: u64,
    end: u64,
    extent: (u64, u64),
    found: Found,
    plans: FxMap<u64, Rc<Plan>>,
    plan: Option<Rc<Plan>>,
    next: usize,
    /// How the last block ended: its last instruction, and whether its target came from a register.
    last: Option<(Flow, u64, bool)>,
    /// The next block goes on where the run stopped.
    pass: bool,
    event: Option<Event>,
    /// The places that were reached, each with the first way that came there.
    blocks: FxMap<u64, u32>,
    met: BTreeSet<u64>,
    ran: FxSet<(u64, bool)>,
    waiting: FxSet<(u64, bool)>,
    todo: BTreeMap<(u32, u64), Way>,
    /// The ways that began, and the ones that were put on the list.
    ways: u32,
    made_ways: u64,
    /// The memory is that of this function and not of the one before.
    begun: bool,
    /// Pages that any way has written. Only there memory can differ from that of another way.
    written: BTreeSet<u64>,
    held: usize,
    bounded: FxSet<u64>,
    bound: Option<Bound>,
    tables: FxSet<u64>,
    forced: u32,
    case: bool,
    made: u32,
    /// Registers that the function wrote since the last call. What a call leaves in the others is no
    /// argument of the next one.
    sets: u16,
    /// The number of instructions at the last news.
    since: u64,
    low: u64,
    tries: FxMap<u64, (u8, Skip)>,
    sites: FxMap<u64, u32>,
    places: BTreeMap<u64, usize>,
    said: HashSet<(Vec<u8>, bool)>,
}

impl Observer for Walk<'_> {
    const OPS: bool = false;

    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        if n == 0 && self.enter(c, b) {
            return true;
        }
        let Some(plan) = self.plan.as_ref() else { return false };
        if plan.conditions.get(self.next).is_some_and(|x| x.at == c.regs.pc) {
            let (plan, k) = (plan.clone(), self.next);
            self.next += 1;
            self.decide(c, &plan.conditions[k])
        }
        false
    }

    fn end(&mut self, _: &mut Cpu, b: &Block) {
        self.last = Some((b.flow, b.last_pc(), matches!(b.term, Term::Reg(_))))
    }
}

fn word(c: &Cpu, at: u64) -> u64 {
    let mut b = [0; 8];
    c.peek(at, &mut b);
    u64::from_le_bytes(b)
}

fn is_code(c: &Cpu, at: u64) -> bool {
    c.mem.prot(at).is_some_and(|p| p & X != 0)
}

/// How an instruction names the place that it leads to.
fn way_of(c: &Cpu, site: u64) -> How {
    let mut b = [0; 15];
    let n = c.peek(site, &mut b);
    let i = Decoder::with_ip(64, &b[..n], site, 0).decode();
    match i.flow_control() {
        FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => How::Direct,
        _ if i.op0_kind() == OpKind::Memory
            && i.segment_prefix() == Register::None
            && i.memory_index() == Register::None
            && matches!(i.memory_base(), Register::RIP | Register::None) =>
        {
            How::Slot
        }
        _ => How::Calculated,
    }
}

/// Maps a page of zeros for an access to memory that is not there.
fn make_page(c: &mut Cpu, at: u64, made: &mut u32) -> bool {
    let page = at & !(PAGE - 1);
    // an access across two pages names its first byte
    let near = [page, page.wrapping_add(PAGE)];
    let page = match near.iter().find(|p| c.mem.is_free(**p, PAGE)) {
        Some(p) if *p == page || PAGE - at % PAGE < 64 => *p,
        _ => return false,
    };
    if *made >= MOST_MADE || page >= pretend_core::mem::TOP {
        return false;
    }
    *made += 1;
    c.map(page, PAGE, R | W, Back::Zero, 0, 0, page);
    true
}

impl<'a> Walk<'a> {
    pub fn new(g: &'a Ground<'a>, at: u64, icount: u64) -> Walk<'a> {
        Walk {
            g,
            at,
            end: icount.saturating_add(MOST_STEPS),
            extent: g.around(at).unwrap_or((at, at + 1)),
            found: Found { at, ..Found::default() },
            plans: Default::default(),
            plan: None,
            next: 0,
            last: None,
            pass: true,
            event: None,
            blocks: Default::default(),
            met: BTreeSet::new(),
            ran: Default::default(),
            waiting: Default::default(),
            todo: BTreeMap::new(),
            ways: 0,
            made_ways: 0,
            begun: false,
            written: BTreeSet::new(),
            held: 0,
            bounded: Default::default(),
            bound: None,
            tables: Default::default(),
            forced: 0,
            case: false,
            made: 0,
            sets: !0,
            since: icount,
            low: g.stack.1,
            tries: Default::default(),
            sites: Default::default(),
            places: Default::default(),
            said: Default::default(),
        }
    }

    pub fn run(mut self, c: &mut Cpu) -> Result<Found, Stopped> {
        let mut regs = Box::new(self.g.regs.clone());
        regs.pc = self.at;
        let first = Way { regs, mem: self.g.mem.clone(), poke: None, side: None, table: None, case: false, made: 0 };
        self.todo.insert((0, 0), first);
        // the ways with the fewest forced conditions come first, they are the closest to a real call
        while let Some(((forced, _), w)) = self.todo.pop_first() {
            if w.side.is_some_and(|s| self.ran.contains(&s)) {
                continue;
            }
            if c.icount >= self.end {
                self.found.cut = true;
                break;
            }
            self.ways += 1;
            let (regs, mem, made) = (&w.regs, &w.mem, w.made);
            self.bound =
                w.table.map(|(target, entries)| Bound::new(regs, mem.clone(), made, (target, entries), forced));
            self.change_memory(c, w.mem);
            c.regs = *w.regs;
            if let Some((at, n, v)) = w.poke {
                c.write(at, &v.to_le_bytes()[..n as usize]).ok();
            }
            (self.forced, self.case, self.made) = (forced, w.case, w.made);
            (self.last, self.pass, self.event, self.sets) = (None, true, None, !0);
            (self.since, self.low) = (c.icount, c.regs.sp());
            let n = match self.way(c)? {
                End::Back => &mut self.found.ends.back,
                End::Looped => {
                    self.found.cut |= forced == 0;
                    &mut self.found.ends.looped
                }
                End::Crashed => &mut self.found.ends.crashed,
                End::Lost => &mut self.found.ends.lost,
                End::Full => &mut self.found.ends.full,
                End::Over => {
                    self.found.cut = true;
                    break;
                }
            };
            *n += 1
        }
        (self.found.conditions, self.found.sides) = (self.met.len(), self.ran.len());
        Ok(self.found)
    }

    fn way(&mut self, c: &mut Cpu) -> Result<End, Stopped> {
        loop {
            // the processor itself only looks now and then, and may never run that long at a stretch
            if c.ask.load(Ordering::Relaxed) {
                return Err(Stopped);
            }
            c.pass = true;
            match c.run_observed(self.end, self) {
                Exit::Asked => match self.event.take() {
                    Some(Event::Call { site, to }) => {
                        if let Some(end) = self.call(c, site, to)? {
                            return Ok(end);
                        }
                    }
                    Some(Event::Looped) => return Ok(End::Looped),
                    Some(Event::Ends) => return Ok(End::Back),
                    None => return Err(Stopped),
                },
                Exit::Limit => return Ok(End::Over),
                Exit::Fault(Fault::Page { at, access: Access::Run, .. }) => {
                    if at == self.g.back {
                        self.comes_back(c);
                        return Ok(End::Back);
                    }
                    let Some((Flow::Call, site, _)) = self.last.take() else { return Ok(End::Lost) };
                    self.found.nowhere.insert(site);
                    self.skip(c, Skip::Failed)
                }
                Exit::Fault(Fault::Page { why: Why::Limit, .. }) => return Ok(End::Full),
                Exit::Fault(Fault::Page { at, why: Why::Unmapped, .. }) => {
                    if !make_page(c, at, &mut self.made) {
                        return Ok(End::Crashed);
                    }
                    self.found.made += 1;
                    self.pass = true
                }
                Exit::Syscall => {
                    let (site, nr) = (c.sys_old[0], c.regs.r[0] as u32);
                    self.look(c, site, c.regs.sp());
                    let call = Call { to: 0, how: How::Direct, system: Some(nr), args: vec![], forced: self.forced };
                    self.add_call((site, nr as u64), call);
                    self.found.skipped.insert(c.regs.pc, Skip::System);
                    c.regs.r[0] = self.g.result;
                    self.pass = true
                }
                Exit::Unknown => {
                    self.found.unknown.insert(c.regs.pc);
                    return Ok(End::Crashed);
                }
                _ => return Ok(End::Crashed),
            }
        }
    }

    fn news(&mut self, c: &Cpu) {
        self.since = c.icount
    }

    /// Takes note of the next block. Returns whether the run has to stop in front of it.
    fn enter(&mut self, c: &mut Cpu, b: &Block) -> bool {
        let last = self.last.take();
        if !std::mem::take(&mut self.pass) {
            if let Some((Flow::Jump, site, true)) = last {
                if std::mem::take(&mut self.case) && self.blocks.contains_key(&b.pc) {
                    self.event = Some(Event::Ends);
                    return true;
                }
                self.cases(site)
            }
            self.event = self.arrives(c, b.pc, last);
            if self.event.is_some() {
                return true;
            }
            let first = *self.blocks.entry(b.pc).or_insert_with(|| {
                self.since = c.icount;
                self.ways
            });
            let most = match self.forced {
                0 => MOST_STALE,
                _ if first == self.ways => MOST_STALE_FORCED,
                _ => {
                    let share = self.end.saturating_sub(c.icount) / (2 * self.todo.len() as u64 + 2);
                    share.clamp(*MOST_KNOWN.start(), *MOST_KNOWN.end())
                }
            };
            if c.icount - self.since > most {
                self.event = Some(Event::Looped);
                return true;
            }
        }
        self.low = self.low.min(c.regs.sp());
        if let Some(b) = &mut self.bound {
            b.age += 1;
            if b.age > NEAR {
                self.bound = None
            }
        }
        self.next = 0;
        let plan = match self.plans.get(&b.pc).filter(|p| p.bytes == b.bytes) {
            Some(p) => p.clone(),
            None => {
                let p = Rc::new(Plan::read(b.pc, &b.bytes));
                self.plans.insert(b.pc, p.clone());
                p
            }
        };
        self.sets |= plan.sets;
        self.plan = Some(plan).filter(|p| !p.conditions.is_empty());
        false
    }

    /// Whether the function leaves its own code here.
    fn arrives(&self, c: &Cpu, pc: u64, last: Option<(Flow, u64, bool)>) -> Option<Event> {
        let (outside, sp) = (self.g.is_other(pc), c.regs.sp());
        let other = pc != self.at && self.g.starts.contains_key(&pc);
        match last {
            // a call into the middle of the own code only reads the program counter
            Some((Flow::Call, site, _)) => {
                let own = pc != self.at && pc >= self.extent.0 && pc < self.extent.1;
                (!own).then_some(Event::Call { site, to: pc })
            }
            Some((_, site, _)) if outside => Some(Event::Call { site, to: pc }),
            Some((Flow::Jump, site, _)) if other && sp == self.g.stack.1 => Some(Event::Call { site, to: pc }),
            // behind a call that never comes back, the next function begins
            None | Some((Flow::On, ..)) if other => Some(Event::Ends),
            _ => None,
        }
    }

    fn hold(&mut self, c: &mut Cpu) -> Mem {
        let new = c.mem.cut();
        self.held += new.len();
        self.written.extend(new);
        c.flush_writes();
        c.mem.clone()
    }

    fn has_room(&mut self) -> bool {
        let room = self.todo.len() < MOST_WAITING && self.held < MOST_HELD;
        self.found.dropped += !room as u64;
        room
    }

    fn decide(&mut self, c: &mut Cpu, x: &Condition) {
        let holds = x.holds(&c.regs);
        self.met.insert(x.at);
        if self.ran.insert((x.at, holds)) {
            self.news(c)
        }
        let inside = matches!(x.test, Test::Flags(c) if (c & 1 == 0) == holds);
        let place = x.by.as_ref().and_then(|i| target(&c.regs, i));
        let table = place.zip(x.entries());
        if let Some(t) = table.filter(|_| inside && self.bounded.insert(x.at)) {
            let mem = self.hold(c);
            self.bound = Some(Bound::new(&c.regs, mem, self.made, t, self.forced + 1))
        }
        let side = (x.at, !holds);
        if self.ran.contains(&side) || !self.waiting.insert(side) || !self.has_room() {
            return;
        }
        let mem = self.hold(c);
        let mut regs = Box::new(c.regs.clone());
        let mut poke = None;
        if let (Some(i), Test::Flags(f)) = (&x.by, &x.test) {
            if let Some(t) = place {
                let v = solve(&regs, i, t.size(), *f, !holds, self.g.result);
                poke = v.and_then(|v| t.set(&mut regs, v))
            }
        }
        x.turn(&mut regs);
        let table = table.filter(|_| !inside);
        let way = Way { regs, mem, poke, side: Some(side), table, case: false, made: self.made };
        self.add_way(self.forced + 1, way)
    }

    fn add_way(&mut self, forced: u32, w: Way) {
        self.made_ways += 1;
        self.todo.insert((forced, self.made_ways), w);
    }

    /// Goes back for every entry of the table that a jump used.
    fn cases(&mut self, site: u64) {
        let Some(b) = self.bound.take().filter(|_| self.tables.insert(site)) else { return };
        for v in 0..b.entries {
            if !self.has_room() {
                return;
            }
            let mut regs = b.regs.clone();
            let poke = b.target.set(&mut regs, v);
            let way = Way { regs, mem: b.mem.clone(), poke, side: None, table: None, case: true, made: b.made };
            self.add_way(b.forced, way)
        }
    }

    /// Goes on behind a call that did not run, with a made-up result.
    fn skip(&mut self, c: &mut Cpu, why: Skip) {
        let sp = c.regs.sp();
        c.regs.pc = word(c, sp);
        self.found.skipped.insert(c.regs.pc, why);
        c.regs.r[reg::RSP as usize] = sp.wrapping_add(8);
        c.regs.r[reg::RAX as usize] = self.g.result
    }

    fn call(&mut self, c: &mut Cpu, site: u64, to: u64) -> Result<Option<End>, Stopped> {
        let sp = c.regs.sp();
        let back = word(c, sp);
        let how = way_of(c, site);
        let n = self.sites.entry(site).or_default();
        *n = n.saturating_add(1);
        // a loop may fill a text byte by byte, so its last rounds are not the first ones
        let looks = *n <= 16 || n.is_power_of_two();
        if looks {
            self.look(c, site, sp.wrapping_add(8))
        }
        if how == How::Direct && !self.g.is_other(to) {
            self.found.leads.insert(to);
        }
        let given: Vec<(usize, u64)> = (0..ARGS).filter_map(|i| Some((i, self.given(c, i)?))).collect();
        if looks {
            self.note_call(c, site, to, how)
        }
        if self.g.is_other(to) {
            self.library(c, to)?
        } else {
            self.follow(c, site, to, looks.then_some(how))?
        }
        self.sets = 0;
        if back == self.g.back {
            self.comes_back(c);
            return Ok(Some(End::Back));
        }
        if c.regs.pc != back || !is_code(c, back) {
            return Ok(Some(End::Lost));
        }
        if looks {
            self.look(c, site, c.regs.sp());
            for (i, at) in given {
                self.behind(c, site, Place::Argument(i), at)
            }
            let result = c.regs.r[reg::RAX as usize];
            self.behind(c, site, Place::Result, result)
        }
        Ok(None)
    }

    fn give_back(&mut self, c: &mut Cpu, old: (Box<Regs>, Mem)) {
        c.regs = *old.0;
        self.change_memory(c, old.1)
    }

    fn change_memory(&mut self, c: &mut Cpu, new: Mem) {
        self.written.extend(c.mem.dirty());
        // the keys of shared pages come after all others
        let shared = self.written.last().is_some_and(|k| k & SHARED_KEY != 0);
        if !std::mem::replace(&mut self.begun, true) || shared {
            c.change_memory(new)
        } else {
            c.change_written(new, &self.written)
        }
    }

    fn keep(&mut self, c: &mut Cpu) -> (Box<Regs>, Mem) {
        c.flush_writes();
        (Box::new(c.regs.clone()), c.mem.clone())
    }

    /// Why a function is not tried again.
    fn is_hopeless(&self, to: u64) -> Option<Skip> {
        self.tries.get(&to).filter(|t| t.0 >= MOST_TRIES).map(|t| t.1)
    }

    fn failed(&mut self, c: &mut Cpu, to: u64, why: Skip) {
        let n = self.tries.get(&to).map_or(0, |t| t.0);
        self.tries.insert(to, (n + 1, why));
        self.skip(c, why)
    }

    /// Runs a library function if it needs nothing but memory, and leaves it out otherwise.
    fn library(&mut self, c: &mut Cpu, to: u64) -> Result<(), Stopped> {
        if let Some(why) = self.is_hopeless(to) {
            self.skip(c, why);
            return Ok(());
        }
        let old = self.keep(c);
        let mut o = Inside::new(self.g, c, true);
        let end = c.icount.saturating_add(MOST_INSIDE);
        let why = loop {
            (c.pass, o.pass) = (true, true);
            match c.run_observed(end, &mut o) {
                Exit::Asked if o.done => return Ok(()),
                Exit::Asked => return Err(Stopped),
                Exit::Limit => break Skip::Long,
                Exit::Fault(Fault::Page { at, access: Access::Run, .. }) if o.ends(c, at) => return Ok(()),
                Exit::Syscall | Exit::Sysenter => break Skip::System,
                _ => break Skip::Failed,
            }
        };
        self.give_back(c, old);
        self.failed(c, to, why);
        Ok(())
    }

    /// Runs another function of the module. What it needs of libraries is left out where it has to be.
    fn follow(&mut self, c: &mut Cpu, site: u64, to: u64, looks: Option<How>) -> Result<(), Stopped> {
        if let Some(why) = self.is_hopeless(to) {
            self.skip(c, why);
            return Ok(());
        }
        let (old, made) = (self.keep(c), self.made);
        let mut o = Inside::new(self.g, c, false);
        let end = c.icount.saturating_add(MOST_INSIDE);
        let why = loop {
            (c.pass, o.pass) = (true, true);
            match c.run_observed(end, &mut o) {
                Exit::Asked if o.done => return Ok(()),
                Exit::Asked => {
                    let Some(other) = o.other.take() else { return Err(Stopped) };
                    if let Some(how) = looks.filter(|_| o.is_stub()) {
                        // the call means the function behind the stub
                        self.found.calls.remove(&(site, to));
                        self.note_call(c, site, other, how)
                    }
                    self.library(c, other)?;
                    o.came_back(c);
                    if o.done {
                        return Ok(());
                    }
                }
                Exit::Limit => break Skip::Long,
                Exit::Fault(Fault::Page { at, access: Access::Run, .. }) if o.ends(c, at) => return Ok(()),
                Exit::Fault(Fault::Page { access: Access::Run, .. }) if matches!(o.last, Some(Flow::Call)) => {
                    self.skip(c, Skip::Failed)
                }
                Exit::Fault(Fault::Page { at, why: Why::Unmapped, access }) if access != Access::Run => {
                    if !make_page(c, at, &mut self.made) {
                        break Skip::Failed;
                    }
                    self.found.made += 1
                }
                Exit::Syscall => {
                    self.found.skipped.insert(c.regs.pc, Skip::System);
                    c.regs.r[0] = self.g.result
                }
                _ => break Skip::Failed,
            }
        };
        self.give_back(c, old);
        self.made = made;
        self.failed(c, to, why);
        Ok(())
    }

    fn note_call(&mut self, c: &mut Cpu, site: u64, to: u64, how: How) {
        let old = self.found.calls.get(&(site, to));
        if old.is_some_and(|o| !o.args.is_empty()) {
            return;
        }
        let args = self.arguments(c, to);
        if old.is_none() || !args.is_empty() {
            let forced = old.map_or(self.forced, |o| o.forced.min(self.forced));
            self.add_call((site, to), Call { to, how, system: None, args, forced })
        }
    }

    fn add_call(&mut self, key: (u64, u64), call: Call) {
        if self.found.calls.len() < MOST_CALLS || self.found.calls.contains_key(&key) {
            self.found.calls.insert(key, call);
        } else {
            self.found.dropped += 1
        }
    }

    fn word_for(&self, c: &mut Cpu, i: usize) -> Option<u64> {
        expr::arg_in(c, self.g.reader.windows, (0, 0), i)
    }

    /// An argument in a register that the function set for this call.
    fn given(&self, c: &mut Cpu, i: usize) -> Option<u64> {
        match expr::arg_place(&c.regs, self.g.reader.windows, i) {
            expr::ArgIn::Reg(k) if self.sets >> (k & 15) & 1 == 1 => self.word_for(c, i),
            _ => None,
        }
    }

    /// The arguments of a call that are texts, at its first instruction.
    fn arguments(&self, c: &mut Cpu, to: u64) -> Vec<(usize, &'static str, Text)> {
        let f = self.g.reader.function(to);
        let n = f.map_or(ARGS, |f| f.args.len().min(16));
        let mut v = vec![];
        for i in 0..n {
            let given = if f.is_some() { self.word_for(c, i) } else { self.given(c, i) };
            let Some(at) = given else { continue };
            let (name, kind) = f.map_or(("", ""), |f| f.args[i]);
            let width = if kind.contains("str16") { Some(2) } else { kind.contains("str8").then_some(1) };
            if let Some(t) = text::at(c, at, width, self.g.reader.windows) {
                v.push((i, name, t))
            }
        }
        v
    }

    /// The texts in the frame of the function, which begins at an address.
    fn look(&mut self, c: &Cpu, site: u64, from: u64) {
        let (low, top) = self.g.stack;
        if from < low || from >= top {
            return;
        }
        for (at, t) in text::all(c, from, top) {
            self.add_text(site, Place::Stack, at, t)
        }
    }

    /// A text behind a pointer that was not there before.
    fn behind(&mut self, c: &Cpu, site: u64, place: Place, at: u64) {
        if (self.g.stack.0..self.g.stack.1).contains(&at) {
            return;
        }
        let Some(t) = text::at(c, at, None, self.g.reader.windows) else { return };
        let n = t.size().min(text::LONGEST);
        let (mut new, mut old) = (vec![0; n], vec![0; n]);
        c.peek(t.at, &mut new);
        let k = self.g.mem.peek(t.at, &mut old);
        if k < n || new != old {
            self.add_text(site, place, t.at, t)
        }
    }

    fn add_text(&mut self, site: u64, place: Place, at: u64, t: Text) {
        let key = (t.bytes.clone(), t.wide);
        if self.said.contains(&key) {
            return;
        }
        // the same text at the same place, as far as a loop has come
        let end = at.saturating_add(t.size() as u64);
        let near = self.places.range(at.saturating_sub(2 * text::LONGEST as u64)..end);
        let near: Vec<(u64, usize)> = near.map(|p| (*p.0, *p.1)).collect();
        for (there, i) in near {
            let old = &mut self.found.texts[i];
            if old.text.wide != t.wide {
                continue;
            }
            if part_of(&old.text, there, &t, at) {
                (old.text, old.at) = (t, site);
                self.places.remove(&there);
                self.places.insert(at, i);
                self.said.insert(key);
                return;
            }
            if part_of(&t, at, &old.text, there) {
                return;
            }
        }
        if self.found.texts.len() >= MOST_TEXTS {
            self.found.dropped += 1;
            return;
        }
        let i = self.found.texts.len();
        self.found.texts.push(Seen { at: site, place, text: t, forced: self.forced });
        self.said.insert(key);
        self.places.insert(at, i);
    }

    /// Looks at what the function left behind: its frame, its result, and what its arguments point to.
    fn comes_back(&mut self, c: &mut Cpu) {
        self.look(c, self.at, self.low);
        for (i, at) in self.g.args.iter().enumerate() {
            for (at, t) in text::all(c, *at, at + text::AREA) {
                self.add_text(self.at, Place::Argument(i), at, t)
            }
        }
        let result = c.regs.r[reg::RAX as usize];
        if !self.g.args.contains(&result) {
            self.behind(c, self.at, Place::Result, result)
        }
    }
}

/// Whether a text is a piece of another one at the same place in memory.
fn part_of(small: &Text, at: u64, big: &Text, there: u64) -> bool {
    let Some(far) = at.checked_sub(there) else { return false };
    let from = far as usize >> big.wide as u32;
    far % (1 + big.wide as u64) == 0 && big.bytes.get(from..).is_some_and(|b| b.starts_with(&small.bytes))
}

/// Runs a called function until it comes back.
struct Inside<'a> {
    g: &'a Ground<'a>,
    /// It belongs to a library, so other libraries are no news.
    library: bool,
    back: u64,
    sp: u64,
    pass: bool,
    done: bool,
    last: Option<Flow>,
    other: Option<u64>,
    /// Jumps since the start, as long as there was nothing else.
    hops: Option<u32>,
}

impl<'a> Inside<'a> {
    fn new(g: &'a Ground<'a>, c: &Cpu, library: bool) -> Inside<'a> {
        let sp = c.regs.sp();
        let (back, hops) = (word(c, sp), Some(0));
        Inside { g, library, back, sp, pass: true, done: false, last: None, other: None, hops }
    }

    fn is_stub(&self) -> bool {
        self.hops.is_some()
    }

    /// The return address of the swept function itself has no memory.
    fn ends(&self, c: &Cpu, at: u64) -> bool {
        at == self.back && c.regs.sp() > self.sp
    }

    fn came_back(&mut self, c: &Cpu) {
        self.done = c.regs.pc == self.back && c.regs.sp() > self.sp;
        (self.last, self.hops) = (None, None)
    }
}

impl Observer for Inside<'_> {
    const OPS: bool = false;
    const BLOCKS: bool = true;

    fn insn(&mut self, c: &mut Cpu, b: &Block, _: usize) -> bool {
        let last = self.last.take();
        if std::mem::take(&mut self.pass) {
            return false;
        }
        let sp = c.regs.sp();
        if b.pc == self.back && sp > self.sp {
            self.done = true;
            return true;
        }
        let jumped = last == Some(Flow::Jump) && sp == self.sp;
        self.hops = self.hops.filter(|n| jumped && *n < MOST_HOPS).map(|n| n + 1);
        if !self.library && self.g.is_other(b.pc) {
            self.other = Some(b.pc);
            return true;
        }
        false
    }

    fn end(&mut self, _: &mut Cpu, b: &Block) {
        self.last = Some(b.flow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: u64 = 0x1000;
    const LOW: u64 = 0x60_0000_0000;
    const ROOM: u64 = 0x10_0000;

    /// Sweeps functions one after the other in the same processor.
    fn sweep(code: &[u8], starts: &[(u64, u64)]) -> (Vec<Found>, u64) {
        let mut mem = Mem::new();
        mem.map_zero(CODE, PAGE, R | W | X);
        mem.map_zero(LOW, ROOM, R | W);
        mem.map_zero(LOW + 2 * ROOM, ROOM, R | W);
        let mut c = Cpu::new(mem);
        c.poke(CODE, code);
        let (sp, back) = (LOW + ROOM - 0x108, LOW + ROOM + PAGE);
        c.poke(sp, &back.to_le_bytes());
        c.regs.r[reg::RSP as usize] = sp;
        c.regs.r[reg::RCX as usize] = LOW + 2 * ROOM;
        c.mem.cut();
        c.mem.leave(MOST_PAGES);
        c.flush_writes();
        let (regs, mem, reader) = (c.regs.clone(), c.mem.clone(), Reader::plain(8));
        let g = Ground {
            reader: &reader,
            module: (CODE, CODE + PAGE),
            others: vec![],
            starts: starts.iter().map(|s| (CODE + s.0, CODE + s.1)).collect(),
            regs: &regs,
            mem: &mem,
            args: vec![LOW + 2 * ROOM],
            result: LOW + 2 * ROOM + 0x8000,
            back,
            stack: (LOW, sp),
        };
        let mut most = 0;
        let found = starts.iter().map(|s| {
            c.icount = 0;
            let Ok(f) = Walk::new(&g, CODE + s.0, 0).run(&mut c) else { panic!("nothing stops it") };
            most = most.max(c.icount);
            f
        });
        (found.collect(), most)
    }

    #[test]
    fn work_for_a_hostile_function_is_limited() {
        // jmp $
        let (f, n) = sweep(&[0xeb, 0xfe], &[(0, 2)]);
        assert!(f[0].cut && f[0].ends.looped == 1 && n < MOST_STALE + 1000, "{n}");
        // it calls itself without an end, and comes back in the end because the call is left out
        let (f, n) = sweep(&[0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3], &[(0, 6)]);
        assert!(f[0].ends.back == 1 && f[0].skipped.len() == 1 && n < 3 * MOST_INSIDE, "{n}");
        // mov rdi, rcx; or rcx, -1; rep stosb
        let (f, _) = sweep(&[0x48, 0x89, 0xcf, 0x48, 0x83, 0xc9, 0xff, 0xf3, 0xaa, 0xc3], &[(0, 10)]);
        assert!(f[0].ends.crashed + f[0].ends.full == 1 && f[0].made <= MOST_MADE as u64, "{:?}", f[0].ends)
    }

    #[test]
    fn ways_do_not_see_the_code_of_each_other() {
        // cmp ecx, 5; mov al, 0x10; jne next; mov al, 0x20; next: mov [the distance of the call], al; call; ret
        let mut code =
            vec![0x83, 0xf9, 5, 0xb0, 0x10, 0x75, 2, 0xb0, 0x20, 0x88, 5, 1, 0, 0, 0, 0xe8, 0x30, 0, 0, 0, 0xc3];
        code.resize(0x50, 0xc3);
        let all = [(0, 0x15)];
        let (f, _) = sweep(&code, &all);
        let calls: Vec<(u64, u32)> = f[0].calls.iter().map(|c| (c.0 .1, c.1.forced)).collect();
        assert_eq!(calls, [(CODE + 0x24, 0), (CODE + 0x34, 1)]);
        assert_eq!((f[0].conditions, f[0].sides, f[0].cut), (1, 2, false));
        // and neither does the next function
        let (f, _) = sweep(&code, &[all[0], all[0]]);
        assert!(f.iter().all(|f| f.calls.keys().map(|k| k.1).eq([CODE + 0x24, CODE + 0x34])))
    }

    #[test]
    fn every_entry_of_a_jump_table_is_tried() {
        // cmp ecx, 2; ja end; mov ecx, ecx; lea rax, [table]; jmp [rax+rcx*8]; end: ret
        let mut code =
            vec![0x83, 0xf9, 2, 0x77, 0x0c, 0x89, 0xc9, 0x48, 0x8d, 5, 0x72, 0, 0, 0, 0xff, 0x24, 0xc8, 0xc3];
        code.resize(0x80, 0xc3);
        let places = [0x20u64, 0x30, 0x40];
        places.iter().for_each(|p| code.extend((CODE + p).to_le_bytes()));
        // call behind; ret
        for p in places {
            code[p as usize..][..6].copy_from_slice(&[0xe8, 0x30, 0, 0, 0, 0xc3])
        }
        let (f, _) = sweep(&code, &[(0, 0x50)]);
        let sites: Vec<u64> = f[0].calls.keys().map(|k| k.0 - CODE).collect();
        assert_eq!(sites, places)
    }

    fn decoded(b: &[u8]) -> Vec<Instruction> {
        Decoder::with_ip(64, b, 0x1000, 0).into_iter().collect()
    }

    #[test]
    fn conditions_are_turned_around() {
        for c in 0..16 {
            for f in 0..64u64 {
                let bits = [1, 4, 0x10, 0x40, 0x80, 0x800];
                let mut r = Regs::default();
                r.set_arith(bits.iter().enumerate().filter(|b| f >> b.0 & 1 == 1).map(|b| b.1).sum());
                let (x, was) = (Condition { at: 0, test: Test::Flags(c), by: None, jump: true }, r.cond(c));
                x.turn(&mut r);
                assert_ne!(r.cond(c), was, "{c} {f:#x}")
            }
        }
    }

    #[test]
    fn a_forced_comparison_gets_a_fitting_value() {
        // cmp ecx, 7    test rdx, rdx    test al, 0x20
        let i = decoded(&[0x83, 0xf9, 7, 0x48, 0x85, 0xd2, 0xa8, 0x20]);
        let r = Regs::default();
        let fits = |i: &Instruction, size, c, want| solve(&r, i, size, c, want, 0x5000);
        let (e, be, l) = (4, 6, 12);
        assert_eq!((fits(&i[0], 4, e, true), fits(&i[0], 4, e, false)), (Some(7), Some(8)));
        assert_eq!((fits(&i[0], 4, be, true), fits(&i[0], 4, be, false)), (Some(7), Some(8)));
        assert_eq!((fits(&i[0], 4, l, true), fits(&i[0], 4, l, false)), (Some(6), Some(7)));
        assert_eq!((fits(&i[1], 8, e, true), fits(&i[1], 8, e, false)), (Some(0), Some(0x5000)));
        assert_eq!((fits(&i[2], 1, e, true), fits(&i[2], 1, e, false)), (Some(0), Some(0x20)));
    }

    #[test]
    fn a_comparison_counts_as_long_as_its_operands_stay() {
        // cmp ecx, 7; mov eax, 1; ja    and    cmp ecx, 7; mov ecx, 1; ja    and    cmp ecx, 7; add eax, 1; ja
        let plan = |b: u8| Plan::read(0x1000, &[0x83, 0xf9, 7, b, 1, 0, 0, 0, 0x77, 0x10]);
        let p = plan(0xb8);
        assert_eq!((p.conditions.len(), p.conditions[0].at, p.conditions[0].entries()), (1, 0x1008, Some(8)));
        assert!(plan(0xb9).conditions[0].by.is_none());
        assert!(plan(0x05).conditions[0].by.is_none())
    }

    #[test]
    fn how_calls_name_their_target() {
        let mut mem = Mem::new();
        mem.map_zero(0x1000, PAGE, R | X);
        let mut c = Cpu::new(mem);
        let mut how = |b: &[u8]| {
            c.poke(0x1000, b);
            way_of(&c, 0x1000)
        };
        assert_eq!(how(&[0xe8, 0, 0, 0, 0]), How::Direct);
        assert_eq!(how(&[0xff, 0x15, 0, 0, 0, 0]), How::Slot);
        assert_eq!(how(&[0xff, 0xd0]), How::Calculated);
        // call [rax+8] and call gs:[0x60]
        assert_eq!(how(&[0xff, 0x50, 8]), How::Calculated);
        assert_eq!(how(&[0x65, 0xff, 0x14, 0x25, 0x60, 0, 0, 0]), How::Calculated)
    }
}
