//! Exceptions that the program takes itself. What the system does between an instruction and a handler is carried
//! out like an instruction with many steps: the registers go into the context, the handler is entered, and what it
//! leaves there comes back. A handler is followed like any other code of the function, so a changed register, another
//! place to go on and a store to memory are results of the function. The runs tell which handlers there are.

use super::code::{target, End, Step};
use super::state::{At, Read, State};
use super::value::{content_of, is_near, room_of, Leaf, Slot, FLAGS, MORE};
use super::{Again, How, Run, Tree, Walk};
use crate::sem::{Next, Place};
use crate::world::{Held, Raised};
use crate::World;
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
use pretend_core::code::FxMap;
use pretend_ssa::{Build, Mem, Op, Ty, Val};
use std::collections::BTreeSet;
use std::rc::Rc;

/// Distance from the stack pointer to the memory that the system takes. The first of these bytes hold what the
/// handlers do not see but the function gets back, the last ones belong to a function without a frame.
const BELOW: i64 = 0x1080;
/// Where the registers are that are put aside, and room for one of them. Nothing is known about what is below that.
const ASIDE: i64 = 0x100;
const ROOM: i64 = 64;
/// How far the stack of a handler can go down.
const DEEP: i64 = 1 << 20;
const MOST_ASKED: usize = 4;
/// Addresses for everything that the system does, in code with 64 and with 32 bits.
const MOST_GATES: [usize; 2] = [60_000, 4000];
/// The trap flag in EFLAGS.
const TRAP: u32 = 8;
/// Numbers for what nothing is known about, apart from those of instructions.
const UNKNOWN: u32 = 0x3000_0000;
/// The first of them for the arguments of a handler, for the memory behind that of the system, and for registers.
const ARGUMENTS: usize = 0x800;
const BEHIND: usize = 0xa00;
const REGISTERS: usize = 0xb00;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// The instruction raises its exception.
    Raise,
    /// The instruction runs with the trap flag, and its exception follows.
    Step,
    /// The handler with this number comes back.
    Back(usize),
    /// The program goes on after its answer.
    Resume(usize),
    /// It gave another answer than that.
    Other(usize),
    /// It is asked, after the one before it.
    Ask(usize),
    /// Nothing shows what the system does then.
    Stuck,
}

/// An address that no code has, for a step of the system.
#[derive(Clone)]
pub struct Gate {
    pub kind: Kind,
    /// The instruction with the exception.
    pub at: u64,
    pub what: Rc<Raised>,
    own: u64,
    /// The first address for this exception.
    first: u64,
}

#[derive(Default)]
pub struct Gates {
    base: u64,
    most: usize,
    all: Vec<Gate>,
    /// The first address by the instruction and whether the trap flag is the reason. Nothing if the runs do not show
    /// the exception.
    of: FxMap<(u64, bool), Option<u64>>,
    /// Whether there is memory, by page.
    there: FxMap<u64, bool>,
}

/// Whether a value is what the system left somewhere, about which nothing is known.
pub fn is_unknown(l: Leaf) -> bool {
    matches!(l, Leaf::Out(0, n) if n >> 28 == UNKNOWN >> 28)
}

/// The type of a number with this many bytes.
fn int(size: u8) -> Ty {
    Ty::int(8 * size as u32).unwrap_or(Ty::I64)
}

/// The type of what nothing is known about, with this many bytes.
fn any(size: u8) -> Ty {
    Ty::of_bytes(size as u32).unwrap_or(Ty::I8)
}

/// Whether the low half of rax is this number.
fn said(b: &mut Build, p: &mut dyn Place, n: u32) -> Val {
    let v = p.reg(b, 0);
    let v = b.fit(v, Ty::I32);
    b.with(Op::Eq, v, n as u64)
}

/// Leaves nothing in the registers and flags, apart from the stack pointer. [`Walk::leave_unknown`] gives them values
/// that keep the function open if it needs them.
fn clear(b: &mut Build, p: &mut dyn Place) {
    let none = b.undef(b.f.word());
    for r in (0..if b.f.bits == 64 { 16 } else { 8 }).filter(|r| *r != 4) {
        p.set_reg(b, r, none)
    }
    let none = b.undef(Ty::I1);
    for f in FLAGS {
        // compiled code relies on the direction
        let v = if f == 10 { b.con(Ty::I1, 0) } else { none };
        p.set_flag(b, f, v)
    }
}

fn near(b: &mut Build, zero: Val, at: i64) -> Val {
    b.with(Op::Add, zero, (at - BELOW) as u64)
}

/// `zero` is the stack pointer at the exception.
fn value(b: &mut Build, p: &mut dyn Place, zero: Val, held: Held, ty: Ty) -> Val {
    match held {
        Held::Is(v) => b.con(ty, v),
        Held::Code(a) if ty == b.f.word() => b.image(a),
        Held::Code(a) => b.con(ty, a),
        Held::Reg(r) => {
            let v = p.reg(b, r);
            b.fit(v, ty)
        }
        Held::Flags(more) => {
            let mut all = b.con(ty, more as u64);
            for f in FLAGS {
                let v = p.flag(b, f);
                let v = b.zext(v, ty);
                let v = b.with(Op::Shl, v, f as u64);
                all = b.bin(Op::Or, all, v)
            }
            all
        }
        Held::Stack(n) => b.with(Op::Add, zero, n as u64),
        Held::Near(n) => near(b, zero, n),
    }
}

impl Raised {
    /// The lowest place that the system uses.
    fn low(&self) -> i64 {
        self.whole.iter().map(|w| w.0).chain(self.handlers.iter().map(|h| h.sp)).min().unwrap_or(0)
    }

    /// The parts of the memory that nothing is known about, with their sizes.
    fn gaps(&self) -> Vec<(i64, u8)> {
        let mut known: Vec<(i64, i64)> = self.words.iter().map(|w| (w.at, w.at + w.size as i64)).collect();
        known.sort_unstable();
        let mut all = vec![];
        for &(from, to) in &self.whole {
            let mut at = from;
            while at < to {
                if let Some(k) = known.iter().find(|k| k.0 <= at && at < k.1) {
                    at = k.1;
                    continue;
                }
                let next = known.iter().map(|k| k.0).find(|k| *k > at).unwrap_or(to).min(to);
                let size = [32, 16, 8, 4, 2, 1].into_iter().find(|n| at + n <= next).unwrap_or(1);
                all.push((at, size as u8));
                at += size
            }
        }
        all
    }
}

impl Gate {
    fn to(&self, kind: Kind) -> u64 {
        let n = match kind {
            Kind::Raise => 0,
            Kind::Step => 1,
            Kind::Back(k) => 2 + 4 * k,
            Kind::Resume(k) => 3 + 4 * k,
            Kind::Other(k) => 4 + 4 * k,
            Kind::Ask(k) => 5 + 4 * k,
            Kind::Stuck => 2 + 4 * self.what.handlers.len(),
        };
        self.first + n as u64
    }

    /// Carries the step out on the values of a stretch and returns where it goes on.
    pub fn carry_out(&self, b: &mut Build, p: &mut dyn Place, w: &dyn World, step: Step) -> End {
        let sp = p.reg(b, 4);
        match self.kind {
            Kind::Raise if self.what.lands.is_some() => self.land(b, p, sp),
            Kind::Raise => {
                for w in &self.what.words {
                    let v = value(b, p, sp, w.held, int(w.size));
                    let at = near(b, sp, w.at);
                    p.store(b, Mem::FLAT, at, v)
                }
                self.ask(b, p, sp, 0)
            }
            Kind::Step => self.step(b, p, w, step),
            Kind::Back(k) => match self.what.handlers[k].answers {
                Some((on, _)) => End::If(said(b, p, on), self.to(Kind::Resume(k)), self.to(Kind::Other(k))),
                None => End::Goto(self.to(Kind::Resume(k))),
            },
            Kind::Other(k) => match self.what.handlers[k].answers.filter(|_| k + 1 < self.what.handlers.len()) {
                Some((_, next)) => End::If(said(b, p, next), self.to(Kind::Ask(k + 1)), self.to(Kind::Stuck)),
                None => End::Goto(self.to(Kind::Stuck)),
            },
            Kind::Ask(k) => {
                let zero = b.with(Op::Add, sp, self.above(k.saturating_sub(1), b.f.bits) as u64);
                self.ask(b, p, zero, k)
            }
            Kind::Resume(k) => self.resume(b, p, sp, k),
            Kind::Stuck => {
                let at = self.at;
                End::Bad(match self.what.handlers.last() {
                    Some(h) => format!(
                        "the runs do not show what takes the exception at {at:#x} if the handler at {:#x} does not",
                        h.at
                    ),
                    None => format!("the runs do not show where the exception at {at:#x} leads then"),
                })
            }
        }
    }

    /// How far the stack pointer of the exception is above the one after a handler came back.
    fn above(&self, k: usize, bits: u32) -> i64 {
        let h = &self.what.handlers[k];
        BELOW - h.sp - bits as i64 / 8 - h.pops as i64
    }

    fn ask(&self, b: &mut Build, p: &mut dyn Place, zero: Val, k: usize) -> End {
        let h = &self.what.handlers[k];
        let (word, size) = (b.f.word(), b.f.bits as i64 / 8);
        let back = b.con(word, self.to(Kind::Back(k)));
        let top = near(b, zero, h.sp);
        p.store(b, Mem::FLAT, top, back);
        for (i, held) in h.stack.iter().enumerate() {
            let v = value(b, p, zero, *held, word);
            let at = near(b, zero, h.sp + size * (i as i64 + 1));
            p.store(b, Mem::FLAT, at, v)
        }
        let regs: Vec<(u8, Val)> = h.regs.iter().map(|(r, held)| (*r, value(b, p, zero, *held, word))).collect();
        clear(b, p);
        for (r, v) in regs {
            p.set_reg(b, r, v)
        }
        p.set_reg(b, 4, top);
        End::Goto(h.at)
    }

    fn resume(&self, b: &mut Build, p: &mut dyn Place, sp: Val, k: usize) -> End {
        let (word, zero) = (b.f.word(), b.with(Op::Add, sp, self.above(k, b.f.bits) as u64));
        let (mut regs, mut flags, mut next) = (vec![], None, None);
        for w in self.what.words.iter().filter(|w| w.back) {
            let mut load = |b: &mut Build| {
                let at = near(b, zero, w.at);
                p.load(b, Mem::FLAT, int(w.size), at)
            };
            match w.held {
                Held::Reg(r) => regs.push((r, load(b))),
                Held::Flags(_) => flags = Some(load(b)),
                Held::Code(_) => next = Some(load(b)),
                _ => {}
            }
        }
        for (r, v) in regs {
            let v = b.fit(v, word);
            p.set_reg(b, r, v)
        }
        for f in FLAGS {
            if let Some(v) = flags {
                let v = b.with(Op::Shr, v, f as u64);
                let v = b.trunc(v, Ty::I1);
                p.set_flag(b, f, v)
            }
        }
        match next {
            Some(v) => End::Jump(b.fit(v, word)),
            None => End::Bad(format!("the exception at {:#x} does not tell where the code goes on", self.at)),
        }
    }

    /// The function goes on in a frame of its own, like behind `__except`.
    fn land(&self, b: &mut Build, p: &mut dyn Place, sp: Val) -> End {
        let Some(l) = &self.what.lands else { return End::Goto(self.to(Kind::Stuck)) };
        let word = b.f.word();
        let regs: Vec<(u8, Val)> = l.regs.iter().map(|(r, held)| (*r, value(b, p, sp, *held, word))).collect();
        let top = b.with(Op::Add, sp, l.sp as u64);
        clear(b, p);
        let none = b.undef(p.full());
        for r in 0..6 {
            p.set_vec(b, r, none)
        }
        for (r, v) in regs {
            p.set_reg(b, r, v)
        }
        p.set_reg(b, 4, top);
        End::Goto(l.at)
    }

    /// The instruction itself. The exception comes with the address behind it, or with the target of a jump.
    fn step(&self, b: &mut Build, p: &mut dyn Place, w: &dyn World, step: Step) -> End {
        let bad =
            || End::Bad(format!("the trap flag is set for the instruction at {:#x}, which is not followed", self.at));
        let mut bytes = [0; 96];
        let n = w.code(self.at, &mut bytes);
        let i = Decoder::with_ip(b.f.bits, &bytes[..n], self.at, DecoderOptions::NONE).decode();
        let repeated = i.is_string_instruction() && (i.has_rep_prefix() || i.has_repne_prefix());
        let locks = i.has_lock_prefix() || i.mnemonic() == Mnemonic::Xchg && i.op0_kind() == OpKind::Memory;
        if i.is_invalid() || repeated || locks {
            return bad();
        }
        let (size, next) = step(b, p, self.at, &bytes[..n]);
        if matches!(i.mnemonic(), Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq) {
            // the trap flag is not followed, but the program finds it in the flags that it pushes
            let (at, ty) = (p.reg(b, 4), int(-i.stack_pointer_increment() as u8));
            let v = p.load(b, Mem::FLAT, ty, at);
            let v = b.with(Op::Or, v, 1 << TRAP);
            p.store(b, Mem::FLAT, at, v)
        }
        let on = self.at.wrapping_add(size as u64) & b.f.word().mask();
        let (here, stuck) = (self.to(Kind::Raise), self.to(Kind::Stuck));
        let to = |a: u64| if a == self.what.next { here } else { stuck };
        match next {
            Next::On if to(on) == here => End::Goto(here),
            Next::Jump(t) if target(b.f, t).is_some_and(|t| to(t) == here) => End::Goto(here),
            Next::If(c, t) if to(t) != to(on) => End::If(c, to(t), to(on)),
            _ => bad(),
        }
    }
}

impl Gates {
    pub fn new(bits: u32) -> Gates {
        // no program has memory there
        let base = if bits == 64 { 0x7f00_0000_0000_0000 } else { 0xffff_f000 };
        Gates { base, most: MOST_GATES[(bits == 32) as usize], ..Gates::default() }
    }

    pub fn at(&self, a: u64) -> Option<&Gate> {
        self.all.get(usize::try_from(a.checked_sub(self.base)?).ok()?)
    }

    /// Whether an exception was found that the program takes.
    pub fn any(&self) -> bool {
        !self.all.is_empty()
    }

    fn add(&mut self, at: u64, step: bool, what: Option<Raised>) -> Option<u64> {
        let fits = |r: &Raised| {
            let asked = r.handlers.len();
            asked <= MOST_ASKED && (asked > 0) != r.lands.is_some() && self.all.len() + 4 * asked + 3 <= self.most
        };
        let first = what.filter(fits).map(|what| {
            let (what, first) = (Rc::new(what), self.base + self.all.len() as u64);
            let steps =
                (0..what.handlers.len()).flat_map(|k| [Kind::Back(k), Kind::Resume(k), Kind::Other(k), Kind::Ask(k)]);
            for kind in [Kind::Raise, Kind::Step].into_iter().chain(steps).chain([Kind::Stuck]) {
                let own = self.base + self.all.len() as u64;
                self.all.push(Gate { kind, at, what: what.clone(), own, first })
            }
            first
        });
        self.of.insert((at, step), first);
        first
    }
}

/// Forgets what is below the stack pointer, because the system writes there.
fn forget_below(s: &mut State, low: i64, end: i64) {
    let page = end.div_euclid(64) * 64;
    s.drop_part(low - DEEP, page);
    s.forget(At::Stack(page), (end - page) as u32)
}

impl Walk<'_> {
    /// The first gate for an exception, if the runs show one.
    pub(super) fn gate(&mut self, at: u64, step: bool) -> Option<u64> {
        if let Some(a) = self.gates.of.get(&(at, step)) {
            return *a;
        }
        let what = self.w.raised(at, step);
        self.gates.add(at, step, what)
    }

    /// Goes on with what took the exception of an instruction in the runs. Nothing if they do not show that.
    pub(super) fn raise(&mut self, r: &mut Run, at: u64, s: State) -> Option<Tree> {
        let to = self.gate(at, false)?;
        Some(self.land(r, to, s))
    }

    /// The same for a jump to a constant address without code, if the runs show that exception for this address.
    pub(super) fn raise_at(&mut self, r: &mut Run, to: u64, s: State) -> Option<Tree> {
        let first = self.gate(r.from, false)?;
        let is_same = self.gates.at(first)?.what.next == to;
        is_same.then(|| self.land(r, first, s))
    }

    /// The same for the exception that follows the instruction at an address because of the trap flag.
    pub(super) fn raise_behind(&mut self, r: &mut Run, at: u64, s: State) -> Option<Tree> {
        let first = self.gate(at, true)?;
        let from = (r.from, content_of(self.nodes[r.n as usize].at));
        if self.needs.contents && self.w.content(Some(from), at) != Some(0) {
            let why = format!("the trap flag is set for the code at {at:#x}, which was another one when it ran");
            return Some(Tree::Lost(self.g.con(self.g.word, at), Box::new(s), why));
        }
        let to = self.gates.at(first)?.to(Kind::Step);
        Some(self.land(r, to, s))
    }

    /// Whether an access certainly raises an exception that the runs show: there is no memory for all of its bytes.
    pub(super) fn misses(&mut self, m: Mem, at: Val, bytes: u32, from: u64) -> bool {
        let Some(a) = self.g.number(at).filter(|_| m.space == Mem::FLAT.space) else { return false };
        !self.has_memory(a, bytes) && self.gate(from, false).is_some()
    }

    /// Whether there is memory for some bytes, which are in two pages at most.
    pub(super) fn has_memory(&mut self, a: u64, bytes: u32) -> bool {
        let w = self.w;
        let mut is_there = |a: u64| *self.gates.there.entry(a >> 12).or_insert_with(|| w.is_there(a));
        is_there(a) && is_there(a.saturating_add(bytes.max(1) as u64 - 1))
    }

    /// Whether an address belongs to no code that the output has: that of a gate, or of an instruction that only
    /// raises its exception.
    pub(super) fn is_hidden(&self, at: u64) -> bool {
        let raises = || matches!(self.gates.of.get(&(at, false)), Some(Some(_)));
        let mut live = self.nodes.iter().filter(|n| !n.dead);
        self.gates.at(at).is_some() || raises() && !live.any(|n| n.effects.iter().any(|e| e.0 == at))
    }

    /// The instructions that ran with the trap flag, which are a part of a gate and no code of their own.
    pub(super) fn stepped(&self) -> Vec<u64> {
        let live = self.nodes.iter().filter(|n| !n.dead).filter_map(|n| self.gates.at(n.at.0));
        live.filter(|g| g.kind == Kind::Step).map(|g| g.at).collect()
    }

    fn held_at(&mut self, s: &State, at: i64, ty: Ty) -> Option<Val> {
        match s.read(&mut self.g, &self.shared, At::Stack(at), ty) {
            Read::Is(v) => Some(v),
            Read::Memory => None,
        }
    }

    /// What the system leaves in a register or a part of the memory that nothing is known about. If the output needs
    /// it, the function is open.
    fn unknown(&mut self, g: &Gate, k: usize, ty: Ty) -> Val {
        let family = (g.first - self.gates.base) as u32 & 0xffff;
        self.g.leaf(Leaf::Out(0, UNKNOWN | family << 12 | k as u32 & 0xfff), ty)
    }

    /// Does the part of a step that has no values of its own. Returns why the code cannot be followed any further.
    pub(super) fn pass_gate(&mut self, at: u64, r: &mut Run) -> Option<String> {
        let g = self.gates.at(at)?.clone();
        match g.kind {
            Kind::Raise => self.put_aside(&g, r),
            Kind::Back(k) => self.take_back(&g, k, r),
            _ => None,
        }
    }

    /// Fills the memory of the system with what is not known, and puts away the registers that a handler does not
    /// get as a part of the context.
    fn put_aside(&mut self, g: &Gate, r: &mut Run) -> Option<String> {
        let zero = match self.g.inst(r.s.r[4]).op {
            Op::Stack(n) if room_of(n).is_none() && is_near(n) => n,
            _ => return Some(format!("the stack pointer at the exception at {:#x} is not known", g.at)),
        };
        if g.what.lands.is_some() {
            return None;
        }
        let (base, end) = (zero - BELOW, zero - self.g.free());
        let low = base + g.what.low();
        if self.shared.has(At::Stack(low), (end - low) as u32) {
            return Some(self.is_open_to_others(g));
        }
        if !self.w.windows() && self.rounds_otherwise(&r.s) {
            return Some(format!("a handler rounds numbers in another way than the code at {:#x}", g.at));
        }
        forget_below(&mut r.s, low, end);
        // arguments that nothing tells about
        let first = g.what.whole.iter().map(|w| w.0).min().unwrap_or(0);
        for (k, at) in (g.what.low()..first).step_by(self.word as usize).enumerate() {
            let v = self.unknown(g, ARGUMENTS + k, self.g.word);
            r.s.write(&self.g, At::Stack(base + at), v)
        }
        for (k, (at, size)) in g.what.gaps().into_iter().enumerate() {
            let v = self.unknown(g, k, any(size));
            r.s.write(&self.g, At::Stack(base + at), v)
        }
        for (k, at) in (0..ASIDE).step_by(32).enumerate() {
            let v = self.unknown(g, BEHIND + k, Ty::V256);
            r.s.write(&self.g, At::Stack(base + at), v)
        }
        let top = self.g.con(Ty::I8, r.s.top as u64);
        let all: Vec<Val> = r.s.v.iter().chain(r.s.more.iter()).copied().chain([top]).collect();
        for (i, v) in all.into_iter().enumerate().filter(|x| x.1 != Val::NONE) {
            r.s.write(&self.g, At::Stack(base + ASIDE + ROOM * i as i64), v)
        }
        None
    }

    /// Whether a control register for numbers is not what a program starts with, which is what a signal handler gets.
    fn rounds_otherwise(&self, s: &State) -> bool {
        let is_first = |k: usize| self.g.leaf_of(s.control(k).0) == Some(Leaf::Start([Slot::Control, Slot::Mxcsr][k]));
        !(is_first(0) && is_first(1))
    }

    /// Registers hold something where a handler or a frame starts, but nothing tells what. A function that uses it is
    /// open.
    pub(super) fn leave_unknown(&mut self, at: u64, s: &mut State) {
        let starts = |g: &&Gate| matches!(g.kind, Kind::Raise | Kind::Ask(_));
        let Some(g) = self.gates.at(at).filter(starts).cloned() else { return };
        let is_undef = |x: &Self, v: Val| v != Val::NONE && x.g.inst(v).op == Op::Undef;
        let hides_vectors = g.what.lands.is_none();
        for i in 0..16 {
            if is_undef(self, s.r[i]) {
                s.r[i] = self.unknown(&g, REGISTERS + i, self.g.word)
            }
            if hides_vectors || is_undef(self, s.v[i]) {
                s.v[i] = self.unknown(&g, REGISTERS + 16 + i, self.g.full)
            }
        }
        for i in 0..FLAGS.len() {
            if is_undef(self, s.f[i]) {
                s.f[i] = self.unknown(&g, REGISTERS + 32 + i, Ty::I1)
            }
        }
    }

    fn is_open_to_others(&self, g: &Gate) -> String {
        format!(
            "a function that is called can change the registers that the exception at {:#x} left on the stack",
            g.at
        )
    }

    /// Whether a handler left everything as it was that is not followed, and gives those registers back that only
    /// the function has.
    fn take_back(&mut self, g: &Gate, k: usize, r: &mut Run) -> Option<String> {
        let h = &g.what.handlers[k];
        let lost = |what: &str| Some(format!("the handler at {:#x} for the exception at {:#x} {what}", h.at, g.at));
        let Op::Stack(sp) = self.g.inst(r.s.r[4]).op else {
            return lost("comes back with a stack pointer that is not known");
        };
        let zero = sp + g.above(k, self.w.bits());
        let (base, end) = (zero - BELOW, zero - self.g.free());
        let own = self.g.con(self.g.word, g.own);
        if self.held_at(&r.s, base + h.sp, self.g.word) != Some(own) {
            return lost("comes back with another stack pointer");
        }
        let low = base + g.what.low();
        if self.shared.has(At::Stack(low), (end - low) as u32) {
            return Some(self.is_open_to_others(g));
        }
        let changes = "changes something in the context that is not followed";
        for (k, (at, size)) in g.what.gaps().into_iter().enumerate() {
            let v = self.unknown(g, k, any(size));
            if self.held_at(&r.s, base + at, any(size)) != Some(v) {
                return lost(changes);
            }
        }
        for w in g.what.words.iter().filter(|w| w.back) {
            let ty = int(w.size);
            let was = match w.held {
                Held::Is(n) => self.g.con(ty, n),
                Held::Stack(n) => self.g.op(Op::Stack(zero + n), self.g.word, &[]),
                Held::Near(n) => self.g.op(Op::Stack(base + n), self.g.word, &[]),
                Held::Reg(_) | Held::Flags(_) | Held::Code(_) => continue,
            };
            if self.held_at(&r.s, base + w.at, ty) != Some(was) {
                return lost(changes);
            }
        }
        for i in 0..16 {
            let Some(v) = self.held_at(&r.s, base + ASIDE + ROOM * i as i64, self.g.full) else { return lost(changes) };
            r.s.v[i] = v
        }
        for i in 0..MORE {
            let slot = Slot::of_more(i);
            let ty = self.g.slot_type(slot);
            let at = base + ASIDE + ROOM * (16 + i) as i64;
            let Some(v) = self.held_at(&r.s, at, ty) else { return lost(changes) };
            match slot {
                Slot::Real(_) => {}
                Slot::Control | Slot::Mxcsr if r.s.more[i] != v => return lost("changes how numbers are rounded"),
                Slot::Control | Slot::Mxcsr => {}
                _ => r.s.put(&self.g, slot, v),
            }
        }
        let top = self.g.con(Ty::I8, r.s.top as u64);
        if self.held_at(&r.s, base + ASIDE + ROOM * (16 + MORE) as i64, Ty::I8) != Some(top) {
            return lost("leaves numbers on the x87 stack");
        }
        None
    }

    /// The handler whose context the registers were loaded from, for a step that does this.
    pub(super) fn resumed(&self, at: u64) -> Option<(Gate, usize)> {
        let g = self.gates.at(at)?;
        match g.kind {
            Kind::Resume(k) => Some((g.clone(), k)),
            _ => None,
        }
    }

    /// Goes on where a context says. With the trap flag in it, the next exception follows after one instruction.
    pub(super) fn resume(&mut self, r: &mut Run, (g, k): (Gate, usize), to: Val, mut s: State) -> Result<Tree, Again> {
        let old = self.nodes[r.n as usize].state.r[4];
        let Op::Stack(sp) = self.g.inst(old).op else {
            return Ok(Tree::Lost(to, Box::new(s), "returns with a stack pointer that is not known".into()));
        };
        let zero = sp + g.above(k, self.w.bits());
        let word = g.what.words.iter().find(|w| w.back && matches!(w.held, Held::Flags(_)));
        let flags = word.and_then(|w| self.held_at(&s, zero - BELOW + w.at, int(w.size)));
        let known = flags.map(|v| self.g.bits(v));
        // a handler can put something on the stack of the function, above the place where that ends now
        let top = match self.g.inst(s.r[4]).op {
            Op::Stack(n) if room_of(n).is_none() && is_near(n) => n.min(zero),
            _ => zero,
        };
        let low = zero - BELOW + g.what.low();
        forget_below(&mut s, low, (top - self.g.free()).max(low));
        match known {
            Some(b) if b.zero >> TRAP & 1 == 1 => self.go(r, to, s, &How::Jump, 0),
            Some(b) if b.one >> TRAP & 1 == 1 => {
                let next = self.g.number(to).and_then(|a| self.raise_behind(r, a, s.clone()));
                let why = "a handler sets the trap flag, and the runs do not show what follows the next instruction";
                Ok(next.unwrap_or_else(|| Tree::Lost(to, Box::new(s), why.into())))
            }
            _ => Ok(Tree::Lost(to, Box::new(s), "whether a handler sets the trap flag is not known".into())),
        }
    }

    /// Names the handlers that the function contains now.
    pub(super) fn note_gates(&mut self) {
        let raised = |g: &&Gate| g.kind == Kind::Raise;
        let live = self.nodes.iter().filter(|n| !n.dead).filter_map(|n| self.gates.at(n.at.0)).filter(raised);
        let mut all: Vec<(u64, String)> = live
            .map(|g| {
                let to = match &g.what.lands {
                    Some(l) => format!("goes on at {:#x}", l.at),
                    None => {
                        let list: Vec<String> = g.what.handlers.iter().map(|h| format!("{:#x}", h.at)).collect();
                        format!("goes to the handler at {}", list.join(" and "))
                    }
                };
                (g.at, to)
            })
            .collect();
        all.sort();
        all.dedup();
        for (at, to) in all.iter().take(MOST_ASKED) {
            self.notes.push(format!("the exception at {at:#x} {to}, as it did in the runs"))
        }
        if let Some(n) = all.len().checked_sub(MOST_ASKED).filter(|n| *n > 0) {
            self.notes.push(format!("{n} more exceptions go where they went in the runs"))
        }
    }

    /// Names code that has other bytes at this moment than the function was recovered from.
    pub(super) fn note_contents(&mut self) {
        let nodes = self.nodes.iter().filter(|n| !n.dead && content_of(n.at) > 0);
        let all: BTreeSet<u64> = nodes.map(|n| n.at.0).collect();
        let list: Vec<String> = all.iter().take(MOST_ASKED).map(|a| format!("{a:#x}")).collect();
        if !list.is_empty() {
            let more = if all.len() > list.len() { " and other places" } else { "" };
            let list = list.join(", ");
            self.notes.push(format!(
                "the code at {list}{more} is followed as it was when it ran in the recorded calls, which is not what is \
                 there now. A call that writes other code there does something else"
            ))
        }
    }
}
