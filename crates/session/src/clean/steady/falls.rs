//! Exceptions in the recorded calls of a function: which functions of the program the system asked about each of them,
//! what they got, and where the program went on. That is described by registers and places, so that recovery can
//! carry it out for any input.

use super::super::scene::Scene;
use super::super::seen::{thread_of, word_at};
use super::super::world::is_there;
use super::{number_at, Replay, Still};
use pretend_core::code::Block;
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::Op;
use pretend_core::Cpu;
use pretend_form::brake::lock;
use pretend_os::event::What;
use pretend_os::machine::{Flow, Machine, Stop, Watcher};
use pretend_recover::world::{Handler, Held, Landing, Raised, Word};
use pretend_recover::Area;
use std::collections::{BTreeMap, HashSet};

/// By the instruction with the exception, and whether that only follows it because of the trap flag. Nothing if the
/// program took the exception in different ways, or in one that cannot be described.
pub type Falls = BTreeMap<(u64, bool), Option<Raised>>;

/// Instructions of one call.
const MOST_STEPS: u64 = 15_000_000;
const MOST_FALLS: usize = 4096;
/// Instructions that used memory which is not there at the moment of the scene.
const MOST_FINE: usize = 1 << 16;
/// Exceptions inside the handlers of others.
const MOST_OPEN: usize = 8;
/// The flags that recovery follows: CF, PF, AF, ZF, SF, DF and OF.
const FLAGS: u32 = 0xcd5;
/// Registers that functions of 64-bit Windows keep.
const KEPT: [u8; 8] = [3, 5, 6, 7, 12, 13, 14, 15];
/// How far above the stack pointer of an exception a frame can be that a handler gets.
const HIGHEST: u64 = 1 << 20;
/// How far an instruction can move the stack pointer that the trap flag stops after.
const MOVED: u64 = 16;
/// How far below the stack pointer a system puts the registers.
const LOWEST: u64 = 1 << 16;

type Number = (i64, u8);

/// How a system describes an exception, by offsets with sizes, and where recovery puts that.
struct Layout {
    /// The part of the context that is there.
    whole: (i64, i64),
    regs: &'static [Number],
    next: i64,
    flags: Number,
    /// Other numbers that the program goes on with.
    back: &'static [Number],
    more: &'static [Number],
    record: &'static [Number],
    record_size: i64,
    /// Places as in [`Word`]: the context, the record, the pointers to both, what only the system knows about a frame
    /// with its size, and the return address of a handler.
    context_at: i64,
    record_at: i64,
    pointers_at: i64,
    frame: (i64, i64),
    sp: i64,
}

/// `CONTEXT`, `EXCEPTION_RECORD` and `DISPATCHER_CONTEXT`.
static WIN64: Layout = Layout {
    whole: (0, 0x4d0),
    regs: &[
        (0x78, 0),
        (0x80, 1),
        (0x88, 2),
        (0x90, 3),
        (0x98, 4),
        (0xa0, 5),
        (0xa8, 6),
        (0xb0, 7),
        (0xb8, 8),
        (0xc0, 9),
        (0xc8, 10),
        (0xd0, 11),
        (0xd8, 12),
        (0xe0, 13),
        (0xe8, 14),
        (0xf0, 15),
    ],
    next: 0xf8,
    flags: (0x44, 4),
    back: &[
        (0x30, 4),
        (0x38, 2),
        (0x3a, 2),
        (0x3c, 2),
        (0x3e, 2),
        (0x40, 2),
        (0x42, 2),
        (0x48, 8),
        (0x50, 8),
        (0x58, 8),
        (0x60, 8),
        (0x68, 8),
        (0x70, 8),
    ],
    more: &[],
    record: &[(0, 4), (4, 4), (8, 8), (0x10, 8), (0x18, 4), (0x20, 8), (0x28, 8)],
    record_size: 0x98,
    context_at: -0x500,
    record_at: -0x5a0,
    pointers_at: -0x5b0,
    frame: (-0x600, 0x50),
    // the four words above it belong to the handler
    sp: -0x628,
};

static WIN32: Layout = Layout {
    whole: (0, 0x2cc),
    regs: &[(0x9c, 7), (0xa0, 6), (0xa4, 3), (0xa8, 2), (0xac, 1), (0xb0, 0), (0xb4, 5), (0xc4, 4)],
    next: 0xb8,
    flags: (0xc0, 4),
    back: &[
        (0, 4),
        (4, 4),
        (8, 4),
        (0xc, 4),
        (0x10, 4),
        (0x14, 4),
        (0x18, 4),
        (0x8c, 4),
        (0x90, 4),
        (0x94, 4),
        (0x98, 4),
        (0xbc, 4),
        (0xc8, 4),
    ],
    more: &[],
    record: &[(0, 4), (4, 4), (8, 4), (0xc, 4), (0x10, 4), (0x14, 4), (0x18, 4)],
    record_size: 0x50,
    context_at: -0x2d0,
    record_at: -0x320,
    pointers_at: -0x328,
    frame: (-0x340, 0x10),
    sp: -0x358,
};

/// `ucontext_t` and `siginfo_t`.
static LINUX64: Layout = Layout {
    whole: (0, 304),
    regs: &[
        (40, 8),
        (48, 9),
        (56, 10),
        (64, 11),
        (72, 12),
        (80, 13),
        (88, 14),
        (96, 15),
        (104, 7),
        (112, 6),
        (120, 5),
        (128, 3),
        (136, 2),
        (144, 0),
        (152, 1),
        (160, 4),
    ],
    next: 168,
    flags: (176, 8),
    back: &[(0, 8), (8, 8), (16, 8), (24, 4), (32, 8), (184, 8), (296, 8)],
    more: &[(192, 8), (200, 8), (208, 8), (216, 8)],
    record: &[(0, 4), (4, 4), (8, 4), (16, 8)],
    record_size: 128,
    context_at: -0x1b0,
    record_at: -0x80,
    pointers_at: 0,
    frame: (0, 0),
    sp: -0x1b8,
};

const REGS32: &[Number] = &[(36, 7), (40, 6), (44, 5), (48, 4), (52, 3), (56, 2), (60, 1), (64, 0)];
const MORE32: &[Number] = &[(68, 4), (72, 4), (104, 4)];

static LINUX32: Layout = Layout {
    whole: (0, 116),
    regs: REGS32,
    next: 76,
    flags: (84, 4),
    back: &[(0, 4), (4, 4), (8, 4), (12, 4), (16, 4), (20, 4), (24, 4), (28, 4), (32, 4), (80, 4), (92, 4), (108, 8)],
    more: MORE32,
    record: &[(0, 4), (4, 4), (8, 4), (12, 4)],
    record_size: 128,
    context_at: -0x78,
    record_at: -0xf8,
    pointers_at: 0,
    frame: (0, 0),
    sp: -0x108,
};

/// The older frame, which only has the registers. They are on the stack of the handler behind its argument. The
/// offsets are the same as in the other one.
static PLAIN32: Layout = Layout {
    whole: (20, 108),
    regs: REGS32,
    next: 76,
    flags: (84, 4),
    back: &[(20, 4), (24, 4), (28, 4), (32, 4), (80, 4), (92, 4)],
    more: MORE32,
    record: &[],
    record_size: 0,
    context_at: -0x10c,
    record_at: 0,
    pointers_at: 0,
    frame: (0, 0),
    sp: -0x100,
};

impl Layout {
    /// Where the stack pointer is in the context.
    fn sp_in(&self) -> i64 {
        self.regs.iter().find(|r| r.1 == 4).map_or(0, |r| r.0)
    }
}

/// What a function of the program got that the system asks, and how it can answer.
struct Asked {
    layout: &'static Layout,
    context: u64,
    /// The stack pointer in the context.
    was: u64,
    /// 0 if there is none.
    record: u64,
    regs: Vec<(u8, Held)>,
    stack: Vec<Held>,
    answers: Option<(u32, u32)>,
}

/// An exception whose handling goes on.
struct Open {
    by: u64,
    step: bool,
    /// The registers when it came.
    sp: u64,
    regs: [u64; 16],
    layout: Option<&'static Layout>,
    context: u64,
    raised: Raised,
    /// Return address and stack pointer of the handler that runs.
    inside: Option<(u64, u64)>,
    /// Where the context leads with the last answer, and the stack pointer there.
    goal: Option<(u64, u64)>,
    /// A handler did more than looking at the reason and its own stack.
    spoke: bool,
    /// The program did something that the description does not have.
    bad: bool,
}

struct Follow<'a> {
    s: &'a Scene,
    still: Still<'a>,
    /// The thread by its memory and by its number.
    thread: u64,
    id: u32,
    /// Return address and stack pointer of the call, and where its stack begins.
    back: u64,
    sp: u64,
    low: u64,
    mine: bool,
    area: Area,
    /// The last instruction that started, and the stack pointer before it.
    last: u64,
    depth: u64,
    logged: u64,
    open: Vec<Open>,
    out: Falls,
    /// Instructions that reached memory which the scene does not have.
    fine: HashSet<u64>,
}

/// What two exceptions of an instruction have in common. Nothing if the program took them in different ways.
fn common(mut a: Raised, b: &Raised) -> Option<Raised> {
    let is_number = |w: &Word| matches!(w.held, Held::Is(_) | Held::Code(_));
    if (a.next, &a.whole) != (b.next, &b.whole) || a.lands.is_some() != b.lands.is_some() {
        return None;
    }
    // a number that is not always the same becomes one that nothing is known about
    if a.words.iter().any(|w| !is_number(w) && !b.words.contains(w)) {
        return None;
    }
    a.words.retain(|w| b.words.contains(w));
    if let (Some(x), Some(y)) = (&mut a.lands, &b.lands) {
        if (x.at, x.sp) != (y.at, y.sp) {
            return None;
        }
        x.regs.retain(|r| y.regs.contains(r))
    }
    for (x, y) in a.handlers.iter_mut().zip(&b.handlers) {
        if (x.at, x.sp, &x.stack, x.pops, x.answers) != (y.at, y.sp, &y.stack, y.pops, y.answers) {
            return None;
        }
        x.regs.retain(|r| y.regs.contains(r))
    }
    let known = a.handlers.len();
    a.handlers.extend(b.handlers.iter().skip(known).cloned());
    Some(a)
}

fn note(out: &mut Falls, key: (u64, bool), new: Option<Raised>) {
    let new = match out.remove(&key) {
        Some(old) => old.zip(new).and_then(|(a, b)| common(a, &b)),
        None if out.len() >= MOST_FALLS => return,
        None => new,
    };
    out.insert(key, new);
}

/// A number, or an address that moves with the program.
fn number(s: &Scene, v: u64, size: u8) -> Held {
    if size as usize == s.word() && s.is_inside(v) {
        Held::Code(v)
    } else {
        Held::Is(v)
    }
}

/// Whether a read can see registers or flags in a context of 64-bit Windows.
fn sees_registers(context: u64, x: &Seen) -> bool {
    let at = x.at.wrapping_sub(context);
    let hits = |from: u64, to: u64| at < to && at.saturating_add(x.len as u64) > from;
    hits(0x44, 0x48) || hits(0x78, 0xf8) || hits(0x100, 0x4d0)
}

/// Whether the reason that Windows gives is the trap flag. An instruction of its own has the same reason.
fn is_traced(c: &Cpu, by: u64, code: u32) -> bool {
    let mut first = [0];
    c.peek(by, &mut first);
    matches!(code, 0x8000_0004 | 0x4000_001e) && first[0] != 0xf1
}

impl Follow<'_> {
    fn is_own(&self) -> bool {
        matches!(self.area, Area::Program | Area::Hidden)
    }

    /// Whether a function that starts now was called by the system for an exception with about this stack pointer.
    fn asked(&self, c: &Cpu, near: u64) -> Option<Asked> {
        let (r, sp, word) = (&c.regs.r, c.regs.sp(), self.s.word());
        let read = |at: u64| number_at(c, at, word);
        let arg = |n: usize| read(sp.wrapping_add((n * word) as u64));
        // the context has the stack pointer of the exception
        let of = |layout: &'static Layout, context: u64, record: u64| {
            let was = read(context.wrapping_add_signed(layout.sp_in()));
            let (regs, stack) = (vec![], vec![]);
            // on another stack the memory below the stack pointer would stay as it was
            let is_here = context < was && was - context < LOWEST && was.abs_diff(near) <= MOVED;
            is_here.then_some(Asked { layout, context, was, record, regs, stack, answers: None })
        };
        let frame = |a: &Asked, at: u64| {
            let far = at.wrapping_sub(a.was);
            (far < HIGHEST).then_some(Held::Stack(far as i64))
        };
        if self.s.windows {
            let l = if self.s.bits == 64 { &WIN64 } else { &WIN32 };
            let first = if self.s.bits == 64 { r[1] } else { arg(1) };
            let pointers = (read(first), read(first.wrapping_add(word as u64)));
            if let Some(mut a) = of(l, pointers.1, pointers.0) {
                // the address of both is the only argument, and a filter also gets the frame of its function
                a.answers = Some((u32::MAX, 0));
                let given = Held::Near(l.pointers_at);
                if self.s.bits == 64 {
                    a.regs = [(1, given)].into_iter().chain(frame(&a, r[2]).map(|f| (2, f))).collect()
                } else {
                    a.stack = vec![given]
                }
                return Some(a);
            }
            let (two, three) = if self.s.bits == 64 { (r[2], r[8]) } else { (arg(2), arg(3)) };
            let mut a = of(l, three, first)?;
            let all = [Held::Near(l.record_at), frame(&a, two)?, Held::Near(l.context_at), Held::Near(l.frame.0)];
            a.answers = Some((0, 1));
            if self.s.bits == 64 {
                a.regs = [1, 2, 8, 9].into_iter().zip(all).collect()
            } else {
                a.stack = all.to_vec()
            }
            return Some(a);
        }
        // the registers without a new value still are those of the exception
        let with = |new: &[(u8, Held)]| {
            let old = (0..if self.s.bits == 64 { 16 } else { 8 }).filter(|n| *n != 4 && !new.iter().any(|x| x.0 == *n));
            new.iter().copied().chain(old.map(|n| (n, Held::Reg(n)))).collect::<Vec<_>>()
        };
        if self.s.bits == 64 {
            let (record, context) = (Held::Near(LINUX64.record_at), Held::Near(LINUX64.context_at));
            let regs = with(&[(7, Held::Is(r[7])), (6, record), (2, context), (0, Held::Is(0))]);
            return of(&LINUX64, r[2], r[6]).map(|a| Asked { regs, ..a });
        }
        let sig = Held::Is(arg(1));
        if let Some(a) = of(&LINUX32, arg(3), arg(2)) {
            let (record, context) = (Held::Near(LINUX32.record_at), Held::Near(LINUX32.context_at));
            let regs = with(&[(0, sig), (2, record), (1, context)]);
            return Some(Asked { regs, stack: vec![sig, record, context], ..a });
        }
        let context = sp.wrapping_add_signed(PLAIN32.context_at - PLAIN32.sp);
        let regs = with(&[(0, sig), (2, Held::Is(0)), (1, Held::Is(0))]);
        of(&PLAIN32, context, 0).map(|a| Asked { regs, stack: vec![sig], ..a })
    }

    fn is_step(&self, c: &Cpu, by: u64, a: &Asked) -> bool {
        let number = |at: u64| number_at(c, a.record.wrapping_add(at), 4) as u32;
        let mut first = [0];
        c.peek(by, &mut first);
        match a.stack.first() {
            _ if self.s.windows => is_traced(c, by, number(0)),
            // SIGTRAP without any instruction for it
            Some(Held::Is(n)) if a.record == 0 => *n == 5 && !matches!(first[0], 0xcc | 0xcd | 0xf1),
            // TRAP_TRACE
            _ => (number(0), number(8)) == (5, 2),
        }
    }

    /// What the memory of the system holds, by what recovery knows.
    fn describe(&self, c: &Cpu, a: &Asked) -> Raised {
        let (l, word) = (a.layout, self.s.word() as u8);
        let read = |at: u64, (off, size): Number| number_at(c, at.wrapping_add_signed(off), size as usize);
        let next = read(a.context, (l.next, word));
        let flags = read(a.context, l.flags) as u32;
        let mut words = vec![];
        let mut put = |at: i64, size: u8, held: Held, back: bool| words.push(Word { at, size, held, back });
        for (at, r) in l.regs {
            put(l.context_at + at, word, Held::Reg(*r), true)
        }
        put(l.context_at + l.next, word, Held::Code(next), true);
        put(l.context_at + l.flags.0, l.flags.1, Held::Flags(flags & !FLAGS), true);
        for n in l.back {
            put(l.context_at + n.0, n.1, Held::Is(read(a.context, *n)), true)
        }
        for n in l.more {
            put(l.context_at + n.0, n.1, number(self.s, read(a.context, *n), n.1), false)
        }
        let mut whole = vec![(l.context_at + l.whole.0, l.context_at + l.whole.1)];
        if a.record != 0 {
            for n in l.record {
                put(l.record_at + n.0, n.1, number(self.s, read(a.record, *n), n.1), false)
            }
            whole.push((l.record_at, l.record_at + l.record_size))
        }
        if self.s.windows {
            whole.push((l.frame.0, l.frame.0 + l.frame.1));
            put(l.pointers_at, word, Held::Near(l.record_at), false);
            put(l.pointers_at + word as i64, word, Held::Near(l.context_at), false)
        }
        Raised { next, words, whole, ..Raised::default() }
    }

    /// Looks at the start of a block while an exception is handled.
    fn arrive(&mut self, c: &Cpu, pc: u64) {
        let Some(mut o) = self.open.pop() else { return };
        let (sp, word) = (c.regs.sp(), self.s.word());
        let is_goal = o.goal == Some((pc, sp));
        // only there the frame of a function is below the stack of its handlers
        let unwinds = self.s.windows && self.s.bits == 64;
        if unwinds && !is_goal && self.is_own() && sp >= o.sp {
            let lands = self.landed(c, pc, &o);
            note(&mut self.out, (o.by, o.step), lands);
            // what was open around it is over as well, and not by its own handlers
            while let Some(o) = self.open.pop_if(|o| sp >= o.sp) {
                note(&mut self.out, (o.by, o.step), None)
            }
            return;
        }
        if let Some((back, at)) = o.inside {
            if pc == back && sp > at {
                self.answered(c, &mut o, at)
            }
        } else if is_goal {
            let is_whole = !o.bad && !o.raised.handlers.is_empty();
            note(&mut self.out, (o.by, o.step), is_whole.then_some(o.raised));
            return;
        } else if self.is_own() {
            let known = o.layout.is_some();
            if let Some(a) = self.asked(c, o.sp).filter(|a| !known || a.context == o.context) {
                if !known {
                    o.raised = self.describe(c, &a);
                    (o.layout, o.context, o.sp) = (Some(a.layout), a.context, a.was);
                    o.step = self.is_step(c, o.by, &a)
                }
                let Asked { layout, regs, stack, answers, .. } = a;
                o.raised.handlers.push(Handler { at: pc, sp: layout.sp, regs, stack, pops: 0, answers });
                (o.inside, o.goal) = (Some((number_at(c, sp, word), sp)), None)
            }
        }
        self.open.push(o)
    }

    /// A handler came back that started with the stack pointer `at`.
    fn answered(&self, c: &Cpu, o: &mut Open, at: u64) {
        o.inside = None;
        let (Some(h), Some(l)) = (o.raised.handlers.last_mut(), o.layout) else { return };
        let (word, answer) = (self.s.word(), c.regs.r[0] as u32);
        h.pops = (c.regs.sp() - at).saturating_sub(word as u64) as u32;
        let read = |off: i64| number_at(c, o.context.wrapping_add_signed(off), word);
        match h.answers {
            Some((_, next)) if answer == next => {}
            Some((on, _)) if answer != on => o.bad = true,
            _ => o.goal = Some((read(l.next), read(l.sp_in()))),
        }
    }

    /// Nothing shows where an exception leads.
    fn give_up(&mut self, by: u64) {
        [false, true].into_iter().for_each(|step| note(&mut self.out, (by, step), None))
    }

    /// The function goes on in its own frame. What decided that must be the same for every input.
    fn landed(&self, c: &Cpu, pc: u64, o: &Open) -> Option<Raised> {
        let (r, sp) = (&c.regs.r, c.regs.sp());
        let is_same = |n: &u8| r[*n as usize] == o.regs[*n as usize];
        if o.spoke || sp >= self.sp || !KEPT.iter().all(is_same) {
            return None;
        }
        let regs = KEPT.iter().map(|n| (*n, Held::Reg(*n))).chain([(0, Held::Is(r[0]))]).collect();
        let lands = Landing { at: pc, sp: sp.wrapping_sub(o.sp) as i64, regs };
        Some(Raised { next: o.raised.next, lands: Some(lands), ..Raised::default() })
    }
}

impl Observer for Follow<'_> {
    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        if n == 0 {
            // the system below a program with 32 bits has code with 64 bits and a stack of its own
            self.mine = thread_of(c) == self.thread && c.regs.bits == self.s.bits;
            if self.mine {
                self.area = self.s.area(b.pc);
                if b.pc == self.back && c.regs.sp() > self.sp {
                    return true;
                }
                self.arrive(c, b.pc)
            }
        }
        if self.mine {
            (self.last, self.depth) = (b.insn_pc(n), c.regs.sp())
        }
        false
    }

    fn after(&mut self, _: &mut Cpu, _: &Op, seen: &[Seen]) {
        let is_own = self.is_own();
        if self.mine && is_own && self.fine.len() < MOST_FINE && seen.iter().any(|x| !is_there(self.s, x.at)) {
            self.fine.insert(self.last);
        }
        let (low, still) = (self.low, self.still);
        let Some(o) = self.open.last_mut().filter(|o| self.mine && (is_own || o.inside.is_some())) else { return };
        for x in seen {
            let on_stack = low <= x.at && x.at < o.sp;
            let is_quiet = if x.write {
                on_stack
            } else {
                on_stack && !sees_registers(o.context, x) || still(x.at, x.len as usize)
            };
            o.spoke |= !is_quiet;
            // code that is no handler, but does something
            o.bad |= x.write && !is_quiet && o.inside.is_none()
        }
    }
}

impl Watcher for Follow<'_> {
    fn system(&mut self, m: &mut Machine, _: &[Seen], _: &[Flow]) {
        let from = std::mem::replace(&mut self.logged, m.sys.log.len());
        let (mut fell, mut asked) = (false, false);
        for e in m.sys.log.since(from).filter(|e| e.thread == self.id) {
            match &e.what {
                What::Fault { handled, .. } => fell = *handled,
                What::Call { .. } => asked = true,
                _ => {}
            }
        }
        if let Some(o) = self.open.last_mut().filter(|o| asked && o.inside.is_some()) {
            o.spoke = true
        }
        if !fell || !self.mine {
            return;
        }
        if self.open.len() >= MOST_OPEN {
            return self.give_up(self.last);
        }
        let c = &*m.cpu;
        let mut regs = [0; 16];
        regs.copy_from_slice(&c.regs.r[..16]);
        let mut o = Open {
            by: self.last,
            step: false,
            sp: self.depth,
            regs,
            layout: None,
            context: 0,
            raised: Raised::default(),
            inside: None,
            goal: None,
            spoke: false,
            bad: false,
        };
        if self.s.windows && self.s.bits == 64 {
            // the system leaves the stack pointer at the context, and the record is behind that
            o.context = c.regs.sp();
            o.raised.next = number_at(c, o.context.wrapping_add_signed(WIN64.next), 8);
            o.sp = number_at(c, o.context.wrapping_add_signed(WIN64.sp_in()), 8);
            o.step = is_traced(c, o.by, number_at(c, o.context.wrapping_add(0x4f0), 4) as u32)
        }
        self.open.push(o)
    }
}

/// Whether an exception comes before a call ends at all, which compiled code tells in a short time.
fn is_raised(r: &Replay, m: &mut Machine, limit: u64) -> bool {
    let (sp, logged) = (m.cpu.regs.sp(), m.sys.log.len());
    let back = word_at(&mut m.cpu, sp);
    m.cpu.code.set_breaks(HashSet::from([back]));
    loop {
        m.pass = true;
        match m.run(limit) {
            Stop::Break if m.cpu.regs.at() == back && m.cpu.regs.sp() > sp => break,
            Stop::Break | Stop::Event | Stop::Watch { .. } | Stop::Ticks(_) if !r.brake.on() => {}
            _ => break,
        }
    }
    let mut new = m.sys.log.since(logged);
    new.any(|e| matches!(e.what, What::Fault { handled: true, .. }))
}

/// Follows one recorded call. Also returns the instructions that reached memory which the scene does not have.
fn follow(r: &Replay, call: usize, s: &Scene, still: Still) -> (Falls, HashSet<u64>) {
    let mut m = r.machine(call);
    let limit = m.cpu.icount.saturating_add(MOST_STEPS);
    if !is_raised(r, &mut m, limit) {
        lock(&r.idle).push(m);
        return Default::default();
    }
    m.restore(&r.calls[call].snap);
    m.cpu.code.set_breaks(HashSet::new());
    let sp = m.cpu.regs.sp();
    let mut f = Follow {
        s,
        still,
        thread: thread_of(&m.cpu),
        id: m.tid(),
        back: word_at(&mut m.cpu, sp),
        sp,
        low: m.cpu.mem.region(sp).map_or(0, |g| g.start),
        mine: true,
        area: Area::None,
        last: m.cpu.regs.at(),
        depth: sp,
        logged: m.sys.log.len(),
        open: vec![],
        out: Falls::new(),
        fine: HashSet::new(),
    };
    loop {
        m.pass = true;
        match m.run_watched(limit, &mut f) {
            Stop::Break | Stop::Event | Stop::Watch { .. } | Stop::Ticks(_) if !r.brake.on() => {}
            _ => break,
        }
    }
    lock(&r.idle).push(m);
    for o in std::mem::take(&mut f.open) {
        f.give_up(o.by)
    }
    (f.out, f.fine)
}

/// The exceptions of all recorded calls.
pub fn find(r: &Replay, s: &Scene, still: Still) -> Falls {
    let calls: Vec<usize> = (0..r.calls.len()).collect();
    let all = r.side_by_side(&calls, |call| Some(follow(r, *call, s, still)));
    let (mut out, mut fine) = (Falls::new(), HashSet::new());
    for (one, more) in all.into_iter().flatten() {
        one.into_iter().for_each(|(key, new)| note(&mut out, key, new));
        fine.extend(more)
    }
    // a handler can bring the memory that was missing, so the same access does not always raise an exception
    let is_full = fine.len() >= MOST_FINE;
    for (_, what) in out.iter_mut().filter(|x| !x.0 .1 && (is_full || fine.contains(&x.0 .0))) {
        *what = None
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};
    use crate::session::Session;
    use serde_json::json;
    use std::sync::Arc;

    const AT: u64 = 0x40_1040;
    /// xor edi, edi; mov eax, 60; syscall
    pub const EXIT: &[u8] = &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
    /// mov edi, 7; call 401040h; mov edi, 9; call 401040h, from 401019h on
    const CALLS: &[u8] = &[0xbf, 7, 0, 0, 0, 0xe8, 0x1d, 0, 0, 0, 0xbf, 9, 0, 0, 0, 0xe8, 0x13, 0, 0, 0];
    /// mov eax, 15; syscall
    const BACK: &[u8] = &[0xb8, 15, 0, 0, 0, 0x0f, 0x05];

    /// Runs a small program for 64-bit Linux to its end. Its parts are given with their places from 401000h on.
    pub fn tiny(parts: &[(usize, &[u8])]) -> (Engine, Session, Arc<Scene>) {
        let mut code = vec![0xcc; 0xc0];
        parts.iter().for_each(|(at, b)| code[*at..*at + b.len()].copy_from_slice(b));
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        (e, s, scene)
    }

    /// A program with a handler for a signal at 401080h that gets everything, and two calls of the function.
    fn handled(signal: u8, code: &[u8], handler: &[u8]) -> (Engine, Session, Arc<Scene>) {
        // mov eax, 13; mov edi, SIGNAL; mov esi, 4010a0h; xor edx, edx; mov r10d, 8; syscall
        let start: &[u8] = &[
            0xb8, 13, 0, 0, 0, 0xbf, signal, 0, 0, 0, 0xbe, 0xa0, 0x10, 0x40, 0, 0x31, 0xd2, 0x41, 0xba, 8, 0, 0, 0,
            0x0f, 0x05,
        ];
        // SA_RESTORER and SA_SIGINFO
        let action = [0x40_1080u64, 0x0400_0004, 0x40_1098, 0].map(u64::to_le_bytes).concat();
        let all =
            [(0, start), (25, CALLS), (45, EXIT), (0x40, code), (0x80, handler), (0x98, BACK), (0xa0, &action[..])];
        tiny(&all)
    }

    fn falls(s: &mut Session, scene: &Scene) -> Arc<Falls> {
        let tip = s.line.branch(0).tip();
        s.arrivals(tip, &[AT], 4).unwrap();
        let calls = s.clean.seen.all[&AT].clone();
        let r = Replay::new(calls, s.m.images.clone(), Default::default(), (2, super::super::Crew::new(4)), false);
        r.falls(scene, &|_, _| true)
    }

    fn is_same(s: &mut Session, scene: &Arc<Scene>) {
        let l = s.lifted(scene, AT).unwrap();
        assert!(l.open.is_empty() && l.f.natives.is_empty(), "{:?} {:?}", l.open, l.f.notes);
        assert!(l.f.notes.iter().any(|n| n.contains("goes to the handler at 0x401080")), "{:?}", l.f.notes);
        let text = s.compare(&l, l.code.as_ref().ok(), 0).unwrap().text();
        assert!(text.starts_with("same as the original in 2 calls of the run"), "{text}")
    }

    #[test]
    fn a_signal_handler_that_goes_on_behind_an_instruction() {
        // mov eax, edi; ud2; add eax, edi; ret
        let code = [0x89, 0xf8, 0x0f, 0x0b, 0x01, 0xf8, 0xc3];
        // add qword [rdx+168], 2; xor dword [rdx+144], 55h; ret
        let handler = [0x48, 0x83, 0x82, 0xa8, 0, 0, 0, 2, 0x83, 0xb2, 0x90, 0, 0, 0, 0x55, 0xc3];
        let (_e, mut s, scene) = handled(4, &code, &handler);
        let all = falls(&mut s, &scene);
        assert_eq!(all.len(), 1, "{all:x?}");
        let r = all[&(AT + 2, false)].clone().unwrap();
        assert_eq!((r.next, r.handlers.len(), r.lands.is_none()), (AT + 2, 1, true));
        let h = &r.handlers[0];
        assert_eq!((h.at, h.pops, h.answers), (0x40_1080, 0, None));
        assert!(h.regs.contains(&(7, Held::Is(4))) && r.words.iter().any(|w| w.held == Held::Reg(12) && w.back));
        is_same(&mut s, &scene)
    }

    #[test]
    fn a_signal_handler_that_clears_the_trap_flag() {
        // pushfq; or dword [rsp], 100h; popfq; lea eax, [rdi+1]; ret
        let code = [0x9c, 0x81, 0x0c, 0x24, 0, 1, 0, 0, 0x9d, 0x8d, 0x47, 1, 0xc3];
        // add dword [rdx+144], 10h; and dword [rdx+176], 0fffffeffh; ret
        let handler = [0x83, 0x82, 0x90, 0, 0, 0, 0x10, 0x81, 0xa2, 0xb0, 0, 0, 0, 0xff, 0xfe, 0xff, 0xff, 0xc3];
        let (_e, mut s, scene) = handled(5, &code, &handler);
        let all = falls(&mut s, &scene);
        assert_eq!(all.keys().copied().collect::<Vec<_>>(), [(AT + 9, true)]);
        is_same(&mut s, &scene)
    }

    #[test]
    fn an_access_that_a_handler_makes_possible_is_not_certain_to_fail() {
        // mov eax, [500000h]; munmap(500000h, 1000h); ret
        let code: &[u8] = &[
            0x8b, 4, 0x25, 0, 0, 0x50, 0, 0xb8, 11, 0, 0, 0, 0xbf, 0, 0, 0x50, 0, 0xbe, 0, 0x10, 0, 0, 0x0f, 0x05, 0xc3,
        ];
        // 401060h, where the handler jumps to: mmap(500000h, 1000h, 3, 32h); ret
        let maps: &[u8] = &[
            0xb8, 9, 0, 0, 0, 0xbf, 0, 0, 0x50, 0, 0xbe, 0, 0x10, 0, 0, 0xba, 3, 0, 0, 0, 0x41, 0xba, 0x32, 0, 0, 0,
            0x0f, 0x05, 0xc3,
        ];
        let (_e, mut s, scene) = handled(11, &[code, &[0xcc; 7], maps].concat(), &[0xeb, 0xde]);
        assert_eq!(falls(&mut s, &scene).get(&(AT, false)), Some(&None))
    }

    #[test]
    fn a_handler_that_does_not_come_back_is_not_followed() {
        // mov eax, edi; ud2; ret, and a handler that ends the program
        let (_e, mut s, scene) = handled(4, &[0x89, 0xf8, 0x0f, 0x0b, 0xc3], EXIT);
        let all = falls(&mut s, &scene);
        assert!(all.values().all(Option::is_none) && !all.is_empty(), "{all:x?}");
        let l = s.lifted(&scene, AT).unwrap();
        assert!(l.open.is_empty() && !l.f.natives.is_empty())
    }

    #[test]
    fn only_what_is_always_the_same_is_described() {
        let word = |at: i64, held: Held| Word { at, size: 8, held, back: true };
        let of = |n: u64, to: u64| {
            let (regs, stack) = (vec![(7, Held::Is(n)), (2, Held::Near(-8))], vec![]);
            let handler = Handler { at: to, sp: -32, regs, stack, pops: 0, answers: Some((1, 0)) };
            let words = vec![word(-16, Held::Reg(0)), word(-8, Held::Is(n))];
            Raised { next: 5, words, handlers: vec![handler], ..Raised::default() }
        };
        let both = common(of(1, 9), &of(2, 9)).unwrap();
        assert_eq!(
            (both.words, &both.handlers[0].regs[..]),
            (vec![word(-16, Held::Reg(0))], &[(2, Held::Near(-8))][..])
        );
        assert_eq!(common(of(1, 9), &of(1, 8)), None);
        // the first one did not take it in the second call
        let mut two = of(1, 9);
        two.handlers.push(of(1, 8).handlers.remove(0));
        assert_eq!(common(of(1, 9), &two).map(|r| r.handlers.len()), Some(2))
    }
}
