//! Conventions of functions from what their code does with the registers and the stack.

use super::abi::{conv_at, formatted, is_passed, library, never_returns, takes_format};
use super::scene::Scene;
use super::world::removes;
use crate::golang::{self, Role, Rules};
use iced_x86::{FlowControl, Instruction, InstructionInfoFactory, Mnemonic as M, OpAccess, OpKind, Register};
use pretend_core::code::FxMap;
use pretend_core::mem::W;
use pretend_form::brake::lock;
use pretend_recover::{effective, installs_handler, Area};
use pretend_ssa::abi::Conv;
use pretend_ssa::{Abi, Part, RegSet, Spot, Ty};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};

const MOST_STEPS: usize = 20_000;
const MOST_FUNCTIONS: usize = 20_000;
/// How often the result of one function may change while those it calls become known.
const MOST_CHANGES: u32 = 64;
const MOST_CASES: u64 = 1024;

/// What a function does with the registers and the stack of its caller.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Habits {
    pub params: BTreeSet<Spot>,
    /// Parameters in registers that some code reads. The others only go on to functions that are not known.
    pub reads: RegSet,
    pub keeps: RegSet,
    /// Registers with a new value at the end.
    pub gives: RegSet,
    /// Registers that one way back leaves as they were and another changes.
    pub leaves: RegSet,
    pub pops: u32,
    pub more: bool,
    pub returns: bool,
    /// It keeps to the convention of Go.
    go: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Guess {
    Sure(Habits),
    /// It leaves the stack pointer where no convention does, or changes where it goes back to, so it
    /// can only be followed.
    Odd,
    Unsure,
}

/// What was found about a function.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    guess: Guess,
    /// Offsets of the arguments on the stack that its code reads, if the rest is not certain.
    words: BTreeSet<i32>,
    /// Bytes that its returns remove from the stack.
    pops: Option<u32>,
}

impl From<Guess> for Found {
    fn from(guess: Guess) -> Found {
        Found { guess, words: BTreeSet::new(), pops: None }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Held {
    /// The value of this register at the entry, vectors from 16.
    Entry(u8),
    Stack(i64),
    Num(i64),
    /// An entry of a table with addresses at this place, 4 or 8 bytes each.
    Table(u64, u8),
    /// The same with this added.
    Case(u64, u64),
    /// All bits of a vector are 1.
    Ones,
    /// Left behind by a call that does not return it, so no function passes it on as a result.
    Lost,
    Other,
}

#[derive(Clone, PartialEq)]
struct State {
    r: [Held; 32],
    /// Mask registers that select every element.
    whole: u8,
    /// Registers that some way here has not touched, vectors from bit 16.
    old: u32,
    slots: BTreeMap<i64, Held>,
}

fn spot(n: u8) -> Spot {
    if n < 16 {
        Spot::Reg(n)
    } else {
        Spot::Vec(n - 16)
    }
}

impl State {
    /// The addresses on the stack that are only known on one of two ways.
    fn loses<'a>(&'a self, o: &'a State) -> impl Iterator<Item = i64> + 'a {
        let apart = self.r.iter().zip(&o.r).filter(|(a, b)| a != b).flat_map(|(a, b)| [*a, *b]);
        apart.filter_map(|h| if let Held::Stack(n) = h { Some(n) } else { None })
    }

    fn meet(&mut self, o: &State) -> bool {
        let old = self.clone();
        for (a, b) in self.r.iter_mut().zip(&o.r) {
            if a != b {
                *a = if *a == Held::Lost || *b == Held::Lost { Held::Lost } else { Held::Other }
            }
        }
        self.whole &= o.whole;
        self.slots.retain(|k, v| o.slots.get(k) == Some(v));
        self.old |= o.old;
        *self != old
    }
}

fn index(r: Register) -> Option<usize> {
    let f = r.full_register();
    if f.is_gpr() {
        Some(f.number())
    } else if r.is_vector_register() && r.number() < 16 {
        Some(16 + r.number())
    } else {
        None
    }
}

struct Look<'a> {
    s: &'a Scene,
    conv: Conv,
    /// The code comes from Go.
    go: bool,
    /// Registers that a function keeps of which nothing else is known.
    kept: RegSet,
    word: i64,
    at: u64,
    lookup: &'a dyn Fn(u64) -> Option<Found>,
    /// Functions it calls that were looked up.
    asked: BTreeSet<u64>,
    out: Habits,
    ends: Vec<(State, u32)>,
    odd: bool,
    /// Set to `odd` once something is not certain. The rest is only followed for the arguments.
    failed: Option<bool>,
    /// Registers whose first value was put on the stack, other than those that the caller wants back.
    spilled: BTreeSet<u8>,
    /// Others may know an address on the stack, so what is there may be read.
    shared: bool,
    /// Its own handler may go on in another place after an exception.
    catches: bool,
    /// The function that is called takes a format.
    format: bool,
    /// Registers that it may leave as they were.
    passes: RegSet,
    /// Its parameters in registers that nothing is known to read.
    unread: RegSet,
    /// Registers of AVX-512 that may have another value at the end.
    rare: RegSet,
    /// Addresses of arguments that it takes.
    pointed: BTreeSet<i64>,
    /// Words above the return address that a function of Go wrote so far.
    own: BTreeSet<i64>,
    /// The arguments in registers that it puts there before it starts again.
    put: Option<RegSet>,
    calls: bool,
    /// The arguments on the stack that it reads and the bytes that it removes, if its convention is not certain.
    words: BTreeSet<i32>,
    pops: Option<u32>,
    info: InstructionInfoFactory,
}

enum After {
    Next,
    Jump(Vec<u64>),
    End,
}

/// What is known about the functions of a scene that were looked at.
#[derive(Default)]
pub struct Known {
    list: Mutex<FxMap<u64, Found>>,
    go: OnceLock<Option<Rules>>,
}

pub type Guesses = Arc<Known>;

/// What the file says about its functions, if they come from Go.
fn rules(s: &Scene) -> Option<&Rules> {
    let read = || if s.bits == 64 { Rules::read(&s.file, s.module.0, s.shift) } else { None };
    s.guesses.go.get_or_init(read).as_ref()
}

/// Whether a program has code from Go, which has a convention of its own.
pub fn has_go(s: &Scene) -> bool {
    rules(s).is_some()
}

pub fn is_go(s: &Scene, at: u64) -> bool {
    rules(s).is_some_and(|r| r.has(at))
}

/// Whether a function moves the stack of its caller, which starts again behind the call.
pub fn grows(s: &Scene, at: u64) -> bool {
    matches!(rules(s).and_then(|r| r.role(at)), Some(Role::Grows { .. }))
}

/// Follows all paths of a function and of those it calls without running them. What functions that
/// call each other have in common grows from nothing until it no longer changes, so the order in
/// which they are asked for does not matter.
pub fn guess(s: &Scene, at: u64) -> Guess {
    found(s, at).guess
}

/// Offsets of the arguments on the stack that a function without a certain convention reads for sure.
pub fn words(s: &Scene, at: u64) -> BTreeSet<i32> {
    found(s, at).words
}

fn found(s: &Scene, at: u64) -> Found {
    let mut known = lock(&s.guesses.list);
    if let Some(g) = known.get(&at) {
        return g.clone();
    }
    let nothing = || Guess::Sure(Habits { keeps: RegSet::X86, ..Habits::default() }).into();
    let mut now: BTreeMap<u64, (Found, u32)> = BTreeMap::from([(at, (nothing(), 0))]);
    let mut users: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut work = BTreeSet::from([at]);
    while let Some(f) = work.pop_first() {
        let (mut g, asked) = one(s, f, &|a| known.get(&a).or_else(|| now.get(&a).map(|x| &x.0)).cloned());
        for a in asked.into_iter().filter(|a| !known.contains_key(a)) {
            users.entry(a).or_default().insert(f);
            if !now.contains_key(&a) {
                let room = now.len() < MOST_FUNCTIONS;
                now.insert(a, (if room { nothing() } else { given_up(s, a).into() }, 0));
                work.insert(if room { a } else { f });
            }
        }
        let e = now.get_mut(&f).unwrap();
        if e.1 >= MOST_CHANGES {
            g.guess = given_up(s, f);
            g.words.extend(&e.0.words)
        }
        if e.0 != g {
            *e = (g, e.1 + 1);
            work.extend(users.get(&f).into_iter().flatten())
        }
    }
    known.extend(now.into_iter().map(|(a, g)| (a, g.0)));
    known.get(&at).cloned().unwrap_or(Guess::Unsure.into())
}

/// What is left to say about a function that takes too long to follow.
fn given_up(s: &Scene, at: u64) -> Guess {
    if is_go(s, at) {
        Guess::Sure(any_of_go(s, at))
    } else {
        Guess::Unsure
    }
}

/// What the language says about every function of Go. The convention of the platform would be wrong for it.
fn any_of_go(s: &Scene, at: u64) -> Habits {
    let ends = rules(s).and_then(|r| r.role(at)) == Some(Role::Ends);
    let (keeps, gives, returns) = (golang::KEEPS, golang::GIVES, !ends && !s.last_called.contains(&at));
    Habits { keeps, gives, more: true, returns, go: true, ..Habits::default() }
}

/// What the functions have in common that a calculated call went to, if that is not what the platform says. The
/// next call may go to another one, so more arguments are possible.
pub fn calculated(s: &Scene, own: u64, went: &[u64]) -> Option<Abi> {
    if s.bits != 64 {
        return None;
    }
    let (c, go) = (conv_at(s, own), is_go(s, own));
    let usual = if go { golang::KEEPS } else { c.keeps() };
    let gives = if go { golang::GIVES } else { RegSet::new(1, 1) };
    let mut h = Habits { keeps: usual, gives, go, ..Habits::default() };
    for a in went.iter().filter(|a| s.area(**a) == Area::Program) {
        if let Guess::Sure(x) = guess(s, *a) {
            // one that never comes back says nothing about what is there after a call
            if x.returns {
                h.keeps = h.keeps.both(x.keeps)
            }
            h.reads = h.reads.either(x.reads)
        }
    }
    if go {
        // the object of a method and what often follows it, the goroutine, and the zeros
        h.reads = h.reads.either(RegSet::new(1 | 1 << 3 | 1 << 14, 1 << 15))
    } else {
        // a push of rax often only aligns the stack, and many instructions name a vector that they do not need
        let usual: RegSet = c.regs().iter().map(|n| Spot::Reg(*n)).chain([Spot::Reg(0)]).collect();
        h.reads = h.reads.without(usual.either(RegSet::new(0, u32::MAX)))
    }
    if !go && h.keeps == usual && h.reads.is_empty() {
        return None;
    }
    (h.params, h.more) = (h.reads.spots().collect(), true);
    Some(h.abi(c))
}

fn one(s: &Scene, at: u64, lookup: &dyn Fn(u64) -> Option<Found>) -> (Found, BTreeSet<u64>) {
    let rules = rules(s).filter(|r| r.has(at));
    let role = rules.and_then(|r| r.role(at));
    if let Some(Role::Grows { closure }) = role {
        return (Guess::Sure(Habits::growing(closure)).into(), BTreeSet::new());
    }
    let (conv, go) = (conv_at(s, at), rules.is_some());
    let mut l = Look {
        s,
        conv,
        go,
        kept: if go { golang::KEEPS } else { conv.keeps() },
        word: s.word() as i64,
        at,
        lookup,
        asked: BTreeSet::new(),
        out: Habits::default(),
        ends: vec![],
        odd: false,
        failed: None,
        spilled: BTreeSet::new(),
        shared: false,
        catches: s.catches.by.contains(&at),
        format: false,
        passes: RegSet::default(),
        unread: RegSet::default(),
        rare: RegSet::default(),
        pointed: BTreeSet::new(),
        own: BTreeSet::new(),
        put: None,
        calls: false,
        words: BTreeSet::new(),
        pops: None,
        info: InstructionInfoFactory::new(),
    };
    let done = l.walk();
    let is_own = |a: i64| l.own.contains(&(a.div_euclid(l.word) * l.word));
    l.out.more |= l.pointed.iter().any(|a| !is_own(*a));
    if go {
        let mut h = Habits { go, ..l.out };
        if let Some(put) = l.put {
            let known = h.reads.either(put);
            h.params.retain(|p| matches!(p, Spot::Stack(_)) || known.has(*p));
            h.params.extend(put.spots())
        }
        if l.calls {
            // every function relies on these
            h.params.extend([Spot::Reg(14), Spot::Vec(15)])
        }
        if done.is_none() {
            h = Habits { params: h.params, reads: h.reads, ..any_of_go(s, at) }
        }
        // code between the two conventions of Go changes them and sets them again
        h.keeps = h.keeps.either(golang::KEEPS);
        h.returns &= role != Some(Role::Ends);
        return (Guess::Sure(h).into(), l.asked);
    }
    if l.failed.unwrap_or(l.odd) {
        return (Guess::Odd.into(), l.asked);
    }
    if done.is_some() {
        return (Guess::Sure(l.out).into(), l.asked);
    }
    let words = l.out.params.iter().filter_map(|p| if let Spot::Stack(n) = p { Some(*n) } else { None }).collect();
    let pops = if s.bits == 32 { removes(s, at) } else { Some(0) };
    (Found { guess: Guess::Unsure, words, pops }, l.asked)
}

impl Look<'_> {
    fn walk(&mut self) -> Option<()> {
        let r = std::array::from_fn(|i| Held::Entry(i as u8));
        let mut start = State { r, old: u32::MAX, slots: BTreeMap::new(), whole: 0 };
        start.r[4] = Held::Stack(0);
        let mut seen: BTreeMap<u64, State> = BTreeMap::new();
        let mut work = vec![(self.at, start)];
        let mut steps = 0;
        while let Some((mut pc, mut s)) = work.pop() {
            loop {
                match seen.get_mut(&pc) {
                    Some(old) => {
                        old.loses(&s).for_each(|n| self.shares(n));
                        if !old.meet(&s) {
                            break;
                        }
                        s = old.clone()
                    }
                    None => drop(seen.insert(pc, s.clone())),
                }
                steps += 1;
                if steps > MOST_STEPS {
                    self.fail();
                    return None;
                }
                let mut b = [0; 15];
                let n = if self.s.area(pc) == Area::Program { self.s.mem.peek(pc, &mut b) } else { 0 };
                let i = effective(self.s.bits, &b[..n], pc);
                let after = if i.is_invalid() { None } else { self.step(&i, &mut s) };
                let Some(after) = after else {
                    self.fail();
                    break;
                };
                if i.flow_control() == FlowControl::Next {
                    self.touch(&i, &mut s)
                }
                match after {
                    After::Next => pc = i.next_ip(),
                    After::Jump(list) => {
                        work.extend(list.into_iter().map(|t| (t, s.clone())));
                        break;
                    }
                    After::End => break,
                }
            }
        }
        if self.failed.is_some() {
            return None;
        }
        self.finish()
    }

    fn fail(&mut self) {
        self.failed.get_or_insert(self.odd);
    }

    /// Nothing is known about the function that is called next.
    fn forget(&mut self) {
        (self.format, self.passes, self.unread) = (false, RegSet::default(), RegSet::default());
        (self.words, self.pops) = (BTreeSet::new(), None)
    }

    /// Notes the registers that an instruction writes.
    fn touch(&mut self, i: &Instruction, s: &mut State) {
        // without an operand only the upper parts of all vector registers are cleared
        let all = i.op_count() > 0;
        // what it loads is not in the list of the registers that it uses
        if matches!(i.mnemonic(), M::Xrstor | M::Xrstor64 | M::Xrstors | M::Xrstors64) {
            self.rare = RegSet::RARE
        }
        for u in self.info.info(i).used_registers() {
            let (r, a) = (u.register(), u.access());
            if let (Some(n), OpAccess::Write | OpAccess::ReadWrite) = (index(r), a) {
                if s.r[n] == Held::Entry(n as u8) {
                    s.old |= 1 << n
                } else if all || n < 16 {
                    s.old &= !(1 << n)
                }
            }
            if !matches!(a, OpAccess::Read | OpAccess::CondRead) {
                match r.number() as u8 {
                    n if r.is_k() => self.rare.add(Spot::Mask(n)),
                    n @ 16.. if r.is_vector_register() => self.rare.add(Spot::Vec(n)),
                    _ => {}
                }
            }
        }
    }

    /// Others may know an address on the stack from here on, so what is there may be read.
    fn shares(&mut self, at: i64) {
        self.shared = true;
        self.points(at)
    }

    fn points(&mut self, at: i64) {
        if at >= self.first_param() {
            self.pointed.insert(at);
        }
    }

    fn finish(&mut self) -> Option<()> {
        if self.shared {
            for n in std::mem::take(&mut self.spilled) {
                self.uses(Held::Entry(n))
            }
        }
        let results = if self.go { golang::GIVES } else { RegSet::new(1 | 1 << 2, 1 | 1 << 1) };
        let mut back = vec![];
        for (e, _) in &self.ends {
            let is_new = |n: &u8| results.has(spot(*n)) && e.r[*n as usize] != Held::Entry(*n);
            back.extend((0..32u8).filter(is_new).map(|n| e.r[n as usize]))
        }
        for h in back {
            match h {
                // what it gives back as it came is an argument too
                Held::Entry(_) => self.uses(h),
                // its caller can find the arguments with the address of one
                Held::Stack(n) => self.points(n),
                _ => {}
            }
        }
        // without a return the way back may only be behind the handler
        let Some((first, pops)) = self.ends.first().cloned() else { return (!self.catches).then_some(()) };
        self.out.returns = true;
        self.out.pops = pops;
        if self.ends.iter().any(|e| e.1 != pops) {
            return None;
        }
        let mut all = first;
        for e in &self.ends[1..] {
            all.meet(&e.0);
        }
        for n in 0..32u8 {
            match all.r[n as usize] {
                h if h == Held::Entry(n) || n == 4 => self.out.keeps.add(spot(n)),
                Held::Lost => {}
                _ => self.out.gives.add(spot(n)),
            }
        }
        let old = self.ends.iter().fold(0, |n, e| n | e.0.old);
        let old: RegSet = (0..32u8).filter(|n| old >> n & 1 != 0).map(spot).collect();
        self.out.leaves = old.without(self.out.keeps);
        self.out.keeps = self.out.keeps.either(RegSet::RARE.without(self.rare));
        if self.s.bits == 32 {
            for m in [&mut self.out.keeps, &mut self.out.gives, &mut self.out.leaves] {
                *m = m.without(RegSet::new(0xff00, 0))
            }
        }
        Some(())
    }

    fn uses(&mut self, h: Held) {
        match h {
            Held::Entry(n) => {
                self.out.params.insert(spot(n));
                self.out.reads.add(spot(n))
            }
            Held::Stack(n) => self.shares(n),
            _ => {}
        }
    }

    /// Offset of a memory operand from the stack pointer at the entry.
    fn place(&self, i: &Instruction, s: &State) -> Option<Result<i64, ()>> {
        let of = |r: Register| index(r).map_or(Held::Other, |n| s.r[n]);
        if i.is_ip_rel_memory_operand() || !matches!(i.segment_prefix(), Register::None | Register::SS | Register::DS) {
            return None;
        }
        let d = if self.word == 4 { i.memory_displacement32() as i32 as i64 } else { i.memory_displacement64() as i64 };
        let scale = i.memory_index_scale() as i64;
        match (of(i.memory_base()), of(i.memory_index())) {
            (Held::Stack(n), Held::Num(k)) => Some(Ok(n.wrapping_add(d).wrapping_add(k.wrapping_mul(scale)))),
            (Held::Stack(n), _) if i.memory_index() == Register::None => Some(Ok(n.wrapping_add(d))),
            (Held::Stack(_), _) | (_, Held::Stack(_)) => Some(Err(())),
            _ => None,
        }
    }

    /// Where an address on the stack is without its lowest bits. The arguments of the function count as aligned to
    /// every size. That is one of the cases that can happen, and the function does the same in all of them.
    fn aligned(&self, i: &Instruction, s: &State) -> Option<i64> {
        const LARGEST: i64 = 4096;
        let Held::Stack(n) = s.r[index(i.op0_register())?] else { return None };
        let whole = is_number(i) && i.op0_register().size() as i64 == self.word;
        let k = whole.then(|| i.immediate(1) as i64).map(|k| if self.word == 4 { k as i32 as i64 } else { k })?;
        let unit = (-LARGEST..0).contains(&k) && (-k).count_ones() == 1;
        unit.then(|| (n.wrapping_sub(self.word) & k).wrapping_add(self.word))
    }

    fn first_param(&self) -> i64 {
        if self.conv == Conv::Win64 {
            0x28
        } else {
            self.word
        }
    }

    fn reads_stack(&mut self, s: &State, at: i64, len: i64) {
        let mut a = at.div_euclid(self.word) * self.word;
        while a < at + len {
            // a function of Go also has a place there for what it puts away itself
            let is_put = s.slots.contains_key(&a) || self.own.contains(&a);
            if a >= self.first_param() && a < 0x1000 && !is_put {
                self.out.params.insert(Spot::Stack(a as i32));
            }
            a += self.word
        }
    }

    fn write_stack(&mut self, s: &mut State, at: i64, len: i64, h: Held) {
        match h {
            // what Go puts anywhere else than in the place of the argument is only put away
            Held::Entry(n) if !self.kept.has(spot(n)) && (!self.go || at >= self.word) => {
                self.spilled.insert(n);
            }
            Held::Stack(n) => self.shares(n),
            _ => {}
        }
        if self.go {
            let first = at.div_euclid(self.word) * self.word;
            self.own.extend((first..at + len).step_by(self.word as usize).filter(|a| *a >= self.word))
        }
        s.slots.retain(|k, v| {
            let size = if matches!(v, Held::Entry(16..)) { 16 } else { self.word };
            *k + size <= at || *k >= at + len
        });
        let mut a = at;
        while a + self.word <= at + len {
            s.slots.insert(a, if a == at { h } else { Held::Other });
            a += self.word
        }
    }

    /// The convention of a function and whether it comes back. Nothing if its code belongs to this one.
    fn callee(&mut self, to: u64) -> Option<(Option<Abi>, bool)> {
        self.forget();
        if let Some(slot) = self.s.slot_for(to) {
            return Some(self.library(slot));
        }
        if let Some((l, n)) = self.s.import_name(to) {
            self.format = takes_format(&n);
            return Some((library(&l, &n, self.s.bits, self.s.windows), !never_returns(&n)));
        }
        if let Some(name) = self.s.recognized.get(&to) {
            self.format = takes_format(name);
            if let Some(a) = library("", name, self.s.bits, self.s.windows) {
                return Some((Some(a), !never_returns(name)));
            }
        }
        self.asked.insert(to);
        let found = (self.lookup)(to);
        if let Some(f) = &found {
            (self.words, self.pops) = (f.words.clone(), f.pops)
        }
        Some(match found.map(|f| f.guess) {
            Some(Guess::Sure(h)) => {
                self.passes = h.leaves;
                self.unread = h.unread();
                (Some(h.abi(self.conv)), h.returns)
            }
            Some(Guess::Odd) if self.s.bits == 64 && !self.s.known.contains_key(&to) => {
                // what comes after the call may never run
                self.odd = true;
                (None, false)
            }
            // the first look at a function that calls new ones is repeated
            None => (None, false),
            Some(Guess::Unsure) => (None, !self.s.last_called.contains(&to)),
            _ => (None, true),
        })
    }

    fn library(&mut self, slot: u64) -> (Option<Abi>, bool) {
        self.forget();
        let Some((l, n)) = self.s.import_name(slot) else { return (None, true) };
        self.format = takes_format(&n);
        (library(&l, &n, self.s.bits, self.s.windows), !never_returns(&n))
    }

    /// The effect of a call. Returns whether it comes back.
    fn call(&mut self, s: &mut State, abi: Option<Abi>, returns: bool) -> Option<bool> {
        let (c, known) = (self.conv, abi.is_some());
        let sp = match s.r[4] {
            Held::Stack(sp) if known || self.s.bits == 64 || !returns => sp,
            sp @ (Held::Stack(_) | Held::Lost) => {
                self.fail();
                for n in (0..32u8).filter(|n| !self.kept.has(spot(*n))) {
                    s.r[n as usize] = Held::Lost
                }
                s.r[4] = match (sp, self.pops) {
                    (Held::Stack(sp), Some(n)) => Held::Stack(sp + n as i64),
                    _ => Held::Lost,
                };
                return Some(returns);
            }
            _ => return None,
        };
        let kept = self.kept;
        self.calls = true;
        let abi = abi.unwrap_or_else(|| Abi { keeps: kept, more: true, ..Abi::default() });
        self.rare = self.rare.either(RegSet::RARE.without(abi.keeps));
        let mut given: Vec<Held> = vec![];
        let mut unread = vec![];
        for p in &abi.params {
            match p.at {
                Spot::Reg(n) if self.unread.has(p.at) => unread.push(s.r[n as usize & 15]),
                Spot::Vec(n) if self.unread.has(p.at) => unread.push(s.r[16 + (n as usize & 15)]),
                Spot::Reg(n) => given.push(s.r[n as usize & 15]),
                Spot::Vec(n) => given.push(s.r[16 + (n as usize & 15)]),
                // the return address is not on the stack yet
                Spot::Stack(n) => given.extend(s.slots.get(&(sp + n as i64 - self.word))),
                _ => {}
            }
        }
        if abi.more {
            let fixed = abi.params.iter().filter(|p| p.at != Spot::Reg(0)).count();
            let text = given.get(fixed.wrapping_sub(1)).copied();
            let more = match text {
                Some(Held::Num(a)) if known && !self.go => formatted(self.s, a as u64, self.format),
                _ => None,
            };
            let vectors = match c {
                _ if self.s.bits == 32 => 0,
                // functions with a variable number of arguments look for them in the general registers
                Conv::Win64 if known => 0,
                _ => c.regs().len().min(4),
            };
            let regs: &[u8] = if self.go { &golang::ARGS } else { c.regs() };
            let all = regs.iter().map(|n| (Spot::Reg(*n), s.r[*n as usize]));
            let all = all.chain((0..vectors).map(|n| (Spot::Vec(n as u8), s.r[16 + n])));
            let far = |k: &i64| *k >= sp && *k < sp + 12 * self.word;
            // the return address is not on the stack yet
            let stack = s.slots.iter().filter(|x| far(x.0)).map(|x| (Spot::Stack((x.0 - sp + self.word) as i32), *x.1));
            let real = |at: Spot| more.is_none_or(|n| is_passed(at, c, fixed, n));
            let to = if more.is_some() { &mut given } else { &mut unread };
            to.extend(all.chain(stack).filter(|x| real(x.0)).map(|x| x.1))
        }
        let given = given.into_iter().map(|h| (h, true)).chain(unread.into_iter().map(|h| (h, false)));
        for (h, read) in given {
            // saved registers may lie on top of the stack
            let saved = matches!(h, Held::Entry(n) if n < 16 && kept.has(Spot::Reg(n)));
            if known && !abi.more || !saved {
                match h {
                    Held::Entry(n) if !read => drop(self.out.params.insert(spot(n))),
                    _ => self.uses(h),
                }
            }
            if matches!(h, Held::Stack(n) if n > 0) {
                self.out.more = true
            }
        }
        for n in 0..32u8 {
            let at = spot(n);
            if n != 4 && !abi.keeps.has(at) {
                let given = !known || abi.rets.iter().any(|p| p.at == at);
                s.r[n as usize] = if given { Held::Other } else { Held::Lost };
                if !self.passes.has(at) {
                    s.old &= !(1 << n)
                }
            }
        }
        s.r[4] = Held::Stack(sp + abi.pops as i64);
        if self.conv == Conv::Win64 {
            self.write_stack(s, sp, 32, Held::Other)
        }
        Some(returns)
    }

    fn leaves(&mut self, s: &State, pops: u32) -> Option<()> {
        if s.r[4] != Held::Stack(0) || s.slots.contains_key(&0) {
            self.odd = matches!(s.r[4], Held::Stack(_) | Held::Other);
            return None;
        }
        if self.ends.len() > 256 {
            return None;
        }
        self.ends.push((s.clone(), pops));
        Some(())
    }

    fn goes(&mut self, s: &mut State, to: u64) -> Option<After> {
        let other = self.s.area(to) != Area::Program
            || self.s.slot_for(to).is_some()
            || to != self.at && (self.s.is_start(to) || self.s.import_name(to).is_some());
        if !other {
            return Some(After::Jump(vec![to]));
        }
        if self.s.area(to) == Area::Hidden {
            return None;
        }
        let (abi, returns) = self.callee(to)?;
        self.tail(s, abi, returns)
    }

    fn tail(&mut self, s: &mut State, abi: Option<Abi>, returns: bool) -> Option<After> {
        if s.r[4] != Held::Stack(0) {
            return None;
        }
        // the arguments of the callee are those of this function
        for p in abi.iter().flat_map(|a| &a.params) {
            if let Spot::Stack(n) = p.at {
                if !s.slots.contains_key(&(n as i64)) {
                    self.out.params.insert(p.at);
                }
            }
        }
        for n in std::mem::take(&mut self.words) {
            if !s.slots.contains_key(&(n as i64)) {
                self.out.params.insert(Spot::Stack(n));
            }
        }
        let pops = abi.as_ref().map_or(0, |a| a.pops);
        self.out.more |= abi.as_ref().is_none_or(|a| a.more);
        s.r[4] = Held::Stack(self.word);
        let back = self.call(s, abi, returns)?;
        s.r[4] = Held::Stack(0);
        if back {
            self.leaves(s, pops)?
        }
        Some(After::End)
    }

    /// Code that a pointer leads to which the program cannot change.
    fn pointer(&self, i: &Instruction) -> Option<u64> {
        let (at, size) = (i.memory_displacement64(), self.word as usize);
        let mut b = [0; 8];
        let whole = i.op0_kind() == OpKind::Memory && self.s.mem.peek(at, &mut b[..size]) == size;
        let to = u64::from_le_bytes(b);
        (whole && self.s.rights(at, size) & W == 0 && self.s.area(to) == Area::Program).then_some(to)
    }

    /// The entry of a table that an instruction reads: a constant and an index that is not known.
    fn entry(&self, i: &Instruction, s: &State) -> Option<Held> {
        let of = |r: Register| index(r).map(|n| s.r[n]);
        let size = i.memory_size().size() as u8;
        let d = if self.word == 4 { i.memory_displacement32() as u64 } else { i.memory_displacement64() };
        let at = match (of(i.memory_base()), of(i.memory_index())) {
            (Some(Held::Num(b)), Some(_)) => (b as u64).wrapping_add(d),
            (None, Some(_)) if i.memory_base() == Register::None => d,
            (Some(Held::Num(b)), None) if i.memory_index() == Register::None => (b as u64).wrapping_add(d),
            _ => return None,
        };
        (size == 4 || size == 8).then_some(Held::Table(at, size))
    }

    /// The targets of a jump through a table.
    fn cases(&self, i: &Instruction, s: &State) -> Option<Vec<u64>> {
        let h = match i.op0_kind() {
            OpKind::Register => s.r[index(i.op0_register())?],
            _ => self.entry(i, s)?,
        };
        let (table, size, add) = match h {
            Held::Table(t, n) if n as i64 == self.word => (t, n as u64, None),
            Held::Case(t, add) => (t, 4, Some(add)),
            _ => return None,
        };
        let end = self.s.end_of(self.at).unwrap_or(self.at + 0x10000);
        let mut out = vec![];
        for k in 0..MOST_CASES {
            let mut b = [0; 8];
            if self.s.mem.peek(table + k * size, &mut b[..size as usize]) < size as usize {
                break;
            }
            let v = match add {
                None => u64::from_le_bytes(b),
                Some(a) => a.wrapping_add(i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64 as u64),
            };
            if v < self.at || v >= end {
                break;
            }
            if !out.contains(&v) {
                out.push(v)
            }
        }
        (!out.is_empty()).then_some(out)
    }

    fn step(&mut self, i: &Instruction, s: &mut State) -> Option<After> {
        let word = self.word;
        self.catches |= self.s.bits == 32 && installs_handler(i);
        match i.flow_control() {
            FlowControl::Next => {}
            FlowControl::Return => {
                if !matches!(i.mnemonic(), M::Ret) {
                    return None;
                }
                let pops = if i.op_count() > 0 { i.immediate16() as u32 } else { 0 };
                self.leaves(s, pops)?;
                return Some(After::End);
            }
            FlowControl::ConditionalBranch => {
                let to = i.near_branch_target();
                if i.mnemonic() == M::Loop || i.mnemonic() == M::Jrcxz || i.mnemonic() == M::Jecxz {
                    self.uses(s.r[1]);
                }
                return match self.goes(&mut s.clone(), to) {
                    Some(After::Jump(mut l)) => {
                        l.push(i.next_ip());
                        Some(After::Jump(l))
                    }
                    Some(_) => Some(After::Next),
                    None => {
                        self.fail();
                        Some(After::Next)
                    }
                };
            }
            FlowControl::UnconditionalBranch => return self.goes(s, i.near_branch_target()),
            FlowControl::Call => {
                if i.op0_kind() == OpKind::FarBranch16 || i.op0_kind() == OpKind::FarBranch32 {
                    return None;
                }
                let to = i.near_branch_target();
                if to == i.next_ip() || self.s.area(to) == Area::None {
                    return None;
                }
                if self.s.area(to) == Area::Hidden {
                    self.fail();
                    self.forget();
                    return self.call(s, None, true).map(|_| After::Next);
                }
                let (abi, returns) = self.callee(to)?;
                if self.go && grows(self.s, to) {
                    // the caller starts again behind this call and gets all its arguments back
                    let put = |x: (&i64, &Held)| match x {
                        (a, Held::Entry(n)) if *a >= word => Some(spot(*n)),
                        _ => None,
                    };
                    let all: RegSet = s.slots.iter().filter_map(put).collect();
                    self.put = Some(self.put.unwrap_or_default().either(all))
                }
                return Some(if self.call(s, abi, returns)? { After::Next } else { After::End });
            }
            FlowControl::IndirectCall | FlowControl::IndirectBranch => {
                let direct = i.is_ip_rel_memory_operand()
                    || i.memory_base() == Register::None && i.memory_index() == Register::None;
                let slot = (i.op0_kind() == OpKind::Memory && direct).then(|| i.memory_displacement64());
                let slot = slot.filter(|a| self.s.is_slot(*a));
                self.forget();
                let (abi, returns) = slot.map_or((None, true), |a| self.library(a));
                if slot.is_none() {
                    if let Some(Ok(a)) = self.place(i, s) {
                        self.reads_stack(s, a, word);
                        s.slots.get(&a).copied().into_iter().for_each(|h| self.uses(h))
                    }
                    if i.op0_kind() == OpKind::Register {
                        self.uses(index(i.op0_register()).map_or(Held::Other, |n| s.r[n]))
                    }
                    [i.memory_base(), i.memory_index()]
                        .iter()
                        .for_each(|r| self.uses(index(*r).map_or(Held::Other, |n| s.r[n])));
                }
                if i.flow_control() == FlowControl::IndirectBranch {
                    if slot.is_none() {
                        if let Some(to) = self.pointer(i).filter(|_| direct) {
                            return self.goes(s, to);
                        }
                        return match self.cases(i, s) {
                            Some(list) => Some(After::Jump(list)),
                            // another function at a calculated address, or a table that is not understood
                            None => self.tail(s, None, true),
                        };
                    }
                    return self.tail(s, abi, returns);
                }
                return Some(if self.call(s, abi, returns)? { After::Next } else { After::End });
            }
            FlowControl::Interrupt | FlowControl::Exception => {
                // this one ends a Windows program at once, others are calls of the system
                let ends = self.s.windows && i.mnemonic() == M::Int && i.immediate8() == 0x29;
                return (ends || i.flow_control() == FlowControl::Exception || i.mnemonic() == M::Int3)
                    .then_some(After::End);
            }
            _ => return None,
        }
        let (sp, lost) = match s.r[4] {
            Held::Stack(sp) => (sp, false),
            Held::Lost => (0, true),
            _ => return None,
        };
        let same = i.op_count() >= 2
            && i.op0_kind() == OpKind::Register
            && i.op_kind(1) == OpKind::Register
            && (i.op_count() == 2 && i.op0_register() == i.op1_register()
                || i.op_count() == 3 && i.op_kind(2) == OpKind::Register && i.op1_register() == i.op2_register());
        let full = |r: Register| r.is_gpr() && r.size() as i64 == word || r.is_xmm();
        let zero = |m: M| {
            use M::*;
            matches!(m, Xor | Sub | Pxor | Xorps | Xorpd | Vpxor | Vxorps | Vxorpd)
        };
        let ones = |m: M| {
            use M::*;
            matches!(m, Pcmpeqb | Pcmpeqw | Pcmpeqd | Pcmpeqq | Vpcmpeqb | Vpcmpeqw | Vpcmpeqd | Vpcmpeqq)
        };
        match i.mnemonic() {
            m if lost && m != M::Leave && i.is_stack_instruction() => {
                if let (M::Push, Some(Ok(a))) = (m, self.place(i, s)) {
                    self.reads_stack(s, a, word)
                }
                for u in self.info.info(i).used_registers() {
                    if let (Some(n), OpAccess::Write) = (index(u.register()), u.access()) {
                        s.r[n] = Held::Other
                    }
                }
            }
            M::Push => {
                let h = match i.op0_kind() {
                    OpKind::Register if i.op0_register().is_gpr() => s.r[index(i.op0_register())?],
                    OpKind::Memory => match self.place(i, s) {
                        Some(Ok(a)) => {
                            self.reads_stack(s, a, word);
                            s.slots.get(&a).copied().unwrap_or(Held::Other)
                        }
                        _ => {
                            [i.memory_base(), i.memory_index()]
                                .iter()
                                .for_each(|r| self.uses(index(*r).map_or(Held::Other, |n| s.r[n])));
                            Held::Other
                        }
                    },
                    _ => Held::Num(i.immediate(0) as i64),
                };
                if i.stack_pointer_increment() as i64 != -word {
                    return None;
                }
                // code that aligns its stack puts the way back to its caller there, which tells others nothing
                let back = h == Held::Stack(word);
                self.write_stack(s, sp - word, word, if back { Held::Other } else { h });
                if back {
                    s.slots.insert(sp - word, h);
                }
                s.r[4] = Held::Stack(sp - word)
            }
            M::Pushf | M::Pushfd | M::Pushfq => {
                self.write_stack(s, sp - word, word, Held::Other);
                s.r[4] = Held::Stack(sp - word)
            }
            M::Popf | M::Popfd | M::Popfq => s.r[4] = Held::Stack(sp + word),
            M::Pop if i.op0_kind() == OpKind::Register && i.op0_register().is_gpr() => {
                if i.stack_pointer_increment() as i64 != word {
                    return None;
                }
                self.reads_stack(s, sp, word);
                let h = s.slots.get(&sp).copied().unwrap_or(Held::Other);
                s.r[4] = Held::Stack(sp + word);
                s.r[index(i.op0_register())?] = h
            }
            M::Leave => {
                let Held::Stack(bp) = s.r[5] else { return None };
                s.r[5] = s.slots.get(&bp).copied().unwrap_or(Held::Other);
                s.r[4] = Held::Stack(bp + word)
            }
            M::Mov
            | M::Movaps
            | M::Movups
            | M::Movdqa
            | M::Movdqu
            | M::Vmovaps
            | M::Vmovups
            | M::Vmovdqa
            | M::Vmovdqu
                if i.op0_kind() == OpKind::Register
                    && full(i.op0_register())
                    && (i.op1_kind() == OpKind::Register && full(i.op1_register())
                        || i.op1_kind() == OpKind::Memory && matches!(self.place(i, s), Some(Ok(_)))) =>
            {
                let to = index(i.op0_register())?;
                s.r[to] = if i.op1_kind() == OpKind::Register {
                    s.r[index(i.op1_register())?]
                } else {
                    let Some(Ok(a)) = self.place(i, s) else { return None };
                    self.reads_stack(s, a, i.memory_size().size() as i64);
                    let h = s.slots.get(&a).copied().unwrap_or(Held::Other);
                    // the value of a vector register does not fit into a general one
                    if matches!(h, Held::Entry(n) if (n >= 16) != (to >= 16)) {
                        Held::Other
                    } else {
                        h
                    }
                }
            }
            M::Mov
            | M::Movaps
            | M::Movups
            | M::Movdqa
            | M::Movdqu
            | M::Vmovaps
            | M::Vmovups
            | M::Vmovdqa
            | M::Vmovdqu
                if i.op0_kind() == OpKind::Memory
                    && i.op1_kind() == OpKind::Register
                    && full(i.op1_register())
                    && matches!(self.place(i, s), Some(Ok(_))) =>
            {
                let Some(Ok(a)) = self.place(i, s) else { return None };
                let h = s.r[index(i.op1_register())?];
                self.write_stack(s, a, i.memory_size().size() as i64, h)
            }
            M::Mov if i.op0_kind() == OpKind::Register && i.op1_kind().ge(&OpKind::Immediate8) && is_number(i) => {
                let to = index(i.op0_register())?;
                s.r[to] = if i.op0_register().size() >= 4 { Held::Num(i.immediate(1) as i64) } else { Held::Other }
            }
            M::Add | M::Sub
                if i.op0_kind() == OpKind::Register && matches!(s.r[index(i.op0_register())?], Held::Stack(_)) =>
            {
                let to = index(i.op0_register())?;
                let Held::Stack(n) = s.r[to] else { return None };
                let by = match i.op1_kind() {
                    OpKind::Register => match s.r[index(i.op1_register())?] {
                        Held::Num(k) => Some(k),
                        h => {
                            self.uses(h);
                            None
                        }
                    },
                    OpKind::Memory => {
                        if let Some(Ok(a)) = self.place(i, s) {
                            self.reads_stack(s, a, i.memory_size().size() as i64)
                        }
                        let of = |r: Register| index(r).map_or(Held::Other, |n| s.r[n]);
                        [i.memory_base(), i.memory_index()].iter().for_each(|r| self.uses(of(*r)));
                        None
                    }
                    _ => Some(i.immediate(1) as i64),
                };
                let by = by.map(|k| if word == 4 { k as i32 as i64 } else { k });
                s.r[to] = match by {
                    Some(k) if i.mnemonic() == M::Add => Held::Stack(n.wrapping_add(k)),
                    Some(k) => Held::Stack(n.wrapping_sub(k)),
                    None => {
                        self.shares(n);
                        Held::Other
                    }
                }
            }
            M::Mov | M::Movsxd
                if i.op0_kind() == OpKind::Register
                    && i.op1_kind() == OpKind::Memory
                    && self.place(i, s).is_none()
                    && self.entry(i, s).is_some() =>
            {
                [i.memory_base(), i.memory_index()]
                    .iter()
                    .for_each(|r| self.uses(index(*r).map_or(Held::Other, |n| s.r[n])));
                s.r[index(i.op0_register())?] = self.entry(i, s)?
            }
            M::Add
                if i.op0_kind() == OpKind::Register
                    && i.op1_kind() == OpKind::Register
                    && matches!(
                        (s.r[index(i.op0_register())?], s.r[index(i.op1_register())?]),
                        (Held::Table(_, 4), Held::Num(_)) | (Held::Num(_), Held::Table(_, 4))
                    ) =>
            {
                let to = index(i.op0_register())?;
                s.r[to] = match (s.r[to], s.r[index(i.op1_register())?]) {
                    (Held::Table(t, _), Held::Num(n)) | (Held::Num(n), Held::Table(t, _)) => Held::Case(t, n as u64),
                    _ => Held::Other,
                }
            }
            M::And if self.aligned(i, s).is_some() => s.r[index(i.op0_register())?] = Held::Stack(self.aligned(i, s)?),
            M::And if !lost && i.op0_register().full_register() == Register::RSP => s.r[4] = Held::Stack(sp - 16),
            M::Lea => {
                let to = index(i.op0_register())?;
                s.r[to] = match self.place(i, s) {
                    Some(Ok(a)) if i.op0_register().size() as i64 == word => {
                        // to come back after aligning its stack, a function needs this one too
                        if a != word {
                            self.points(a)
                        }
                        Held::Stack(a)
                    }
                    _ => {
                        [i.memory_base(), i.memory_index()]
                            .iter()
                            .for_each(|r| self.uses(index(*r).map_or(Held::Other, |n| s.r[n])));
                        let whole = i.is_ip_rel_memory_operand() && i.op0_register().size() as i64 == word;
                        if whole {
                            Held::Num(i.memory_displacement64() as i64)
                        } else {
                            Held::Other
                        }
                    }
                }
            }
            // the upper halves that this clears are never kept across calls
            M::Nop | M::Endbr64 | M::Endbr32 | M::Vzeroupper => {}
            // these load a number in a short form
            M::Or | M::And
                if i.op0_kind() == OpKind::Register
                    && i.op0_register().size() >= 4
                    && is_number(i)
                    && i.immediate(1) as i32 == if i.mnemonic() == M::Or { -1 } else { 0 } =>
            {
                s.r[index(i.op0_register())?] = Held::Other
            }
            m if same && zero(m) => s.r[index(i.op0_register())?] = Held::Other,
            m if same && ones(m) && i.op0_register().is_vector_register() => s.r[index(i.op0_register())?] = Held::Ones,
            M::Kxnorw | M::Kxnord | M::Kxnorq if same => s.whole |= 1 << i.op0_register().number(),
            _ => {
                let place = self.place(i, s);
                let info = self.info.info(i);
                let regs: Vec<(Register, OpAccess)> =
                    info.used_registers().iter().map(|u| (u.register(), u.access())).collect();
                let memory: Vec<(OpAccess, i64)> =
                    info.used_memory().iter().map(|u| (u.access(), u.memory_size().size() as i64)).collect();
                use OpAccess::{CondRead, CondWrite, Read, ReadCondWrite, ReadWrite, Write};
                // nothing of the old content stays if a gather loads every element
                let all = match i.op_mask() {
                    Register::None if i.op_count() == 3 => {
                        index(i.op2_register()).is_some_and(|n| s.r[n] == Held::Ones)
                    }
                    Register::None => false,
                    k => s.whole >> k.number() & 1 == 1,
                };
                let target = Some(i.op0_register()).filter(|_| all && i.is_vsib() && i.op0_kind() == OpKind::Register);
                let named = |r: Register| {
                    let same = |k: u32| i.op_register(k).full_register() == r.full_register();
                    (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Register && same(k))
                };
                for (r, a) in &regs {
                    if target.is_some_and(|t| index(t) == index(*r)) {
                        continue;
                    }
                    if let (Some(n), Read | CondRead | ReadWrite | ReadCondWrite) = (index(*r), a) {
                        // a place on the own stack does not tell others its address
                        if !matches!((s.r[n], place), (Held::Stack(_), Some(Ok(_)))) || named(*r) {
                            self.uses(s.r[n])
                        }
                    }
                }
                for (a, len) in memory {
                    match place {
                        Some(Ok(p)) => {
                            if matches!(a, Read | CondRead | ReadWrite | ReadCondWrite) {
                                self.reads_stack(s, p, len);
                                let h = s.slots.get(&p).copied();
                                h.into_iter().for_each(|h| self.uses(h))
                            }
                            if matches!(a, Write | CondWrite | ReadWrite | ReadCondWrite) {
                                self.write_stack(s, p, len, Held::Other)
                            }
                        }
                        Some(Err(())) => self.out.more = true,
                        None => {}
                    }
                }
                for (r, a) in &regs {
                    let writes = matches!(a, Write | CondWrite | ReadWrite | ReadCondWrite);
                    if let (Some(n), true) = (index(*r), writes) {
                        s.r[n] = if n == 4 && lost { Held::Lost } else { Held::Other }
                    }
                    if r.is_k() && writes {
                        s.whole &= !(1 << r.number())
                    }
                }
            }
        }
        Some(After::Next)
    }
}

fn is_number(i: &Instruction) -> bool {
    use OpKind::*;
    matches!(
        i.op1_kind(),
        Immediate8
            | Immediate16
            | Immediate32
            | Immediate64
            | Immediate8to16
            | Immediate8to32
            | Immediate8to64
            | Immediate32to64
    )
}

impl Habits {
    /// Moves the goroutine to a larger stack. The caller has put its arguments away and starts again.
    fn growing(closure: bool) -> Habits {
        let own = if closure { RegSet::of(Spot::Reg(2)) } else { RegSet::default() };
        let (params, keeps) = (own.spots().collect(), golang::KEEPS.either(own));
        Habits { params, reads: own, keeps, returns: true, go: true, ..Habits::default() }
    }

    /// Parameters in registers that nothing is known to read.
    pub fn unread(&self) -> RegSet {
        self.params.iter().copied().filter(|p| !self.reads.has(*p)).collect()
    }

    /// The same as a convention, with the arguments in their usual order.
    pub fn abi(&self, c: Conv) -> Abi {
        // it is the same on every system
        let c = if self.go { Conv::SysV64 } else { c };
        let word = if matches!(c, Conv::Win64 | Conv::SysV64) { Ty::I64 } else { Ty::I32 };
        let mut spots: Vec<Spot> = vec![];
        let has = |s: Spot| self.params.contains(&s);
        let regs: &[u8] = if self.go { &golang::ARGS } else { c.regs() };
        for (i, n) in regs.iter().enumerate() {
            spots.extend([Spot::Reg(*n)].into_iter().filter(|s| has(*s)));
            if c == Conv::Win64 {
                spots.extend([Spot::Vec(i as u8)].into_iter().filter(|s| has(*s)))
            }
        }
        for s in &self.params {
            if !spots.contains(s) {
                spots.push(*s)
            }
        }
        // what lies between two arguments on the stack is one as well
        if let Some(Spot::Stack(last)) = self.params.iter().rfind(|s| matches!(s, Spot::Stack(_))) {
            let first = if c == Conv::Win64 { 0x28 } else { word.bytes() as i32 };
            for a in (first..*last).step_by(word.bytes() as usize) {
                if !spots.contains(&Spot::Stack(a)) {
                    spots.push(Spot::Stack(a))
                }
            }
            spots.sort_by_key(|s| if let Spot::Stack(n) = s { *n } else { 0 })
        }
        let ty = |s: Spot| if matches!(s, Spot::Vec(_)) { Ty::V128 } else { word };
        let params = spots.into_iter().map(|at| Part { at, ty: ty(at) }).collect();
        let own: Vec<Spot> = golang::ARGS.iter().map(|n| Spot::Reg(*n)).chain((0..16).map(Spot::Vec)).collect();
        let may: &[Spot] = match c {
            _ if self.go => &own,
            Conv::Win64 => &[Spot::Reg(0), Spot::Vec(0)],
            Conv::SysV64 => &[Spot::Reg(0), Spot::Reg(2), Spot::Vec(0), Spot::Vec(1)],
            _ => &[Spot::Reg(0), Spot::Reg(2)],
        };
        let given = |s: &&Spot| self.gives.has(**s) && (!self.go || golang::GIVES.has(**s));
        let rets = may.iter().filter(given).map(|s| Part { at: *s, ty: ty(*s) }).collect();
        let mut keeps = self.keeps;
        keeps.remove(Spot::Reg(4));
        Abi { params, rets, keeps, pops: self.pops, more: self.more, ..Abi::default() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::abi::{conv, kept, tied};
    use crate::engine::{Engine, Roots};
    use pretend_ssa::{Call, End, Func, To, ENTRY};
    use serde_json::json;

    #[test]
    fn stack_arguments_of_a_function_that_calls_an_unknown_one_are_named() {
        let mut code = vec![0xcc; 0x80];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // call 401050h; xor ebx, ebx; mov eax, 1; int 80h
        put(0, &[0xe8, 0x4b, 0, 0, 0, 0x31, 0xdb, 0xb8, 1, 0, 0, 0, 0xcd, 0x80]);
        // push ebp; mov ebp, esp; call [ebp + 8]; mov eax, [ebp + 16]; leave; ret
        put(0x40, &[0x55, 0x89, 0xe5, 0xff, 0x55, 8, 0x8b, 0x45, 16, 0xc9, 0xc3]);
        // push 7; push 9; push 401070h; call 401040h; add esp, 12; ret
        put(0x50, &[0x6a, 7, 0x6a, 9, 0x68, 0x70, 0x10, 0x40, 0, 0xe8, 0xe2, 0xff, 0xff, 0xff, 0x83, 0xc4, 12, 0xc3]);
        put(0x70, &[0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 32, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        assert_eq!(guess(&scene, 0x401040), Guess::Unsure);
        assert_eq!(words(&scene, 0x401040), [4, 12].into());
        let l = s.lifted(&scene, 0x401050).unwrap();
        let c = l.f.calls.iter().find(|c| c.to == To::Code(0x401040)).unwrap();
        let on_stack: Vec<Spot> = c.abi.params.iter().map(|p| p.at).filter(|s| matches!(s, Spot::Stack(_))).collect();
        assert_eq!(on_stack, [4, 8, 12].map(Spot::Stack))
    }

    /// Functions that nothing runs, 64 bytes apart from 0x401040 on.
    fn unused(functions: &[&[u8]]) -> Scene {
        let mut code = vec![0xcc; 0x40 * (functions.len() + 1)];
        // xor edi, edi; mov eax, 60; syscall
        code[..9].copy_from_slice(&[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 5]);
        for (n, f) in functions.iter().enumerate() {
            code[0x40 * (n + 1)..][..f.len()].copy_from_slice(f)
        }
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        (*scene).clone()
    }

    fn sure(s: &Scene, at: u64) -> Habits {
        match guess(s, at) {
            Guess::Sure(h) => h,
            g => panic!("{at:#x} {g:?}"),
        }
    }

    #[test]
    fn code_that_aligns_its_stack_takes_only_what_it_reads() {
        let s = unused(&[
            // lea r10, [rsp + 8]; and rsp, -32; push [r10 - 8]; push rbp; mov rbp, rsp; push r10
            // lea eax, [rdi + 1]; pop r10; pop rbp; lea rsp, [r10 - 8]; ret
            &[
                0x4c, 0x8d, 0x54, 0x24, 8, 0x48, 0x83, 0xe4, 0xe0, 0x41, 0xff, 0x72, 0xf8, 0x55, 0x48, 0x89, 0xe5,
                0x41, 0x52, 0x8d, 0x47, 1, 0x41, 0x5a, 0x5d, 0x49, 0x8d, 0x62, 0xf8, 0xc3,
            ],
            // lea rdi, [rsp + 8]; mov [rsi], rdi; ret
            &[0x48, 0x8d, 0x7c, 0x24, 8, 0x48, 0x89, 0x3e, 0xc3],
            // push rbp; mov rbp, rsp; sub rsp, 0x40; mov [rsp + 0x38], rsi; lea rax, [rsp + 0x20]
            // and rax, -32; mov dword [rax], 1; leave; ret
            &[
                0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x89, 0x74, 0x24, 0x38, 0x48, 0x8d, 0x44, 0x24,
                0x20, 0x48, 0x83, 0xe0, 0xe0, 0xc7, 0, 1, 0, 0, 0, 0xc9, 0xc3,
            ],
            // lea rax, [rsp + 8]; ret
            &[0x48, 0x8d, 0x44, 0x24, 8, 0xc3],
        ]);
        let h = sure(&s, 0x401040);
        assert_eq!((h.params.clone(), h.more), ([Spot::Reg(7)].into(), false));
        assert!(h.keeps.has(Spot::Reg(5)) && h.keeps.has(Spot::Vec(16)) && !h.keeps.has(Spot::Reg(10)));
        // others can find the arguments with this address
        assert!(sure(&s, 0x401080).more && sure(&s, 0x401100).more);
        assert_eq!(sure(&s, 0x4010c0).params, [].into())
    }

    #[test]
    fn an_argument_that_is_given_back_is_one() {
        // mov rax, rdi; ret, and movaps xmm0, xmm1; mov rcx, rsi; ret
        let s = unused(&[&[0x48, 0x89, 0xf8, 0xc3], &[0x0f, 0x28, 0xc1, 0x48, 0x89, 0xf1, 0xc3]]);
        assert_eq!(sure(&s, 0x401040).params, [Spot::Reg(7)].into());
        assert_eq!(sure(&s, 0x401080).params, [Spot::Vec(1)].into())
    }

    #[test]
    fn functions_of_go_have_a_convention_of_their_own() {
        let (f, grow, end, last) = (0x401040, 0x401080, 0x4010c0, 0x401100);
        let plain = unused(&[
            // cmp rsp, [r14 + 0x10]; jbe over the return; push rbp; mov rbp, rsp; sub rsp, 0x10
            // mov rdx, [rax]; call rdx; lea rcx, [rbx + 1]; add rsp, 0x10; pop rbp; ret
            // mov [rsp + 8], rax; call 0x401080; mov rax, [rsp + 8]; jmp 0x401040
            &[
                0x49, 0x3b, 0x66, 0x10, 0x76, 0x17, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48, 0x8b, 0x10,
                0xff, 0xd2, 0x48, 0x8d, 0x4b, 1, 0x48, 0x83, 0xc4, 0x10, 0x5d, 0xc3, 0x48, 0x89, 0x44, 0x24, 8, 0xe8,
                0x19, 0, 0, 0, 0x48, 0x8b, 0x44, 0x24, 8, 0xeb, 0xd2,
            ],
            &[0xc3],
            &[0xc3],
            // push rbp; call 0x4010c0; pop rbp; ret
            &[0x55, 0xe8, 0xba, 0xff, 0xff, 0xff, 0x5d, 0xc3],
            // xor ebx, ebx; ret
            &[0x31, 0xdb, 0xc3],
            // ud2
            &[0x0f, 0x0b],
        ]);
        let mut go = plain.clone();
        go.guesses = Default::default();
        let roles = [(grow, Role::Grows { closure: false }), (end, Role::Ends)];
        assert!(go.guesses.go.set(Some(Rules::made((f, last + 0x40), &roles))).is_ok());
        let (rax, rbx) = (Spot::Reg(0), Spot::Reg(3));
        let h = sure(&go, f);
        assert!(golang::KEEPS.without(h.keeps).is_empty() && !h.keeps.has(rbx) && !h.keeps.has(Spot::Reg(12)));
        assert_eq!((h.reads, h.more, h.returns), (RegSet::new(1 | 1 << 14, 0), false, true));
        // only what it puts away before it starts again is an argument
        assert_eq!(h.params, [rax, Spot::Reg(14), Spot::Vec(15)].into());
        assert!(sure(&plain, f).params.contains(&Spot::Reg(6)));
        let a = h.abi(Conv::Win64);
        assert!(a.params[0].at == rax && a.rets.iter().any(|p| p.at == rbx), "{a:?}");
        assert!(sure(&plain, f).keeps.has(rbx));
        assert_eq!((sure(&go, last).returns, sure(&plain, last).returns), (false, true));
        assert!(grows(&go, grow) && !grows(&go, end) && !grows(&plain, grow));
        // a calculated call
        let a = calculated(&go, f, &[]).unwrap();
        assert_eq!((a.keeps, a.more, a.params[0].at, a.params[1].at), (golang::KEEPS, true, rax, rbx));
        // one of these never comes back
        assert_eq!(calculated(&plain, f, &[grow, last + 0x80]), None);
        let a = calculated(&plain, f, &[grow, last + 0x40]).unwrap();
        assert_eq!((a.keeps, a.more), (Conv::SysV64.keeps().without(RegSet::of(rbx)), true));
        assert_eq!([kept(&go), kept(&plain)], [golang::KEEPS, Conv::SysV64.keeps()]);
        // what takes too long keeps to the language
        assert_eq!(given_up(&plain, f), Guess::Unsure);
        assert!(matches!(given_up(&go, f), Guess::Sure(h) if h.keeps == golang::KEEPS && h.more && h.returns));
        assert!(matches!(given_up(&go, end), Guess::Sure(h) if !h.returns));
        // the runtime has to know where a call comes back
        let mut new = Func::new(f, 64);
        assert_eq!(tied(&go, &new), None);
        let (to, abi) = (To::Code(grow), Abi::default());
        new.calls.push(Call { to, abi, args: vec![], sp: 0, effects: Default::default() });
        new.block_mut(ENTRY).end = End::Tail(0);
        assert!(tied(&go, &new).is_some() && tied(&plain, &new).is_none())
    }

    #[test]
    fn an_argument_on_the_stack_may_be_changed_there() {
        // mov rax, [rsp + 8]; mov [rsp + 8], rcx; mov rcx, [rsp + 8]; mov [rsp + 16], rcx; mov rcx, [rsp + 16]; ret
        let s = unused(&[&[
            0x48, 0x8b, 0x44, 0x24, 8, 0x48, 0x89, 0x4c, 0x24, 8, 0x48, 0x8b, 0x4c, 0x24, 8, 0x48, 0x89, 0x4c, 0x24,
            16, 0x48, 0x8b, 0x4c, 0x24, 16, 0xc3,
        ]]);
        let mut go = s.clone();
        go.guesses = Default::default();
        assert!(go.guesses.go.set(Some(Rules::made((0x401040, 0x401080), &[]))).is_ok());
        for s in [s, go] {
            assert_eq!(sure(&s, 0x401040).params, [Spot::Stack(8)].into())
        }
    }

    #[test]
    fn a_register_that_is_put_back_into_itself_is_kept() {
        let mut code = vec![0xcc; 0x80];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // call 401040h; call 401060h; xor ebx, ebx; mov eax, 1; int 80h
        put(0, &[0xe8, 0x3b, 0, 0, 0, 0xe8, 0x56, 0, 0, 0, 0x31, 0xdb, 0xb8, 1, 0, 0, 0, 0xcd, 0x80]);
        // xor eax, eax; lea esi, [esi]; mov edi, edi; ret
        put(0x40, &[0x31, 0xc0, 0x8d, 0x74, 0x26, 0, 0x8b, 0xff, 0xc3]);
        // xor eax, eax; lea esi, [esi + 1]; mov edi, edi; ret
        put(0x60, &[0x31, 0xc0, 0x8d, 0x74, 0x26, 1, 0x8b, 0xff, 0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 32, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let kept = [0x401040, 0x401060].map(|at| match guess(&scene, at) {
            Guess::Sure(h) => [6, 7].map(|n| h.abi(conv(32, false)).keeps.has(Spot::Reg(n))),
            g => panic!("{g:?}"),
        });
        assert_eq!(kept, [[true, true], [false, true]])
    }

    #[test]
    fn half_a_register_that_is_put_back_into_itself_clears_the_other_half() {
        // mov rbx, rbx; lea rbx, [rbx]; ret, then mov, lea, or, xchg with ebx; ret
        let functions: [&[u8]; 5] = [
            &[0x48, 0x89, 0xdb, 0x48, 0x8d, 0x1b, 0xc3],
            &[0x89, 0xdb, 0xc3],
            &[0x8d, 0x1b, 0xc3],
            &[0x09, 0xdb, 0xc3],
            &[0x87, 0xdb, 0xc3],
        ];
        let mut code = vec![0xcc; 0x100];
        for (n, f) in functions.iter().enumerate() {
            let at = 0x40 + n * 0x10;
            code[at..at + f.len()].copy_from_slice(f);
            // call it
            code[n * 5] = 0xe8;
            code[n * 5 + 1..n * 5 + 5].copy_from_slice(&((at - n * 5 - 5) as u32).to_le_bytes())
        }
        // mov edi, 0; mov eax, 60; syscall
        code[25..37].copy_from_slice(&[0xbf, 0, 0, 0, 0, 0xb8, 60, 0, 0, 0, 0x0f, 5]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let kept = [0x40u64, 0x50, 0x60, 0x70, 0x80].map(|at| match guess(&scene, 0x401000 + at) {
            Guess::Sure(h) => h.abi(conv(64, false)).keeps.has(Spot::Reg(3)),
            g => panic!("{at:#x} {g:?}"),
        });
        assert_eq!(kept, [true, false, false, false, false])
    }
}
