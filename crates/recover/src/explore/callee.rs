//! What a function without a known prototype reads and changes. Only code that can be followed
//! without calculated jumps is looked at.

use super::reads::{self, uses_x87, Step, Words, FAR, WORDS};
use super::state::State;
use super::value::{Leaf, Slot};
use super::{Tree, Walk};
use crate::{effective, installs_handler, Area, World};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};
use pretend_core::code::FxMap;
use pretend_ssa::abi::{Abi, Conv};
use pretend_ssa::shape::Shape;
use pretend_ssa::{End, Func, Mem, Op, RegSet, Space, Spot, To, Val};

/// Instructions of a function and of everything that it calls.
const MOST: usize = 4000;
const DEEPEST: u32 = 4;
/// How often functions that call themselves are looked at again, all of them together.
const ROUNDS: u32 = 32;

/// Registers that have a new value at every return, vectors by the number of their lowest bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Sets {
    pub r: u32,
    pub v: [u8; 32],
    pub k: u8,
}

impl Sets {
    pub fn has(&self, at: Spot, bytes: u32) -> bool {
        match at {
            Spot::Vec(n) if n < 32 => self.v[n as usize] as u32 >= bytes.max(1),
            at => RegSet { r: self.r, v: 0, k: self.k }.has(at),
        }
    }

    pub fn with(self, more: Sets) -> Sets {
        Sets { r: self.r | more.r, v: std::array::from_fn(|i| self.v[i].max(more.v[i])), k: self.k | more.k }
    }

    fn both(self, o: Sets) -> Sets {
        Sets { r: self.r & o.r, v: std::array::from_fn(|i| self.v[i].min(o.v[i])), k: self.k & o.k }
    }

    fn all(&self) -> RegSet {
        RegSet { r: self.r, v: set(&self.v), k: self.k }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Callee {
    /// Registers with a first value that matters.
    pub reads: RegSet,
    /// Registers that only a function that is not known may read. Some conventions with 32 bits have
    /// arguments in ecx and edx, and nothing at a call tells which convention it is.
    pub maybe: RegSet,
    /// How many of the lowest bytes of each of them matter. Masks count as a whole.
    pub low: [u8; 16],
    pub wide: [u8; 32],
    /// `None` if the arguments on the stack are not known exactly.
    pub stack: Option<Words>,
    pub keeps: RegSet,
    /// Registers that certainly have a new value. What is in neither of the two is not known.
    pub sets: Sets,
    /// Registers that one way back leaves as they were and another changes, so that a result there may
    /// be the value from before.
    pub leaves: RegSet,
    /// Registers with a first value that is read as a whole, maybe only to put it away.
    pub first: RegSet,
    pub pops: u32,
    /// Nothing tells how many bytes it removes, and `pops` is only the usual number.
    pub loose: bool,
    /// Reads its return address, to find out where it is.
    pub asks: bool,
    /// Leaves a number on the stack of x87.
    pub float: bool,
    /// Leaves the numbers of the caller on that stack: it uses only those that it put there itself, or
    /// one way back does not touch x87, and then no other can leave a different count of them.
    pub apart: bool,
    /// Seems to give every register back, without a call.
    pub quiet: bool,
    /// Has no effect that a caller can notice, like code that only touches the stack below the
    /// caller, so that the system makes it larger.
    pub idle: bool,
    /// Comes back with a stack pointer that a short look does not explain.
    pub strange: bool,
    /// A way through its code leads back to the caller.
    pub back: bool,
}

/// What a look at the code of a call target finds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Found {
    Function(Callee),
    /// Takes or changes its return address, so a jump and not a call leads there.
    Jump,
    /// Not all of its code can be read. The part that can be takes these registers, on top of what the
    /// convention says.
    Unknown(RegSet),
}

fn both(a: RegSet, b: RegSet) -> RegSet {
    a.both(b)
}

pub fn either(a: RegSet, b: RegSet) -> RegSet {
    a.either(b)
}

pub fn without(a: RegSet, b: RegSet) -> RegSet {
    a.without(b)
}

/// The registers of which at least one byte counts.
pub fn set(bytes: &[u8]) -> u32 {
    bytes.iter().enumerate().filter(|b| *b.1 > 0).fold(0, |m, b| m | 1 << b.0)
}

/// All bytes of some registers.
fn all(set: RegSet) -> ([u8; 16], [u8; 32]) {
    let of = |m: u32, i: usize, n: u8| if m >> i & 1 != 0 { n } else { 0 };
    (std::array::from_fn(|i| of(set.r, i, 8)), std::array::from_fn(|i| of(set.v, i, 64)))
}

/// The arguments of a function with a convention that is known, in its registers and on the stack.
fn listed(abi: &Abi, word: i64) -> (RegSet, [u8; 16], [u8; 32], Option<Words>) {
    let (mut low, mut wide, mut words, mut fits) = ([0u8; 16], [0u8; 32], Words::default(), !abi.more);
    for p in &abi.params {
        let n = p.ty.bytes() as i64;
        match p.at {
            Spot::Reg(r) => low[r as usize & 15] = n.min(8) as u8,
            Spot::Vec(r) if r < 32 => wide[r as usize] = n as u8,
            Spot::Stack(at) => {
                for k in 0..(n + word - 1) / word {
                    let i = at as i64 / word - 1 + k;
                    match usize::try_from(i).ok().filter(|_| at as i64 % word == 0).and_then(|i| words.used.get_mut(i))
                    {
                        Some(w) => {
                            *w = (n - k * word).min(word) as u8;
                            words.count = words.count.max(i as u8 + 1)
                        }
                        None => fits = false,
                    }
                }
            }
            _ => {}
        }
    }
    let masks = abi.params.iter().map(|p| p.at).filter(|s| matches!(s, Spot::Mask(_))).collect();
    let reads = RegSet::new(set(&low), set(&wide)).either(masks);
    (reads, low, wide, fits.then_some(words))
}

/// What a function with a convention that is known gives back.
fn given(abi: &Abi) -> Sets {
    let mut sets = Sets::default();
    for p in &abi.rets {
        match p.at {
            Spot::Reg(n) => sets.r |= 1 << (n & 15),
            Spot::Vec(n) if n < 32 => sets.v[n as usize] = p.ty.bytes().max(16) as u8,
            at => sets.k |= RegSet::of(at).k,
        }
    }
    sets
}

pub fn one(r: Register) -> RegSet {
    if let Some(n) = place(r) {
        RegSet::of(Spot::Reg(n as u8))
    } else if r.is_vector_register() {
        RegSet::of(Spot::Vec(r.number() as u8))
    } else if r.is_k() {
        RegSet::of(Spot::Mask(r.number() as u8))
    } else {
        RegSet::default()
    }
}

/// What is assumed about a function that cannot be looked at.
pub fn any(conv: Conv) -> Callee {
    let mut reads = RegSet::default();
    conv.regs().iter().for_each(|r| reads.r |= 1 << r);
    match conv {
        Conv::Win64 => reads.v = 0xf,
        Conv::SysV64 => {
            // the number of vector registers for functions with a variable number of arguments
            reads.r |= 1;
            reads.v = 0xff
        }
        _ => {}
    }
    let maybe = RegSet::new(if matches!(conv, Conv::Win64 | Conv::SysV64) { 0 } else { 1 << 1 | 1 << 2 }, 0);
    let (low, wide) = all(reads);
    // as much as a function that was not read is given
    let wide = wide.map(|n| n.min(16));
    Callee {
        reads,
        maybe,
        low,
        wide,
        stack: None,
        keeps: conv.keeps(),
        sets: Sets::default(),
        leaves: RegSet::default(),
        first: RegSet::X86,
        pops: 0,
        loose: !matches!(conv, Conv::Win64 | Conv::SysV64),
        asks: false,
        float: false,
        apart: false,
        quiet: false,
        idle: false,
        strange: false,
        back: true,
    }
}

/// The code takes its return address.
struct Jump;

pub const SP: usize = 4;

pub type Bases = [Option<i64>; 16];

/// What is taken as true for the inner calls of a function that calls itself.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guess {
    keeps: RegSet,
    first: RegSet,
    float: bool,
    apart: bool,
    pops: u32,
}

struct Scan<'a> {
    w: &'a dyn World,
    conv: Conv,
    info: InstructionInfoFactory,
    left: usize,
    rounds: u32,
    /// Registers with further results that a caller of the first function uses.
    wanted: RegSet,
    /// Functions that are being looked at, and whether one of them was called again.
    open: Vec<(u64, Guess, bool)>,
    done: FxMap<u64, Found>,
}

pub fn scan(w: &dyn World, conv: Conv, at: u64) -> Found {
    scan_for(w, conv, at, RegSet::default())
}

/// The same if a caller uses what the function leaves in more registers than those for results.
pub fn scan_for(w: &dyn World, conv: Conv, at: u64, wanted: RegSet) -> Found {
    Scan {
        w,
        conv,
        info: InstructionInfoFactory::new(),
        left: MOST,
        rounds: ROUNDS,
        wanted,
        open: vec![],
        done: FxMap::default(),
    }
    .function(at)
}

/// Adds registers that a function takes on top of what the convention says.
fn taking(mut c: Callee, takes: RegSet) -> Callee {
    let takes = without(takes, c.reads);
    let (low, wide) = all(takes);
    c.low.iter_mut().zip(low).for_each(|(a, b)| *a = b.max(*a));
    // the usual size, but the size of the others is not known
    c.wide.iter_mut().zip(wide).enumerate().for_each(|(i, (a, b))| *a = b.min(if i < 16 { 16 } else { 64 }).max(*a));
    Callee { reads: either(c.reads, takes), maybe: without(c.maybe, takes), ..c }
}

/// The registers for the second part of a result.
pub fn second(conv: Conv) -> RegSet {
    match conv {
        Conv::Win64 => RegSet::default(),
        Conv::SysV64 => RegSet::new(1 << 2, 1 << 1),
        _ => RegSet::new(1 << 2, 0),
    }
}

impl Scan<'_> {
    fn known(&self, at: u64) -> Option<Callee> {
        let abi = self.w.abi(at)?;
        let (mut reads, mut low, mut wide, stack) = listed(&abi, self.w.bits() as i64 / 8);
        if abi.more {
            let other = any(self.conv);
            reads = either(reads, other.reads);
            low.iter_mut().zip(other.low).for_each(|(a, b)| *a = b.max(*a));
            wide.iter_mut().zip(other.wide).for_each(|(a, b)| *a = b.max(*a))
        }
        let float = abi.rets.iter().any(|p| p.at == Spot::St(0));
        Some(Callee {
            reads,
            maybe: RegSet::default(),
            low,
            wide,
            stack,
            keeps: abi.keeps,
            sets: given(&abi),
            leaves: self.w.leaves(at),
            first: RegSet::default(),
            pops: abi.pops,
            loose: abi.loose,
            asks: false,
            float,
            apart: false,
            quiet: false,
            idle: false,
            strange: false,
            back: true,
        })
    }

    /// A prototype says what a function takes and returns. What it keeps comes from its code, if that
    /// can be read.
    fn function(&mut self, at: u64) -> Found {
        if let Some(f) = self.done.get(&at) {
            return *f;
        }
        let told = self.known(at);
        let more = self.w.abi(at).is_some_and(|a| a.more);
        // what holds for every function does not hold for one that moves the stack of its caller
        let open = told.is_some() && self.w.is_open(at);
        let other = told.map_or(Found::Unknown(RegSet::default()), Found::Function);
        if let Some((_, g, called)) = self.open.iter_mut().find(|x| x.0 == at) {
            *called = true;
            return Found::Function(match told {
                Some(t) => Callee { keeps: g.keeps, first: g.first, apart: g.apart, ..t },
                None => {
                    let (float, apart, pops) = (g.float, g.apart, g.pops);
                    let all = any(self.conv);
                    let loose = all.loose && pops == 0 && g.first == all.first;
                    Callee { keeps: g.keeps, first: g.first, float, apart, pops, loose, ..all }
                }
            });
        }
        if self.w.area(at) != Area::Program || self.open.len() as u32 > DEEPEST {
            return other;
        }
        // the caller needs the rest for its own code, and can do without this
        let rest = if told.is_some() && !self.open.is_empty() { self.left - self.left / 4 } else { 0 };
        self.left -= rest;
        // nothing saves the registers of AVX-512, so only what the code does to them counts
        let conv = told.map_or(self.conv.keeps(), |c| c.keeps).without(RegSet::RARE);
        let (left, before) = (self.left, self.done.clone());
        // what holds for a function if it holds for its inner calls is true, as the innermost has none
        let every = RegSet::X86;
        let start = |keeps, float, apart| Guess { keeps, first: every, float, apart, pops: 0 };
        let (mut guess, mut last) = (start(every, false, true), false);
        let r = loop {
            self.open.push((at, guess, false));
            let r = self.body(at, conv);
            if !self.open.pop().is_some_and(|x| x.2) || last {
                break r;
            }
            let new = match &r {
                Ok(Ok(c)) => {
                    let (keeps, first) = (both(guess.keeps, c.keeps), both(guess.first, c.first));
                    Some(Guess { keeps, first, float: c.float, apart: guess.apart && c.apart, pops: c.pops })
                }
                // the ways to its end do not fit together if the inner call leaves a number
                _ => (!guess.float).then(|| start(every, true, true)),
            };
            if new == Some(guess) {
                break r;
            }
            // what the functions in between do was found with something that is not true
            self.done.clone_from(&before);
            let new = new.filter(|_| self.rounds > 0);
            last = new.is_none();
            self.rounds = self.rounds.saturating_sub(1);
            (guess, self.left) = (new.unwrap_or(start(conv, false, false)), left)
        };
        self.left += rest;
        let f = match (r, told) {
            (Ok(Ok(c)), Some(t)) => {
                let leaves = without(either(c.leaves, t.leaves), c.keeps);
                let sets = c.sets.with(t.sets);
                let (first, apart, back) = (c.first, c.apart, c.back);
                // no prototype names the registers of AVX-512
                let takes = if more { self.unusual(c.reads) } else { c.reads.both(RegSet::RARE) };
                let strange = open && c.strange;
                let mut f = taking(Callee { keeps: c.keeps, sets, leaves, first, apart, back, strange, ..t }, takes);
                f.wide[16..].copy_from_slice(&c.wide[16..]);
                Found::Function(f)
            }
            (Ok(Err(takes)), Some(t)) => {
                Found::Function(taking(t, if more { takes } else { takes.both(RegSet::RARE) }))
            }
            (Err(Jump), Some(t)) if open => Found::Function(Callee { strange: true, ..t }),
            (_, Some(_)) => other,
            (Ok(Ok(c)), None) => Found::Function(c),
            (Ok(Err(takes)), None) => Found::Unknown(takes),
            (Err(Jump), None) => Found::Jump,
        };
        self.done.insert(at, f);
        f
    }

    /// `None` if the target takes its return address.
    fn called(&mut self, at: Option<u64>) -> Option<Callee> {
        let any = any(self.conv);
        let Some(at) = at else { return Some(any) };
        if let Some(slot) = self.w.import(at) {
            return Some(self.known(slot).unwrap_or(any));
        }
        match self.function(at) {
            Found::Function(c) => Some(c),
            Found::Unknown(takes) => Some(taking(any, takes)),
            Found::Jump => None,
        }
    }

    /// Whether the code behind a call belongs to the caller. Another function may start there.
    fn returns(&self, to: Option<u64>, c: &Callee) -> bool {
        let Some(to) = to else { return true };
        let to = self.w.import(to).unwrap_or(to);
        self.w.returns(to) && (c.back || self.w.came_back(to) == Some(true))
    }

    /// The slot or function that an indirect jump or call leads to.
    fn through(&self, i: &Instruction) -> Option<u64> {
        let whole = i.op0_kind() == OpKind::Memory
            && i.memory_index() == Register::None
            && matches!(i.memory_base(), Register::None | Register::RIP);
        let mut to = [0; 8];
        let n = self.w.bits() as usize / 8;
        (whole && self.w.fixed(i.memory_displacement64(), &mut to[..n])).then(|| u64::from_le_bytes(to))
    }

    fn signed(&self, n: u64) -> i64 {
        if self.w.bits() == 32 {
            n as i32 as i64
        } else {
            n as i64
        }
    }

    /// Distances from the first stack pointer after an instruction. Registers that it writes are
    /// unknown in `after`.
    fn follow(&self, i: &Instruction, old: &Bases, after: &mut Bases) {
        let word = self.w.bits() as i64 / 8;
        let of = |n: u32| {
            let r = i.op_register(n);
            place(r).filter(|_| i.op_count() > n && i.op_kind(n) == OpKind::Register && r.size() as i64 == word)
        };
        let (to, from) = (of(0), of(1));
        match i.mnemonic() {
            Mnemonic::Mov => {
                if let (Some(to), Some(from)) = (to, from) {
                    after[to] = old[from]
                }
            }
            Mnemonic::Xchg => {
                if let (Some(a), Some(b)) = (to, from) {
                    (after[a], after[b]) = (old[b], old[a])
                }
            }
            Mnemonic::Lea if i.memory_index() == Register::None => {
                if let (Some(to), Some(from)) = (to, place(i.memory_base())) {
                    after[to] = old[from].map(|n| n.wrapping_add(self.signed(i.memory_displacement64())))
                }
            }
            Mnemonic::Add | Mnemonic::Sub if i.op1_kind() != OpKind::Register && i.op1_kind() != OpKind::Memory => {
                if let Some(to) = to {
                    let k = self.signed(i.immediate(1));
                    let k = if i.mnemonic() == Mnemonic::Sub { k.wrapping_neg() } else { k };
                    after[to] = old[to].map(|n| n.wrapping_add(k))
                }
            }
            // how far it goes down depends on the caller
            Mnemonic::And if to == Some(SP) && i.op1_kind() != OpKind::Register && i.op1_kind() != OpKind::Memory => {
                after[SP] = old[SP].filter(|n| *n > FAR / 2).map(|_| FAR)
            }
            Mnemonic::Leave => after[SP] = old[5].map(|n| n + word),
            Mnemonic::Pop if to == Some(SP) => {}
            _ if i.is_stack_instruction() => after[SP] = old[SP].map(|n| n + i.stack_pointer_increment() as i64),
            _ => {}
        }
    }

    /// What is known after a call that comes back. Returns whether the stack pointer is not known
    /// any more.
    fn come_back(&self, c: &Callee, after: &mut Bases) -> bool {
        // functions with 32 bits often remove their arguments
        after[SP] = after[SP].filter(|_| !c.loose).map(|n| n + c.pops as i64);
        for i in (0..16).filter(|i| *i != SP && c.keeps.r & 1 << i == 0) {
            after[i] = None
        }
        c.loose
    }

    /// The registers that the part that could be read uses although no convention has them there.
    fn takes(&mut self, at: u64, steps: &mut FxMap<u64, Step>) -> RegSet {
        self.meet(at, steps);
        let Some(u) = reads::uses(self.conv, self.w.bits() as i64 / 8, at, steps, RegSet::default()) else {
            return RegSet::default();
        };
        let mut used = u.registers();
        used.remove(Spot::Reg(SP as u8));
        self.unusual(used)
    }

    /// Those that no convention has for arguments.
    fn unusual(&self, set: RegSet) -> RegSet {
        without(set, either(self.conv.keeps(), any(self.conv).reads))
    }

    /// Leaves only the distances that are the same on every way.
    fn meet(&mut self, at: u64, steps: &mut FxMap<u64, Step>) {
        let mut all: FxMap<u64, Bases> = FxMap::default();
        all.insert(at, std::array::from_fn(|i| (i == SP).then_some(0)));
        let mut work = vec![at];
        while let Some(pc) = work.pop() {
            let Some(s) = steps.get_mut(&pc) else { continue };
            s.bases = all[&pc];
            let (i, mut after) = (s.i, s.bases);
            match &s.call {
                Some(c) => {
                    self.come_back(c, &mut after);
                }
                None if i.flow_control() == FlowControl::Call => {
                    after[SP] = after[SP].map(|n| n - self.w.bits() as i64 / 8)
                }
                None => {
                    for u in self.info.info(&i).used_registers() {
                        if !matches!(u.access(), OpAccess::Read | OpAccess::CondRead) {
                            place(u.register()).into_iter().for_each(|r| after[r] = None)
                        }
                    }
                    self.follow(&i, &all[&pc], &mut after)
                }
            }
            for to in &steps[&pc].next {
                let less = match all.get(to) {
                    Some(old) => std::array::from_fn(|i| old[i].filter(|n| after[i] == Some(*n))),
                    None => after,
                };
                if all.insert(*to, less) != Some(less) {
                    work.push(*to)
                }
            }
        }
    }

    /// `keeps` is what the convention says. A register from it that is written without a look at its
    /// first value cannot have that value again at the end.
    fn body(&mut self, at: u64, keeps: RegSet) -> Result<Result<Callee, RegSet>, Jump> {
        let every = RegSet::X86;
        // registers that every way to an instruction has written
        let mut written: FxMap<u64, RegSet> = FxMap::default();
        written.insert(at, RegSet::default());
        // registers that some way to an instruction has not touched, and whether one has not touched x87
        let mut clean: FxMap<u64, (RegSet, bool)> = FxMap::default();
        clean.insert(at, (every, true));
        let mut leaves = RegSet::default();
        let word = self.w.bits() as i64 / 8;
        // registers with a constant distance from the first stack pointer, on the first way that leads
        // to an instruction: code that takes its return address on one way does it for good
        let mut depth: FxMap<u64, Bases> = FxMap::default();
        depth.insert(at, std::array::from_fn(|i| (i == SP).then_some(0)));
        // a call took an unknown number of arguments from the stack
        let (mut taken, mut strange) = (false, false);
        // numbers on the stack of x87, on the first way that leads to an instruction
        let mut held: FxMap<u64, i32> = FxMap::default();
        held.insert(at, 0);
        let mut float = None;
        // no instruction reaches a number that was there before, or one way back does not touch x87
        let (mut apart, mut clear) = (true, false);
        let mut work = vec![at];
        let (mut reads, mut changes, mut asks) = (RegSet::default(), RegSet::default(), false);
        let (mut pops, mut loose) = (None, None);
        let (mut first, mut wrote) = (RegSet::default(), RegSet::default());
        // registers that every way to a return has written, and those that may only have got their old
        // value back
        let (mut sets, mut old): (Option<RegSet>, u32) = (None, 0);
        // registers that are loaded from the stack
        let (mut loaded, mut alone, before) = (1u32 << 4, true, self.left);
        let mut steps: FxMap<u64, Step> = FxMap::default();
        // a way that cannot be read must not hide what the others show
        let mut unsure = false;
        // a handler may go on in another place
        let mut catches = self.w.catches(at);
        while let Some(pc) = work.pop() {
            if self.left == 0 {
                unsure = true;
                break;
            }
            self.left -= 1;
            let mut b = [0; 15];
            let n = self.w.code(pc, &mut b);
            let i = effective(self.w.bits(), &b[..n], pc);
            if i.is_invalid() || self.w.area(pc) != Area::Program {
                unsure = true;
                continue;
            }
            let from_stack = i.mnemonic() == Mnemonic::Pop
                || i.mnemonic() == Mnemonic::Mov
                    && i.op1_kind() == OpKind::Memory
                    && i.memory_base().full_register() == Register::RSP;
            if from_stack && i.op0_kind() == OpKind::Register {
                loaded |= one(i.op0_register()).r
            }
            catches |= self.w.bits() == 32 && installs_handler(&i);
            let (mut done, (mut same, mut alike)) = (written[&pc], clean[&pc]);
            let (count, x87) = (held[&pc], i.fpu_stack_increment_info());
            let mut st = count - x87.increment();
            apart &= st >= 0 && !x87.conditional() && (!x87.writes_top() || x87.increment() != 0);
            apart &= i.mnemonic() != Mnemonic::Emms;
            alike &= !uses_x87(&i);
            let flow = i.flow_control();
            let bases = depth[&pc];
            let sp = bases[SP].filter(|n| *n > FAR / 2);
            let base = place(i.memory_base()).filter(|_| i.memory_index() == Register::None).and_then(|b| bases[b]);
            if (base.is_some() || i.mnemonic() == Mnemonic::Pop) && i.op_count() > 0 && i.op0_kind() == OpKind::Register
            {
                old |= one(i.op0_register()).r
            }
            if let Some(base) = base {
                let memory = (0..i.op_count()).find(|n| i.op_kind(*n) == OpKind::Memory);
                let popped = i.mnemonic() == Mnemonic::Pop && place(i.memory_base()) == Some(SP);
                let to = base.wrapping_add(self.signed(i.memory_displacement64())) + if popped { word } else { 0 };
                let own = to < word && to + i.memory_size().size() as i64 > 0;
                if let Some(n) = memory.filter(|_| own && i.mnemonic() != Mnemonic::Lea) {
                    match self.info.info(&i).op_access(n) {
                        OpAccess::Read | OpAccess::CondRead => asks = true,
                        OpAccess::None | OpAccess::NoMemAccess => {}
                        _ => return Err(Jump),
                    }
                }
            }
            strange |= flow == FlowControl::Return && sp.is_none() && !taken;
            if let Some(sp) = sp {
                if sp > 0 {
                    return Err(Jump);
                }
                let popped = matches!(i.mnemonic(), Mnemonic::Pop | Mnemonic::Popfq | Mnemonic::Popfd) && sp >= 0;
                if popped || flow == FlowControl::Return && sp != 0 {
                    return Err(Jump);
                }
            }
            let mut after = bases;
            changes = either(changes, loads(i.mnemonic()));
            if !matches!(flow, FlowControl::Call | FlowControl::IndirectCall) {
                let mut new = RegSet::default();
                // a register that the caller wants back is only put away here
                let saves = i.mnemonic() == Mnemonic::Push
                    || i.mnemonic() == Mnemonic::Mov
                        && i.op0_kind() == OpKind::Memory
                        && i.memory_base().full_register() == Register::RSP;
                let constant = reads::is_constant(&i);
                for u in self.info.info(&i).used_registers() {
                    let r = u.register();
                    let is_new = x87.increment() < 0 && u.access() == OpAccess::Write;
                    apart &= !r.is_mm() && (!r.is_st() || is_new || (r.number() as i32) < count);
                    let set = one(r);
                    let read = !constant
                        && matches!(
                            u.access(),
                            OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
                        );
                    let write = !matches!(
                        u.access(),
                        OpAccess::Read | OpAccess::CondRead | OpAccess::None | OpAccess::NoMemAccess
                    );
                    // a look at a part of a register cannot bring back the whole
                    let half = i.op0_kind() == OpKind::Register
                        && (i.op0_register().size() as i64) < word
                        && i.op0_register().full_register() == r.full_register();
                    if read && (!r.is_gpr() || r.size() as i64 == word && !half) {
                        first = either(first, without(set, done))
                    }
                    if read && !(saves && keeps.r & set.r != 0) {
                        reads = either(reads, without(set, done))
                    }
                    if write {
                        changes = either(changes, set);
                        // without an operand only the upper parts of all vector registers are cleared
                        if !r.is_gpr() && i.op_count() == 0 {
                            continue;
                        }
                        wrote = either(wrote, set);
                        if !matches!(u.access(), OpAccess::CondWrite | OpAccess::ReadCondWrite) {
                            same = without(same, set)
                        }
                        place(r).into_iter().for_each(|r| after[r] = None);
                        let whole = !r.is_gpr() || r.size() >= 4;
                        if whole && matches!(u.access(), OpAccess::Write | OpAccess::ReadWrite) {
                            new = either(new, set)
                        }
                    }
                }
                done = either(done, new);
                self.follow(&i, &bases, &mut after)
            }
            let next = i.next_ip();
            let (mut ends, mut call) = (vec![], None);
            let mut end = |done: RegSet| sets = Some(sets.map_or(done, |s| both(s, done)));
            let mut leave = |c: Callee, done: RegSet, back: bool| {
                (alone, call) = (false, Some(c));
                same = both(same, either(c.keeps, c.leaves));
                reads = either(reads, without(c.reads, done));
                first = either(first, without(c.first, done));
                apart &= c.apart;
                if back {
                    alike &= c.apart;
                    wrote = either(wrote, without(keeps, c.keeps));
                    changes = either(changes, without(every, c.keeps))
                }
            };
            match flow {
                // programs are not allowed to stop the processor
                _ if i.mnemonic() == Mnemonic::Hlt && pc >> 63 == 0 => {}
                FlowControl::Next => ends.push(next),
                FlowControl::ConditionalBranch => ends.extend([next, i.near_branch_target()]),
                FlowControl::Return => {
                    let n = if i.op_count() > 0 { i.immediate16() as u32 } else { 0 };
                    unsure |= pops.is_some_and(|p| p != n) || float.is_some_and(|f| f != (st > 0));
                    (pops, float) = (Some(n), Some(st > 0));
                    leaves = either(leaves, same);
                    clear |= alike;
                    end(done)
                }
                FlowControl::Call => {
                    let to = i.near_branch_target();
                    if let Some(c) = self.called(Some(to)) {
                        let back = self.returns(Some(to), &c);
                        leave(c, done, back);
                        taken |= self.come_back(&c, &mut after);
                        st += c.float as i32;
                        done = either(done, either(c.sets.all(), RegSet::new(1, 1)));
                        if back {
                            ends.push(next)
                        }
                    } else {
                        after[SP] = bases[SP].map(|s| s - word);
                        ends.push(to)
                    }
                }
                FlowControl::IndirectCall => {
                    let to = self.through(&i);
                    let Some(c) = self.called(to) else {
                        unsure = true;
                        continue;
                    };
                    let back = self.returns(to, &c);
                    leave(c, done, back);
                    taken |= self.come_back(&c, &mut after);
                    st += c.float as i32;
                    done = either(done, either(c.sets.all(), RegSet::new(1, 1)));
                    if back {
                        ends.push(next)
                    }
                }
                FlowControl::UnconditionalBranch if self.w.import(i.near_branch_target()).is_none() => {
                    ends.push(i.near_branch_target())
                }
                FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                    let to = if flow == FlowControl::IndirectBranch {
                        self.through(&i)
                    } else {
                        Some(i.near_branch_target())
                    };
                    if let Some(c) = to.and_then(|to| self.called(Some(to))) {
                        let back = self.returns(to, &c);
                        leave(c, done, back);
                        if back {
                            leaves = either(leaves, same);
                            clear |= alike;
                            end(either(done, c.sets.all()));
                            if c.loose {
                                loose = Some(c.pops)
                            } else {
                                pops = pops.or(Some(c.pops))
                            }
                            float = float.or(Some(c.float || st > 0))
                        }
                    } else {
                        unsure = true
                    }
                }
                FlowControl::Exception => {}
                FlowControl::Interrupt if i.mnemonic() == Mnemonic::Int3 => catches = true,
                // ends the program at once, without any handler
                FlowControl::Interrupt
                    if self.w.windows() && i.mnemonic() == Mnemonic::Int && i.immediate(0) == 0x29 => {}
                _ => unsure = true,
            }
            let again = flow == FlowControl::Call && i.near_branch_target() == at;
            steps.insert(pc, Step { i, bases, next: ends.clone(), call, again });
            for t in ends {
                apart &= *held.entry(t).or_insert(st) == st;
                let old = depth.entry(t).or_insert(after);
                old.iter_mut().zip(after).filter(|(o, a)| *o != a).for_each(|(o, _)| *o = None);
                match (written.get_mut(&t), clean.get_mut(&t)) {
                    (Some(old), Some(kept)) => {
                        let (less, more) = (both(*old, done), (either(kept.0, same), kept.1 | alike));
                        if (less, more) != (*old, *kept) {
                            (*old, *kept) = (less, more);
                            work.push(t)
                        }
                    }
                    _ => {
                        written.insert(t, done);
                        clean.insert(t, (same, alike));
                        work.push(t)
                    }
                }
            }
        }
        // another way back tells what a target of a jump removes that is not known
        let loose = loose.filter(|_| pops.is_none());
        pops = pops.or(loose);
        if unsure || catches && pops.is_none() {
            return Ok(Err(self.takes(at, &mut steps)));
        }
        let float = float.unwrap_or(false);
        let quiet = alone && !float && before - self.left < 100 && without(changes, RegSet::new(loaded, 0)).is_empty();
        let (back, pops) = (pops.is_some(), pops.unwrap_or(0));
        let kept = || either(without(keeps, without(wrote, first)), without(every, changes));
        let keeps = if back { kept() } else { keeps };
        let (mut low, mut wide) = all(reads);
        let (mut stack, mut maybe) = (None, RegSet::default());
        self.meet(at, &mut steps);
        let wanted = if self.open.len() == 1 { self.wanted } else { RegSet::default() };
        if let Some(u) = reads::uses(self.conv, word, at, &steps, wanted) {
            (low, wide, stack) = (u.r, u.v, u.stack);
            reads = u.registers();
            maybe = without(RegSet::new(u.maybe, 0), reads)
        }
        // what it removes belongs to it
        stack = stack.filter(|_| pops as i64 <= WORDS as i64 * word);
        if let Some(s) = &mut stack {
            s.count = s.count.max((pops as i64 / word) as u8)
        }
        let quiet = quiet && back && pops == 0;
        // nothing brings back a value that was never looked at, and that of a second result only the own stack
        let ways = sets.unwrap_or_default();
        let sure = either(without(ways, first), both(ways, without(second(self.conv), RegSet::new(old, 0))));
        // what writes to the registers from 16 on clears the rest of them
        let bytes = |i: usize| if sure.v >> i & 1 == 0 { 0 } else { [16, 64][i / 16] };
        let sets = Sets { r: sure.r, v: std::array::from_fn(bytes), k: sure.k };
        Ok(Ok(Callee {
            reads,
            maybe,
            low,
            wide,
            stack,
            keeps,
            sets,
            leaves: without(leaves, keeps),
            first,
            pops,
            loose: loose.is_some(),
            asks,
            float,
            apart: apart || clear,
            quiet,
            idle: false,
            strange,
            back,
        }))
    }
}

/// The number of a general register.
pub fn place(r: Register) -> Option<usize> {
    (r.is_gpr()).then(|| r.full_register().number() & 15)
}

/// What an instruction loads without a word about it in the list of the registers that it uses.
fn loads(m: Mnemonic) -> RegSet {
    use Mnemonic::*;
    match m {
        Xrstor | Xrstor64 | Xrstors | Xrstors64 => RegSet { r: 0, ..RegSet::X86 },
        Fxrstor | Fxrstor64 => RegSet::new(0, 0xffff),
        _ => RegSet::default(),
    }
}

/// The place of a register that only AVX-512 has.
pub fn rare(at: Spot) -> Option<Slot> {
    match at {
        Spot::Vec(n @ 16..=31) => Some(Slot::Vec(n)),
        Spot::Mask(n) => Some(Slot::Mask(n)),
        _ => None,
    }
}

/// What [`scan`] says, for a function that was recovered.
pub fn summary(x: &mut Walk, f: &Func, returned: &[std::rc::Rc<State>]) -> Option<Callee> {
    if returned.is_empty() || x.nodes.iter().any(|n| !n.dead && has_lost(&n.tree)) {
        return None;
    }
    // whether it takes the address of its arguments is not visible here
    let (reads, low, wide, _) = listed(&f.abi, x.word);
    let mut keeps = f.abi.keeps;
    for i in 0..16u8 {
        let start = x.g.leaf(Leaf::Start(Slot::Reg(i)), x.g.word);
        if returned.iter().all(|s| s.r[i as usize] == start) {
            keeps.r |= 1 << i
        }
        let start = x.g.leaf(Leaf::Start(Slot::Vec(i)), x.g.full);
        if returned.iter().all(|s| s.v[i as usize] == start) {
            keeps.v |= 1 << i
        }
    }
    let mnemonic = |code: &[u8]| Decoder::new(f.bits, code, DecoderOptions::NONE).decode().mnemonic();
    let is_loaded = f.natives.iter().any(|n| !loads(mnemonic(&n.code)).both(RegSet::RARE).is_empty());
    // without that, the state does not show what calls do to these registers
    if (x.more || f.calls.is_empty()) && !is_loaded {
        for (at, slot) in RegSet::RARE.spots().filter_map(|at| Some((at, rare(at)?))) {
            let start = x.g.leaf(Leaf::Start(slot), x.g.slot_type(slot));
            if slot.more().is_some_and(|i| returned.iter().all(|s| s.more[i] == start)) {
                keeps.add(at)
            }
        }
    }
    let (mut sets, mut leaves) = (x.sets, x.leaves);
    for b in &f.blocks {
        // the last call takes the place of a return, and what it leaves alone may still be there
        if let End::Tail(c) = b.end {
            let c = &f.calls[c as usize];
            let seen = if let To::Code(a) = c.to { x.callees.get(&a).copied().flatten() } else { None };
            let same = seen.map_or(c.abi.keeps, |s| s.keeps);
            (keeps, leaves) = (keeps.both(same), leaves.either(same));
            let mut new = given(&c.abi);
            if let Some(s) = seen {
                (leaves, new) = (leaves.either(s.leaves), new.with(s.sets))
            }
            sets = sets.both(new)
        }
    }
    let float = f.abi.rets.iter().any(|p| matches!(p.at, Spot::St(_)));
    let limit = x.w.windows().then_some(if x.word == 8 { (Space::Gs, 0x10) } else { (Space::Fs, 8) });
    let own = RegSet::new(if x.word == 8 { 0xffef } else { 0xef }, 0xffff).either(RegSet::RARE);
    let idle = !float && f.abi.pops == 0 && without(own, keeps).is_empty() && has_no_effect(f, limit);
    let pops = f.abi.pops;
    let (stack, maybe) = (None, RegSet::default());
    let first = own;
    Some(Callee {
        reads,
        maybe,
        low,
        wide,
        stack,
        keeps,
        sets,
        leaves: without(leaves, keeps),
        first,
        pops,
        loose: f.abi.loose,
        asks: false,
        float,
        apart: false,
        quiet: false,
        idle,
        strange: false,
        back: true,
    })
}

/// Whether a function only reads, or writes to the part of the stack that is still free. `limit` is
/// where the system has the lowest address of the stack that is in use.
fn has_no_effect(f: &Func, limit: Option<(Space, u64)>) -> bool {
    let order = Shape::of(f).order;
    order.iter().all(|b| {
        let b = f.block(*b);
        matches!(b.end, End::Jump(_) | End::If(..) | End::Switch(..) | End::Ret(_))
            && b.insts.iter().all(|v| match f.op(*v) {
                Op::Load(m) => !m.hard,
                Op::Store(m) => {
                    let own = matches!(f.op(f.args(*v)[0]), Op::Stack(n) if n < 0);
                    m == Mem::FLAT && (own || is_free_stack(f, f.args(*v)[0], limit))
                }
                op => op.is_pure(),
            })
    })
}

fn is_free_stack(f: &Func, at: Val, limit: Option<(Space, u64)>) -> bool {
    let (mut work, mut seen, mut found) = (vec![at], vec![], false);
    while let Some(v) = work.pop() {
        if seen.contains(&v) {
            continue;
        }
        seen.push(v);
        match f.op(v) {
            Op::Add | Op::Sub if f.con(f.args(v)[1]).is_some() => work.push(f.args(v)[0]),
            Op::Load(m) if limit.is_some_and(|l| m.space == l.0 && f.con(f.args(v)[0]) == Some(l.1)) => found = true,
            Op::Param => {
                let mut any = false;
                for b in &f.blocks {
                    for e in b.end.edges() {
                        if let Some(i) = f.block(e.to).params.iter().position(|p| *p == v) {
                            work.push(e.args[i]);
                            any = true
                        }
                    }
                }
                if !any {
                    return false;
                }
            }
            _ => return false,
        }
    }
    found
}

/// Whether the function goes back to its caller with a stack pointer that is not constant.
pub fn moves(x: &Walk) -> bool {
    x.nodes.iter().any(|n| !n.dead && matches!(&n.tree, Tree::Lost(t, ..) if x.is_back(*t)))
}

fn has_lost(t: &Tree) -> bool {
    match t {
        Tree::Lost(..) => true,
        Tree::If(_, a, b) => has_lost(a) || has_lost(b),
        Tree::Switch(_, all, other) => {
            all.iter().any(|x| has_lost(&x.1)) || other.as_ref().is_some_and(|t| has_lost(t))
        }
        Tree::Call(_, _, t) => has_lost(t),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::world::Plain;

    const AT: u64 = 0x40_1000;

    fn look(conv: Conv, code: &str, wanted: &[Spot]) -> Callee {
        let b = (0..code.len() / 2).map(|i| u8::from_str_radix(&code[2 * i..2 * i + 2], 16).unwrap()).collect();
        let w = Plain { bits: 64, windows: conv == Conv::Win64, parts: vec![(AT, b, Area::Program, true)] };
        match scan_for(&w, conv, AT, wanted.iter().copied().collect()) {
            Found::Function(c) => c,
            other => panic!("{code}: {other:?}"),
        }
    }

    fn has(set: RegSet, all: &[Spot]) -> Vec<bool> {
        all.iter().map(|s| set.has(*s)).collect()
    }

    /// kxnorw k1, k1, k1 / vpaddd zmm17{k2}{z}, zmm18, zmm19 / vmovdqu64 [rdi], zmm17
    /// vpaddd zmm20{k1}, zmm17, zmm17 / ret
    #[test]
    fn registers_of_avx_512_are_followed_too() {
        let code = "c5f446c962a16dc2fecb62e1fe487f0f62a17541fee1c3";
        let c = look(Conv::SysV64, code, &[]);
        assert_eq!(c.reads.spots().collect::<Vec<Spot>>(), [Spot::Reg(7), Spot::Vec(18), Spot::Vec(19), Spot::Mask(2)]);
        assert_eq!((c.wide[18], c.wide[17]), (64, 0));
        let changed = [Spot::Vec(17), Spot::Vec(20), Spot::Mask(1)];
        assert_eq!(has(c.keeps, &changed), [false; 3]);
        assert_eq!(
            has(c.keeps, &[Spot::Vec(16), Spot::Vec(18), Spot::Vec(31), Spot::Mask(0), Spot::Mask(2)]),
            [true; 5]
        );
        // some lanes of the last one have their old value
        assert_eq!(changed.map(|s| c.sets.has(s, 64)), [true, false, true]);
        assert!(!c.quiet);
        // as a result, the old value of the lanes that the mask leaves out counts too
        assert_eq!(has(look(Conv::SysV64, code, &[Spot::Vec(20)]).reads, &changed), [false, true, false]);
        // kmovw k3, edi / ret
        assert_eq!(has(look(Conv::SysV64, "c5f892dfc3", &[]).reads, &[Spot::Reg(7), Spot::Mask(3)]), [false; 2]);
        assert_eq!(
            has(look(Conv::SysV64, "c5f892dfc3", &[Spot::Mask(3)]).reads, &[Spot::Reg(7), Spot::Mask(3)]),
            [true, false]
        )
    }

    #[test]
    fn what_an_inner_call_does_to_them() {
        let all = [Spot::Vec(17), Spot::Vec(18), Spot::Mask(1)];
        // call the last part / ret / vpxord zmm17, zmm17, zmm17 / ret
        let c = look(Conv::SysV64, "e801000000c362a17540efc9c3", &[]);
        assert_eq!((has(c.keeps, &all), c.sets.has(all[0], 64)), (vec![false, true, true], true));
        // a call of something that cannot be read / ret
        assert_eq!(has(look(Conv::SysV64, "e8fb0f0000c3", &[]).keeps, &all), [false; 3]);
        // xrstor [rdi] / ret, and the same with fxrstor
        for (code, rare) in [("0fae2fc3", false), ("0fae0fc3", true)] {
            let c = look(Conv::SysV64, code, &[]);
            assert_eq!(
                (has(c.keeps, &all), c.keeps.has(Spot::Vec(3)), c.keeps.has(Spot::Reg(1))),
                (vec![rare; 3], false, true)
            )
        }
        // vzeroupper / ret
        assert_eq!(has(look(Conv::SysV64, "c5f877c3", &[]).keeps, &all), [true; 3])
    }

    /// pcmpeqd xmm6, xmm6 / ret
    #[test]
    fn a_register_compared_with_itself_is_no_argument() {
        let c = look(Conv::Win64, "660f76f6c3", &[Spot::Vec(6)]);
        assert_eq!(
            (c.reads.has(Spot::Vec(6)), c.keeps.has(Spot::Vec(6)), c.sets.has(Spot::Vec(6), 16)),
            (false, false, true)
        )
    }
}
