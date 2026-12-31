//! Which bytes of the registers and of the stack a function really uses when it starts. What an
//! instruction reads only counts if it reaches memory, a call, a jump or a result.

use super::callee::{one, place, set, Bases, Callee, SP};
use iced_x86::{
    CpuidFeature, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register, UsedMemory,
};
use pretend_core::code::FxMap;
use pretend_ssa::abi::Conv;
use pretend_ssa::{RegSet, Spot};
use std::collections::BTreeMap;

/// Arguments on the stack that are told apart.
pub const WORDS: usize = 32;
/// The distance of a stack pointer that was rounded down, far away from every real one.
pub const FAR: i64 = -(1 << 40);

/// Arguments on the stack, from the one next to the return address.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Words {
    /// How many of the lowest bytes of each word are used.
    pub used: [u8; WORDS],
    /// Words that belong to the function, also if it only writes to them.
    pub count: u8,
}

const FRAME: usize = 5;

/// The lowest bytes that are used.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Uses {
    pub r: [u8; 16],
    pub v: [u8; 32],
    /// Mask registers, as a set.
    pub k: u8,
    /// Registers that it leaves to a function that is not known, as a set.
    pub maybe: u32,
    /// `None` if the function has the address of its arguments, or passes them on.
    pub stack: Option<Words>,
}

impl Uses {
    pub fn registers(&self) -> RegSet {
        RegSet { r: set(&self.r), v: set(&self.v), k: self.k }
    }
}

/// An instruction with what is known before it.
pub struct Step {
    pub i: Instruction,
    /// Distances from the first stack pointer.
    pub bases: Bases,
    pub next: Vec<u64>,
    /// What it calls or continues with.
    pub call: Option<Callee>,
    /// The function calls itself.
    pub again: bool,
}

/// A range of bytes that an instruction reads or writes.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Part {
    /// Register, first byte and size.
    Reg(usize, u32, u32),
    Vec(usize, u32),
    /// A mask register counts as a whole.
    Mask(usize),
    Slot(i64, u32),
}

impl Part {
    fn size(self) -> u32 {
        match self {
            Part::Reg(_, _, n) | Part::Vec(_, n) | Part::Slot(_, n) => n,
            Part::Mask(_) => 8,
        }
    }
}

fn bytes(n: u32) -> u64 {
    if n >= 64 {
        u64::MAX
    } else {
        (1 << n) - 1
    }
}

/// All bytes up to the highest one of the mask, because of the carry.
fn up_to(m: u64) -> u64 {
    bytes(64 - m.leading_zeros())
}

/// Bytes whose value matters later.
#[derive(Clone, PartialEq, Default)]
struct Need {
    r: [u8; 16],
    v: [u64; 32],
    /// One bit for each mask register.
    k: u8,
    flags: u32,
    /// Bytes of the stack, by distance divided by 8.
    stack: BTreeMap<i64, u8>,
}

impl Need {
    fn get(&self, p: Part) -> u64 {
        match p {
            Part::Reg(r, from, n) => (self.r[r] >> from) as u64 & bytes(n),
            Part::Vec(v, n) => self.v[v] & bytes(n),
            Part::Mask(k) if self.k >> k & 1 != 0 => bytes(8),
            Part::Mask(_) => 0,
            Part::Slot(at, n) => (0..n as i64).fold(0, |m, i| {
                let at = at + i;
                let on = self.stack.get(&at.div_euclid(8)).is_some_and(|b| b & 1 << at.rem_euclid(8) != 0);
                m | (on as u64) << i
            }),
        }
    }

    fn add(&mut self, p: Part, m: u64) {
        let m = m & bytes(p.size());
        match p {
            Part::Reg(r, from, _) => self.r[r] |= (m << from) as u8,
            Part::Vec(v, _) => self.v[v] |= m,
            Part::Mask(k) => self.k |= ((m != 0) as u8) << k,
            Part::Slot(at, n) => (0..n as i64)
                .filter(|i| m & 1 << i != 0)
                .for_each(|i| *self.stack.entry((at + i).div_euclid(8)).or_default() |= 1 << (at + i).rem_euclid(8)),
        }
    }

    fn remove(&mut self, p: Part) {
        match p {
            Part::Reg(r, from, n) => self.r[r] &= !((bytes(n) << from) as u8),
            Part::Vec(v, n) => self.v[v] &= !bytes(n),
            Part::Mask(k) => self.k &= !(1 << k),
            Part::Slot(at, n) => (0..n as i64).for_each(|i| {
                if let Some(b) = self.stack.get_mut(&(at + i).div_euclid(8)) {
                    *b &= !(1 << (at + i).rem_euclid(8))
                }
            }),
        }
        self.stack.retain(|_, b| *b != 0)
    }

    fn join(&mut self, o: &Need) {
        self.r.iter_mut().zip(o.r).for_each(|(a, b)| *a |= b);
        self.v.iter_mut().zip(o.v).for_each(|(a, b)| *a |= b);
        self.k |= o.k;
        self.flags |= o.flags;
        o.stack.iter().for_each(|(k, b)| *self.stack.entry(*k).or_default() |= b)
    }
}

/// What matters in any case, then what only matters because a register holds a result at the end,
/// and last what only a function that is not known may read. A register that still has its first
/// value at the end was not read.
type All = Vec<Need>;

struct Look {
    word: i64,
    conv: Conv,
    info: InstructionInfoFactory,
    results: Vec<Part>,
    /// Own memory on the stack is used through a pointer, or the arguments are.
    open: [bool; 2],
    /// Registers with their first value at a jump to a function that is not known.
    maybe: u32,
    /// What the function itself was found to use so far.
    own: Uses,
    /// Registers that hold what the caller left in them at the present instruction.
    first: RegSet,
}

/// `None` if there is no end.
pub fn uses(conv: Conv, word: i64, start: u64, steps: &FxMap<u64, Step>, wanted: RegSet) -> Option<Uses> {
    let mut order: Vec<u64> = steps.keys().copied().collect();
    order.sort_unstable();
    let index: FxMap<u64, usize> = order.iter().enumerate().map(|(i, a)| (*a, i)).collect();
    let mut before: Vec<Vec<usize>> = vec![vec![]; order.len()];
    for (i, a) in order.iter().enumerate() {
        steps[a].next.iter().filter_map(|n| index.get(n)).for_each(|n| before[*n].push(i))
    }
    let both = word == 4 || conv == Conv::SysV64;
    let mut results = vec![Part::Reg(0, 0, 8), Part::Vec(0, 64)];
    if both {
        results.extend([Part::Reg(2, 0, 8), Part::Vec(1, 64)])
    }
    results.extend(wanted.spots().filter_map(|s| match s {
        Spot::Reg(n) if n < 16 => Some(Part::Reg(n as usize, 0, 8)),
        Spot::Vec(n) => Some(Part::Vec(n as usize, 64)),
        Spot::Mask(n) => Some(Part::Mask(n as usize)),
        _ => None,
    }));
    let mut x = Look {
        word,
        conv,
        info: InstructionInfoFactory::new(),
        results,
        open: [false; 2],
        maybe: 0,
        own: Uses { stack: Some(Words::default()), ..Uses::default() },
        first: RegSet::default(),
    };
    let count = written(&mut x, steps, &order);
    let first = *index.get(&start)?;
    let old = untouched(&mut x, steps, &index, start);
    let mut states: Vec<Option<All>> = vec![None; order.len()];
    let mut work: std::collections::BTreeSet<usize> = (0..order.len()).collect();
    let mut left = 200 + 40 * order.len();
    while let Some(n) = work.pop_last() {
        left = left.checked_sub(1)?;
        let s = &steps[&order[n]];
        let mut after = vec![Need::default(); x.results.len() + 2];
        for to in s.next.iter().filter_map(|a| states[*index.get(a)?].as_ref()) {
            after.iter_mut().zip(to).for_each(|(a, b)| a.join(b))
        }
        let open = x.open;
        x.first = old[n];
        let mut new = x.step(s, after);
        x.pointers(s, &mut new);
        if x.open != open {
            work.extend(0..order.len())
        }
        if states[n].as_ref() == Some(&new) {
            continue;
        }
        work.extend(&before[n]);
        states[n] = Some(new);
        if n == first {
            let own = x.found(states[n].as_ref()?, count);
            if own != x.own {
                x.own = own;
                work.extend((0..order.len()).filter(|n| steps[&order[*n]].again))
            }
        }
    }
    Some(x.found(states[first].as_ref()?, count))
}

pub fn uses_x87(i: &Instruction) -> bool {
    use CpuidFeature::*;
    i.cpuid_features().iter().any(|f| matches!(f, FPU | FPU287 | FPU387 | MMX | D3NOW | FXSR | XSAVE))
}

/// The registers that no way to an instruction has written.
fn untouched(x: &mut Look, steps: &FxMap<u64, Step>, index: &FxMap<u64, usize>, start: u64) -> Vec<RegSet> {
    let mut all = vec![RegSet::X86; index.len()];
    let mut seen = vec![false; index.len()];
    let mut work = vec![start];
    while let Some(a) = work.pop() {
        let (Some(s), Some(n)) = (steps.get(&a), index.get(&a)) else { continue };
        seen[*n] = true;
        let mut now = all[*n];
        if let Some(c) = &s.call {
            now = now.both(c.keeps)
        }
        for u in x.info.info(&s.i).used_registers().iter().filter(|u| writes(u.access())) {
            now = now.without(one(u.register()))
        }
        for to in &s.next {
            let Some(k) = index.get(to) else { continue };
            let less = all[*k].both(now);
            if less != all[*k] || !seen[*k] {
                all[*k] = less;
                seen[*k] = true;
                work.push(*to)
            }
        }
    }
    all
}

/// The number of arguments on the stack that the function writes to, `None` if they are too many.
fn written(x: &mut Look, steps: &FxMap<u64, Step>, order: &[u64]) -> Option<u8> {
    let mut most = 0;
    for a in order {
        let s = &steps[a];
        for m in x.info.info(&s.i).used_memory().to_vec() {
            if let (Some((at, false)), true) = (x.stack(s, &m), writes(m.access())) {
                most = most.max(at + m.memory_size().size() as i64)
            }
        }
    }
    let n = (most - x.word + x.word - 1).max(0) / x.word;
    (n <= WORDS as i64).then_some(n as u8)
}

fn reads(a: OpAccess) -> bool {
    matches!(a, OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
}

fn writes(a: OpAccess) -> bool {
    matches!(a, OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
}

/// Instructions that copy bytes as they are.
fn copies(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Mov | Push
            | Pop
            | Movaps
            | Movups
            | Movapd
            | Movupd
            | Movdqa
            | Movdqu
            | Movd
            | Movq
            | Movss
            | Movsd
            | Vmovaps
            | Vmovups
            | Vmovapd
            | Vmovupd
            | Vmovdqa
            | Vmovdqu
            | Vmovd
            | Vmovq
    )
}

impl Look {
    fn signed(&self, n: u64) -> i64 {
        if self.word == 4 {
            n as i32 as i64
        } else {
            n as i64
        }
    }

    /// The distance of memory on the stack, and whether an index is added to it.
    fn stack(&self, s: &Step, m: &UsedMemory) -> Option<(i64, bool)> {
        if matches!(m.segment(), Register::FS | Register::GS) {
            return None;
        }
        let of = |r: Register| place(r).and_then(|r| s.bases[r]);
        let more = self.signed(m.displacement());
        match (of(m.base()), of(m.index())) {
            (Some(b), None) => Some((b.wrapping_add(more), m.index() != Register::None)),
            (None, Some(b)) if m.scale() == 1 => Some((b.wrapping_add(more), true)),
            _ => None,
        }
    }

    fn register(&self, r: Register) -> Option<Part> {
        let n = r.size() as u32;
        if let Some(p) = place(r) {
            let high = matches!(r, Register::AH | Register::BH | Register::CH | Register::DH);
            return Some(Part::Reg(p, high as u32, n));
        }
        if r.is_k() {
            return Some(Part::Mask(r.number()));
        }
        (r.is_xmm() || r.is_ymm() || r.is_zmm()).then(|| Part::Vec(r.number(), n))
    }

    /// An address on the stack is used in a way that is not followed.
    fn escape(&mut self, at: i64) {
        self.open[(at >= self.word) as usize] = true
    }

    /// Registers with an address on the stack are followed by their distance. If one is needed as a
    /// value, somebody else may use what is there.
    fn pointers(&mut self, s: &Step, all: &mut All) {
        for r in (0..16).filter(|r| *r != SP) {
            let Some(at) = s.bases[r] else { continue };
            if all.iter().any(|n| n.r[r] != 0) {
                self.escape(at);
                // with the frame register others get at the arguments too
                self.open[1] |= r == FRAME && at == -self.word;
                all.iter_mut().for_each(|n| n.r[r] = 0)
            }
        }
        all.iter_mut().for_each(|n| n.r[SP] = 0)
    }

    fn found(&self, all: &All, count: Option<u8>) -> Uses {
        let mut u = Uses::default();
        let mut words = Words { count: count.unwrap_or(0), ..Words::default() };
        let mut fits = count.is_some();
        for (k, n) in all.iter().enumerate() {
            let own = k.checked_sub(1).and_then(|k| self.results.get(k)).copied();
            for i in (0..16).filter(|i| !matches!(own, Some(Part::Reg(r, ..)) if r == *i)) {
                u.r[i] = u.r[i].max(8 - n.r[i].leading_zeros() as u8)
            }
            for i in (0..32).filter(|i| !matches!(own, Some(Part::Vec(v, _)) if v == *i)) {
                u.v[i] = u.v[i].max(64 - n.v[i].leading_zeros() as u8)
            }
            u.k |= if let Some(Part::Mask(k)) = own { n.k & !(1 << k) } else { n.k };
            for (at, m) in &n.stack {
                for i in (0..8).filter(|i| m & 1 << i != 0) {
                    let at = at * 8 + i - self.word;
                    if at < 0 {
                        continue;
                    }
                    match words.used.get_mut((at / self.word) as usize) {
                        Some(w) => {
                            *w = (*w).max((at % self.word) as u8 + 1);
                            words.count = words.count.max((at / self.word) as u8 + 1)
                        }
                        None => fits = false,
                    }
                }
            }
        }
        u.maybe = self.maybe;
        u.stack = (fits && !self.open[1]).then_some(words);
        u
    }

    fn call(&mut self, s: &Step, c: &Callee, all: &mut All) {
        let ends = s.next.is_empty();
        for n in all.iter_mut() {
            (n.flags, n.k) = (0, n.k & c.keeps.k);
            (0..16usize).filter(|i| c.keeps.r & 1 << i == 0).for_each(|i| n.r[i] = 0);
            (0..32usize).filter(|i| c.keeps.v & 1 << i == 0).for_each(|i| n.v[i] = 0)
        }
        let own = self.own;
        let (r, v, k, stack) =
            if s.again { (own.r, own.v, own.k, own.stack) } else { (c.low, c.wide, c.reads.k, c.stack) };
        let Some((n, [.., other])) = all.split_first_mut() else { return };
        (0..16).for_each(|i| n.r[i] |= bytes(r[i] as u32) as u8);
        (0..32).for_each(|i| n.v[i] |= bytes(v[i] as u32));
        n.k |= k;
        // a jump leaves every register to what it leads to, a call only passes what was set for it
        let maybe = if s.again { self.own.maybe } else { c.maybe.r };
        for i in (0..16).filter(|i| maybe & 1 << i != 0) {
            match self.first.r & 1 << i != 0 {
                true if ends => self.maybe |= 1 << i,
                true => {}
                false => other.r[i] = 0xf,
            }
        }
        // at a jump the return address is on top, and at a call it is still missing
        let first = s.bases[SP].map(|sp| if ends { sp + self.word } else { sp });
        match (stack, first) {
            (Some(w), Some(at)) => {
                for (i, used) in w.used.iter().enumerate().filter(|x| *x.1 > 0) {
                    n.add(Part::Slot(at + i as i64 * self.word, self.word as u32), bytes(*used as u32))
                }
            }
            (None, Some(at)) if !ends => {
                let all =
                    (0..64).map(|i| at + i * self.word).take_while(|at| *at < 0 && *at > FAR / 2 || *at < FAR + 4096);
                all.for_each(|at| other.add(Part::Slot(at, self.word as u32), 0xff))
            }
            (None, _) if ends => self.open[1] = true,
            _ => {}
        }
    }

    fn step(&mut self, s: &Step, mut all: All) -> All {
        let i = &s.i;
        let flow = i.flow_control();
        let by_stack = |r: Register| place(r) == Some(SP);
        let memory = (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory);
        let from = i.op_count() == 2 && i.op1_kind() == OpKind::Register && by_stack(i.op1_register());
        if s.bases[SP].is_none() && (from || memory && by_stack(i.memory_base())) {
            self.open = [true; 2]
        }
        // a handler for exceptions that is registered there gets at everything
        if memory && matches!(i.segment_prefix(), Register::FS | Register::GS) && i.op0_kind() == OpKind::Memory {
            let writes = writes(self.info.info(i).op0_access());
            self.open = self.open.map(|o| o || writes)
        }
        if let Some(c) = &s.call {
            self.call(s, c, &mut all);
            if matches!(flow, FlowControl::IndirectCall | FlowControl::IndirectBranch) {
                self.inputs(s, &mut all[0], None)
            }
            return all;
        }
        if flow == FlowControl::IndirectBranch {
            self.inputs(s, &mut all[0], None);
            return all;
        }
        if flow == FlowControl::Return {
            let results = self.results.clone();
            results.iter().zip(&mut all[1..]).for_each(|(p, n)| n.add(*p, u64::MAX));
            return all;
        }
        if copies(i.mnemonic()) && !i.is_string_instruction() && i.op_mask() == Register::None {
            if let Some(all) = self.copy(s, &mut all) {
                return all;
            }
        }
        if i.mnemonic() == Mnemonic::Xchg && i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register {
            if let (Some(a), Some(b)) = (self.register(i.op0_register()), self.register(i.op1_register())) {
                for n in &mut all {
                    let (x, y) = (n.get(a), n.get(b));
                    n.remove(a);
                    n.remove(b);
                    n.add(a, y);
                    n.add(b, x)
                }
                return all;
            }
        }
        self.compute(s, all)
    }

    /// Whether a register with its first value is only saved on the stack that the caller wants back.
    fn saves(&self, i: &Instruction) -> bool {
        let (n, stack) = match i.mnemonic() {
            Mnemonic::Push => (0, true),
            _ => (1, i.op0_kind() == OpKind::Memory && place(i.memory_base()) == Some(SP)),
        };
        if !stack || i.op_kind(n) != OpKind::Register {
            return false;
        }
        match self.register(i.op_register(n)) {
            Some(Part::Reg(r, _, n)) => n as i64 == self.word && self.conv.keeps().r & self.first.r & 1 << r != 0,
            Some(Part::Vec(v, _)) => self.conv.keeps().v & self.first.v & 1 << v != 0,
            _ => false,
        }
    }

    /// A plain copy. `None` if something is not followed.
    fn copy(&mut self, s: &Step, all: &mut All) -> Option<All> {
        let i = &s.i;
        let memory: Vec<UsedMemory> = self.info.info(i).used_memory().to_vec();
        let slot = |x: &Look, write: bool| {
            let m = memory.iter().find(|m| if write { writes(m.access()) } else { reads(m.access()) })?;
            let (at, moves) = x.stack(s, m)?;
            let n = m.memory_size().size() as u32;
            (!moves && (1..=64).contains(&n)).then_some(Part::Slot(at, n))
        };
        let operand = |x: &Look, n: u32| match i.op_kind(n) {
            OpKind::Register => x.register(i.op_register(n)),
            OpKind::Memory => slot(x, n == 0 && i.mnemonic() != Mnemonic::Push),
            _ => None,
        };
        let constant = |n: u32| !matches!(i.op_kind(n), OpKind::Register | OpKind::Memory);
        let (to, from) = match i.mnemonic() {
            Mnemonic::Push if constant(0) => (slot(self, true)?, None),
            Mnemonic::Push => (slot(self, true)?, Some(operand(self, 0)?)),
            Mnemonic::Pop => (operand(self, 0)?, Some(slot(self, false)?)),
            _ if i.op_count() != 2 => return None,
            _ if constant(1) => (operand(self, 0)?, None),
            _ => (operand(self, 0)?, Some(operand(self, 1)?)),
        };
        if matches!(from, Some(Part::Reg(SP, ..))) && matches!(to, Part::Slot(..)) {
            self.escape(s.bases[SP].unwrap_or(0))
        }
        let size = from.map_or(to.size(), |f| f.size().min(to.size()));
        let scalar = matches!(i.mnemonic(), Mnemonic::Movss | Mnemonic::Movsd);
        let size = match i.mnemonic() {
            Mnemonic::Movss => 4,
            Mnemonic::Movsd | Mnemonic::Movq | Mnemonic::Vmovq => 8,
            Mnemonic::Movd | Mnemonic::Vmovd => 4,
            _ => size,
        };
        // the rest of the register becomes zero
        let gone = match to {
            Part::Reg(r, _, n) if n >= 4 => Part::Reg(r, 0, 8),
            Part::Vec(v, _) if !i.mnemonic().is_old_vector() => Part::Vec(v, 64),
            Part::Vec(v, _) if scalar && matches!(from, Some(Part::Vec(..))) => Part::Vec(v, size),
            Part::Vec(v, _) => Part::Vec(v, 16),
            to => to,
        };
        let saves = self.saves(i);
        let forced = self.open[0] && matches!(to, Part::Slot(at, _) if at < self.word) && !saves;
        let last = all.len() - 1;
        for (k, n) in all.iter_mut().enumerate() {
            let m = n.get(to) & bytes(size);
            n.remove(gone);
            // a register that is only saved lies above the arguments of the function
            if let Some(f) = from.filter(|_| k < last || !saves) {
                n.add(f, m)
            }
        }
        if let (true, Some(f)) = (forced, from) {
            all[0].add(f, bytes(size))
        }
        Some(std::mem::take(all))
    }

    fn compute(&mut self, s: &Step, mut all: All) -> All {
        let i = &s.i;
        if self.saves(i) || matches!(i.mnemonic(), Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32) {
            return all;
        }
        if matches!(i.mnemonic(), Mnemonic::Vzeroupper | Mnemonic::Vzeroall) {
            let left = if i.mnemonic() == Mnemonic::Vzeroall { 0 } else { 0xffff };
            all.iter_mut().flat_map(|n| &mut n.v[..16]).for_each(|v| *v &= left);
            return all;
        }
        let info = self.info.info(i);
        let (registers, memory) = (info.used_registers().to_vec(), info.used_memory().to_vec());
        let x87 = uses_x87(i);
        let (mut any, mut full, mut active) = (false, x87, x87);
        // bytes of the first operand that matter
        let mut wanted = 0;
        let first = (i.op_count() > 0 && i.op0_kind() == OpKind::Register).then(|| self.register(i.op0_register()));
        for u in registers.iter().filter(|u| writes(u.access())) {
            if place(u.register()) == Some(SP) {
                any = true;
                continue;
            }
            any = true;
            let Some(p) = self.register(u.register()) else {
                (full, active) = (true, true);
                continue;
            };
            let m = all.iter().fold(0, |m, n| m | n.get(p));
            if m != 0 {
                active = true;
                match (first.flatten(), p) {
                    (Some(Part::Reg(a, from, _)), Part::Reg(b, own, _)) if a == b => wanted |= m << own >> from,
                    (Some(Part::Vec(a, _)), Part::Vec(b, _)) if a == b => wanted |= m,
                    (Some(Part::Mask(a)), Part::Mask(b)) if a == b => wanted |= m,
                    _ => full = true,
                }
            }
            if matches!(u.access(), OpAccess::Write | OpAccess::ReadWrite) {
                let whole = if let Part::Reg(r, _, 4..) = p { Part::Reg(r, 0, 8) } else { p };
                all.iter_mut().for_each(|n| n.remove(whole))
            }
        }
        let changed = i.rflags_modified();
        if changed != 0 {
            any = true;
            if all.iter().any(|n| n.flags & changed != 0) {
                (full, active) = (true, true)
            }
            // a shift by zero leaves them
            if i.op_count() < 2 || i.op1_kind() != OpKind::Register || i.op1_register() != Register::CL {
                all.iter_mut().for_each(|n| n.flags &= !changed)
            }
        }
        for m in memory.iter().filter(|m| writes(m.access())) {
            any = true;
            let n = m.memory_size().size() as u32;
            match self.stack(s, m) {
                Some((at, false)) if (1..=64).contains(&n) && !i.is_string_instruction() => {
                    let p = Part::Slot(at, n);
                    let need = all.iter().fold(0, |x, n| x | n.get(p));
                    if need != 0 || self.open[0] && at < self.word {
                        active = true;
                        wanted |= if self.open[0] { bytes(n) } else { need }
                    }
                    if matches!(m.access(), OpAccess::Write | OpAccess::ReadWrite) {
                        all.iter_mut().for_each(|x| x.remove(p))
                    }
                }
                _ => (full, active) = (true, true),
            }
        }
        // what changes nothing that is followed here has another effect
        let effect = !any && !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test);
        if active || effect || matches!(i.flow_control(), FlowControl::ConditionalBranch | FlowControl::IndirectCall) {
            self.inputs(s, &mut all[0], (!full && wanted != 0).then_some(wanted))
        }
        all
    }

    /// Adds what an instruction reads, for the bytes of its result that matter if they are given.
    fn inputs(&mut self, s: &Step, need: &mut Need, wanted: Option<u64>) {
        let i = &s.i;
        need.flags |= i.rflags_read();
        let info = self.info.info(i);
        let (registers, memory) = (info.used_registers().to_vec(), info.used_memory().to_vec());
        let lea = i.mnemonic() == Mnemonic::Lea;
        // registers that are only part of an address that is known
        let mut known = vec![];
        for m in &memory {
            match self.stack(s, m) {
                Some((at, _)) if lea => self.escape(at),
                None if lea => {}
                Some((at, moves)) => {
                    let n = m.memory_size().size() as u32;
                    if moves || !(1..=64).contains(&n) || i.is_string_instruction() {
                        self.escape(at)
                    }
                    let base =
                        [m.base(), m.index()].into_iter().find(|r| place(*r).is_some_and(|r| s.bases[r].is_some()));
                    known.extend(base);
                    if reads(m.access()) && (1..=64).contains(&n) {
                        let wanted = wanted.map_or(u64::MAX, |w| self.part(i, 1, w, n));
                        need.add(Part::Slot(at, n), wanted)
                    }
                }
                None => {}
            }
        }
        if let (Mnemonic::Add | Mnemonic::Sub, Some(at)) =
            (i.mnemonic(), place(i.op0_register()).and_then(|r| s.bases[r]))
        {
            if !matches!(i.op1_kind(), OpKind::Register | OpKind::Memory) {
                let k = self.signed(i.immediate(1));
                self.escape(if i.mnemonic() == Mnemonic::Sub { at.wrapping_sub(k) } else { at.wrapping_add(k) })
            }
        }
        let explicit =
            |r: Register| (0..i.op_count()).find(|n| i.op_kind(*n) == OpKind::Register && i.op_register(*n) == r);
        let in_address = |r: Register| {
            let parts = [i.memory_base(), i.memory_index()];
            (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory) && parts.contains(&r)
        };
        if i.op_count() == 2 && i.op_kind(1) == OpKind::Register && place(i.op_register(1)) == Some(SP) {
            self.escape(s.bases[SP].unwrap_or(0))
        }
        let same = i.op_count() == 2
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && i.op0_register() == i.op1_register();
        if same && i.mnemonic() == Mnemonic::Sbb || is_constant(i) {
            return;
        }
        for u in registers.iter().filter(|u| reads(u.access())) {
            let r = u.register();
            let Some(p) = self.register(r).filter(|_| place(r) != Some(SP)) else { continue };
            let at = explicit(r);
            if at.is_none() && known.contains(&r) {
                continue;
            }
            let m = match (wanted, at) {
                (Some(w), _) if lea => up_to(w),
                (Some(w), Some(n)) if !in_address(r) => self.part(i, n, w, p.size()),
                _ => u64::MAX,
            };
            need.add(p, m)
        }
    }

    /// Bytes of an operand that the wanted bytes of the result depend on.
    fn part(&self, i: &Instruction, operand: u32, wanted: u64, size: u32) -> u64 {
        use Mnemonic::*;
        let two = i.op_count() == 2;
        let constant = two && !matches!(i.op1_kind(), OpKind::Register | OpKind::Memory);
        match i.mnemonic() {
            Add | Sub | Inc | Dec | Neg => up_to(wanted),
            Imul if i.op_count() > 1 => up_to(wanted),
            Shl | Sal if constant => up_to(wanted),
            And | Or if constant => {
                let k = i.immediate(1);
                let free = if i.mnemonic() == And { 0 } else { 0xff };
                (0..8).filter(|b| k >> (8 * b) & 0xff != free).fold(0, |m, b| m | wanted & 1 << b)
            }
            And | Or | Xor | Not | Pand | Por | Pxor | Andps | Orps | Xorps => wanted,
            Movzx => wanted & bytes(size),
            Movsx | Movsxd if operand == 1 => {
                let top = if wanted & !bytes(size) != 0 { 1 << (size - 1) } else { 0 };
                wanted & bytes(size) | top
            }
            _ => u64::MAX,
        }
    }
}

/// Whether the registers do not matter for the result. Compilers make vectors and masks with all bits set
/// that way.
pub fn is_constant(i: &Instruction) -> bool {
    use Mnemonic::*;
    let is_memory = (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory);
    if is_memory || i.op_mask() != Register::None {
        return false;
    }
    match i.mnemonic() {
        Pcmpeqb | Pcmpeqw | Pcmpeqd | Pcmpeqq => i.op0_register() == i.op1_register(),
        Vpcmpeqb | Vpcmpeqw | Vpcmpeqd | Vpcmpeqq | Kxorb | Kxorw | Kxord | Kxorq | Kxnorb | Kxnorw | Kxnord
        | Kxnorq => i.op1_register() == i.op2_register(),
        Vpternlogd | Vpternlogq => matches!(i.immediate8(), 0 | 0xff),
        _ => false,
    }
}

trait Old {
    fn is_old_vector(&self) -> bool;
}

impl Old for Mnemonic {
    /// Whether it leaves the upper half of a vector register.
    fn is_old_vector(&self) -> bool {
        use Mnemonic::*;
        matches!(self, Movaps | Movups | Movapd | Movupd | Movdqa | Movdqu | Movd | Movq | Movss | Movsd)
    }
}
