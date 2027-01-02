//! The functions of a program that look hidden, with the reason. The reasons are properties of the
//! code, so any tool that protects programs this way is found.

use super::scene::{within, Scene};
use crate::brake::lock;
use crate::names;
use crate::say::{count, lines, some, Reply};
use crate::session::{Res, Session};
use crate::timeline::State;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic as M, OpAccess, OpKind,
    Register,
};
use pretend_core::cpu::mask;
use pretend_ssa::To;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const MOST_READ: u64 = 1 << 20;
const MOST_FUNCTIONS: usize = 200_000;
/// Ways back to one place that make it a dispatcher, blocks of such a function, and comparisons there.
const LEAST_BACK: usize = 5;
const LEAST_BLOCKS: usize = 10;
const LEAST_CASES: usize = 4;
/// Numbers that one block may choose between, and places that it knows them of.
const MOST_FEW: usize = 8;
const MOST_HELD: usize = 256;
/// Instructions from a comparison to the jump through a table.
const NEAR: usize = 8;

#[derive(Clone, Debug)]
pub struct Candidate {
    pub at: u64,
    pub why: String,
    /// The worst first: 100 for code that is not there at all.
    pub weight: u32,
    /// The function it is a part of, where hidden code comes back to it.
    pub part_of: Option<u64>,
}

/// Properties of the code of one function.
#[derive(Default, Debug, PartialEq)]
struct Looks {
    count: usize,
    blocks: usize,
    /// The place that most blocks go back to, and how many.
    center: (u64, usize),
    /// How often the value that decides there is compared.
    tests: usize,
    /// Blocks that go back there and give what is compared a constant before.
    sets: usize,
    /// Cases of the table that the jump there goes through.
    cases: usize,
    /// The same as `sets` by what is calculated from constants and conditions, with how many different numbers.
    states: (usize, usize),
    /// Bitwise operations and arithmetic on the same registers.
    mixed: usize,
    /// Jumps to an address in a register that no table of the compiler explains.
    calculated: usize,
}

fn is_number(k: OpKind) -> bool {
    use OpKind::*;
    matches!(
        k,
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

/// For every instruction the address of the first one from there on that fits.
fn firsts(all: &[Instruction], fits: impl Fn(&Instruction) -> bool) -> Vec<Option<u64>> {
    let (mut out, mut first) = (vec![None; all.len()], None);
    for (i, x) in all.iter().enumerate().rev() {
        if fits(x) {
            first = Some(x.ip())
        }
        out[i] = first
    }
    out
}

fn looks(bits: u32, code: &[u8], at: u64) -> Looks {
    let all: Vec<Instruction> = Decoder::with_ip(bits, code, at, DecoderOptions::NONE).iter().collect();
    let mut l = Looks { count: all.len(), blocks: 1, ..Looks::default() };
    let end = at + code.len() as u64;
    // asked for every jump, and the way there may be as long as the function
    let (leaves, ends) = (firsts(&all, |x| x.flow_control() != FlowControl::Next), firsts(&all, is_end));
    let index = |a: u64| all.partition_point(|i| i.ip() < a);
    let mut into: BTreeMap<u64, usize> = BTreeMap::new();
    // the same for all jumps backwards, by the next instruction that chooses
    let mut back: BTreeMap<u64, usize> = BTreeMap::new();
    let mut borders: BTreeSet<u64> = BTreeSet::new();
    // what the last operations did to every register: 1 for bitwise, 2 for arithmetic
    let mut kind = [0u8; 16];
    for i in &all {
        match i.flow_control() {
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch if i.op0_kind() != OpKind::Memory => {
                let to = i.near_branch_target();
                if to >= at && to < end {
                    borders.insert(to);
                    if i.flow_control() == FlowControl::UnconditionalBranch {
                        *into.entry(to).or_default() += 1
                    }
                    if to < i.ip() {
                        let next = leaves.get(index(to)).copied().flatten();
                        *back.entry(next.unwrap_or(to)).or_default() += 1
                    }
                }
                borders.insert(i.next_ip());
            }
            FlowControl::IndirectBranch if i.op0_kind() == OpKind::Register => l.calculated += 1,
            FlowControl::Return => drop(borders.insert(i.next_ip())),
            _ => {}
        }
        let of = match i.mnemonic() {
            M::And | M::Or | M::Xor | M::Not | M::Andn => 1,
            M::Add | M::Sub | M::Neg | M::Imul | M::Lea => 2,
            _ => 0,
        };
        if i.op_count() == 0 || i.op0_kind() != OpKind::Register || !i.op0_register().is_gpr() {
            continue;
        }
        let to = i.op0_register().full_register();
        if to == Register::RSP || to == Register::RBP {
            continue;
        }
        let same = i.op_count() == 2 && i.op_kind(1) == OpKind::Register && i.op_register(1) == i.op0_register();
        let mut from = kind[to.number()];
        for k in 1..i.op_count() {
            if i.op_kind(k) == OpKind::Register && i.op_register(k).is_gpr() {
                from |= kind[i.op_register(k).full_register().number()]
            }
        }
        if i.op_kind(1) == OpKind::Memory && i.mnemonic() == M::Lea {
            for r in [i.memory_base(), i.memory_index()].iter().filter(|r| r.is_gpr()) {
                from |= kind[r.full_register().number()]
            }
        }
        let small = i.op_count() == 2 && is_number(i.op_kind(1)) && i.immediate(1) < 0x100;
        if of != 0 && !same {
            // each change between the two families counts, constants of masks do not
            if from & !of & 3 != 0 && !(small && of == 1) {
                l.mixed += 1
            }
            kind[to.number()] = of
        } else {
            kind[to.number()] = if i.mnemonic() == M::Mov && i.op_kind(1) == OpKind::Register { from } else { 0 }
        }
    }
    l.blocks += borders.iter().filter(|b| **b > at && **b < end).count();
    // a chain of jumps to the end of the function is no dispatcher: something has to follow
    let hub = into.into_iter().filter(|x| all[index(x.0)..].iter().take_while(|i| i.ip() < x.0 + 48).any(is_choice));
    l.center = hub.max_by_key(|x| x.1).unwrap_or((0, 0));
    if let Some((at, n)) = back.into_iter().max_by_key(|x| x.1).filter(|x| x.1 > l.center.1) {
        let i = index(at);
        let test = i.checked_sub(1).map(|i| &all[i]).filter(|t| is_test(t));
        if let Some(t) = test.filter(|_| all.get(i).is_some_and(is_choice)) {
            let same = |x: &Instruction| match t.op0_kind() {
                OpKind::Register => x.op0_register().full_register() == t.op0_register().full_register(),
                _ => x.memory_base() == t.memory_base() && x.memory_displacement64() == t.memory_displacement64(),
            };
            l.tests = all.iter().filter(|x| is_test(x) && x.op0_kind() == t.op0_kind() && same(x)).count();
            l.center = (t.ip(), n)
        }
    }
    let choice = |a: u64| ends.get(index(a)).copied().flatten();
    if let Some(c) = choice(l.center.0).filter(|_| l.center.1 > 0) {
        let leads = |a| choice(a) == Some(c);
        l.sets = sets(&all, &borders, leads, c);
        if l.is_dense() && !l.is_set() {
            l.cases = cases(&all, c);
            l.states = states(&all, &borders, leads, c)
        }
    }
    l
}

impl Looks {
    /// Whether enough blocks go back to one place. A loop with many exits does the same.
    fn is_dense(&self) -> bool {
        let n = self.center.1;
        n >= LEAST_BACK && self.blocks >= LEAST_BLOCKS && 3 * n >= self.blocks
    }

    /// Whether they also say with a constant what comes next.
    fn is_set(&self) -> bool {
        (self.tests == 0 || self.tests >= LEAST_CASES) && 2 * self.sets >= self.center.1
    }

    /// The same for small numbers. Flags and counters are small too, so there have to be different ones.
    fn is_numbered(&self) -> bool {
        let (sets, numbers) = self.states;
        (self.tests == 0 || self.tests.max(self.cases) >= LEAST_CASES)
            && 2 * sets >= self.center.1
            && numbers >= LEAST_CASES
    }
}

/// How many ways a jump through a table has whose index this choice checks before.
fn cases(all: &[Instruction], choice: u64) -> usize {
    let i = all.partition_point(|i| i.ip() < choice);
    let (Some(test), Some(jump)) = (i.checked_sub(1).map(|i| &all[i]), all.get(i)) else { return 0 };
    let table = all[i + 1..].iter().take(NEAR).find(|x| is_end(x));
    if test.mnemonic() != M::Cmp
        || !is_number(test.op1_kind())
        || table.is_none_or(|t| t.flow_control() != FlowControl::IndirectBranch)
    {
        return 0;
    }
    let last = test.immediate(1).min(1 << 16) as usize;
    match jump.mnemonic() {
        M::Ja => last + 1,
        M::Jae => last,
        _ => 0,
    }
}

/// The numbers that a place can have if nothing but constants and conditions went into it.
type Few = BTreeSet<u64>;

/// A register, or a word in memory by its base register and distance.
type Held = (Register, Option<u64>);

/// What one block has set so far.
#[derive(Default)]
struct Made {
    at: BTreeMap<Held, Few>,
    pushed: Vec<Option<Few>>,
}

fn whole(r: Register) -> Register {
    if r.is_gpr() {
        r.full_register()
    } else {
        r
    }
}

/// The place of an operand. A word of an array is none, because the index can be anything.
fn held(i: &Instruction, k: u32) -> Option<Held> {
    match i.op_kind(k) {
        OpKind::Register if i.op_register(k).is_gpr() => Some((whole(i.op_register(k)), None)),
        OpKind::Memory if i.memory_index() == Register::None => {
            Some((whole(i.memory_base()), Some(i.memory_displacement64())))
        }
        _ => None,
    }
}

fn bytes_of(i: &Instruction, k: u32) -> usize {
    match i.op_kind(k) {
        OpKind::Register => i.op_register(k).size(),
        OpKind::Memory => i.memory_size().size(),
        _ => 8,
    }
}

fn cut(l: Few, bytes: usize) -> Few {
    l.into_iter().map(|v| v & mask(bytes.clamp(1, 8) as u8)).collect()
}

fn reads(a: OpAccess) -> bool {
    matches!(a, OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
}

fn writes(a: OpAccess) -> bool {
    matches!(a, OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
}

fn pairs(a: &Few, b: &Few, of: impl Fn(u64, u64) -> u64) -> Option<Few> {
    let mut all = Few::new();
    for x in a {
        for y in b {
            all.insert(of(*x, *y));
        }
    }
    (all.len() <= MOST_FEW).then_some(all)
}

impl Made {
    fn get(&self, i: &Instruction, k: u32) -> Option<Few> {
        if is_number(i.op_kind(k)) {
            return Some(cut(Few::from([i.immediate(k)]), bytes_of(i, 0)));
        }
        Some(cut(self.at.get(&held(i, k)?)?.clone(), bytes_of(i, k)))
    }

    fn address(&self, i: &Instruction) -> Option<Few> {
        let part = |r: Register| match r {
            Register::None => Some(Few::from([0])),
            r => self.at.get(&(whole(r), None)).cloned(),
        };
        let (index, scale) = (part(i.memory_index())?, i.memory_index_scale() as u64);
        // one register in both places has the same number in both
        let sum = if i.memory_base() == i.memory_index() {
            pairs(&index, &Few::from([scale + 1]), u64::wrapping_mul)?
        } else {
            pairs(&part(i.memory_base())?, &pairs(&index, &Few::from([scale]), u64::wrapping_mul)?, u64::wrapping_add)?
        };
        pairs(&sum, &Few::from([i.memory_displacement64()]), u64::wrapping_add)
    }

    fn result(&mut self, i: &Instruction) -> Option<Few> {
        let is_same = i.op_count() == 2
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && i.op0_register() == i.op1_register();
        let both = |of: fn(u64, u64) -> u64| pairs(&self.get(i, 0)?, &self.get(i, 1)?, of);
        match i.mnemonic() {
            M::Mov | M::Movzx => self.get(i, 1),
            M::Movsx | M::Movsxd => {
                let gap = 64 - 8 * bytes_of(i, 1).clamp(1, 8) as u32;
                Some(self.get(i, 1)?.into_iter().map(|v| ((v << gap) as i64 >> gap) as u64).collect())
            }
            M::Xor | M::Sub if is_same => Some(Few::from([0])),
            M::Sbb if is_same => Some(Few::from([0, u64::MAX])),
            M::Add if is_same => pairs(&self.get(i, 0)?, &Few::from([2]), u64::wrapping_mul),
            M::Add => both(u64::wrapping_add),
            M::Sub => both(u64::wrapping_sub),
            M::Xor => both(|a, b| a ^ b),
            M::Or => both(|a, b| a | b),
            M::And => both(|a, b| a & b),
            M::Shl => both(|a, b| a.wrapping_shl(b as u32)),
            M::Inc => pairs(&self.get(i, 0)?, &Few::from([1]), u64::wrapping_add),
            M::Dec => pairs(&self.get(i, 0)?, &Few::from([1]), u64::wrapping_sub),
            M::Not => pairs(&self.get(i, 0)?, &Few::from([u64::MAX]), |a, b| a ^ b),
            M::Neg => pairs(&Few::from([0]), &self.get(i, 0)?, u64::wrapping_sub),
            M::Lea => self.address(i),
            M::Pop => self.pushed.pop().flatten(),
            m => {
                let name = format!("{m:?}");
                if name.starts_with("Set") && i.op_count() == 1 {
                    return Some(Few::from([0, 1]));
                }
                let mut all = self.get(i, 0).filter(|_| name.starts_with("Cmov"))?;
                all.extend(self.get(i, 1)?);
                (all.len() <= MOST_FEW).then_some(all)
            }
        }
    }

    fn step(&mut self, i: &Instruction, info: &mut InstructionInfoFactory) {
        let new = self.result(i);
        if i.mnemonic() == M::Push {
            let what = self.get(i, 0);
            self.pushed.push(what)
        }
        if matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            // the stack pointer comes back, and so do the registers that every convention keeps
            let kept = [Register::RBX, Register::RBP, Register::R12, Register::R13, Register::R14, Register::R15];
            self.at.retain(|k, _| k.0 == Register::RSP || kept.contains(&k.0));
            return self.pushed.clear();
        }
        let used = info.info(i);
        for r in used.used_registers().iter().filter(|u| writes(u.access())).map(|u| whole(u.register())) {
            self.at.retain(|k, _| k.0 != r)
        }
        let to = Some(0).filter(|_| i.op_count() > 0 && writes(used.op0_access())).and_then(|k| held(i, k));
        if let Some(to) = to {
            match new.filter(|_| self.at.len() < MOST_HELD) {
                Some(l) => drop(self.at.insert(to, cut(l, bytes_of(i, 0)))),
                None => drop(self.at.remove(&to)),
            }
        }
    }
}

/// What the block with this choice uses and has not set before.
fn used_by(
    all: &[Instruction],
    borders: &BTreeSet<u64>,
    choice: u64,
    info: &mut InstructionInfoFactory,
) -> BTreeSet<Held> {
    let end = (all.partition_point(|i| i.ip() < choice) + 1).min(all.len());
    let start = all[..end].iter().rposition(|i| borders.contains(&i.ip())).unwrap_or(0);
    let (mut out, mut set): (BTreeSet<Held>, BTreeSet<Held>) = Default::default();
    for i in &all[start..end] {
        let used = info.info(i);
        let memory = (0..i.op_count()).find(|k| i.op_kind(*k) == OpKind::Memory && i.mnemonic() != M::Lea);
        let memory = memory.and_then(|k| Some((held(i, k)?, used.op_access(k))));
        let registers = used.used_registers().iter().filter(|u| u.register().is_gpr());
        let registers = registers.map(|u| ((whole(u.register()), None), u.access()));
        let places: Vec<(Held, OpAccess)> = registers.chain(memory).collect();
        out.extend(places.iter().filter(|p| reads(p.1) && !set.contains(&p.0)).map(|p| p.0));
        set.extend(places.iter().filter(|p| writes(p.1)).map(|p| p.0))
    }
    out
}

/// In how many blocks that lead to a choice the same place that it uses gets a number that only constants
/// and conditions go into, and how many different numbers these are. Compilers calculate small ones, such
/// as 3 or 5 from a condition, instead of choosing between two constants.
fn states(all: &[Instruction], borders: &BTreeSet<u64>, leads: impl Fn(u64) -> bool, choice: u64) -> (usize, usize) {
    let mut info = InstructionInfoFactory::new();
    let used = used_by(all, borders, choice, &mut info);
    let mut found: BTreeMap<Held, (usize, Few)> = BTreeMap::new();
    let mut made = Made::default();
    for i in all {
        made.step(i, &mut info);
        let next = i.next_ip();
        if !is_end(i) && !borders.contains(&next) {
            continue;
        }
        if i.ip() != choice && after(i).any(&leads) {
            for (place, few) in made.at.iter().filter(|x| used.contains(x.0)) {
                let f = found.entry(*place).or_default();
                f.0 += 1;
                f.1.extend(few)
            }
        }
        made = Made::default()
    }
    found.into_values().map(|(n, few)| (n, few.len())).max().unwrap_or_default()
}

/// Where the code goes on after the end of a block.
fn after(i: &Instruction) -> impl Iterator<Item = u64> {
    let to = Some(i.near_branch_target()).filter(|t| is_end(i) && *t != 0);
    let on = Some(i.next_ip()).filter(|_| i.flow_control() != FlowControl::UnconditionalBranch);
    to.into_iter().chain(on)
}

/// A register or a variable by its base register and distance.
type Kept = (Register, u64);

/// What the block with this choice reads.
fn read_by(all: &[Instruction], borders: &BTreeSet<u64>, choice: u64) -> BTreeSet<Kept> {
    let end = all.partition_point(|i| i.ip() < choice);
    let mut out = BTreeSet::new();
    for i in all[..(end + 1).min(all.len())].iter().rev() {
        for k in 0..i.op_count() {
            match i.op_kind(k) {
                OpKind::Register if i.op_register(k).is_gpr() => {
                    out.insert((i.op_register(k).full_register(), 0));
                }
                OpKind::Memory => {
                    out.insert((i.memory_base(), i.memory_displacement64()));
                    let parts = [i.memory_base(), i.memory_index()];
                    out.extend(parts.iter().filter(|r| r.is_gpr()).map(|r| (r.full_register(), 0)))
                }
                _ => {}
            }
        }
        if borders.contains(&i.ip()) {
            break;
        }
    }
    out
}

/// In how many blocks that lead to a choice something that it reads gets a constant. That is how the
/// next block of flattened code is chosen, also if the constant is mixed with the old value.
fn sets(all: &[Instruction], borders: &BTreeSet<u64>, leads: impl Fn(u64) -> bool, choice: u64) -> usize {
    let read = read_by(all, borders, choice);
    let mut found: BTreeMap<Kept, usize> = BTreeMap::new();
    let mut here: BTreeMap<Kept, bool> = BTreeMap::new();
    for i in all {
        let place = match i.op0_kind() {
            _ if i.op_count() < 2 => None,
            OpKind::Register if i.op0_register().is_gpr() => Some((i.op0_register().full_register(), 0)),
            OpKind::Memory => Some((i.memory_base(), i.memory_displacement64())),
            _ => None,
        };
        let from = || Some((i.op1_register().full_register(), 0)).filter(|_| i.op1_kind() == OpKind::Register);
        let big = |v: u64| (0x100..0xffff_ff00).contains(&(v as u32));
        if let Some(p) = place {
            let known = match i.mnemonic() {
                M::Mov if is_number(i.op1_kind()) => Some(true),
                M::Mov => Some(from().is_some_and(|f| here.get(&f) == Some(&true))),
                M::Add | M::Sub | M::Xor if is_number(i.op1_kind()) => Some(big(i.immediate(1))),
                M::Lea => Some(big(i.memory_displacement64())),
                M::Cmp | M::Test => None,
                m if format!("{m:?}").starts_with("Cmov") => Some(from().is_some_and(|f| here.get(&f) == Some(&true))),
                _ => Some(false),
            };
            known.map(|k| here.insert(p, k));
        }
        let next = i.next_ip();
        if !is_end(i) && !borders.contains(&next) {
            continue;
        }
        if i.ip() != choice && after(i).any(&leads) {
            here.iter().filter(|h| *h.1 && read.contains(h.0)).for_each(|h| *found.entry(*h.0).or_default() += 1)
        }
        here.clear()
    }
    found.into_values().max().unwrap_or(0)
}

/// Whether the code does not simply go on after this instruction.
fn is_end(i: &Instruction) -> bool {
    !matches!(i.flow_control(), FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall)
}

fn is_test(i: &Instruction) -> bool {
    matches!(i.mnemonic(), M::Cmp | M::Sub | M::Dec)
}

fn is_choice(i: &Instruction) -> bool {
    matches!(i.flow_control(), FlowControl::ConditionalBranch | FlowControl::IndirectBranch)
}

/// The reason why the control flow or the arithmetic of a function look hidden.
fn reason(l: &Looks) -> Option<(String, u32)> {
    let (at, n) = l.center;
    if l.is_dense() && (l.is_set() || l.is_numbered()) {
        return Some((format!("flattened: {n} of {} go back to {at:#x}", some(l.blocks as u64, "block")), 60));
    }
    if l.calculated > 0 && l.calculated * 25 >= l.count && l.calculated >= 3 {
        return Some((format!("{} to calculated addresses", some(l.calculated as u64, "jump")), 55));
    }
    if l.mixed >= 12 && l.mixed * 5 >= l.count {
        return Some((format!("mixed arithmetic in {} of {} instructions", l.mixed, count(l.count as u64)), 40));
    }
    None
}

impl Session {
    /// Without parts of other functions, unless recovered code calls them.
    pub(super) fn hidden_functions(&mut self, scene: &Arc<Scene>) -> Res<Vec<Candidate>> {
        let mut all = self.hidden_code(scene)?;
        if all.iter().any(|c| c.part_of.is_some()) {
            let calls = self.clean.lifts.values().flat_map(|l| &l.f.calls);
            let packed = self.clean.only_packed().flat_map(|x| x.1.around.calls.keys().copied());
            let called: BTreeSet<u64> =
                calls.filter_map(|c| if let To::Code(a) = c.to { Some(a) } else { None }).chain(packed).collect();
            all.retain(|c| c.part_of.is_none() || called.contains(&c.at))
        }
        Ok(all)
    }

    fn hidden_code(&mut self, scene: &Arc<Scene>) -> Res<Vec<Candidate>> {
        if let Some(l) = scene.listed.get() {
            return Ok(l.clone());
        }
        let found = self.names.found.clone();
        let mut out: BTreeMap<u64, Candidate> = BTreeMap::new();
        let mut add = |at: u64, why: String, weight: u32| {
            let c = out.entry(at).or_insert(Candidate { at, why: String::new(), weight: 0, part_of: None });
            if c.weight < weight {
                (c.why, c.weight) = (why, weight)
            }
        };
        // a jump to the new code of an earlier `clean` hides nothing
        let done = pretend_image::earlier(&scene.file).into_iter().filter(|e| e.at != e.new);
        let done: BTreeSet<u64> = done.map(|e| e.at.wrapping_add(scene.shift)).collect();
        let own = |a: &u64| {
            scene.is_inside(*a) && !scene.through.contains_key(a) && !within(&scene.hidden, *a) && !done.contains(a)
        };
        for at in found.protected.iter().filter(|a| own(a)) {
            if scene.leaves(*at).is_none()
                && scene.known.get(at).is_some_and(|end| self.is_whole(*at, *end, scene.bits))
            {
                continue;
            }
            let why = scene.leaves(*at).map(|to| scene.how_it_leaves(*at, to));
            add(*at, why.unwrap_or("its code is not there".into()), 100)
        }
        let all: Vec<(u64, u64)> = scene.functions().take(MOST_FUNCTIONS).collect();
        for (i, (at, end)) in all.iter().enumerate() {
            if i % 256 == 0 {
                self.brake.check()?
            }
            if within(&scene.interpreters, *at) || scene.through.contains_key(at) || done.contains(at) {
                continue;
            }
            if let Some(to) = scene.leaves(*at) {
                add(*at, scene.how_it_leaves(*at, to), 100);
                continue;
            }
            let runtime = found.runtime.partition_point(|r| r.0 <= *at);
            if runtime > 0 && *at < found.runtime[runtime - 1].1 {
                continue;
            }
            if let Some(b) = scene.bodies.bodies.get(at) {
                if let Some(t) = b.calls.iter().chain(&b.jumps).find(|t| within(&scene.interpreters, **t)) {
                    add(*at, format!("runs byte code in the interpreter at {t:#x}"), 90);
                    continue;
                }
            }
            let mut code = vec![0; (end - at).min(MOST_READ) as usize];
            let n = scene.mem.peek(*at, &mut code);
            if let Some((why, weight)) = reason(&looks(scene.bits, &code[..n], *at)) {
                add(*at, why, weight);
                continue;
            }
            if n >= 16 {
                if let Some(h) = self.hides(*at, *end, scene.bits) {
                    let to = h.to.map_or(String::new(), |t| format!(" to {t:#x}"));
                    let why = match h.site {
                        Some(s) => format!("the instruction at {s:#x} leads away{to}, the rest is no code"),
                        None => format!("{} of {} instructions make no sense", h.odd, h.all),
                    };
                    add(*at, why, 70)
                }
            }
        }
        let gone: Vec<u64> = out.values().filter(|c| c.weight == 100).map(|c| c.at).collect();
        for (at, of) in scene.parts(&gone) {
            out.entry(at).and_modify(|c| c.part_of = Some(of));
        }
        let mut v: Vec<Candidate> = out.into_values().collect();
        v.sort_by_key(|c| (std::cmp::Reverse(c.weight), c.at));
        Ok(scene.listed.get_or_init(|| v).clone())
    }

    pub(super) fn hidden_list(&mut self, scene: &Arc<Scene>, a: &Value) -> Res<Reply> {
        let list = self.hidden_functions(scene)?;
        let id = self.id.clone();
        let packed: BTreeMap<u64, bool> = self.clean.only_packed().map(|(at, p)| (at, p.is_compared())).collect();
        let is_done = |at: u64| self.clean.lifts.contains_key(&at) || packed.contains_key(&at);
        let done = list.iter().filter(|c| is_done(c.at)).count();
        let mut others = self.lifted_in(scene);
        others.retain(|a| !list.iter().any(|c| c.at == *a));
        let own = if scene.main { String::new() } else { format!(" of {}", scene.name) };
        let mut r = Reply::new(match list.len() {
            0 => format!("no function{own} looks hidden. pretend lift {id} FUNCTION recovers any other one"),
            n => {
                let verb = if n == 1 { "looks" } else { "look" };
                format!(
                    "{}{own} {verb} hidden, {} recovered",
                    some(n as u64, "function"),
                    if done == 0 { "none".into() } else { count(done as u64) }
                )
            }
        });
        let mut data = vec![];
        let mut rows = vec![];
        for (at, why) in
            list.iter().map(|c| (c.at, c.why.clone())).chain(others.iter().map(|a| (*a, "recovered on request".into())))
        {
            let name = self.func_name(at);
            let name = if name.starts_with("0x") { String::new() } else { format!(" {name}") };
            let before = || packed.contains_key(&at).then(|| "recovered before, lift shows it".into());
            let state = self.clean.lifts.get(&at).map(|l| l.state()).or_else(before);
            rows.push(format!("{at:#x}{name}   {why}{}", state.as_ref().map_or(String::new(), |s| format!("   {s}"))));
            data.push(json!({"at": at, "name": name.trim(), "why": why, "state": state}))
        }
        r.lines.extend(rows);
        r.cut(lines(a), "--lines 200 shows more");
        r.put("functions", data);
        let mut parts = self.hidden_code(scene)?;
        parts.retain(|c| c.part_of.is_some() && !list.iter().any(|f| f.at == c.at));
        if !parts.is_empty() {
            let show = |c: &Candidate| format!("{:#x} in {:#x}", c.at, c.part_of.unwrap_or(0));
            let first: Vec<String> = parts.iter().take(4).map(show).collect();
            let more = if parts.len() > 4 { format!(" and {} more", parts.len() - 4) } else { String::new() };
            r.line(format!("only entered by hidden code, so part of the function before: {}{more}", first.join(", ")));
            r.put("parts", parts.iter().map(|c| json!([c.at, c.part_of])).collect::<Vec<_>>());
        }
        if !scene.through.is_empty() {
            let name = |at: &u64| scene.import_name(*at).map_or(String::new(), |n| n.1);
            let mut all: Vec<String> = scene.through.keys().map(name).collect();
            let more = all.len().saturating_sub(8);
            all.truncate(8);
            r.line(format!(
                "{} reached through hidden code, calls to them become plain ones: {}{}",
                some(scene.through.len() as u64, "import"),
                all.join(", "),
                if more > 0 { format!(" and {more} more") } else { String::new() }
            ));
            r.put("through", scene.through.iter().map(|x| json!({"at": x.0, "name": name(x.0)})).collect::<Vec<_>>());
        }
        for (from, to) in &scene.interpreters {
            r.line(format!("interpreter   {from:#x}..{to:#x}, its byte code is followed and never called"));
        }
        r.put("interpreters", scene.interpreters.iter().map(|x| json!([x.0, x.1])).collect::<Vec<_>>());
        if !scene.guards.is_empty() {
            let size: u64 = scene.guards.iter().map(|h| h.1 - h.0).sum();
            r.put("hidden", scene.guards.iter().map(|x| json!([x.0, x.1])).collect::<Vec<_>>());
            r.sure = format!("hidden code: {} in {}", crate::say::size(size), some(scene.guards.len() as u64, "range"));
        }
        let early = self.unpacks_later(scene, &list)?;
        if let Some((why, next)) = &early {
            r.lines.insert(0, why.clone());
            r.next(next.clone());
        } else if scene.at.at == 0 {
            r.partly(
                "the program has not run yet. After pretend run, code that is unpacked at run time is known as well",
            );
        }
        for name in self.hidden_elsewhere(scene) {
            r.line(format!("{name} has functions without code of their own"));
            r.next(format!("pretend lift {id} {name}"));
        }
        let left = list.iter().filter(|c| !self.clean.lifts.contains_key(&c.at) && !packed.contains_key(&c.at)).count();
        if left > 1 && early.is_none() {
            r.next(format!("pretend lift {id} {}", scene.all("hidden")));
        }
        let is_compared = |at: u64| match self.clean.lifts.get(&at) {
            Some(l) => lock(&l.checked).is_some(),
            None => packed.get(&at) == Some(&true),
        };
        if let Some(c) = list.iter().find(|c| !is_compared(c.at)) {
            r.next(format!("pretend lift {id} {:#x}", c.at));
        } else if done > 0 {
            r.next(format!("pretend clean {id}{}", scene.saving()));
        }
        r.put("unpacks_later", early.is_some());
        Ok(r)
    }

    /// Whether the program unpacks itself only after this moment, so that the list shows parts of the
    /// code that does it: what to say, and the command that helps.
    fn unpacks_later(&mut self, scene: &Scene, list: &[Candidate]) -> Res<Option<(String, String)>> {
        if !scene.main {
            return Ok(None);
        }
        let (id, branch) = (self.id.clone(), scene.at.branch);
        if let Some(s) = self.unpacked_at(branch)? {
            let text = "the program unpacks itself after this moment, these can be parts of the code that does it";
            return Ok((scene.at.at < s.at.at).then(|| (text.into(), format!("pretend lift {id} --at unpacked"))));
        }
        let entry = names::modules(&self.m).first().cloned().and_then(|x| self.names.start_of(&mut self.m, &x));
        let ended = matches!(self.line.branch(branch).state, State::Ended);
        if ended || scene.at.at == 0 || !list.iter().any(|c| Some(c.at) == entry) {
            return Ok(None);
        }
        let end = self.name(self.line.branch(branch).tip());
        let text = "the program has not unpacked itself up to {}, these can be parts of the code that does it";
        Ok(Some((text.replace("{}", &end), format!("pretend run {id}"))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_code_does_not_look_hidden() {
        // push rbx; sub rsp, 20h; mov ebx, ecx; and ecx, 7; add ecx, ebx; call $+5; add rsp, 20h; pop rbx; ret
        let code = [
            0x53, 0x48, 0x83, 0xec, 0x20, 0x8b, 0xd9, 0x83, 0xe1, 7, 0x03, 0xcb, 0xe8, 0, 0, 0, 0, 0x48, 0x83, 0xc4,
            0x20, 0x5b, 0xc3,
        ];
        let l = looks(64, &code, 0x1000);
        assert_eq!((l.count, l.calculated, l.center.1), (9, 0, 0));
        assert!(reason(&l).is_none());
    }

    #[test]
    fn a_dispatcher_is_found_by_the_jumps_back_to_it() {
        // cmp eax, 1; je ..; and ten blocks that set the state and jump back
        let mut code = vec![0x83, 0xf8, 1, 0x74, 0x10, 0x90, 0x90];
        for i in 0..10u8 {
            let next = code.len() as i32 + 7;
            code.extend([0xb8, i, 0, 0, 0, 0xeb, (-next) as i8 as u8])
        }
        let l = looks(64, &code, 0x1000);
        assert_eq!(l.center, (0x1000, 10));
        assert!(reason(&l).unwrap().0.starts_with("flattened"));
    }

    /// A dispatcher of `head` with two bytes for each operation, and ten blocks that jump back to it.
    fn dispatched(head: &[u8], block: impl Fn(u8) -> Vec<u8>) -> Looks {
        let mut code = head.to_vec();
        for i in 0..10u8 {
            code.extend(block(i));
            let next = code.len() as i32 + 5;
            code.push(0xe9);
            code.extend((-next).to_le_bytes())
        }
        looks(64, &code, 0x1000)
    }

    #[test]
    fn small_numbers_name_the_next_block() {
        // cmp eax, 0bh; ja $+20h; jmp [rax*8+2000h]
        let table = [0x83, 0xf8, 0x0b, 0x77, 0x20, 0xff, 0x24, 0xc5, 0, 0x20, 0, 0];
        // mov eax, i; test ecx, ecx; je to the start; mov eax, i + 1
        let two = |i: u8| {
            let far = -(12 + 25 * i as i32 + 13);
            let mut b = vec![0xb8, i, 0, 0, 0, 0x85, 0xc9, 0x0f, 0x84];
            b.extend(far.to_le_bytes());
            b.extend([0xb8, i + 1, 0, 0, 0]);
            b
        };
        let l = dispatched(&table, |i| [two(i), vec![0x90, 0x90]].concat());
        assert_eq!((l.tests, l.cases, l.center), (1, 12, (0x1000, 20)));
        assert!(reason(&l).unwrap().0.starts_with("flattened"));
        // xor eax, eax; test ecx, ecx; setne al; lea eax, [rax+rax*2+i]
        let one = |i: u8| vec![0x31, 0xc0, 0x85, 0xc9, 0x0f, 0x95, 0xc0, 0x8d, 0x44, 0x40, i];
        let l = dispatched(&table, one);
        assert_eq!((l.sets, l.states), (0, (10, 13)));
        assert!(reason(&l).unwrap().0.starts_with("flattened"));
        // push i; pop rax
        let l = dispatched(&table, |i| vec![0x6a, i, 0x58]);
        assert_eq!((l.sets, l.states), (0, (10, 10)));
        assert!(reason(&l).is_some())
    }

    #[test]
    fn a_long_way_to_the_dispatcher_is_looked_at_once() {
        // nops; cmp eax, 0bh; ja $+20h; jmp [rax*8+2000h]
        let mut code = vec![0x90; 40_000];
        code.extend([0x83, 0xf8, 0x0b, 0x77, 0x20, 0xff, 0x24, 0xc5, 0, 0x20, 0, 0]);
        // push i; pop rax; jmp to the first nop
        for i in 0..20_000 {
            code.extend([0x6a, (i % 10) as u8, 0x58, 0xe9]);
            let next = code.len() as i32 + 4;
            code.extend((-next).to_le_bytes())
        }
        let l = looks(64, &code, 0x1000);
        assert_eq!((l.center, l.states), ((0x1000 + 40_000, 20_000), (20_000, 10)));
        assert!(reason(&l).is_some())
    }

    #[test]
    fn counters_and_flags_do_not_name_a_block() {
        let table = [0x83, 0xf8, 0x0b, 0x77, 0x20, 0xff, 0x24, 0xc5, 0, 0x20, 0, 0];
        // add eax, i, which is only known if eax is
        assert!(reason(&dispatched(&table, |i| vec![0x83, 0xc0, i])).is_none());
        // xor eax, eax; test ecx, ecx; setne al
        assert!(reason(&dispatched(&table, |_| vec![0x31, 0xc0, 0x85, 0xc9, 0x0f, 0x95, 0xc0])).is_none());
        // the dispatcher begins with movzx eax, byte [rsi], so that what the blocks leave in eax is gone
        let reads = [&[0x0f, 0xb6, 0x06][..], &table].concat();
        let l = dispatched(&reads, |i| vec![0x6a, i, 0x58]);
        assert_eq!(l.states.0, 0);
        assert!(reason(&l).is_none())
    }

    #[test]
    fn many_ways_to_one_end_are_no_dispatcher() {
        // cmp ecx, 1; je ..; and ten blocks that set a result and jump to the common end
        let mut code = vec![0x83, 0xf9, 1, 0x74, 0x10, 0x90, 0x90];
        for i in 0..10u8 {
            let next = code.len() as i32 + 7;
            code.extend([0xb8, i, 0, 0, 0, 0xeb, (-next) as i8 as u8])
        }
        let l = looks(64, &code, 0x1000);
        assert_eq!((l.center, l.sets), ((0x1000, 10), 0));
        assert!(reason(&l).is_none());
    }
}
