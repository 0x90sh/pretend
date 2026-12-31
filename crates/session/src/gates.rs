//! Several tests that end in one yes or no are one decision. Two forms are recognized in x86 code: a
//! function that returns a constant as soon as one test fails, and a chain of conditional jumps with
//! a common target.

use iced_x86::{
    CodeSize, ConditionCode, Decoder, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MOST_INSNS: usize = 20_000;
const MOST_STATES: usize = 5_000;
/// Different constants that a function may return and still count as a yes or no.
const MOST_VALUES: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
enum Known {
    Value(u32),
    /// 0 or 1, depending on the last comparison before this address.
    Tested(u64),
}

/// Constants in registers and stack slots.
type State = BTreeMap<(Register, i64), Known>;

/// A conditional jump, or an instruction like `sete`, that settles an outcome.
#[derive(Clone, Debug, PartialEq)]
pub struct Test {
    pub at: u64,
    /// The comparison that belongs to it.
    pub compare: u64,
    /// Where it leads when it settles the outcome, and where it goes on otherwise. Both are the same
    /// for an instruction that is not a jump.
    pub settles: u64,
    pub goes_on: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// The function returns this value as soon as one test settles it, and otherwise one of the others.
    Returns(u32, Vec<u32>),
    /// Code runs only if no test leads to the first address. The second one is where it begins.
    Leads(u64, u64),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Gate {
    pub tests: Vec<Test>,
    pub outcome: Outcome,
}

/// What the ways through a function return.
struct Ways {
    /// From each side of its conditional jumps. `None` stands for a value that is not a constant.
    sides: Vec<(u64, [BTreeSet<Option<u32>>; 2])>,
    /// Instructions like `sete` whose result is returned.
    tested: BTreeSet<u64>,
}

/// The instructions of one function that can be reached from its first one.
pub struct Body {
    pub from: u64,
    to: u64,
    insns: BTreeMap<u64, Instruction>,
    windows: bool,
}

fn jumps(i: &Instruction) -> bool {
    i.flow_control() == FlowControl::ConditionalBranch
}

/// `sete` and its relatives.
fn is_set(i: &Instruction) -> bool {
    i.condition_code() != ConditionCode::None && i.op_count() == 1 && i.flow_control() == FlowControl::Next
}

fn is_compare(i: &Instruction) -> bool {
    matches!(
        i.mnemonic(),
        Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Comisd
            | Mnemonic::Comiss
            | Mnemonic::Ucomisd
            | Mnemonic::Ucomiss
            | Mnemonic::Bt
    )
}

/// Where an instruction leads to within its function. Indirect jumps lead nowhere.
fn ways(i: &Instruction) -> [Option<u64>; 2] {
    match i.flow_control() {
        FlowControl::ConditionalBranch => [Some(i.near_branch_target()), Some(i.next_ip())],
        FlowControl::UnconditionalBranch => [Some(i.near_branch_target()), None],
        FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => [Some(i.next_ip()), None],
        _ => [None; 2],
    }
}

/// The place of each instruction in the order of [`Body::places`], and whether it leads to itself.
type Places = HashMap<u64, (usize, bool)>;

/// Whether the code behind a chain can come to one of its tests again, as in a loop. A test that never leads to the
/// last one also counts.
fn repeats(g: &Gate, places: &Places) -> bool {
    let Some((last, before)) = g.tests.split_last() else { return false };
    let (end, again) = places[&last.at];
    again || before.iter().any(|t| places[&t.at].0 < end)
}

impl Body {
    /// Reads the function at `from`. Jumps out of `from..to` leave it.
    pub fn read(from: u64, to: u64, bits: u32, windows: bool, mut code: impl FnMut(u64, &mut [u8]) -> usize) -> Body {
        let mut insns = BTreeMap::new();
        let mut todo = vec![from];
        while let Some(mut at) = todo.pop() {
            while (from..to).contains(&at) && !insns.contains_key(&at) && insns.len() < MOST_INSNS {
                let mut b = [0; 15];
                let n = code(at, &mut b);
                let i = Decoder::with_ip(bits, &b[..n], at, 0).decode();
                if i.is_invalid() {
                    break;
                }
                insns.insert(at, i);
                match i.flow_control() {
                    FlowControl::ConditionalBranch => todo.push(i.near_branch_target()),
                    FlowControl::UnconditionalBranch => {
                        at = i.near_branch_target();
                        continue;
                    }
                    FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {}
                    _ => break,
                }
                at = i.next_ip()
            }
        }
        Body { from, to, insns, windows }
    }

    pub fn at(&self, at: u64) -> Option<&Instruction> {
        self.insns.get(&at)
    }

    /// The first address from `at` on that is more than a jump.
    fn real(&self, mut at: u64) -> u64 {
        for _ in 0..8 {
            match self.insns.get(&at) {
                Some(i) if i.flow_control() == FlowControl::UnconditionalBranch => at = i.near_branch_target(),
                _ => break,
            }
        }
        at
    }

    /// The comparison that decides the jump at `at`, looking back over what leaves the flags alone.
    fn compare_of(&self, at: u64) -> u64 {
        let mut next = at;
        for (a, i) in self.insns.range(..at).rev().take(8) {
            if i.next_ip() != next || i.flow_control() != FlowControl::Next {
                break;
            }
            if i.rflags_modified() != 0 {
                return *a;
            }
            next = *a
        }
        at
    }

    /// Where a jump on the check of the stack goes on if nothing is wrong. The other way ends the program. gcc
    /// and clang compare a copy on the stack with the original at a fixed place of the thread.
    fn unharmed(&self, at: u64) -> Option<u64> {
        let (i, compare) = (self.insns.get(&at)?, self.insns.get(&self.compare_of(at))?);
        if self.windows || !matches!(compare.mnemonic(), Mnemonic::Sub | Mnemonic::Xor | Mnemonic::Cmp) {
            return None;
        }
        let original = |i: &Instruction| {
            let place = if i.code_size() == CodeSize::Code64 { (Register::FS, 0x28) } else { (Register::GS, 0x14) };
            (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory)
                && (i.memory_base(), i.memory_index()) == (Register::None, Register::None)
                && (i.memory_segment(), i.memory_displacement64()) == place
        };
        let loaded = |r: Register| {
            let before = self.insns.range(..compare.ip()).rev().take(4).map(|x| x.1);
            let set = before.into_iter().find(|j| j.op0_register().full_register() == r.full_register());
            set.is_some_and(|j| j.mnemonic() == Mnemonic::Mov && original(j))
        };
        let either = |k: u32| compare.op_kind(k) == OpKind::Register && loaded(compare.op_register(k));
        match i.condition_code() {
            _ if !original(compare) && !(0..2).any(either) => None,
            ConditionCode::e => Some(i.near_branch_target()),
            ConditionCode::ne => Some(i.next_ip()),
            _ => None,
        }
    }

    fn follow(&self, i: &Instruction, at: u64, s: &mut State, info: &mut InstructionInfoFactory) {
        let place = |i: &Instruction, k: u32| match i.op_kind(k) {
            OpKind::Register if i.op_register(k).is_gpr() => Some((i.op_register(k).full_register(), 0)),
            OpKind::Memory
                if matches!(i.memory_base().full_register(), Register::RBP | Register::RSP)
                    && i.memory_index() == Register::None =>
            {
                Some((i.memory_base().full_register(), i.memory_displacement64() as i64 + (1 << 40)))
            }
            _ => None,
        };
        let bits = |i: &Instruction, k: u32| match i.op_kind(k) {
            OpKind::Register => i.op_register(k).size() as u32 * 8,
            _ => i.memory_size().size() as u32 * 8,
        };
        let new = match i.mnemonic() {
            Mnemonic::Xor | Mnemonic::Sub if i.op_count() == 2 && i.op0_kind() == OpKind::Register => {
                (i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register()).then_some(Known::Value(0))
            }
            // `xor eax,eax; inc eax` is a short form of 1
            Mnemonic::Inc => place(i, 0).and_then(|p| match s.get(&p) {
                Some(Known::Value(v)) => Some(Known::Value(v.wrapping_add(1))),
                _ => None,
            }),
            Mnemonic::Or
                if i.op_count() == 2 && matches!(i.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate8to64) =>
            {
                (i.immediate(1) == u64::MAX).then_some(Known::Value(u32::MAX))
            }
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => match i.op1_kind() {
                OpKind::Register | OpKind::Memory => place(i, 1).and_then(|p| s.get(&p).copied()),
                k if (OpKind::Immediate8..=OpKind::Immediate32to64).contains(&k) => {
                    Some(Known::Value(i.immediate(1) as u32))
                }
                _ => None,
            },
            _ if is_set(i) => Some(Known::Tested(at)),
            _ => None,
        };
        // a byte is enough for a yes or no, whatever is in the rest of the register
        let new = match new {
            Some(Known::Value(v)) if bits(i, 0) == 8 => Some(Known::Value(v & 0xff)),
            n => n,
        };
        let to = place(i, 0);
        if matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            // `__security_check_cookie` leaves the result of the function alone
            let before = self.insns.range(..at).next_back().map(|x| x.1);
            let frame = |r: Register| matches!(r.full_register(), Register::RSP | Register::RBP);
            if before.is_some_and(|b| b.mnemonic() == Mnemonic::Xor && frame(b.op1_register())) {
                return;
            }
            let lost =
                [Register::RAX, Register::RCX, Register::RDX, Register::R8, Register::R9, Register::R10, Register::R11];
            let more = [Register::RSI, Register::RDI];
            s.retain(|p, _| p.1 != 0 || !lost.contains(&p.0) && (self.windows || !more.contains(&p.0)));
            return;
        }
        let writes = |a: OpAccess| {
            matches!(a, OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
        };
        let used = info.info(i);
        for r in used.used_registers().iter().filter(|r| writes(r.access())) {
            let r = r.register().full_register();
            s.retain(|p, _| p.0 != r)
        }
        for m in used.used_memory().iter().filter(|m| writes(m.access())) {
            let at = (m.base().full_register(), m.displacement() as i64 + (1 << 40));
            s.remove(&at);
        }
        if let (Some(p), Some(v)) = (to, new) {
            s.insert(p, v);
        }
    }

    fn returns(&self) -> Option<Ways> {
        let mut info = InstructionInfoFactory::new();
        let mut tested = BTreeSet::new();
        let mut known: HashMap<(u64, State), usize> = HashMap::new();
        // per state: what follows it, what it returns itself, the jump it ends with
        let mut steps: Vec<(Vec<usize>, BTreeSet<Option<u32>>, Option<u64>)> = vec![];
        let mut todo = vec![(self.from, State::new())];
        known.insert(todo[0].clone(), 0);
        steps.push(Default::default());
        while let Some((from, mut s)) = todo.pop() {
            let me = known[&(from, s.clone())];
            let mut at = from;
            let mut next = vec![];
            let mut called = false;
            loop {
                let Some(i) = self.insns.get(&at) else {
                    // nothing follows a call that never returns
                    if !called || at != self.to {
                        steps[me].1.insert(None);
                    }
                    break;
                };
                called = matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall);
                match i.flow_control() {
                    FlowControl::ConditionalBranch => {
                        if let Some(to) = self.unharmed(at) {
                            next = vec![(to, s)];
                            break;
                        }
                        steps[me].2 = Some(at);
                        next = vec![(i.near_branch_target(), s.clone()), (i.next_ip(), s)];
                        break;
                    }
                    FlowControl::UnconditionalBranch => {
                        next = vec![(i.near_branch_target(), s)];
                        break;
                    }
                    FlowControl::Return => {
                        match s.get(&(Register::RAX, 0)) {
                            Some(Known::Value(v)) => drop(steps[me].1.insert(Some(*v))),
                            Some(Known::Tested(a)) => {
                                tested.insert(*a);
                                steps[me].1.extend([Some(0), Some(1)])
                            }
                            None => drop(steps[me].1.insert(None)),
                        }
                        break;
                    }
                    FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {
                        self.follow(i, at, &mut s, &mut info);
                        at = i.next_ip()
                    }
                    // behind a call that never returns
                    FlowControl::Interrupt | FlowControl::Exception => break,
                    _ => {
                        steps[me].1.insert(None);
                        break;
                    }
                }
            }
            if steps[me].1.contains(&None) || known.len() > MOST_STATES {
                return None;
            }
            for n in next {
                let k = known.len();
                let k = *known.entry(n.clone()).or_insert_with(|| {
                    steps.push(Default::default());
                    todo.push(n);
                    k
                });
                steps[me].0.push(k)
            }
        }
        loop {
            let mut more = false;
            for k in (0..steps.len()).rev() {
                // a tight loop follows itself and adds nothing
                for n in steps[k].0.clone().into_iter().filter(|n| *n != k) {
                    let from = std::mem::take(&mut steps[n].1);
                    let before = steps[k].1.len();
                    steps[k].1.extend(from.iter().copied());
                    steps[n].1 = from;
                    more |= steps[k].1.len() != before
                }
            }
            if !more {
                break;
            }
        }
        let mut out: BTreeMap<u64, [BTreeSet<Option<u32>>; 2]> = BTreeMap::new();
        for s in &steps {
            if let (Some(at), [a, b]) = (s.2, &s.0[..]) {
                let sides = out.entry(at).or_default();
                sides[0].extend(steps[*a].1.iter().copied());
                sides[1].extend(steps[*b].1.iter().copied())
            }
        }
        Some(Ways { sides: out.into_iter().collect(), tested })
    }

    /// The function as one decision, if its tests settle a constant result one after another.
    pub fn answer(&self) -> Option<Gate> {
        let Ways { sides, tested } = self.returns()?;
        let all: BTreeSet<Option<u32>> = sides.iter().flat_map(|s| s.1.iter().flatten().copied()).collect();
        if all.len() < 2 || all.len() > MOST_VALUES || all.contains(&None) {
            return None;
        }
        let settled = |s: &BTreeSet<Option<u32>>| if s.len() == 1 { *s.first().unwrap() } else { None };
        let mut by: BTreeMap<u32, Vec<Test>> = BTreeMap::new();
        let mut last = vec![];
        // a side that never returns settles nothing
        for (at, [yes, no]) in sides.iter().filter(|s| s.1.iter().all(|v| !v.is_empty())) {
            let i = &self.insns[at];
            let (to, next) = (i.near_branch_target(), i.next_ip());
            let test = |settles, goes_on| Test { at: *at, compare: self.compare_of(*at), settles, goes_on };
            match (settled(yes), settled(no)) {
                (Some(a), Some(b)) if a != b => last.push((a, b, to, next, *at)),
                (Some(v), None) => by.entry(v).or_default().push(test(to, next)),
                (None, Some(v)) => by.entry(v).or_default().push(test(next, to)),
                _ => {}
            }
        }
        // most tests settle the same value, which is the no of the function
        let no = by.iter().max_by_key(|x| (x.1.len(), Reverse(*x.0))).map(|x| *x.0);
        let no = no.or_else(|| last.first().map(|l| l.0.min(l.1)))?;
        let mut tests = by.remove(&no).unwrap_or_default();
        for (a, b, to, next, at) in last {
            let compare = self.compare_of(at);
            if a == no {
                tests.push(Test { at, compare, settles: to, goes_on: next })
            } else if b == no {
                tests.push(Test { at, compare, settles: next, goes_on: to })
            }
        }
        // `return a == b` is a test without a jump
        tests.extend(tested.into_iter().map(|at| Test { at, compare: self.compare_of(at), settles: at, goes_on: at }));
        tests.sort_by_key(|t| t.at);
        let others = all.into_iter().flatten().filter(|v| *v != no).collect();
        (!tests.is_empty()).then_some(Gate { tests, outcome: Outcome::Returns(no, others) })
    }

    /// Chains of jumps with a common target: the code behind the last one runs only if none goes there.
    pub fn chains(&self) -> Vec<Gate> {
        let (mut ahead, mut all) = (BTreeMap::<u64, Vec<Test>>::new(), BTreeMap::<u64, Vec<Test>>::new());
        for (at, i) in self.insns.iter().filter(|x| jumps(x.1)) {
            let compare = self.compare_of(*at);
            let test = |settles, goes_on| Test { at: *at, compare, settles, goes_on };
            let (to, next) = (i.near_branch_target(), i.next_ip());
            let (there, behind) = (self.real(to), self.real(next));
            if there > *at {
                ahead.entry(there).or_default().push(test(there, next))
            }
            all.entry(there).or_default().push(test(there, next));
            all.entry(behind).or_default().push(test(behind, to))
        }
        let mut out = self.linked(ahead);
        let of: HashMap<u64, usize> =
            out.iter().enumerate().flat_map(|(k, g)| g.tests.iter().map(move |t| (t.at, k))).collect();
        // compilers also put the target in front of the jumps, or right behind one that goes on somewhere else
        let mut more = self.linked(all);
        more.sort_by_key(|g| Reverse(g.tests.len()));
        // a walk from every chain would take the square of the length
        let places = self.places();
        let (mut taken, mut replaced) = (BTreeSet::new(), BTreeSet::new());
        let mut new = vec![];
        for g in more {
            let at: BTreeSet<u64> = g.tests.iter().map(|t| t.at).collect();
            let inside: BTreeSet<usize> = at.iter().filter_map(|a| of.get(a).copied()).collect();
            let whole = inside.iter().all(|k| out[*k].tests.iter().all(|t| at.contains(&t.at)));
            if whole && at.is_disjoint(&taken) && !repeats(&g, &places) {
                taken.extend(at);
                replaced.extend(inside);
                new.push(g)
            }
        }
        let mut k = 0..;
        out.retain(|_| !replaced.contains(&k.next().unwrap()));
        out.extend(new);
        out
    }

    /// Orders the instructions so that each has a higher number than all that it leads to. Those of a loop share one.
    /// This is the algorithm of Tarjan without recursion.
    fn places(&self) -> Places {
        const NONE: usize = usize::MAX;
        let all: Vec<u64> = self.insns.keys().copied().collect();
        let find = |at: u64| all.binary_search(&at).ok();
        let next: Vec<Vec<usize>> =
            self.insns.values().map(|i| ways(i).into_iter().flatten().filter_map(find).collect()).collect();
        let (mut order, mut low) = (vec![NONE; all.len()], vec![NONE; all.len()]);
        let mut places = vec![(NONE, false); all.len()];
        let (mut open, mut seen, mut done): (Vec<usize>, usize, usize) = (vec![], 0, 0);
        for first in 0..all.len() {
            let mut work = vec![(first, 0)];
            while let Some((x, n)) = work.pop() {
                if n > 0 {
                    let to = next[x][n - 1];
                    if places[to].0 == NONE {
                        low[x] = low[x].min(low[to])
                    }
                } else if order[x] == NONE {
                    (order[x], low[x]) = (seen, seen);
                    seen += 1;
                    open.push(x)
                } else {
                    continue;
                }
                if let Some(to) = next[x].get(n) {
                    work.extend([(x, n + 1), (*to, 0)]);
                    continue;
                }
                if low[x] == order[x] {
                    let part = open.split_off(open.iter().rposition(|o| *o == x).unwrap_or(0));
                    let again = part.len() > 1 || next[x].contains(&x);
                    part.into_iter().for_each(|o| places[o] = (done, again));
                    done += 1
                }
            }
        }
        all.into_iter().zip(places).collect()
    }

    fn linked(&self, by: BTreeMap<u64, Vec<Test>>) -> Vec<Gate> {
        let mut out = vec![];
        for (target, tests) in by {
            let mut run: Vec<Test> = vec![];
            for t in tests {
                let linked = run.last().is_some_and(|l| l.goes_on <= t.at && self.leads_only(l.goes_on, t.at, target));
                if !linked {
                    self.chain(target, &mut run, &mut out)
                }
                run.push(t)
            }
            self.chain(target, &mut run, &mut out)
        }
        out
    }

    fn chain(&self, target: u64, run: &mut Vec<Test>, out: &mut Vec<Gate>) {
        let tests = std::mem::take(run);
        if tests.len() > 1 {
            let begins = tests.last().unwrap().goes_on;
            out.push(Gate { tests, outcome: Outcome::Leads(target, begins) })
        }
    }

    /// Whether the code from `at` on comes to `to` without leaving on another way, apart from loops
    /// and side paths that lie between the two.
    fn leads_only(&self, at: u64, to: u64, target: u64) -> bool {
        self.insns.range(at..to).all(|(_, i)| match i.flow_control() {
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                let t = i.near_branch_target();
                (at..=to).contains(&t) || self.real(t) == target
            }
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => true,
            _ => false,
        })
    }

    /// Calls between two addresses, in the order of the code.
    pub fn calls(&self, from: u64, to: u64) -> Vec<(u64, Option<u64>)> {
        let call = |i: &Instruction| match i.flow_control() {
            FlowControl::Call => Some(Some(i.near_branch_target())),
            FlowControl::IndirectCall => Some(None),
            _ => None,
        };
        self.insns.range(from..to.max(from)).filter_map(|(at, i)| Some((*at, call(i)?))).collect()
    }
}

/// Which way the code behind a call goes for a result. Only comparisons of the result itself with a
/// constant count.
pub struct Reaction {
    pub at: u64,
    jump: Instruction,
    against: u32,
    test: bool,
    byte: bool,
}

impl Reaction {
    pub fn read(back: u64, bits: u32, mut code: impl FnMut(u64, &mut [u8]) -> usize) -> Option<Reaction> {
        let mut at = back;
        let mut holds = vec![Register::RAX];
        let mut found = None;
        for _ in 0..12 {
            let mut b = [0; 15];
            let n = code(at, &mut b);
            let i = Decoder::with_ip(bits, &b[..n], at, 0).decode();
            if i.is_invalid() {
                return None;
            }
            let one = |k: u32| i.op_kind(k) == OpKind::Register && holds.contains(&i.op_register(k).full_register());
            match i.flow_control() {
                FlowControl::ConditionalBranch => {
                    let (against, test, byte) = found?;
                    return Some(Reaction { at, jump: i, against, test, byte });
                }
                FlowControl::UnconditionalBranch => {
                    at = i.near_branch_target();
                    continue;
                }
                FlowControl::Next => {}
                _ => return None,
            }
            match i.mnemonic() {
                Mnemonic::Test
                    if one(0) && i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register() =>
                {
                    found = Some((0, true, i.op0_register().size() == 1))
                }
                Mnemonic::Cmp if one(0) && i.op1_kind() != OpKind::Register && i.op1_kind() != OpKind::Memory => {
                    found = Some((i.immediate(1) as u32, false, i.op0_register().size() == 1))
                }
                Mnemonic::Mov | Mnemonic::Movzx if one(1) && i.op0_kind() == OpKind::Register => {
                    holds.push(i.op0_register().full_register())
                }
                _ if one(0) && !is_compare(&i) => holds.retain(|r| *r != i.op0_register().full_register()),
                _ if is_compare(&i) || i.rflags_modified() != 0 => found = None,
                _ => {}
            }
            at = i.next_ip()
        }
        None
    }

    /// The address it continues at if the call returned `v`.
    pub fn goes(&self, v: u32) -> Option<u64> {
        let (v, w) = if self.byte { (v & 0xff, self.against & 0xff) } else { (v, self.against) };
        let less = if self.byte { (v as u8 as i8) < w as u8 as i8 } else { (v as i32) < w as i32 };
        let same = v == w;
        let yes = match self.jump.condition_code() {
            ConditionCode::e => same,
            ConditionCode::ne => !same,
            ConditionCode::l => less,
            ConditionCode::ge => !less,
            ConditionCode::le => less || same,
            ConditionCode::g => !less && !same,
            ConditionCode::b if !self.test => v < w,
            ConditionCode::ae if !self.test => v >= w,
            ConditionCode::be if !self.test => v <= w,
            ConditionCode::a if !self.test => v > w,
            ConditionCode::s if self.test => less,
            ConditionCode::ns if self.test => !less,
            _ => return None,
        };
        Some(if yes { self.jump.near_branch_target() } else { self.jump.next_ip() })
    }

    pub fn sides(&self) -> [u64; 2] {
        [self.jump.near_branch_target(), self.jump.next_ip()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(code: &[u8]) -> Body {
        let end = 0x1000 + code.len() as u64;
        Body::read(0x1000, end, 64, true, |at, b| reads(code, at, b))
    }

    fn on_linux(code: &[u8]) -> Body {
        Body::read(0x1000, 0x1000 + code.len() as u64, 64, false, |at, b| reads(code, at, b))
    }

    fn reads(code: &[u8], at: u64, b: &mut [u8]) -> usize {
        let from = &code[(at as usize - 0x1000).min(code.len())..];
        let n = from.len().min(b.len());
        b[..n].copy_from_slice(&from[..n]);
        n
    }

    #[test]
    fn a_tight_loop_comes_to_an_end() {
        // xor eax,eax; again: dec ecx; jne again; ret
        assert!(body(&[0x31, 0xc0, 0xff, 0xc9, 0x75, 0xfc, 0xc3]).answer().is_none())
    }

    #[test]
    fn short_form_of_one() {
        let code = [
            0x83, 0xf9, 0x05, 0x75, 0x0a, // cmp ecx,5; jne no
            0x83, 0xfa, 0x07, 0x7f, 0x05, // cmp edx,7; jg no
            0x31, 0xc0, 0xff, 0xc0, 0xc3, // xor eax,eax; inc eax; ret
            0x31, 0xc0, 0xc3, // no: xor eax,eax; ret
        ];
        assert_eq!(body(&code).answer().unwrap().outcome, Outcome::Returns(0, vec![1]))
    }

    #[test]
    fn a_function_with_three_tests() {
        let code = [
            0x83, 0xf9, 0x05, 0x75, 0x11, // cmp ecx,5; jne no
            0xe8, 0xf6, 0x0f, 0x00, 0x00, // call 0x2000
            0x84, 0xc0, 0x74, 0x08, // test al,al; je no
            0x83, 0xfa, 0x07, 0x7f, 0x03, // cmp edx,7; jg no
            0xb0, 0x01, 0xc3, // mov al,1; ret
            0x30, 0xc0, 0xc3, // no: xor al,al; ret
        ];
        let g = body(&code).answer().unwrap();
        assert_eq!(g.outcome, Outcome::Returns(0, vec![1]));
        let at: Vec<_> = g.tests.iter().map(|t| (t.at, t.compare, t.settles, t.goes_on)).collect();
        assert_eq!(
            at,
            [(0x1003, 0x1000, 0x1016, 0x1005), (0x100c, 0x100a, 0x1016, 0x100e), (0x1011, 0x100e, 0x1016, 0x1013)]
        );
        assert_eq!(body(&code).calls(0x1005, 0x100c), [(0x1005, Some(0x2000))]);
    }

    #[test]
    fn a_function_that_returns_a_number_is_none() {
        // cmp ecx,5; jne +3; mov eax,edx; ret; xor eax,eax; ret
        assert_eq!(body(&[0x83, 0xf9, 5, 0x75, 3, 0x89, 0xd0, 0xc3, 0x31, 0xc0, 0xc3]).answer(), None);
    }

    #[test]
    fn a_chain_in_the_middle_of_a_function() {
        let code = [
            0x83, 0xf9, 0x05, 0x75, 0x0a, // cmp ecx,5; jne end
            0x83, 0xfa, 0x07, 0x74, 0x05, // cmp edx,7; je end
            0xe8, 0xf1, 0x0f, 0x00, 0x00, // call 0x2000
            0x89, 0xd0, 0xc3, // end: mov eax,edx; ret
        ];
        let l = body(&code).chains();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].outcome, Outcome::Leads(0x100f, 0x100a));
        assert_eq!(l[0].tests.iter().map(|t| t.at).collect::<Vec<_>>(), [0x1003, 0x1008]);
    }

    /// sub rdx, fs:[28h]
    const CHECKS: &[u8] = &[0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0, 0, 0];

    #[test]
    fn the_check_of_the_stack_is_no_test_and_returns_nothing() {
        let code = [
            &[0x31, 0xc0, 0x83, 0xff, 5, 0x7e, 0x0a][..], // xor eax,eax; cmp edi,5; jle end
            &[0xb8, 0, 0, 0, 0, 0x83, 0xfe, 7, 0x7e, 0x15], // mov eax,0; cmp esi,7; jle more
            &[0x48, 0x8b, 0x54, 0x24, 8],                 // end: mov rdx,[rsp+8]
            CHECKS,
            &[0x75, 0x0f, 0x48, 0x83, 0xc4, 0x18, 0xc3], // jne bad; add rsp,18h; ret
            &[0x85, 0xc9, 0x0f, 0x94, 0xc0],             // more: test ecx,ecx; sete al
            &[0x0f, 0xb6, 0xc0, 0xeb, 0xe1],             // movzx eax,al; jmp end
            &[0xe8, 0xfb, 0x0f, 0, 0],                   // bad: call
        ]
        .concat();
        let at = |g: Gate| g.tests.iter().map(|t| (t.at, t.settles, t.goes_on)).collect::<Vec<_>>();
        let g = on_linux(&code).answer().unwrap();
        assert_eq!(g.outcome, Outcome::Returns(0, vec![1]));
        let want = [(0x1005, 0x1011, 0x1007), (0x100f, 0x1011, 0x1026), (0x1028, 0x1028, 0x1028)];
        assert_eq!(at(g), want);
        // code of clang: mov rdx,fs:[28h]; cmp rdx,[rsp+8]
        let mut other = code.clone();
        other[0x11..0x1f].copy_from_slice(&[0x64, 0x48, 0x8b, 0x14, 0x25, 0x28, 0, 0, 0, 0x48, 0x3b, 0x54, 0x24, 8]);
        assert_eq!(at(on_linux(&other).answer().unwrap()), want);
        // code that was not optimized jumps over the call
        let code = [
            &[0x83, 0xff, 5, 0x75, 0x0c, 0x83, 0xfe, 7, 0x75, 7][..], // cmp edi,5; jne no; cmp esi,7; jne no
            &[0xb8, 1, 0, 0, 0, 0xeb, 5, 0xb8, 0, 0, 0, 0],           // mov eax,1; jmp end; no: mov eax,0
            CHECKS,
            &[0x74, 5, 0xe8, 0xe7, 0x0f, 0, 0, 0xc9, 0xc3], // end: je good; call; good: leave; ret
        ]
        .concat();
        let g = on_linux(&code).answer().unwrap();
        assert_eq!(g.outcome, Outcome::Returns(0, vec![1]));
        assert_eq!(at(g), [(0x1003, 0x1011, 0x1005), (0x1008, 0x1011, 0x100a)]);
        // the same place in another segment is an ordinary number, and what the call leaves is not known
        let mut other = code.clone();
        other[0x16] = 0x65;
        assert_eq!(on_linux(&other).answer(), None)
    }

    #[test]
    fn a_way_that_ends_the_program_settles_nothing() {
        let code = [
            0x85, 0xff, 0x74, 0x0a, // test edi,edi; je no
            0x85, 0xf6, 0x74, 0x09, // test esi,esi; je ends
            0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // mov eax,1; ret
            0x31, 0xc0, 0xc3, // no: xor eax,eax; ret
            0xe8, 0xea, 0x0f, 0x00, 0x00, // ends: call
        ];
        let g = body(&code).answer().unwrap();
        assert_eq!(g.outcome, Outcome::Returns(0, vec![1]));
        assert_eq!(g.tests.iter().map(|t| t.at).collect::<Vec<_>>(), [0x1002]);
        // code behind the call may return anything
        assert_eq!(body(&[&code[..], &[0xc3]].concat()).answer(), None)
    }

    #[test]
    fn a_chain_with_its_target_in_front() {
        let code = [
            0x83, 0xff, 0x05, 0x7f, 0x03, // cmp edi,5; jg more
            0x89, 0xd0, 0xc3, // over: mov eax,edx; ret
            0x83, 0xfe, 0x07, 0x75, 0xf8, // more: cmp esi,7; jne over
            0x85, 0xc9, 0x74, 0xf4, // test ecx,ecx; je over
            0xe8, 0xef, 0x0f, 0x00, 0x00, 0xeb, 0xed, // call 0x2000; jmp over
        ];
        let l = body(&code).chains();
        assert_eq!(l.len(), 1, "{l:?}");
        assert_eq!(l[0].outcome, Outcome::Leads(0x1005, 0x1011));
        let tests: Vec<_> = l[0].tests.iter().map(|t| (t.at, t.settles, t.goes_on)).collect();
        assert_eq!(tests, [(0x1003, 0x1005, 0x1008), (0x100b, 0x1005, 0x100d), (0x100f, 0x1005, 0x1011)])
    }

    #[test]
    fn jumps_of_a_loop_are_no_chain() {
        // again: inc edi; cmp byte [rdi],5; jne again; cmp byte [rdi+1],7; jne again; mov eax,edi; ret
        let code = [0xff, 0xc7, 0x80, 0x3f, 5, 0x75, 0xf9, 0x80, 0x7f, 1, 7, 0x75, 0xf3, 0x89, 0xf8, 0xc3];
        assert_eq!(body(&code).chains(), []);
        // again: cmp byte [rdi],5; je out; inc edi; cmp edi,esi; jne again; out: mov eax,edi; ret
        let code = [0x80, 0x3f, 5, 0x74, 6, 0xff, 0xc7, 0x39, 0xf7, 0x75, 0xf5, 0x89, 0xf8, 0xc3];
        assert_eq!(body(&code).chains(), [])
    }

    #[test]
    fn instructions_have_an_order_and_loops_share_a_place() {
        // cmp edi,5; je out; again: inc edi; cmp edi,esi; jne again; out: dec eax; self: jne self; ret
        let code = [0x83, 0xff, 5, 0x74, 6, 0xff, 0xc7, 0x39, 0xf7, 0x75, 0xfa, 0xff, 0xc8, 0x75, 0xfe, 0xc3];
        let places = body(&code).places();
        let at = |a: u64| places[&(0x1000 + a)];
        assert_eq!([5, 7, 9].map(at), [at(5); 3]);
        assert!([0, 3, 5, 11, 13, 15].map(|a| at(a).0).is_sorted_by(|a, b| a > b), "{places:?}");
        assert_eq!([0, 3, 5, 11, 13, 15].map(|a| at(a).1), [false, false, true, false, true, false])
    }

    #[test]
    fn a_long_function_with_many_chains_takes_no_time() {
        // cmp edi,5; jne end; cmp esi,7; jne end; inc eax; end:
        let mut code = [0x83, 0xff, 5, 0x75, 7, 0x83, 0xfe, 7, 0x75, 2, 0xff, 0xc0].repeat(3900);
        code.push(0xc3);
        let (body, begun) = (body(&code), std::time::Instant::now());
        assert_eq!(body.chains().len(), 3900);
        assert!(begun.elapsed().as_secs() < 3, "{:?}", begun.elapsed())
    }

    #[test]
    fn what_a_caller_does_with_a_result() {
        // movzx ebx,al; test bl,bl; jne 0x1010
        let code = [0x0f, 0xb6, 0xd8, 0x84, 0xdb, 0x75, 0x09];
        let r = Reaction::read(0x1000, 64, |at, b| reads(&code, at, b)).unwrap();
        assert_eq!((r.goes(0), r.goes(1), r.goes(0x100)), (Some(0x1007), Some(0x1010), Some(0x1007)));
        // cmp eax,-1; jg 0x1010
        let code = [0x83, 0xf8, 0xff, 0x7f, 0x0b];
        let r = Reaction::read(0x1000, 64, |at, b| reads(&code, at, b)).unwrap();
        assert_eq!((r.goes(0), r.goes(u32::MAX)), (Some(0x1010), Some(0x1005)));
        assert!(Reaction::read(0x1000, 64, |at, b| reads(&[0x83, 0xf9, 0, 0x74, 0], at, b)).is_none());
    }
}
