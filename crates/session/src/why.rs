//! Which jumps decided that an instruction ran, found by reading the executed path backwards. A jump
//! had a say when the code could have missed the instruction from there within the same loop
//! iteration; [`crate::labels::Labels::asked`] tells whether it depended on the input.

use crate::session::{Res, Session};
use crate::stack::behind_call;
use crate::timeline::Moment;
use pretend_core::arch::Arch;
use pretend_core::code::Block;
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::{Flow, Op, Out, Term};
use pretend_core::mem::X;
use pretend_core::Cpu;
use pretend_os::machine::{Flow as Moved, Watcher};
use pretend_os::Machine;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Copy, Debug)]
pub struct Say {
    pub at: u64,
    pub part: Part,
    /// 0: it also went another way or has many targets. 1: it never did so far, as with error
    /// checks. 2: it is only how a function like memcpy does its work.
    pub doubt: u8,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Part {
    Way,
    /// Like `Way`, but the other side only skips a loop, as the test in front of one does.
    Skip,
    Round,
    Check,
    Alone,
    Inside,
}

const FAR: u64 = 20_000_000;
const MOST_BLOCKS: usize = 5000;
const MOST_SAYS: usize = 64;
const MOST_WAYS: usize = 256;
const MOST_CALLS: usize = 12;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Jump,
    Call,
    Ret,
}

#[derive(Clone, Copy)]
struct End {
    at: u64,
    from: u64,
    pc: u64,
    to: u64,
    sp: u64,
    kind: Kind,
    far: bool,
}

struct Ends {
    tid: u32,
    bits: u32,
    on: bool,
    links: bool,
    at: u64,
    sp: u64,
    behind: HashMap<u64, bool>,
    list: Vec<End>,
}

impl Observer for Ends {
    const OPS: bool = false;
    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        self.at = c.icount + n as u64;
        if n + 1 == b.marks.len() {
            self.sp = c.regs.sp()
        }
        false
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        if !self.on || c.regs.bits != self.bits {
            return;
        }
        let (to, far) = match b.term {
            Term::Reg(r) => (c.regs.r[r as usize], true),
            Term::Jump(a) => (a, false),
            Term::Cond(cc, a, b) => (if c.regs.cond(cc) { a } else { b }, false),
            Term::IfReg(r, a, b) => (if c.regs.r[r as usize] != 0 { a } else { b }, false),
            _ => (0, false),
        };
        let kind = match (b.flow, b.term) {
            (Flow::Call, _) => Kind::Call,
            // a return can also be used as a jump
            (Flow::Ret, _) if *self.behind.entry(to).or_insert_with(|| behind_call(c, to)) => Kind::Ret,
            (_, Term::Cond(..) | Term::IfReg(..) | Term::Reg(_)) => Kind::Jump,
            _ => return,
        };
        let sp = if kind == Kind::Ret && !self.links { self.sp } else { c.regs.sp() };
        self.list.push(End { at: self.at, from: b.pc, pc: b.last_pc(), to, sp, kind, far })
    }
}

impl Watcher for Ends {
    const SEES: bool = false;
    fn system(&mut self, m: &mut Machine, _: &[Seen], _: &[Moved]) {
        self.on = m.tid() == self.tid
    }
}

struct Uses(bool, Vec<(u64, usize)>);
impl Observer for Uses {
    fn after(&mut self, _: &mut Cpu, _: &Op, seen: &[Seen]) {
        self.1.extend(seen.iter().filter(|s| s.write == self.0).map(|s| (s.at, s.len as usize)))
    }
}

impl Watcher for Uses {}

struct Node {
    pcs: Vec<u64>,
    to: Vec<u64>,
    out: bool,
}

struct Loop {
    nodes: HashSet<u64>,
    heads: HashSet<u64>,
}

#[derive(Default)]
struct Code {
    nodes: BTreeMap<u64, Node>,
    of: HashMap<u64, u64>,
    loops: Vec<Loop>,
}

impl Code {
    fn new(c: &mut Cpu, first: &[u64], ways: &HashMap<u64, Vec<u64>>) -> Code {
        let mut g = Code::default();
        let mut work = first.to_vec();
        while let Some(pc) = work.pop() {
            if g.nodes.contains_key(&pc) || g.nodes.len() >= MOST_BLOCKS {
                continue;
            }
            let Ok(b) = c.make_block(pc, 256) else {
                g.nodes.insert(pc, Node { pcs: vec![pc], to: vec![], out: true });
                continue;
            };
            let pcs: Vec<u64> = (0..b.marks.len()).map(|i| b.insn_pc(i)).collect();
            let to = match (b.flow, b.term) {
                (Flow::Ret, _) | (_, Term::Out(Out::Unknown | Out::Halt | Out::Int(3 | 0x29), _)) => vec![],
                (Flow::Call, _) => vec![pc + b.len as u64],
                (_, Term::Jump(a) | Term::Out(_, a)) => vec![a],
                (_, Term::Cond(_, a, b) | Term::IfReg(_, a, b)) => vec![a, b],
                (_, Term::Reg(_)) => ways.get(&b.last_pc()).cloned().unwrap_or_default(),
            };
            work.extend(&to);
            g.nodes.insert(pc, Node { pcs, out: to.is_empty(), to });
        }
        let starts: HashSet<u64> = g.nodes.keys().copied().collect();
        for (a, n) in &mut g.nodes {
            if let Some(i) = (1..n.pcs.len()).find(|i| starts.contains(&n.pcs[*i])) {
                (n.to, n.out) = (vec![n.pcs[i]], false);
                n.pcs.truncate(i)
            }
            g.of.extend(n.pcs.iter().map(|p| (*p, *a)))
        }
        g.find_loops(starts, first.first().copied());
        g
    }

    fn find_loops(&mut self, all: HashSet<u64>, first: Option<u64>) {
        let mut work = vec![all];
        while let Some(all) = work.pop() {
            for part in circles(&self.nodes, &all) {
                let mut heads: HashSet<u64> = self
                    .nodes
                    .iter()
                    .filter(|(a, _)| !part.contains(a))
                    .flat_map(|(_, n)| &n.to)
                    .filter(|t| part.contains(t))
                    .copied()
                    .collect();
                heads.extend(first.filter(|f| part.contains(f)));
                if heads.is_empty() {
                    heads.extend(part.iter().min())
                }
                work.push(part.difference(&heads).copied().collect());
                self.loops.push(Loop { nodes: part, heads })
            }
        }
    }

    fn around(&self, all: &[u64]) -> Option<&Loop> {
        self.loops.iter().filter(|l| all.iter().all(|a| l.nodes.contains(a))).min_by_key(|l| l.nodes.len())
    }

    fn ways(&self, from: &[u64], to: u64, round: Option<&Loop>) -> (bool, bool) {
        let (mut hits, mut misses) = (false, false);
        let mut seen = HashSet::new();
        let mut work = from.to_vec();
        while let Some(a) = work.pop() {
            if a == to {
                hits = true;
                continue;
            }
            let next = self
                .nodes
                .get(&a)
                .filter(|n| !n.out && round.is_none_or(|l| l.nodes.contains(&a) && !l.heads.contains(&a)));
            match next {
                None => misses = true,
                Some(n) if seen.insert(a) => work.extend(&n.to),
                _ => {}
            }
        }
        (hits, misses)
    }

    fn decides(&self, jump: u64, what: u64) -> bool {
        let (Some(b), Some(w)) = (self.of.get(&jump), self.of.get(&what)) else { return false };
        self.ways(&self.nodes[b].to, *w, self.around(&[*b, *w])) == (true, true)
    }

    fn turned(&self, jump: u64, what: u64) -> Option<&Loop> {
        let (b, w) = (self.of.get(&jump)?, self.of.get(&what)?);
        self.around(&[*b, *w]).filter(|l| l.heads.contains(w))
    }

    fn part(&self, jump: u64, what: u64) -> Part {
        let (Some(b), Some(w)) = (self.of.get(&jump), self.of.get(&what)) else { return Part::Alone };
        let to = &self.nodes[b].to;
        let (own, inner) = (self.around(&[*b]), self.around(&[*w]));
        if own.is_some_and(|l| to.iter().any(|t| !l.nodes.contains(t))) {
            return if inner.is_some_and(|l| l.nodes.contains(b)) { Part::Round } else { Part::Check };
        }
        let skips = inner.filter(|l| !l.nodes.contains(b)).is_some_and(|l| {
            let ends: Vec<u64> =
                l.nodes.iter().flat_map(|a| &self.nodes[a].to).filter(|t| !l.nodes.contains(t)).copied().collect();
            to.iter().any(|t| !l.nodes.contains(t) && self.ways(&ends, *t, own) == (true, false))
        });
        match own {
            _ if skips => Part::Skip,
            Some(_) => Part::Way,
            None => Part::Alone,
        }
    }
}

/// Strongly connected components: Tarjan's algorithm without recursion.
fn circles(nodes: &BTreeMap<u64, Node>, all: &HashSet<u64>) -> Vec<HashSet<u64>> {
    let (mut order, mut low, mut on): (HashMap<u64, usize>, HashMap<u64, usize>, HashSet<u64>) = Default::default();
    let (mut stack, mut out) = (vec![], vec![]);
    let mut starts: Vec<u64> = all.iter().copied().collect();
    starts.sort_unstable();
    for s in starts {
        let mut work = if order.contains_key(&s) { vec![] } else { vec![(s, 0)] };
        while let Some((a, i)) = work.pop() {
            if i == 0 {
                low.insert(a, order.len());
                order.insert(a, order.len());
                stack.push(a);
                on.insert(a);
            }
            let to = &nodes[&a].to;
            if let Some(t) = to.get(i) {
                work.push((a, i + 1));
                match order.get(t) {
                    _ if !all.contains(t) => {}
                    None => work.push((*t, 0)),
                    Some(o) if on.contains(t) => {
                        low.insert(a, low[&a].min(*o));
                    }
                    _ => {}
                }
                continue;
            }
            if let Some((up, _)) = work.last() {
                low.insert(*up, low[up].min(low[&a]));
            }
            if low[&a] == order[&a] {
                let part: HashSet<u64> =
                    stack.split_off(stack.iter().rposition(|x| *x == a).unwrap()).into_iter().collect();
                on.retain(|x| !part.contains(x));
                if part.len() > 1 || to.contains(&a) {
                    out.push(part)
                }
            }
        }
    }
    out
}

struct Place {
    cur: u64,
    what: u64,
    sp: u64,
    skip: Option<u64>,
    turned: HashSet<u64>,
}

impl Place {
    fn back(&mut self, list: &[End]) -> (Vec<End>, Option<usize>) {
        let mut v = vec![];
        for (i, e) in list.iter().enumerate().rev() {
            match (e.kind, self.skip) {
                (Kind::Call, Some(s)) if s == e.sp => self.skip = None,
                (_, Some(_)) => {}
                (Kind::Jump, _) => v.push(*e),
                (Kind::Ret, _) => self.skip = Some(e.sp),
                (Kind::Call, _) if e.sp < self.sp => {}
                (Kind::Call, _) => return (v, Some(i)),
            }
        }
        (v, None)
    }
}

impl Session {
    pub fn says(&mut self, at: Moment) -> Res<Vec<Say>> {
        self.goto(at)?;
        let own = self.names.own(&mut self.m);
        let (tid, regs) = (self.m.tid(), &self.m.cpu.regs);
        let (arch, bits, links, word) = (regs.arch, regs.bits, regs.link().is_some(), regs.word() as u64);
        let mut p = Place { cur: regs.pc, what: regs.pc, sp: regs.sp(), skip: None, turned: HashSet::new() };
        let mut says: Vec<(usize, Say)> = vec![];
        let mut loops = vec![false];
        let mut calls: Vec<u64> = vec![];
        let mut seen: HashSet<u64> = HashSet::new();
        let mut ways: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut looked: HashSet<u64> = HashSet::new();
        let (mut to, mut size) = (at.at, 200_000);
        'back: while to > 0 && at.at - to < FAR {
            let from = to.saturating_sub(size);
            size = 4_000_000;
            self.goto(Moment { at: from, ..at })?;
            let mut e =
                Ends { tid, bits, on: self.m.tid() == tid, links, at: 0, sp: 0, behind: HashMap::new(), list: vec![] };
            if self.follow(Moment { at: from, ..at }, Moment { at: to, ..at }, &mut e)?.at < to {
                break;
            }
            let list = e.list;
            for e in list.iter().filter(|e| e.kind == Kind::Jump) {
                let l = ways.entry(e.pc).or_default();
                if !l.contains(&e.to) && l.len() < MOST_WAYS {
                    l.push(e.to)
                }
            }
            let mut n = list.len();
            loop {
                let (jumps, call) = p.back(&list[..n]);
                for e in jumps.iter().filter(|e| e.far) {
                    if looked.insert(e.pc) {
                        let more = self.table(Moment { at: e.at, ..at }, e.to)?;
                        ways.entry(e.pc).or_default().extend(more)
                    }
                }
                let mut first: Vec<u64> = call.map(|i| list[i].to).into_iter().collect();
                first.extend(jumps.iter().rev().map(|e| e.from));
                first.push(p.cur);
                first.dedup();
                self.goto(at)?;
                let g = Code::new(&mut self.m.cpu, &first, &ways);
                let k = loops.len() - 1;
                loops[k] |= g.of.get(&p.what).is_some_and(|w| g.around(&[*w]).is_some());
                let mut known: HashMap<(u64, u64), bool> = HashMap::new();
                for e in &jumps {
                    if known.len() < 20_000 && *known.entry((e.pc, p.cur)).or_insert_with(|| g.decides(e.pc, p.cur)) {
                        p.turned.extend(g.turned(e.pc, p.cur).iter().flat_map(|l| &l.nodes));
                        p.cur = e.pc;
                        if seen.insert(e.pc) {
                            let part = match g.part(e.pc, p.what) {
                                _ if !own.has(arch.code_at(e.pc)) => Part::Inside,
                                Part::Way | Part::Skip if g.of.get(&e.pc).is_some_and(|b| p.turned.contains(b)) => {
                                    Part::Check
                                }
                                p => p,
                            };
                            says.push((k, Say { at: e.at, part, doubt: !(e.far || ways[&e.pc].len() > 1) as u8 }))
                        }
                    }
                }
                let Some(i) = call else { break };
                n = i;
                let e = list[i];
                p = Place {
                    cur: e.pc,
                    what: e.pc,
                    sp: e.sp + if links { 0 } else { word },
                    skip: None,
                    turned: HashSet::new(),
                };
                loops.push(false);
                calls.push(e.at);
                if e.far && seen.insert(e.pc) {
                    says.push((
                        k + 1,
                        Say {
                            at: e.at,
                            part: if own.has(arch.code_at(e.pc)) { Part::Alone } else { Part::Inside },
                            doubt: 0,
                        },
                    ))
                }
                if loops.len() > MOST_CALLS {
                    break 'back;
                }
            }
            if says.iter().any(|s| s.1.part == Part::Way && s.1.doubt == 0)
                || says.len() >= MOST_SAYS
                || self.brake.on()
            {
                break;
            }
            to = from
        }
        let first = loops.iter().position(|l| *l);
        let mut told: HashMap<usize, bool> = HashMap::new();
        for (k, s) in &mut says {
            s.part = match s.part {
                Part::Alone if first.is_none_or(|f| f > *k) || loops[*k..].contains(&true) => {
                    if *k < calls.len() && (*k == 0 || calls[*k - 1] != s.at) {
                        if !told.contains_key(k) {
                            told.insert(*k, self.told_where(Moment { at: calls[*k], ..at }, at)?);
                        }
                        if told[k] {
                            s.doubt = 2
                        }
                    }
                    Part::Way
                }
                Part::Alone => Part::Check,
                Part::Round if first != Some(*k) => Part::Check,
                p => p,
            }
        }
        Ok(says.into_iter().map(|s| s.1).collect())
    }

    fn told_where(&mut self, call: Moment, at: Moment) -> Res<bool> {
        let mut w = Uses(true, vec![]);
        self.follow(at, Moment { at: at.at + 1, ..at }, &mut w)?;
        let Some((to, _)) = w.1.first().copied() else { return Ok(false) };
        self.goto(Moment { at: call.at + 1, ..call })?;
        let v: Vec<u64> = (0..4).filter_map(|i| crate::expr::arg(&mut self.m, i)).collect();
        Ok(v.iter().any(|a| *a > 0xffff && *a <= to && v.iter().any(|n| *n < *a && to - a < *n)))
    }

    fn table(&mut self, at: Moment, to: u64) -> Res<Vec<u64>> {
        let mut r = Uses(false, vec![]);
        self.follow(Moment { at: at.at.saturating_sub(8), ..at }, Moment { at: at.at + 1, ..at }, &mut r)?;
        let c = &mut self.m.cpu;
        let arch = c.regs.arch;
        for (a, n) in
            r.1.into_iter()
                .rev()
                .take(4)
                .filter(|x| matches!((x.1, arch), (4 | 8, _) | (1 | 2, Arch::Arm | Arch::Arm64)))
        {
            let entry = |c: &mut Cpu, a: u64| {
                let mut b = [0; 8];
                let v = (c.peek(a, &mut b[..n]) == n).then(|| c.regs.number(&b[..n]))?;
                Some(match (n, arch) {
                    (8, _) => v,
                    (4, _) => v as u32 as i32 as u64,
                    (_, Arch::Arm) => 2 * v,
                    (1, _) => 4 * v as i8 as i64 as u64,
                    _ => 4 * v as i16 as i64 as u64,
                })
            };
            let Some(own) = entry(c, a) else { continue };
            // the entries are absolute addresses or offsets from a base
            let base = to.wrapping_sub(own);
            let mut v = vec![];
            for step in [n as u64, (n as u64).wrapping_neg()] {
                for k in 1..MOST_WAYS as u64 / 2 {
                    let t = entry(c, a.wrapping_add(step.wrapping_mul(k)))
                        .map(|e| base.wrapping_add(e))
                        .filter(|t| t.abs_diff(to) < 1 << 16);
                    let Some(t) =
                        t.filter(|t| c.mem.region(*t).is_some_and(|g| g.prot & X != 0) && c.make_block(*t, 1).is_ok())
                    else {
                        break;
                    };
                    v.push(t)
                }
            }
            if !v.is_empty() {
                return Ok(v);
            }
        }
        Ok(vec![])
    }
}
