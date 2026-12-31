//! Jumps past decisions that are known on the way in. In flattened code every part sets a state and
//! goes back to one place that compares it. When the state is a constant on the way in, the jump
//! goes straight to the next part.

use crate::edit::{edge, edge_mut, into, is_free, sweep};
use crate::Settings;
use pretend_core::code::FxMap;
use pretend_ssa::fold::number;
use pretend_ssa::shape::{homes, Shape};
use pretend_ssa::{Bb, Edge, End, Func, Op, Val, ENTRY};

/// Instructions that may be copied for one jump.
const COPY: u32 = 8;
/// Blocks that one jump may pass. A longer way is a loop that never ends.
const FAR: usize = 1024;
/// Branches above a jump whose conditions are used.
const UP: usize = 8;

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let mut n = sweep(f);
    let l = Look::of(f);
    let mut left = 500 + f.blocks.iter().map(|b| b.insts.len()).sum::<usize>() / 8;
    let mut jobs = vec![];
    for b in &l.s.order {
        let end = &f.block(*b).end;
        let facts = l.facts(*b);
        for (i, e) in end.edges().into_iter().enumerate() {
            let job = match l.walk(e, &facts) {
                Some(way) => Job { from: *b, edge: i, cond: None, ways: vec![(e.clone(), Some(way))] },
                None if matches!(end, End::Jump(_)) => match l.choice(*b, e, &facts) {
                    Some(job) => job,
                    None => continue,
                },
                None => continue,
            };
            let cost = job.ways.iter().filter_map(|w| w.1.as_ref()).map(|w| w.cost as usize).sum::<usize>();
            if cost <= left {
                left -= cost;
                jobs.push(job)
            }
        }
    }
    if jobs.is_empty() {
        return n;
    }
    n += jobs.len();
    // a way is described by the ends as they were
    let ends: Vec<End> = f.blocks.iter().map(|b| b.end.clone()).collect();
    let mut copies = FxMap::default();
    for job in jobs {
        let mut new = vec![];
        for (e, way) in job.ways {
            new.push(match way {
                Some(w) => Edge::new(copy(f, &ends, &w, e, &mut copies)),
                None => e,
            })
        }
        let end = &mut f.block_mut(job.from).end;
        match (job.cond, new.pop(), new.pop()) {
            (Some(c), Some(no), Some(yes)) => *end = End::If(c, yes, no),
            (_, Some(e), _) => {
                if let Some(old) = edge_mut(end, job.edge) {
                    *old = e
                }
            }
            _ => {}
        }
    }
    repair(f, copies);
    n + sweep(f)
}

struct Way {
    blocks: Vec<Bb>,
    /// The number of the edge that is taken at the end of each block.
    turns: Vec<usize>,
    cost: u32,
}

struct Job {
    from: Bb,
    edge: usize,
    /// Splits the jump into two, the first way is taken if it holds.
    cond: Option<Val>,
    ways: Vec<(Edge, Option<Way>)>,
}

struct Look<'a> {
    f: &'a Func,
    s: Shape,
    home: Vec<Option<Bb>>,
    /// Instructions of each block that remain in a copy, `u32::MAX` if it must not be copied.
    cost: Vec<u32>,
    /// Block parameters that are a constant on every way in.
    states: Vec<bool>,
    heads: Vec<bool>,
}

/// What is known on a way: the parameters of the blocks that it passed.
#[derive(Default)]
struct Known {
    now: FxMap<Val, Option<u64>>,
    passed: FxMap<Bb, ()>,
}

impl Look<'_> {
    fn of(f: &Func) -> Look<'_> {
        let s = Shape::of(f);
        let mut heads = vec![false; f.blocks.len()];
        for b in &s.order {
            for e in f.edges(*b) {
                heads[e.to.0 as usize] |= s.place[e.to.0 as usize] <= s.place[b.0 as usize]
            }
        }
        let mut l = Look { f, home: homes(f), cost: vec![0; f.blocks.len()], states: vec![], heads, s };
        l.costs();
        l.find_states();
        l
    }

    fn costs(&mut self) {
        let f = self.f;
        // values that something else than the decision of their own block needs
        let mut real = vec![false; f.insts.len()];
        for b in &self.s.order {
            let x = f.block(*b);
            for v in &x.insts {
                for a in f.args(*v) {
                    real[a.0 as usize] |= self.home[a.0 as usize] != Some(*b) || !f.is_pure(*v)
                }
            }
            x.end.edges().iter().flat_map(|e| &e.args).for_each(|a| real[a.0 as usize] = true);
            match &x.end {
                End::If(c, ..) | End::Switch(c, ..) => real[c.0 as usize] |= self.home[c.0 as usize] != Some(*b),
                End::Tail(c) => f.calls[*c as usize].args.iter().for_each(|a| real[a.0 as usize] = true),
                end => end.each(|v| real[v.0 as usize] = true),
            }
        }
        for b in &self.s.order {
            let mut cost = 0u32;
            for v in f.block(*b).insts.iter().rev() {
                let op = f.op(*v);
                if matches!(op, Op::Call(_) | Op::Native(_) | Op::Get(_)) || f.effects(*v).state {
                    cost = u32::MAX;
                    break;
                }
                if real[v.0 as usize] || !op.is_pure() {
                    f.args(*v).iter().for_each(|a| real[a.0 as usize] = true);
                    cost += !is_free(op) as u32
                }
            }
            self.cost[b.0 as usize] = cost
        }
    }

    fn find_states(&mut self) {
        let f = self.f;
        let mut states = vec![false; f.insts.len()];
        for b in self.s.order.iter().filter(|b| **b != ENTRY) {
            f.block(*b).params.iter().for_each(|p| states[p.0 as usize] = true)
        }
        let mut feeds: FxMap<Val, Vec<Val>> = FxMap::default();
        let mut fallen: Vec<Val> = vec![];
        for b in &self.s.order {
            for e in f.edges(*b) {
                for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                    let mut leaves = vec![];
                    if !self.leaves(*a, 4, &mut leaves) || leaves.iter().any(|v| !states[v.0 as usize]) {
                        fallen.push(*p);
                        continue;
                    }
                    leaves.into_iter().for_each(|v| feeds.entry(v).or_default().push(*p))
                }
            }
        }
        while let Some(p) = fallen.pop() {
            if std::mem::replace(&mut states[p.0 as usize], false) {
                fallen.extend(feeds.remove(&p).unwrap_or_default())
            }
        }
        self.states = states
    }

    /// The block parameters that a value may be. False if it may also be calculated.
    fn leaves(&self, v: Val, deep: u32, out: &mut Vec<Val>) -> bool {
        let i = self.f.inst(v);
        match i.op {
            Op::Con(_) => true,
            Op::Param => {
                out.push(v);
                true
            }
            Op::Select if deep > 0 => self.leaves(i.a[1], deep - 1, out) && self.leaves(i.a[2], deep - 1, out),
            _ => false,
        }
    }

    fn is_state(&self, v: Val) -> bool {
        let mut all = vec![];
        self.leaves(v, 3, &mut all) && all.iter().all(|v| self.states[v.0 as usize])
    }

    fn facts(&self, b: Bb) -> Vec<(Val, u64)> {
        let mut all = vec![];
        let mut now = b;
        for _ in 0..UP {
            let over = self.s.over[now.0 as usize];
            if over == now {
                break;
            }
            if let (End::If(c, x, y), [_]) = (&self.f.block(over).end, &self.s.before[now.0 as usize][..]) {
                if x.to != y.to {
                    all.push((*c, (x.to == now) as u64))
                }
            }
            now = over
        }
        all
    }

    fn walk(&self, e: &Edge, facts: &[(Val, u64)]) -> Option<Way> {
        if facts.is_empty() && e.args.iter().all(|a| self.f.con(*a).is_none()) {
            return None;
        }
        let mut k = Known::default();
        let mut way = Way { blocks: vec![], turns: vec![], cost: 0 };
        let mut good = (0, 0);
        let mut e = e;
        loop {
            let (b, x) = (e.to, self.f.block(e.to));
            let cost = self.cost[b.0 as usize];
            if cost > COPY - way.cost {
                break;
            }
            if way.blocks.len() == FAR {
                return None;
            }
            // the first turn of a loop is only special if a state decides it
            let open = self.heads[b.0 as usize];
            let args: Vec<Option<u64>> = e.args.iter().map(|a| self.value(*a, &k, facts, 12)).collect();
            for (p, a) in x.params.iter().zip(args) {
                k.now.insert(*p, a.filter(|_| !open || self.states[p.0 as usize]));
            }
            k.passed.insert(b, ());
            way.blocks.push(b);
            way.cost += cost;
            let turn = match &x.end {
                End::Jump(_) => Some(0),
                End::If(c, ..) => self.value(*c, &k, facts, 12).map(|n| 1 - (n & 1) as usize),
                End::Switch(c, all, other) => self.value(*c, &k, facts, 12).and_then(|n| {
                    let other = other.is_some().then_some(all.len());
                    all.iter().position(|x| x.0 == n).or(other)
                }),
                _ => None,
            };
            let Some(turn) = turn else { break };
            way.turns.push(turn);
            if !matches!(x.end, End::Jump(_)) {
                good = (way.blocks.len(), way.cost)
            }
            let Some(next) = edge(&x.end, turn) else { break };
            e = next
        }
        if good.0 == 0 {
            return None;
        }
        way.blocks.truncate(good.0);
        way.turns.truncate(good.0);
        way.cost = good.1;
        Some(way)
    }

    fn value(&self, v: Val, k: &Known, facts: &[(Val, u64)], deep: u32) -> Option<u64> {
        if let Some(n) = k.now.get(&v) {
            return *n;
        }
        let i = self.f.inst(v);
        if let Op::Con(n) = i.op {
            return Some(n);
        }
        let inside = self.home[v.0 as usize].is_some_and(|b| k.passed.contains_key(&b));
        if !inside {
            return facts.iter().find(|x| x.0 == v).map(|x| x.1);
        }
        if deep == 0 || !i.op.is_pure() || i.op.count() == 0 {
            return None;
        }
        let mut n = [0; 3];
        for (n, a) in n.iter_mut().zip(&i.a[..i.op.count()]) {
            *n = self.value(*a, k, facts, deep - 1)?
        }
        number(i.op, i.ty, self.f.ty(i.a[0]), n[0], n[1], n[2])
    }

    /// A state that is chosen between two constants splits the jump.
    fn choice(&self, b: Bb, e: &Edge, facts: &[(Val, u64)]) -> Option<Job> {
        let state = |v: &Val| self.f.op(*v) == Op::Select && self.is_state(*v);
        let cond = self.f.inst(*e.args.iter().find(|v| state(v))?).a[0];
        let side = |k: usize| {
            let args = e.args.iter().map(|a| {
                let i = self.f.inst(*a);
                if i.op == Op::Select && i.a[0] == cond {
                    i.a[k]
                } else {
                    *a
                }
            });
            let e = Edge { to: e.to, args: args.collect() };
            let way = self.walk(&e, facts);
            (e, way)
        };
        let ways = vec![side(1), side(2)];
        ways.iter().any(|w| w.1.is_some()).then_some(Job { from: b, edge: 0, cond: Some(cond), ways })
    }
}

/// The copy of a value in a block that was copied from others.
pub type Copies = FxMap<(Val, Bb), Val>;

fn copy(f: &mut Func, ends: &[End], w: &Way, first: Edge, copies: &mut Copies) -> Bb {
    let to = f.new_block(f.block(first.to).from);
    let mut now: FxMap<Val, Val> = FxMap::default();
    let mut e = first;
    for (b, turn) in w.blocks.iter().zip(&w.turns) {
        let (params, insts) = (f.block(*b).params.clone(), f.block(*b).insts.clone());
        params.iter().zip(&e.args).for_each(|(p, a)| {
            now.insert(*p, *a);
        });
        for v in &insts {
            let mut i = *f.inst(*v);
            let n = i.op.count();
            i.a[..n].iter_mut().for_each(|a| *a = now.get(a).copied().unwrap_or(*a));
            let new = f.new_inst(i.op, i.ty, &i.a[..n], i.from);
            f.block_mut(to).insts.push(new);
            now.insert(*v, new);
        }
        params.iter().chain(&insts).for_each(|v| {
            copies.insert((*v, to), now[v]);
        });
        if let Some(next) = edge(&ends[b.0 as usize], *turn) {
            e = Edge { to: next.to, args: next.args.iter().map(|a| now.get(a).copied().unwrap_or(*a)).collect() }
        }
    }
    f.block_mut(to).end = End::Jump(e);
    to
}

/// After blocks were copied a value can come from several places. Adds the block parameters that
/// bring the right one to every use.
pub fn repair(f: &mut Func, copies: Copies) {
    let mut marked = vec![false; f.insts.len()];
    copies.keys().for_each(|k| marked[k.0 .0 as usize] = true);
    let mut r = Repair { s: Shape::of(f), home: homes(f), marked, copies, at: FxMap::default(), work: vec![] };
    for b in r.s.order.clone() {
        let mut i = 0;
        while let Some(v) = f.block(b).insts.get(i).copied() {
            for k in 0..f.args(v).len() {
                let a = f.args(v)[k];
                f.args_mut(v)[k] = r.here(f, a, b)
            }
            i += 1
        }
        let mut end = std::mem::take(&mut f.block_mut(b).end);
        end.each_mut(|v| *v = r.here(f, *v, b));
        if let End::Tail(c) = end {
            for k in 0..f.calls[c as usize].args.len() {
                let a = f.calls[c as usize].args[k];
                f.calls[c as usize].args[k] = r.here(f, a, b)
            }
        }
        f.block_mut(b).end = end
    }
    let into: Vec<Vec<(Bb, u32)>> =
        into(f, &r.s).into_iter().map(|l| l.into_iter().map(|e| (e.0, e.1)).collect()).collect();
    let mut next = 0;
    while let Some((v, b)) = r.work.get(next).copied() {
        next += 1;
        let mut last = None;
        for (p, n) in into[b.0 as usize].iter().copied() {
            let a = match last {
                Some((q, a)) if q == p => a,
                _ => r.end(f, v, p),
            };
            last = Some((p, a));
            if let Some(e) = edge_mut(&mut f.block_mut(p).end, n as usize) {
                e.args.push(a)
            }
        }
    }
}

struct Repair {
    s: Shape,
    home: Vec<Option<Bb>>,
    marked: Vec<bool>,
    copies: Copies,
    at: FxMap<(Val, Bb), Val>,
    work: Vec<(Val, Bb)>,
}

impl Repair {
    /// What an instruction of a block has to use for `v`.
    fn here(&mut self, f: &mut Func, v: Val, b: Bb) -> Val {
        if self.marked.get(v.0 as usize) == Some(&true) && self.home[v.0 as usize] != Some(b) {
            self.start(f, v, b)
        } else {
            v
        }
    }

    /// The version of `v` at the end of a block, if that block defines one.
    fn own(&mut self, f: &mut Func, v: Val, b: Bb) -> Option<Val> {
        if self.home[v.0 as usize] == Some(b) {
            return Some(v);
        }
        let x = *self.copies.get(&(v, b))?;
        // the copy may use a value from before it, which can itself come from several places
        Some(self.here(f, x, b))
    }

    fn end(&mut self, f: &mut Func, v: Val, b: Bb) -> Val {
        match self.own(f, v, b) {
            Some(x) => x,
            None => self.start(f, v, b),
        }
    }

    fn start(&mut self, f: &mut Func, v: Val, b: Bb) -> Val {
        let mut passed = vec![];
        let mut now = b;
        let x = loop {
            if let Some(x) = self.at.get(&(v, now)) {
                break *x;
            }
            passed.push(now);
            match self.s.before[now.0 as usize][..] {
                // no way in brings the value, so nothing reads it either
                [] => {
                    let x = f.new_inst(Op::Undef, f.ty(v), &[], 0);
                    f.block_mut(now).insts.insert(0, x);
                    break x;
                }
                [p] => {
                    if let Some(x) = self.own(f, v, p) {
                        break x;
                    }
                    now = p
                }
                _ => {
                    self.work.push((v, now));
                    break f.new_param(now, f.ty(v));
                }
            }
        };
        passed.into_iter().for_each(|b| {
            self.at.insert((v, b), x);
        });
        x
    }
}
