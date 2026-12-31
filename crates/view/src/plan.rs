//! Which values become variables, which go into the expression that uses them, and which share one
//! variable. The order of everything that has an effect stays as it is.

use crate::graph::{Graph, NONE};
use pretend_ssa::{Effects, End, Func, Op, Val, ENTRY};
use std::collections::hash_map::{Entry, HashMap};

/// Weight of the largest expression.
const LARGEST: u32 = 20;
/// The same for a statement with several expressions.
const LARGEST_LINE: u32 = 34;
/// What an expression may weigh that is written more than once.
const CHEAP: u32 = 3;
/// Blocks in all ranges together. Values without a range get a variable of their own.
const MOST_RANGES: usize = 4_000_000;
const END: u32 = u32::MAX / 2;

#[derive(Default)]
pub struct Plan {
    pub live: Vec<bool>,
    pub uses: Vec<u32>,
    pub inline: Vec<bool>,
    /// Number of the variable, [`NONE`] for values without one.
    pub web: Vec<u32>,
    /// The values of every variable, in the order of the blocks.
    pub webs: Vec<Vec<Val>>,
    /// The results of calls and native instructions that are used.
    pub gets: HashMap<Val, Vec<Val>>,
    /// Block of every value.
    pub home: Vec<u32>,
    /// Block and number of the parameters.
    pub slot: Vec<(u32, u32)>,
}

pub fn is_free(f: &Func, op: Op) -> bool {
    match op {
        Op::Con(_) | Op::Real(_) | Op::Undef | Op::Stack(_) | Op::Image(_) => true,
        Op::Wide(n) => f.wide[n as usize].iter().all(|b| *b == 0),
        _ => false,
    }
}

fn any(e: Effects) -> bool {
    e != Effects::NONE
}

fn acts(e: Effects) -> bool {
    e.writes || e.state || e.stops
}

fn both(a: Effects, b: Effects) -> Effects {
    Effects {
        reads: a.reads || b.reads,
        writes: a.writes || b.writes,
        stops: a.stops || b.stops,
        state: a.state || b.state,
    }
}

struct Maker<'a> {
    f: &'a Func,
    g: &'a Graph,
    p: Plan,
    weight: Vec<u32>,
    /// What happens when the expression of a value is evaluated.
    does: Vec<Effects>,
    /// Used for nothing but addresses.
    points: Vec<bool>,
    waits: Vec<bool>,
    /// Values with an effect that no statement has taken yet: those that only read, and the others.
    readers: Vec<Val>,
    others: Vec<Val>,
    /// The next value of a counter: true if it should be a variable, false if it must not be.
    steps: HashMap<Val, bool>,
}

impl Plan {
    pub fn of(f: &Func, g: &Graph) -> Plan {
        let mut steps = HashMap::new();
        loop {
            let mut m = Maker::new(f, g, steps);
            m.find_steps();
            m.address_only();
            for b in &g.order {
                m.block(*b)
            }
            m.join_values();
            let apart: Vec<Val> = m.steps.iter().filter(|s| *s.1 && !m.is_joined(*s.0)).map(|s| *s.0).collect();
            if apart.is_empty() {
                return m.p;
            }
            steps = m.steps;
            steps.extend(apart.iter().map(|v| (*v, false)))
        }
    }
}

impl<'a> Maker<'a> {
    fn new(f: &'a Func, g: &'a Graph, steps: HashMap<Val, bool>) -> Maker<'a> {
        let n = f.insts.len();
        let mut m = Maker {
            f,
            g,
            p: Plan {
                live: vec![false; n],
                uses: vec![0; n],
                inline: vec![false; n],
                web: vec![NONE; n],
                home: vec![NONE; n],
                slot: vec![(NONE, 0); n],
                ..Plan::default()
            },
            weight: vec![1; n],
            does: vec![Effects::NONE; n],
            points: vec![false; n],
            waits: vec![false; n],
            readers: vec![],
            others: vec![],
            steps,
        };
        m.mark();
        m
    }

    fn mark(&mut self) {
        let f = self.f;
        let mut work = vec![];
        for b in &self.g.order {
            let x = &f.blocks[*b as usize];
            for (i, v) in x.params.iter().enumerate() {
                self.p.home[v.0 as usize] = *b;
                self.p.slot[v.0 as usize] = (*b, i as u32)
            }
            for v in &x.insts {
                self.p.home[v.0 as usize] = *b;
                if !f.may_drop(*v) {
                    work.push(*v)
                }
            }
            match &x.end {
                End::If(c, ..) | End::Switch(c, ..) => work.push(*c),
                End::Ret(l) => work.extend(l),
                End::Lost(v, l) => {
                    work.push(*v);
                    work.extend(l.iter().map(|x| x.1))
                }
                End::Tail(n) => work.extend(&f.calls[*n as usize].args),
                _ => {}
            }
        }
        while let Some(v) = work.pop() {
            if std::mem::replace(&mut self.p.live[v.0 as usize], true) {
                continue;
            }
            let (b, i) = self.p.slot[v.0 as usize];
            if b == NONE {
                work.extend(f.args(v));
                continue;
            }
            for p in &self.g.before[b as usize] {
                let all = f.blocks[*p as usize].end.edges().into_iter().filter(|e| e.to.0 == b);
                work.extend(all.filter_map(|e| e.args.get(i as usize)))
            }
        }
        for b in &self.g.order {
            let x = &f.blocks[*b as usize];
            for v in x.insts.iter().filter(|v| self.p.live[v.0 as usize]) {
                f.args(*v).iter().for_each(|a| self.p.uses[a.0 as usize] += 1);
                if let Op::Get(_) = f.op(*v) {
                    self.p.gets.entry(f.args(*v)[0]).or_default().push(*v)
                }
            }
            let (live, uses) = (&self.p.live, &mut self.p.uses);
            each_at_end(f, live, *b, &mut |v, _| uses[v.0 as usize] += 1)
        }
    }

    /// Counters of loops: a parameter of the head that comes back with a constant added.
    fn find_steps(&mut self) {
        let f = self.f;
        for h in self.g.order.iter().filter(|h| self.g.is_head[**h as usize]) {
            for p in &self.g.before[*h as usize] {
                for e in f.blocks[*p as usize].end.edges().into_iter().filter(|e| e.to.0 == *h) {
                    for (v, p) in e.args.iter().zip(&f.blocks[*h as usize].params) {
                        let step = matches!(f.op(*v), Op::Add | Op::Sub)
                            && f.args(*v)[0] == *p
                            && f.con(f.args(*v)[1]).is_some();
                        if step && self.p.uses[v.0 as usize] > 1 {
                            self.steps.entry(*v).or_insert(true);
                        }
                    }
                }
            }
        }
    }

    fn address_only(&mut self) {
        let f = self.f;
        let mut others = vec![0u32; f.insts.len()];
        for b in self.g.order.iter().rev() {
            each_at_end(f, &self.p.live, *b, &mut |v, _| others[v.0 as usize] += 1);
            for v in f.blocks[*b as usize].insts.iter().rev().filter(|v| self.p.live[v.0 as usize]) {
                let own = others[v.0 as usize] == 0;
                self.points[v.0 as usize] = own;
                let from = match f.op(*v) {
                    Op::Load(_) => continue,
                    Op::Store(_) | Op::LoadMask(..) | Op::StoreMask(..) => 1,
                    Op::Add | Op::Sub if own => continue,
                    _ => 0,
                };
                f.args(*v)[from.min(f.args(*v).len())..].iter().for_each(|a| others[a.0 as usize] += 1)
            }
        }
    }

    fn keep_apart(&mut self, v: Val) {
        self.p.inline[v.0 as usize] = false;
        self.waits[v.0 as usize] = false
    }

    fn cost(&self, v: Val) -> u32 {
        if self.p.inline[v.0 as usize] {
            self.weight[v.0 as usize]
        } else {
            1
        }
    }

    /// A value is used in block `b`. `maybe` is for places that are not always evaluated, `twice`
    /// for those that are written more than once.
    fn take(&mut self, v: Val, b: u32, maybe: bool, twice: bool) {
        let i = v.0 as usize;
        if !self.p.inline[i] || is_free(self.f, self.f.op(v)) {
            return;
        }
        let d = self.does[i];
        if twice && any(d) || maybe && acts(d) {
            return self.keep_apart(v);
        }
        self.waits[i] = false;
        let home = self.p.home[i];
        if home != b {
            let around = self.g.home(b);
            let deeper = around != NONE && !self.g.is_inside(around, home);
            if self.weight[i] > if deeper { CHEAP } else { LARGEST / 2 } {
                self.keep_apart(v)
            }
        }
    }

    /// Makes variables of the largest operands until the rest is small enough.
    fn limit(&mut self, args: &[Val], own: u32, most: u32) -> u32 {
        loop {
            let sum = own + args.iter().map(|a| self.cost(*a)).sum::<u32>();
            let large = args.iter().filter(|a| self.p.inline[a.0 as usize] && !is_free(self.f, self.f.op(**a)));
            let Some(a) = large.max_by_key(|a| self.weight[a.0 as usize]).copied().filter(|_| sum > most) else {
                return sum;
            };
            if self.weight[a.0 as usize] <= 1 {
                return sum;
            }
            self.keep_apart(a)
        }
    }

    /// What waits must happen before something with these effects.
    fn settle(&mut self, e: Effects) {
        if e.reads || acts(e) {
            for v in std::mem::take(&mut self.others) {
                if self.waits[v.0 as usize] {
                    self.keep_apart(v)
                }
            }
        }
        if acts(e) {
            for v in std::mem::take(&mut self.readers) {
                if self.waits[v.0 as usize] {
                    self.keep_apart(v)
                }
            }
        }
    }

    fn wait(&mut self, v: Val, own: Effects, args: &[Val]) {
        let inner = args.iter().filter(|a| self.p.inline[a.0 as usize]);
        let inner = inner.fold(own, |e, a| both(e, self.does[a.0 as usize]));
        self.does[v.0 as usize] = inner;
        if any(inner) {
            self.waits[v.0 as usize] = true;
            if acts(inner) {
                self.others.push(v)
            } else {
                self.readers.push(v)
            }
        }
    }

    fn block(&mut self, b: u32) {
        let f = self.f;
        for v in &f.blocks[b as usize].insts {
            if self.p.live[v.0 as usize] {
                self.inst(*v, b)
            }
        }
        let x = &f.blocks[b as usize];
        let one_way = matches!(x.end, End::Jump(_) | End::Ret(_) | End::Tail(_) | End::Lost(..));
        let mut all = vec![];
        each_at_end(f, &self.p.live, b, &mut |v, on_edge| all.push((v, on_edge)));
        for (v, on_edge) in &all {
            self.take(*v, b, *on_edge && !one_way, false)
        }
        if let End::Tail(n) = &x.end {
            self.limit(&f.calls[*n as usize].args, 1, LARGEST_LINE);
        }
        self.settle(Effects::ALL)
    }

    fn inst(&mut self, v: Val, b: u32) {
        let f = self.f;
        let (op, args, i) = (f.op(v), f.args(v), v.0 as usize);
        let own = f.effects(v);
        match op {
            // belongs to its call
            Op::Get(_) => return,
            op if is_free(f, op) => {
                self.p.inline[i] = true;
                return;
            }
            Op::Store(_) | Op::StoreMask(..) | Op::Release => {
                args.iter().for_each(|a| self.take(*a, b, false, false));
                self.limit(args, 1, LARGEST_LINE);
                return self.settle(own);
            }
            Op::Call(_) | Op::Native(_) => {
                args.iter().for_each(|a| self.take(*a, b, false, false));
                let sum = self.limit(args, 1, LARGEST_LINE);
                self.settle(own);
                let get = self.p.gets.get(&v).filter(|l| l.len() == 1 && f.op(l[0]) == Op::Get(0)).map(|l| l[0]);
                let alone = |g: &Val| self.p.uses[g.0 as usize] == 1 && !f.names.contains_key(g);
                if let Some(g) = get.filter(|g| alone(g) && sum <= LARGEST && !own.stops) {
                    self.p.inline[g.0 as usize] = true;
                    self.weight[g.0 as usize] = sum;
                    self.wait(g, own, args)
                }
                return;
            }
            _ => {}
        }
        let own_weight = match op {
            Op::Zext => 0,
            Op::Wide(_) => 4,
            Op::Select | Op::Shuffle(_) => 2,
            _ => 1,
        };
        let uses = self.p.uses[i];
        let weight = own_weight + args.iter().map(|a| self.cost(*a)).sum::<u32>();
        // a name is given so that it can be read
        let named = f.names.contains_key(&v);
        let twice = uses > 1 && !named && !any(own) && self.is_cheap(v, weight);
        // evaluated only if the other side does not decide already
        let maybe = op == Op::Select || matches!(op, Op::And | Op::Or) && f.ty(v) == pretend_ssa::Ty::I1;
        args.iter().for_each(|a| self.take(*a, b, maybe, twice));
        self.weight[i] = self.limit(args, own_weight, LARGEST);
        self.settle(own);
        self.p.inline[i] = uses == 1 && !named && op != Op::Alloc && self.steps.get(&v) != Some(&true) || twice;
        if self.p.inline[i] {
            self.wait(v, own, args)
        }
    }

    /// May be written in every place where it is used.
    fn is_cheap(&self, v: Val, weight: u32) -> bool {
        let (f, uses) = (self.f, self.p.uses[v.0 as usize]);
        let args = f.args(v);
        let by_constant = args.len() == 2 && is_free(f, f.op(args[1]));
        match self.steps.get(&v) {
            Some(true) => return false,
            Some(false) => return true,
            None => {}
        }
        if self.points[v.0 as usize] && weight <= if uses <= 4 { 7 } else { 4 } {
            return true;
        }
        weight <= CHEAP
            && match f.op(v) {
                Op::Zext | Op::Sext | Op::Trunc | Op::Raw => true,
                Op::Add | Op::Sub => by_constant,
                Op::Shl | Op::Shr | Op::And => by_constant && uses == 2,
                Op::Not => f.ty(v) == pretend_ssa::Ty::I1,
                Op::Lane(0) => uses == 2,
                op => op.is_compare() && by_constant && uses == 2,
            }
    }

    fn is_joined(&self, step: Val) -> bool {
        let w = self.p.web[step.0 as usize];
        w != NONE && w == self.p.web[self.f.args(step)[0].0 as usize]
    }

    /// The variables that are read when a value is written, at this time of a block.
    fn reads(&self, v: Val, at: (u32, u32), used: &mut Vec<Vec<(u32, u32)>>) {
        if !self.p.inline[v.0 as usize] {
            return used[v.0 as usize].push(at);
        }
        let v = if matches!(self.f.op(v), Op::Get(_)) { self.f.args(v)[0] } else { v };
        self.f.args(v).iter().for_each(|a| self.reads(*a, at, used))
    }

    /// Gives every value that is no expression a variable, the same one for values that are passed on
    /// to each other and never needed at the same time.
    fn join_values(&mut self) {
        let f = self.f;
        let mut used = vec![vec![]; f.insts.len()];
        let mut when = vec![0u32; f.insts.len()];
        let mut all = vec![];
        for b in &self.g.order {
            let x = &f.blocks[*b as usize];
            all.extend(x.params.iter().filter(|v| self.p.live[v.0 as usize]));
            for (i, v) in x.insts.iter().enumerate().filter(|(_, v)| self.p.live[v.0 as usize]) {
                let (read, write) = (2 * i as u32 + 2, 2 * i as u32 + 3);
                let op = f.op(*v);
                if let Op::Call(_) | Op::Native(_) = op {
                    let gets = self.p.gets.get(v).cloned().unwrap_or_default();
                    let own: Vec<Val> = gets.iter().copied().filter(|g| !self.p.inline[g.0 as usize]).collect();
                    own.iter().for_each(|g| when[g.0 as usize] = write);
                    if own.len() == gets.len() {
                        all.extend(own);
                        f.args(*v).iter().for_each(|a| self.reads(*a, (*b, read), &mut used))
                    }
                } else if !self.p.inline[v.0 as usize] && !matches!(op, Op::Get(_)) {
                    f.args(*v).iter().for_each(|a| self.reads(*a, (*b, read), &mut used));
                    if op.has_result() {
                        when[v.0 as usize] = write;
                        all.push(*v)
                    }
                }
            }
            each_at_end(f, &self.p.live, *b, &mut |v, _| self.reads(v, (*b, END), &mut used))
        }
        let mut j = Joined { up: (0..f.insts.len() as u32).collect(), spans: HashMap::new() };
        let mut left = MOST_RANGES;
        let mut pairs = self.pairs();
        let mut names: HashMap<u32, &String> = f.names.iter().map(|(v, n)| (v.0, n)).collect();
        pairs.sort_by_key(|p| std::cmp::Reverse(p.0));
        for (_, p, v) in pairs {
            let (a, b) = (j.top(p.0), j.top(v.0));
            if a == b || names.get(&a).zip(names.get(&b)).is_some_and(|(a, b)| a != b) {
                continue;
            }
            for x in [a, b] {
                // a set of several values has its range already
                if let Entry::Vacant(e) = j.spans.entry(x) {
                    let i = x as usize;
                    if let Some(s) = self.span(self.p.home[i], when[i], &used[i], &mut left) {
                        e.insert(s);
                    }
                }
            }
            if let Some(to) = j.join(a, b) {
                let from = if to == a { b } else { a };
                if let Some(n) = names.remove(&from) {
                    names.entry(to).or_insert(n);
                }
            }
        }
        let mut number = HashMap::new();
        for v in all {
            let top = j.top(v.0);
            let w = *number.entry(top).or_insert(self.p.webs.len() as u32);
            if w as usize == self.p.webs.len() {
                self.p.webs.push(vec![])
            }
            self.p.webs[w as usize].push(v);
            self.p.web[v.0 as usize] = w
        }
    }

    /// Parameters with the variables that are passed for them, the most important ones with the
    /// highest number.
    fn pairs(&self) -> Vec<(u32, Val, Val)> {
        let mut depth = vec![0u32; self.f.blocks.len()];
        let mut out = vec![];
        for b in &self.g.order {
            let around = self.g.around[*b as usize];
            let outer = if around == NONE { 0 } else { depth[around as usize] };
            depth[*b as usize] = outer + self.g.is_head[*b as usize] as u32;
        }
        for b in &self.g.order {
            for e in self.f.blocks[*b as usize].end.edges() {
                let back = self.g.is_back(*b, e.to.0);
                for (p, v) in self.f.blocks[e.to.0 as usize].params.iter().zip(&e.args) {
                    if self.p.live[p.0 as usize] && !self.p.inline[v.0 as usize] {
                        out.push((2 * depth[*b as usize] + back as u32, *p, *v))
                    }
                }
            }
        }
        out
    }

    /// Where a variable is needed: block, from, to.
    fn span(&self, home: u32, from: u32, used: &[(u32, u32)], left: &mut usize) -> Option<Span> {
        let mut s = Span::from([(home, vec![(from, from)])]);
        let mut work = vec![];
        for (b, at) in used {
            if *b == home {
                let own = &mut s.get_mut(b)?[0];
                own.1 = own.1.max(*at);
                continue;
            }
            let own = s.entry(*b).or_insert_with(|| {
                work.push(*b);
                vec![(0, 0)]
            });
            own[0].1 = own[0].1.max(*at)
        }
        while let Some(b) = work.pop() {
            for p in &self.g.before[b as usize] {
                let own = s.entry(*p).or_insert_with(|| {
                    work.push(*p);
                    vec![(0, 0)]
                });
                own[0].1 = END
            }
            if s.len() > *left {
                *left = 0;
                return None;
            }
        }
        *left -= s.len();
        Some(s)
    }
}

/// Every use at the end of a block. The second argument tells whether it is on one of the ways out.
pub fn each_at_end(f: &Func, live: &[bool], b: u32, to: &mut dyn FnMut(Val, bool)) {
    let end = &f.blocks[b as usize].end;
    match end {
        End::If(c, ..) | End::Switch(c, ..) => to(*c, false),
        End::Ret(l) => l.iter().for_each(|v| to(*v, false)),
        End::Lost(v, l) => {
            to(*v, false);
            l.iter().for_each(|x| to(x.1, false))
        }
        End::Tail(n) => f.calls[*n as usize].args.iter().for_each(|v| to(*v, false)),
        _ => {}
    }
    for e in end.edges() {
        let params = &f.blocks[e.to.0 as usize].params;
        e.args.iter().zip(params).filter(|(_, p)| live[p.0 as usize]).for_each(|(v, _)| to(*v, true))
    }
}

type Span = HashMap<u32, Vec<(u32, u32)>>;

/// Sets of values with the same variable.
struct Joined {
    up: Vec<u32>,
    spans: HashMap<u32, Span>,
}

impl Joined {
    fn top(&mut self, v: u32) -> u32 {
        let mut v = v;
        while self.up[v as usize] != v {
            self.up[v as usize] = self.up[self.up[v as usize] as usize];
            v = self.up[v as usize]
        }
        v
    }

    /// Makes one set of two if they are never needed at the same time.
    fn join(&mut self, a: u32, b: u32) -> Option<u32> {
        let (x, y) = (self.spans.get(&a)?, self.spans.get(&b)?);
        let (to, from) = if x.len() >= y.len() { (a, b) } else { (b, a) };
        let (large, small) = (&self.spans[&to], &self.spans[&from]);
        let clash = |p: &(u32, u32), q: &(u32, u32)| p.0 <= q.1 && q.0 <= p.1;
        for (block, l) in small {
            if large.get(block).is_some_and(|m| l.iter().any(|p| m.iter().any(|q| clash(p, q)))) {
                return None;
            }
        }
        let small = self.spans.remove(&from)?;
        let large = self.spans.get_mut(&to)?;
        for (block, l) in small {
            large.entry(block).or_default().extend(l)
        }
        self.up[from as usize] = to;
        Some(to)
    }
}

/// Parameters of the function.
pub fn entry(f: &Func) -> &[Val] {
    &f.blocks[ENTRY.0 as usize].params
}
