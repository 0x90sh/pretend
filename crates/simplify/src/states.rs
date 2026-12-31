//! Flattened code keeps the number of its next part in variables that only ever get constants, and
//! decides with something that it calculates from them. Every block gets a version for each set of
//! these numbers that arrives there. That makes the decisions known, so the parts follow each other.
//! If a number is not known on some ways, those still go through a version that decides.

use crate::edit::{edge, is_free, sweep};
use crate::thread::{repair, Copies};
use crate::{arrive, memory, Settings};
use pretend_core::code::FxMap;
use pretend_ssa::fold::number;
use pretend_ssa::shape::{homes, Shape};
use pretend_ssa::{Bb, Edge, End, Func, Op, Space, Ty, Val, ENTRY};
use std::cell::Cell;
use std::collections::BTreeMap;

/// Groups of variables that one run resolves.
const MOST_GROUPS: usize = 8;
/// Variables of a group that are left out, one after the other.
const MOST_TRIES: usize = 6;
/// Variables of one group.
const MOST_STATES: usize = 256;
/// Operations that follow each other between a variable and a decision.
const DEEP: u32 = 96;
/// The same with the conditions that choose between values on the way.
const MOST_CALLS: u32 = 4 * DEEP;
/// Conditions of one jump that choose between two numbers.
const MOST_SPLITS: u32 = 3;
/// How many times larger than the function its versions may be with what nothing uses in them.
const MOST_UNUSED: usize = 32;
/// Bits for the values that are in use where each version starts.
const MOST_BITS: usize = 1 << 28;
/// Ways out of all versions together. A large switch that stays a decision has all of its ways in each version.
const MOST_WAYS: usize = 1 << 21;

/// Numbers that a variable gets, and ways between which it decides, before it counts as a state although other ways
/// bring something else.
pub const LEAST_NUMBERS: usize = 3;
pub const LEAST_CASES: usize = 4;
/// How often the values are looked at that follow from numbers on some ways.
const MOST_LOOKS: usize = 4;

pub fn run(f: &mut Func, s: &Settings) -> usize {
    let mut n = groups(f, s, false);
    if n == 0 && gets_numbers(f) {
        n = groups(f, s, true)
    }
    if n > 0 {
        return n;
    }
    // a load that moved is only worth it if the state is known on the other ways after that
    let Some(mut g) = arrive::run(f, s) else { return 0 };
    let n = groups(&mut g, s, true);
    if n > 0 {
        *f = g
    }
    n
}

/// Resolves one group after the other. With `part` a variable may be unknown on some ways.
fn groups(f: &mut Func, s: &Settings, part: bool) -> usize {
    (0..MOST_GROUPS).take_while(|_| s.brake.check().is_ok() && once(f, s, part)).count()
}

/// Whether a variable gets as many numbers as a state has at least.
fn gets_numbers(f: &Func) -> bool {
    let mut n = vec![0; f.insts.len()];
    for e in f.ids().flat_map(|b| f.edges(b)) {
        for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
            n[p.0 as usize] += (f.con(*a).is_some() || f.op(*a).count() > 0 && f.is_pure(*a)) as usize
        }
    }
    n.iter().any(|n| *n >= LEAST_NUMBERS)
}

fn once(f: &mut Func, set: &Settings, part: bool) -> bool {
    sweep(f);
    let l = Look::of(f, set, part);
    let groups = l.groups();
    if groups.is_empty() {
        return false;
    }
    // leftovers of a decision that is gone do not count
    let before = Plan::of(&l, vec![]).all();
    // the decisions stay for the ways that bring no number, so that the others skip them is all there is to gain
    let most = before + part as usize;
    let Some(nodes) = groups.into_iter().find_map(|g| best(&l, g, most)) else { return false };
    build(f, nodes);
    sweep(f);
    true
}

/// The versions of all blocks that make the function the smallest, or nothing if it is as small already.
/// A variable that counts the rounds of a loop would write out every round, so it is left alone.
fn best(l: &Look, mut states: Vec<Val>, mut least: usize) -> Option<Vec<Node>> {
    let mut best = None;
    for _ in 0..MOST_TRIES {
        let p = Plan::of(l, states);
        let mut times = vec![0; p.states.len()];
        if let Some((price, nodes)) = p.explore(least, &mut times) {
            (best, least) = (Some(nodes), price)
        }
        let Some((i, _)) = times.iter().enumerate().rev().max_by_key(|x| x.1).filter(|x| *x.1 > 0) else { break };
        states = p.without(i)
    }
    best
}

struct Look<'a> {
    f: &'a Func,
    set: &'a Settings,
    s: Shape,
    /// Values that follow from constants alone, apart from the conditions that choose between them.
    fixed: Vec<bool>,
    /// Those that follow from constants on every way, if `fixed` also has what follows from them on some ways.
    whole: Option<Vec<bool>>,
    /// What is passed to each block parameter.
    given: FxMap<Val, Vec<Val>>,
    home: Vec<Option<Bb>>,
    /// Parameters and values that other blocks use, those of one block next to each other.
    far: Vec<Val>,
    span: Vec<(usize, usize)>,
    /// The place in `far`.
    number: Vec<u32>,
    /// For each parameter its place in the block.
    seat: Vec<u32>,
}

/// The condition of a value that chooses between two others, or that is 0 or something else itself.
fn choice(f: &Func, v: Val) -> Option<Val> {
    let i = f.inst(v);
    let bit = matches!(i.op, Op::Zext | Op::Sext) && f.ty(i.a[0]) == Ty::I1;
    (bit || i.op == Op::Select).then_some(i.a[0])
}

/// The values that something is calculated from. A condition that chooses is not one of them.
fn data<'a>(f: &'a Func, fixed: &[bool], v: Val) -> &'a [Val] {
    match f.op(v) {
        Op::Select => &f.args(v)[1..],
        _ if choice(f, v).is_some_and(|c| !fixed[c.0 as usize]) => &[],
        _ => f.args(v),
    }
}

impl Look<'_> {
    fn of<'a>(f: &'a Func, set: &'a Settings, part: bool) -> Look<'a> {
        let s = Shape::of(f);
        let mut given: FxMap<Val, Vec<Val>> = FxMap::default();
        let mut users: FxMap<Val, Vec<Val>> = FxMap::default();
        for e in s.order.iter().flat_map(|b| f.edges(*b)) {
            for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                given.entry(*p).or_default().push(*a);
                users.entry(*a).or_default().push(*p)
            }
        }
        let mut fixed = vec![true; f.insts.len()];
        let mut able = vec![false; f.insts.len()];
        let mut deep = vec![0u32; f.insts.len()];
        let mut fallen = f.block(ENTRY).params.clone();
        for b in &s.order {
            for v in &f.block(*b).insts {
                let i = f.inst(*v);
                let calculated = i.op.count() > 0 && f.is_pure(*v);
                // the content of memory is only known for ordinary loads
                let plain = matches!(i.op, Op::Load(m) if !m.hard && m.space == Space::Flat);
                let read = plain && !set.fixed.is_empty() && f.con(i.a[0]).is_none();
                let start = matches!(i.op, Op::Con(_) | Op::Undef | Op::Image(_));
                let bit = i.op != Op::Select && choice(f, *v).is_some();
                let all = if (calculated || read) && !bit { data(f, &fixed, *v) } else { &[] };
                deep[v.0 as usize] = 1 + all.iter().map(|a| deep[a.0 as usize]).max().unwrap_or(0);
                all.iter().for_each(|a| users.entry(*a).or_default().push(*v));
                able[v.0 as usize] = (calculated || read || start) && deep[v.0 as usize] <= DEEP && i.ty.is_int();
                if !able[v.0 as usize] {
                    fallen.push(*v)
                }
            }
        }
        while let Some(v) = fallen.pop() {
            if std::mem::replace(&mut fixed[v.0 as usize], false) {
                fallen.extend(users.remove(&v).unwrap_or_default())
            }
        }
        let whole = part.then(|| fixed.clone());
        let looks = if part { MOST_LOOKS } else { 0 };
        for _ in 0..looks {
            let mut more = false;
            for b in &s.order {
                let x = f.block(*b);
                for p in x.params.iter().filter(|p| f.ty(**p).is_int()) {
                    let brings = |a: &Val| fixed[a.0 as usize] && !is_unknown(f, *a);
                    let new = !fixed[p.0 as usize] && given.get(p).is_some_and(|l| l.iter().any(brings));
                    if new && *b != ENTRY {
                        (fixed[p.0 as usize], more) = (true, true)
                    }
                }
                for v in x.insts.iter().filter(|v| able[v.0 as usize]) {
                    if !fixed[v.0 as usize] && data(f, &fixed, *v).iter().all(|a| fixed[a.0 as usize]) {
                        (fixed[v.0 as usize], more) = (true, true)
                    }
                }
            }
            if !more {
                break;
            }
        }
        // conditions that choose are followed too, and a row of them must not go deeper than calls can
        let mut deep = vec![0u32; f.insts.len()];
        for v in s.order.iter().flat_map(|b| &f.block(*b).insts) {
            let known = f.args(*v).iter().filter(|a| fixed[a.0 as usize]);
            deep[v.0 as usize] = 1 + known.map(|a| deep[a.0 as usize]).max().unwrap_or(0);
            if deep[v.0 as usize] > MOST_CALLS {
                fixed[v.0 as usize] = false
            }
        }
        let home = homes(f);
        let mut is_far = vec![false; f.insts.len()];
        let mut seat = vec![u32::MAX; f.insts.len()];
        for b in &s.order {
            let x = f.block(*b);
            for (i, p) in x.params.iter().enumerate() {
                (is_far[p.0 as usize], seat[p.0 as usize]) = (true, i as u32)
            }
            let mut one = |v: Val| is_far[v.0 as usize] |= home[v.0 as usize] != Some(*b);
            x.insts.iter().for_each(|v| f.args(*v).iter().for_each(|a| one(*a)));
            x.end.each(&mut one);
            if let End::Tail(c) = x.end {
                f.calls[c as usize].args.iter().for_each(|a| one(*a))
            }
            // a decision in another block may take the place of the choice
            let choices = x.insts.iter().filter_map(|v| choice(f, *v));
            choices.for_each(|c| is_far[c.0 as usize] = true)
        }
        let (mut far, mut number) = (vec![], vec![u32::MAX; f.insts.len()]);
        let mut span = vec![(0, 0); f.blocks.len()];
        for b in &s.order {
            let (x, start) = (f.block(*b), far.len());
            for v in x.params.iter().chain(&x.insts).filter(|v| is_far[v.0 as usize]) {
                number[v.0 as usize] = far.len() as u32;
                far.push(*v)
            }
            span[b.0 as usize] = (start, far.len())
        }
        Look { f, set, fixed, whole, given, s, home, far, span, number, seat }
    }

    fn is_fixed(&self, v: Val) -> bool {
        self.fixed[v.0 as usize]
    }

    /// The value that decides at the end of a block, if it follows from variables of this kind.
    fn decision(&self, b: Bb) -> Option<Val> {
        match self.f.block(b).end {
            End::If(c, ..) | End::Switch(c, ..) if self.is_fixed(c) && self.f.con(c).is_none() => Some(c),
            _ => None,
        }
    }

    /// The ways between which a block decides, or 1 for every decision if all variables are known.
    fn cases(&self, b: Bb) -> usize {
        match &self.f.block(b).end {
            End::Switch(_, all, _) if self.whole.is_some() => all.len(),
            _ => 1,
        }
    }

    /// Whether variables that decide between this many ways do so like a state. A counter or a flag that is only known
    /// on some ways would be looked at for nothing.
    fn is_state(&self, cases: usize, group: &[Val]) -> bool {
        let Some(whole) = &self.whole else { return true };
        let given: Vec<Val> = group.iter().filter_map(|v| self.given.get(v)).flatten().copied().collect();
        let brings = |a: &&Val| self.is_fixed(**a) && self.f.op(**a) != Op::Param && !is_unknown(self.f, **a);
        cases >= LEAST_CASES
            && given.iter().filter(brings).count() >= LEAST_NUMBERS
            && given.iter().any(|a| !whole[a.0 as usize] || is_unknown(self.f, *a))
    }

    /// Variables that decide something together, those with the most decisions first.
    fn groups(&self) -> Vec<Vec<Val>> {
        let mut of: Vec<u32> = (0..self.f.insts.len() as u32).collect();
        fn find(of: &mut [u32], mut v: u32) -> u32 {
            while of[v as usize] != v {
                of[v as usize] = of[of[v as usize] as usize];
                v = of[v as usize]
            }
            v
        }
        let decisions: Vec<(Val, usize)> =
            self.s.order.iter().filter_map(|b| Some((self.decision(*b)?, self.cases(*b)))).collect();
        let mut had = vec![false; self.f.insts.len()];
        let mut work: Vec<Val> = decisions.iter().map(|d| d.0).collect();
        let mut states = vec![];
        while let Some(v) = work.pop() {
            if std::mem::replace(&mut had[v.0 as usize], true) {
                continue;
            }
            let from = match self.f.op(v) {
                Op::Param => {
                    states.push(v);
                    self.given.get(&v).map_or(&[][..], |l| l)
                }
                _ => data(self.f, &self.fixed, v),
            };
            // a constant can belong to several
            let counts = |a: &&Val| self.is_fixed(**a) && (self.f.op(**a).count() > 0 || self.f.op(**a) == Op::Param);
            for a in from.iter().filter(counts) {
                let (x, y) = (find(&mut of, v.0), find(&mut of, a.0));
                of[x.max(y) as usize] = x.min(y);
                work.push(*a)
            }
        }
        let mut all: BTreeMap<u32, (usize, Vec<Val>)> = BTreeMap::new();
        for v in states {
            all.entry(find(&mut of, v.0)).or_default().1.push(v)
        }
        for (v, n) in decisions {
            if let Some(g) = all.get_mut(&find(&mut of, v.0)) {
                g.0 += n
            }
        }
        let mut all: Vec<(usize, Vec<Val>)> =
            all.into_values().filter(|g| g.1.len() <= MOST_STATES && self.is_state(g.0, &g.1)).collect();
        all.sort_by_key(|g| std::cmp::Reverse(g.0));
        all.into_iter()
            .map(|mut g| {
                g.1.sort_unstable();
                g.1
            })
            .collect()
    }
}

/// Whether it is no number, although nothing goes into it.
fn is_unknown(f: &Func, v: Val) -> bool {
    matches!(f.op(v), Op::Undef | Op::Image(_))
}

/// Where a jump goes. The numbers belong to parameters of the target, by their place.
enum Way {
    Go { edge: usize, to: usize, known: Vec<(usize, u64)> },
    Split(Val, Box<Way>, Box<Way>),
}

/// A block and what is known when it starts.
struct Node {
    b: Bb,
    /// One way for every edge, or a single one if the end is decided.
    ways: Vec<Way>,
    decided: bool,
}

/// The conditions a value depends on that are not known, or nothing at all is known about it.
type Open = Option<Val>;

/// Sets of variables, one bit for each.
type Set = [u64; MOST_STATES / 64];

struct Plan<'a> {
    l: &'a Look<'a>,
    states: Vec<Val>,
    index: FxMap<Val, usize>,
    /// Variables that decide something from each block on.
    live: Vec<Set>,
    /// Operations of a block that stay when the decisions are gone.
    cost: Vec<usize>,
    /// What is in use at the start of each block if every way behind it can be taken.
    used: Vec<Bits>,
}

type Bits = Vec<u64>;

/// The numbers of a set from one place to another.
fn within(all: &[u64], (from, to): (usize, usize)) -> impl Iterator<Item = usize> + '_ {
    (from / 64..to.div_ceil(64)).flat_map(move |i| {
        let mut w = all[i] & (u64::MAX << from.saturating_sub(64 * i).min(63));
        let one = move || {
            let n = w.trailing_zeros() as usize;
            w &= w.wrapping_sub(1);
            (n < 64 && 64 * i + n < to).then_some(64 * i + n)
        };
        std::iter::from_fn(one)
    })
}

fn without(all: &mut [u64], (from, to): (usize, usize)) {
    for i in from / 64..to.div_ceil(64) {
        let up = u64::MAX << from.saturating_sub(64 * i).min(63);
        let down = u64::MAX >> (64 * i + 64).saturating_sub(to).min(63);
        all[i] &= !(up & down)
    }
}

/// What is known at one place.
struct Known {
    of: FxMap<Val, u64>,
    done: FxMap<Val, Result<u64, Open>>,
    /// Sums as addresses in memory.
    places: FxMap<Val, Result<u64, Open>>,
}

impl<'a> Plan<'a> {
    fn of(l: &'a Look<'a>, states: Vec<Val>) -> Plan<'a> {
        let index = states.iter().enumerate().map(|(i, v)| (*v, i)).collect();
        let mut p = Plan { l, states, index, live: vec![], cost: vec![], used: vec![] };
        p.find_live();
        p.find_cost();
        p.find_used();
        p
    }

    /// The edge arguments that go to variables of this group.
    fn passed<'b>(&'b self, e: &'b Edge) -> impl Iterator<Item = (usize, Val, Val)> + 'b {
        let params = &self.l.f.block(e.to).params;
        params.iter().zip(&e.args).enumerate().map(|(i, (p, a))| (i, *p, *a)).filter(|x| self.index.contains_key(&x.1))
    }

    fn find_live(&mut self) {
        let f = self.l.f;
        let mut leaves: FxMap<Val, Set> = FxMap::default();
        let mut own: Vec<Set> = vec![Set::default(); f.blocks.len()];
        for b in &self.l.s.order {
            let mut roots: Vec<Val> = self.l.decision(*b).into_iter().collect();
            f.edges(*b).iter().for_each(|e| roots.extend(self.passed(e).map(|x| x.2)));
            for v in roots {
                let set = self.leaves(v, &mut leaves);
                join(&mut own[b.0 as usize], &set)
            }
        }
        let params = |b: Bb| {
            let mut set = Set::default();
            for i in f.block(b).params.iter().filter_map(|p| self.index.get(p)) {
                set[i / 64] |= 1 << (i % 64)
            }
            set
        };
        let params: Vec<Set> = f.ids().map(params).collect();
        let mut work: Vec<Bb> = self.l.s.order.clone();
        while let Some(b) = work.pop() {
            let mut new = own[b.0 as usize];
            for e in f.edges(b) {
                let to = e.to.0 as usize;
                let mut set = own[to];
                set.iter_mut().zip(&params[to]).for_each(|(s, p)| *s &= !p);
                join(&mut new, &set)
            }
            if new != own[b.0 as usize] {
                own[b.0 as usize] = new;
                work.extend(&self.l.s.before[b.0 as usize])
            }
        }
        self.live = own
    }

    /// The variables that a value is calculated from.
    fn leaves(&self, v: Val, had: &mut FxMap<Val, Set>) -> Set {
        if let Some(s) = had.get(&v) {
            return *s;
        }
        let mut set = Set::default();
        if let Some(i) = self.index.get(&v) {
            set[i / 64] |= 1 << (i % 64)
        } else if self.l.is_fixed(v) && self.l.f.op(v) != Op::Param {
            for a in self.l.f.args(v) {
                join(&mut set, &self.leaves(*a, had))
            }
        }
        had.insert(v, set);
        set
    }

    /// The variables without one of them and without those that are calculated from it.
    fn without(mut self, i: usize) -> Vec<Val> {
        self.index.remove(&self.states[i]);
        loop {
            let mut open = FxMap::default();
            let mut gone = vec![];
            for v in self.states.iter().filter(|v| self.index.contains_key(v)) {
                let given = self.l.given.get(v).map_or(&[][..], |l| l);
                if given.iter().any(|a| self.is_open(*a, &mut open)) {
                    gone.push(*v)
                }
            }
            if gone.is_empty() {
                break;
            }
            gone.iter().for_each(|v| {
                self.index.remove(v);
            })
        }
        self.states.retain(|v| self.index.contains_key(v));
        self.states
    }

    /// Whether a value follows from variables that are left out.
    fn is_open(&self, v: Val, had: &mut FxMap<Val, bool>) -> bool {
        if let Some(is) = had.get(&v) {
            return *is;
        }
        let is = match self.l.f.op(v) {
            // something that is never known does not depend on them
            _ if !self.l.is_fixed(v) => false,
            Op::Param => !self.index.contains_key(&v),
            _ => data(self.l.f, &self.l.fixed, v).iter().any(|a| self.is_open(*a, had)),
        };
        had.insert(v, is);
        is
    }

    fn find_cost(&mut self) {
        let f = self.l.f;
        let mut open = FxMap::default();
        let mut real = vec![false; f.insts.len()];
        for b in &self.l.s.order {
            let x = f.block(*b);
            let decided = self.l.decision(*b).filter(|c| !self.is_open(*c, &mut open));
            for e in x.end.edges() {
                let kept = f.block(e.to).params.iter().zip(&e.args).filter(|x| !self.index.contains_key(x.0));
                kept.for_each(|x| real[x.1 .0 as usize] = true)
            }
            match &x.end {
                End::Jump(_) => {}
                End::If(c, ..) | End::Switch(c, ..) => real[c.0 as usize] |= decided.is_none(),
                End::Tail(c) => f.calls[*c as usize].args.iter().for_each(|a| real[a.0 as usize] = true),
                end => end.each(|v| real[v.0 as usize] = true),
            }
        }
        self.cost = vec![0; f.blocks.len()];
        for b in self.l.s.order.iter().rev() {
            let mut cost = 0;
            for v in f.block(*b).insts.iter().rev() {
                let op = f.op(*v);
                if real[v.0 as usize] || !f.may_drop(*v) {
                    f.args(*v).iter().for_each(|a| real[a.0 as usize] = true);
                    cost += !is_free(op) as usize
                } else if let Some(c) = choice(f, *v).filter(|c| !self.l.is_fixed(*c)) {
                    real[c.0 as usize] = true
                }
            }
            self.cost[b.0 as usize] = cost
        }
    }

    /// Operations and decisions of all blocks.
    fn all(&self) -> usize {
        self.l.s.order.iter().map(|b| self.cost[b.0 as usize] + self.decides(*b) as usize).sum()
    }

    fn decides(&self, b: Bb) -> bool {
        matches!(self.l.f.block(b).end, End::If(..) | End::Switch(..))
    }

    fn find_used(&mut self) {
        let f = self.l.f;
        let mut open = FxMap::default();
        let all = f.ids().map(|b| {
            let decided = self.l.decision(b).is_some_and(|c| !self.is_open(c, &mut open));
            let way = |(edge, e): (usize, &&Edge)| {
                let known = self.passed(e).map(|x| (x.0, 0)).collect();
                Way::Go { edge, to: e.to.0 as usize, known }
            };
            Node { b, ways: f.edges(b).iter().enumerate().map(way).collect(), decided }
        });
        let all: Vec<Node> = all.collect();
        if let Some((cost, used)) = self.uses(&all, &[]) {
            (self.cost, self.used) = (cost, used)
        }
    }

    /// The operations of each version that something uses, and what is in use where it starts. For a
    /// version that is not followed yet it is all that its block may use. `starts` has the blocks.
    fn uses(&self, nodes: &[Node], starts: &[(Bb, Vec<(usize, u64)>)]) -> Option<(Vec<usize>, Vec<Bits>)> {
        let l = self.l;
        let f = l.f;
        let words = l.far.len() / 64 + 1;
        if nodes.len() * words > MOST_BITS / 64 || !starts.is_empty() && self.used.is_empty() {
            return None;
        }
        let mut before: Vec<Vec<usize>> = vec![vec![]; nodes.len()];
        for (i, n) in nodes.iter().enumerate() {
            n.ways.iter().for_each(|w| w.each(&mut |to| before.get_mut(to).into_iter().for_each(|b| b.push(i))))
        }
        let mut used = vec![vec![0; words]; nodes.len()];
        let mut cost = vec![0; nodes.len()];
        let mut work: Vec<usize> = (0..nodes.len()).collect();
        let mut waits = vec![true; nodes.len()];
        // the round in which a value was used last
        let mark = vec![Cell::new(0u32); f.insts.len()];
        let mut through = vec![0; words];
        for round in 1.. {
            let Some(n) = work.pop() else { break };
            waits[n] = false;
            let (b, x) = (nodes[n].b, f.block(nodes[n].b));
            let mut new = vec![0; words];
            let mine = l.span[b.0 as usize];
            let need = |v: Val, new: &mut Bits| {
                mark[v.0 as usize].set(round);
                if l.home[v.0 as usize] != Some(b) || f.op(v) == Op::Param {
                    let i = l.number[v.0 as usize] as usize;
                    new[i / 64] |= 1 << (i % 64)
                }
            };
            match &x.end {
                End::Jump(_) => {}
                End::If(c, ..) | End::Switch(c, ..) if !nodes[n].decided => need(*c, &mut new),
                End::If(..) | End::Switch(..) => {}
                End::Tail(c) => f.calls[*c as usize].args.iter().for_each(|a| need(*a, &mut new)),
                end => end.each(|v| need(v, &mut new)),
            }
            for w in &nodes[n].ways {
                w.each_split(&mut |c| need(c, &mut new));
                w.each_go(&mut |n, to, known| {
                    let Some(e) = edge(&x.end, n) else { return };
                    let used = used.get(to).unwrap_or_else(|| &self.used[starts[to].0 .0 as usize]);
                    let to = l.span[e.to.0 as usize];
                    for v in within(used, to).map(|i| l.far[i]) {
                        let i = l.seat[v.0 as usize] as usize;
                        if i < e.args.len() && !known.iter().any(|k| k.0 == i) {
                            need(e.args[i], &mut new)
                        }
                    }
                    // the rest is in use from here on
                    through.copy_from_slice(used);
                    without(&mut through, to);
                    within(&through, mine).for_each(|i| need(l.far[i], &mut new));
                    without(&mut through, mine);
                    new.iter_mut().zip(&through).for_each(|(a, b)| *a |= b)
                })
            }
            let mut sum = 0;
            for v in x.insts.iter().rev() {
                if mark[v.0 as usize].get() == round || !f.may_drop(*v) {
                    f.args(*v).iter().for_each(|a| need(*a, &mut new));
                    sum += !is_free(f.op(*v)) as usize
                }
            }
            cost[n] = sum;
            if new != used[n] {
                used[n] = new;
                work.extend(before[n].iter().filter(|b| !std::mem::replace(&mut waits[**b], true)))
            }
        }
        Some((cost, used))
    }

    /// Follows all numbers that the variables get. Returns nothing if the price reaches `most`. Adds to
    /// `times` what the versions cost that a variable made necessary.
    fn explore(&self, most: usize, times: &mut [usize]) -> Option<(usize, Vec<Node>)> {
        let f = self.l.f;
        let mut nodes: Vec<Node> = vec![];
        let mut starts: Vec<(Bb, Vec<(usize, u64)>)> = vec![(ENTRY, vec![])];
        let mut place: FxMap<(Bb, Vec<(usize, u64)>), usize> = FxMap::default();
        place.insert(starts[0].clone(), 0);
        let mut first: FxMap<Bb, usize> = FxMap::default();
        // `whole` has all operations and one for each version, so that a loop without any ends too
        let (mut whole, mut jumps, mut next, mut ways) = (0, 0, most, 0);
        let mut ends = true;
        let mut used = None;
        while let Some((b, start)) = starts.get(nodes.len()).cloned() {
            whole += self.cost[b.0 as usize] + 1;
            let single = |v: &Val| matches!(f.op(*v), Op::Alloc | Op::Release);
            if *first.entry(b).or_insert(nodes.len()) != nodes.len() && f.block(b).insts.iter().any(single) {
                ends = false;
                break;
            }
            let of = start.iter().map(|(i, k)| (self.states[*i], *k)).collect();
            let mut k = Known { of, done: FxMap::default(), places: FxMap::default() };
            let mut target = |to: Bb, known: Vec<(usize, u64)>| {
                *place.entry((to, known)).or_insert_with_key(|key| {
                    starts.push(key.clone());
                    starts.len() - 1
                })
            };
            let decided = self.turn(b, &mut k, MOST_SPLITS, &mut target);
            let node = match decided {
                Some(way) => Node { b, ways: vec![way], decided: true },
                None => {
                    jumps += self.decides(b) as usize;
                    let all = f.edges(b).len();
                    let way = |n| match self.equal(b, n) {
                        Some((v, x)) => self.go(b, n, &mut k.with(v, x), MOST_SPLITS, &mut target),
                        None => self.go(b, n, &mut k, MOST_SPLITS, &mut target),
                    };
                    let ways = (0..all).map(way).collect();
                    Node { b, ways, decided: false }
                }
            };
            jumps += node.ways.iter().map(splits).sum::<usize>();
            ways += node.ways.len();
            nodes.push(node);
            if ways > MOST_WAYS {
                ends = false;
                break;
            }
            if whole + jumps >= next {
                next = 2 * (whole + jumps);
                used = self.uses(&nodes, &starts).map(|x| x.0);
                let real = jumps + used.as_ref().map_or(whole, |c| c.iter().sum());
                // the rounds of a loop use each other, so once they cost as much there is nothing to save
                let rounds = if whole < 2 * most { 4 * real >= 3 * (whole + jumps) } else { 2 * real >= whole + jumps };
                if jumps >= most || rounds && real >= most || whole > MOST_UNUSED * most {
                    ends = false;
                    break;
                }
            }
        }
        if ends {
            used = self.uses(&nodes, &starts).map(|x| x.0)
        }
        let cost =
            |n: usize| used.as_ref().map_or(self.cost[starts[n].0 .0 as usize], |c| c.get(n).copied().unwrap_or(0));
        for (n, (b, start)) in starts.iter().enumerate().take(nodes.len() + !ends as usize) {
            // the numbers belong to the same variables unless one is not known
            let old = &starts[first.get(b).copied().unwrap_or(n)].1;
            start.iter().filter(|x| !old.contains(x)).for_each(|x| times[x.0] += cost(n) + !ends as usize)
        }
        let price = (0..nodes.len()).map(cost).sum::<usize>() + jumps;
        // without a decision that is known, nothing would become simpler
        let any = nodes.iter().any(|n| n.decided);
        (ends && price < most && any).then_some((price, nodes))
    }

    /// A value and its number behind one end of a block that compares it. Only of use where a number is not known.
    fn equal(&self, b: Bb, n: usize) -> Option<(Val, u64)> {
        let f = self.l.f;
        self.l.whole.as_ref()?;
        let (v, k) = match &f.block(b).end {
            End::If(c, ..) => {
                let i = f.inst(*c);
                if (i.op, n) != (Op::Eq, 0) && (i.op, n) != (Op::Ne, 1) {
                    return None;
                }
                (i.a[0], f.con(i.a[1])?)
            }
            End::Switch(v, all, _) => (*v, all.get(n)?.0),
            _ => return None,
        };
        f.con(v).is_none().then_some((v, k))
    }

    fn turn(
        &self,
        b: Bb,
        k: &mut Known,
        left: u32,
        target: &mut dyn FnMut(Bb, Vec<(usize, u64)>) -> usize,
    ) -> Option<Way> {
        let c = self.l.decision(b)?;
        match self.value(c, k) {
            Ok(n) => {
                let edge = match &self.l.f.block(b).end {
                    End::If(..) => 1 - (n & 1) as usize,
                    End::Switch(_, all, other) => {
                        all.iter().position(|x| x.0 == n).or(other.is_some().then_some(all.len()))?
                    }
                    _ => return None,
                };
                Some(self.go(b, edge, k, left, target))
            }
            Err(Some(c)) if left > 0 => {
                let [x, y] = [1, 0].map(|n| {
                    let mut k = k.with(c, n);
                    self.turn(b, &mut k, left - 1, target)
                });
                Some(Way::Split(c, Box::new(x?), Box::new(y?)))
            }
            _ => None,
        }
    }

    fn go(
        &self,
        b: Bb,
        n: usize,
        k: &mut Known,
        left: u32,
        target: &mut dyn FnMut(Bb, Vec<(usize, u64)>) -> usize,
    ) -> Way {
        let Some(e) = edge(&self.l.f.block(b).end, n) else { unreachable!() };
        let live = &self.live[e.to.0 as usize];
        let is_live = |i: usize| live[i / 64] >> (i % 64) & 1 == 1;
        let (mut known, mut start) = (vec![], vec![]);
        for (place, p, a) in self.passed(e) {
            let i = self.index[&p];
            match self.value(a, k) {
                Ok(n) => {
                    known.push((place, n));
                    if is_live(i) {
                        start.push((i, n))
                    }
                }
                Err(Some(c)) if left > 0 && is_live(i) => {
                    let [x, y] = [1, 0].map(|v| Box::new(self.go(b, n, &mut k.with(c, v), left - 1, target)));
                    return Way::Split(c, x, y);
                }
                Err(_) => {}
            }
        }
        let own = &self.l.f.block(e.to).params;
        for (i, v) in self.states.iter().enumerate().filter(|x| is_live(x.0) && !own.contains(x.1)) {
            if let Some(n) = k.of.get(v) {
                start.push((i, *n))
            }
        }
        start.sort_unstable();
        Way::Go { edge: n, to: target(e.to, start), known }
    }

    fn value(&self, v: Val, k: &mut Known) -> Result<u64, Open> {
        let f = self.l.f;
        if let Some(n) = k.of.get(&v) {
            return Ok(*n);
        }
        let i = f.inst(v);
        if let Op::Con(n) = i.op {
            return Ok(n);
        }
        if !self.l.is_fixed(v) || i.op.count() == 0 {
            return Err(None);
        }
        if let Some(r) = k.done.get(&v) {
            return *r;
        }
        let r = self.calculated(v, k);
        k.done.insert(v, r);
        r
    }

    fn calculated(&self, v: Val, k: &mut Known) -> Result<u64, Open> {
        let f = self.l.f;
        let i = f.inst(v);
        match i.op {
            Op::Load(_) => {
                let at = self.address(i.a[0], k)?;
                memory::number_at(f, self.l.set, at, i.ty).ok_or(None)
            }
            Op::Zext | Op::Sext if f.ty(i.a[0]) == Ty::I1 => match self.value(i.a[0], k) {
                Ok(c) => number(i.op, i.ty, Ty::I1, c, 0, 0).ok_or(None),
                Err(open) => Err(open.or(Some(i.a[0]))),
            },
            Op::Select => match self.value(i.a[0], k) {
                Ok(c) => self.value(i.a[if c & 1 == 1 { 1 } else { 2 }], k),
                Err(open) => match (self.value(i.a[1], k)?, self.value(i.a[2], k)?) {
                    (x, y) if x == y => Ok(x),
                    _ => Err(open.or(Some(i.a[0]))),
                },
            },
            op => {
                let mut n = [0; 3];
                for (n, a) in n.iter_mut().zip(&i.a[..op.count()]) {
                    *n = self.value(*a, k)?
                }
                number(op, i.ty, f.ty(i.a[0]), n[0], n[1], n[2]).ok_or(None)
            }
        }
    }

    /// An address of the program moves with it, so it is only known where memory is read.
    fn address(&self, v: Val, k: &mut Known) -> Result<u64, Open> {
        let i = self.l.f.inst(v);
        match i.op {
            Op::Image(n) => Ok(n as u64),
            Op::Add if k.of.get(&v).is_none() => {
                if let Some(r) = k.places.get(&v) {
                    return *r;
                }
                let sum = |k: &mut Known| -> Result<u64, Open> {
                    let (x, y) = (self.address(i.a[0], k)?, self.address(i.a[1], k)?);
                    Ok(x.wrapping_add(y) & i.ty.mask())
                };
                let r = sum(k);
                k.places.insert(v, r);
                r
            }
            _ => self.value(v, k),
        }
    }
}

impl Way {
    fn each_go(&self, one: &mut dyn FnMut(usize, usize, &[(usize, u64)])) {
        match self {
            Way::Go { edge, to, known } => one(*edge, *to, known),
            Way::Split(_, x, y) => [x, y].into_iter().for_each(|w| w.each_go(one)),
        }
    }

    fn each_split(&self, one: &mut dyn FnMut(Val)) {
        if let Way::Split(c, x, y) = self {
            one(*c);
            [x, y].into_iter().for_each(|w| w.each_split(one))
        }
    }

    fn each(&self, one: &mut dyn FnMut(usize)) {
        self.each_go(&mut |_, to, _| one(to))
    }
}

impl Known {
    fn with(&self, c: Val, n: u64) -> Known {
        let mut of = self.of.clone();
        of.insert(c, n);
        Known { of, done: FxMap::default(), places: FxMap::default() }
    }
}

fn join(a: &mut Set, b: &Set) {
    a.iter_mut().zip(b).for_each(|(a, b)| *a |= b)
}

fn splits(w: &Way) -> usize {
    match w {
        Way::Go { .. } => 0,
        Way::Split(_, x, y) => 1 + splits(x) + splits(y),
    }
}

fn build(f: &mut Func, nodes: Vec<Node>) {
    let ends: Vec<End> = f.blocks.iter().map(|b| b.end.clone()).collect();
    let mut taken = vec![false; f.blocks.len()];
    let mut copies: Copies = FxMap::default();
    // the first version of a block takes its place
    let mut made: Vec<(Bb, FxMap<Val, Val>)> = vec![];
    for n in &nodes {
        if !std::mem::replace(&mut taken[n.b.0 as usize], true) {
            made.push((n.b, FxMap::default()));
            continue;
        }
        let to = f.new_block(f.block(n.b).from);
        let (params, insts) = (f.block(n.b).params.clone(), f.block(n.b).insts.clone());
        let mut now: FxMap<Val, Val> = FxMap::default();
        for p in params {
            let new = f.new_param(to, f.ty(p));
            now.insert(p, new);
        }
        for v in insts {
            let new = copy(f, v, &now);
            f.block_mut(to).insts.push(new);
            now.insert(v, new);
        }
        now.iter().for_each(|(v, new)| {
            copies.insert((*v, to), *new);
        });
        made.push((to, now))
    }
    for (n, (at, now)) in nodes.iter().zip(&made) {
        let old = &ends[n.b.0 as usize];
        let mut end = old.clone();
        end.each_mut(|v| *v = now.get(v).copied().unwrap_or(*v));
        if let End::Tail(c) = &mut end {
            if *at != n.b {
                let mut call = f.calls[*c as usize].clone();
                call.args.iter_mut().for_each(|a| *a = now.get(a).copied().unwrap_or(*a));
                f.calls.push(call);
                *c = f.calls.len() as u32 - 1
            }
        }
        let mut jump = Jump { f, old: &end, made: &made, now };
        let new = if n.decided {
            jump.end(*at, &n.ways[0])
        } else {
            let mut new = end.clone();
            for (e, w) in new.edges_mut().into_iter().zip(&n.ways) {
                *e = jump.edge(*at, w)
            }
            new
        };
        f.block_mut(*at).end = new
    }
    repair(f, copies)
}

/// A copy of an instruction, in no block yet, with others in place of some of its arguments.
pub fn copy(f: &mut Func, v: Val, now: &FxMap<Val, Val>) -> Val {
    let mut i = *f.inst(v);
    let new = |a: &mut Val| *a = now.get(a).copied().unwrap_or(*a);
    i.a[..i.op.count()].iter_mut().for_each(new);
    match i.op {
        Op::Call(n) => {
            let mut c = f.calls[n as usize].clone();
            c.args.iter_mut().for_each(new);
            f.calls.push(c);
            i.op = Op::Call(f.calls.len() as u32 - 1)
        }
        Op::Native(n) => {
            let mut c = f.natives[n as usize].clone();
            c.args.iter_mut().for_each(new);
            f.natives.push(c);
            i.op = Op::Native(f.natives.len() as u32 - 1)
        }
        _ => {}
    }
    f.new_inst(i.op, i.ty, &i.a[..i.op.count()], i.from)
}

struct Jump<'a> {
    f: &'a mut Func,
    old: &'a End,
    made: &'a [(Bb, FxMap<Val, Val>)],
    now: &'a FxMap<Val, Val>,
}

impl Jump<'_> {
    fn end(&mut self, at: Bb, w: &Way) -> End {
        match w {
            Way::Go { .. } => End::Jump(self.edge(at, w)),
            Way::Split(c, x, y) => {
                let c = self.now.get(c).copied().unwrap_or(*c);
                let (x, y) = (self.edge(at, x), self.edge(at, y));
                End::If(c, x, y)
            }
        }
    }

    fn edge(&mut self, at: Bb, w: &Way) -> Edge {
        match w {
            Way::Go { edge: n, to, known } => {
                let Some(e) = edge(self.old, *n) else { unreachable!() };
                let mut e = Edge { to: self.made[*to].0, args: e.args.clone() };
                for (i, k) in known {
                    let ty = self.f.ty(e.args[*i]);
                    e.args[*i] = self.f.new_inst(Op::Con(*k), ty, &[], 0);
                    let v = e.args[*i];
                    self.f.block_mut(at).insts.push(v)
                }
                e
            }
            Way::Split(..) => {
                let b = self.f.new_block(self.f.block(at).from);
                let end = self.end(b, w);
                self.f.block_mut(b).end = end;
                Edge::new(b)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{simplify, Settings};
    use pretend_ssa::random::same;
    use pretend_ssa::shape::Shape;
    use pretend_ssa::{check::check, text, Bb, End, Func, Op};

    fn simple(s: &str, set: &Settings) -> (Func, Func) {
        let before =
            text::parse(&format!("func 0x140001000 64 ?\nabi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0\n{s}")).unwrap();
        let mut f = before.clone();
        simplify(&mut f, set).unwrap();
        assert_eq!(check(&f), Vec::<String>::new());
        (before, f)
    }

    /// The number of the next part is read from a table.
    #[test]
    fn table() {
        let table = [7u32, 3, 0, 9, 1, 0, 0, 5, 0, 2].iter().flat_map(|n| n.to_le_bytes()).collect();
        let set = Settings { fixed: vec![(0x140005000, table)], ..Settings::default() };
        let (_, f) = simple(
            "b0(v0: i32)
  v1: i64 = con 0x4
  jump b1(v1, v0)
b1(v2: i64, v3: i32)
  v4: i64 = image 0x140005000
  v5: i64 = con 0x4
  v6: i64 = mul v2 v5
  v7: i64 = add v4 v6
  v8: i32 = load v7
  v9: i32 = con 0x3
  v10: i1 = ult v8 v9
  v11: i64 = zext v8
  if v10 b2() b3()
b2()
  v12: i32 = mul v3 v9
  jump b1(v11, v12)
b3()
  v13: i32 = xor v3 v9
  ret v13
",
            &set,
        );
        assert_eq!(f.blocks.len(), 1, "{}", text::print(&f));
        assert!(!f.blocks[0].insts.iter().any(|v| matches!(f.op(*v), Op::Load(_))))
    }

    /// Memory behind a segment is not that of the program at this address, and a hard access is not known.
    #[test]
    fn only_ordinary_loads_have_known_content() {
        let table = [2u32, 1, 3].iter().flat_map(|n| n.to_le_bytes()).collect();
        let set = Settings { fixed: vec![(0x140005000, table)], ..Settings::default() };
        for (load, known) in [("load", true), ("load.gs", false), ("load.hard", false)] {
            let mut f = text::parse(&format!(
                "func 0x140001000 64 ?
abi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32)
  v1: i64 = con 0x0
  jump b1(v1)
b1(v2: i64)
  v3: i64 = image 0x140005000
  v4: i64 = con 0x4
  v5: i64 = mul v2 v4
  v6: i64 = add v3 v5
  v7: i32 = {load} v6
  v8: i64 = zext v7
  v9: i32 = con 0x3
  v10: i1 = eq v7 v9
  if v10 b2() b1(v8)
b2()
  ret v0
"
            ))
            .unwrap();
            assert_eq!(super::run(&mut f, &set) > 0, known, "{load}\n{}", text::print(&f))
        }
    }

    /// What all parts calculate is done in front of the decisions, and each part uses its own piece.
    #[test]
    fn shared_front() {
        const PARTS: usize = 8;
        let mut front = String::new();
        let mut parts = String::new();
        for i in 0..PARTS {
            let v = 10 + 10 * i;
            front +=
                &format!("  v{v}: i32 = con {:#x}\n  v{}: i32 = mul v3 v{v}\n", 0x9e3779b1u32 - 2 * i as u32, v + 1);
            front += &format!("  v{}: i32 = rol v{} v4\n  v{}: i32 = xor v{} v3\n", v + 2, v + 1, v + 3, v + 2);
            let test = 2 * i + 2;
            parts += &format!("b{test}()\n  v{}: i32 = con {:#x}\n  v{}: i1 = eq v5 v{}\n", v + 4, 5 * i, v + 5, v + 4);
            parts += &format!(
                "  if v{} b{}() b{}()\n",
                v + 5,
                test + 1,
                if i + 1 < PARTS { test + 2 } else { 1 + 2 * PARTS }
            );
            parts += &format!("b{}()\n", test + 1);
            parts += &if i + 1 < PARTS {
                format!("  v{}: i32 = con {:#x}\n  jump b1(v{}, v{})\n", v + 6, (5 * i + 5) ^ 0x2f, v + 6, v + 3)
            } else {
                format!("  ret v{}\n", v + 3)
            };
        }
        let head = "b0(v0: i32)\n  v1: i32 = con 0x2f\n  jump b1(v1, v0)\nb1(v2: i32, v3: i32)\n";
        let mix = "  v4: i32 = con 0x7\n  v6: i32 = con 0x2f\n  v5: i32 = xor v2 v6\n";
        let (before, f) = simple(&format!("{head}{mix}{front}  jump b2()\n{parts}"), &Settings::default());
        let count = |o: Op| f.blocks.iter().flat_map(|b| &b.insts).filter(|v| f.op(**v) == o).count();
        assert_eq!((f.blocks.len(), count(Op::Mul)), (1, PARTS), "{}", text::print(&f));
        assert!((0..20).all(|i| same(&before, &f, i) == Ok(true)))
    }

    /// The number of switches, and of blocks from which the first one can be reached directly.
    fn hubs(f: &Func) -> (usize, usize) {
        let s = Shape::of(f);
        let all: Vec<Bb> = s.order.iter().copied().filter(|b| matches!(f.block(*b).end, End::Switch(..))).collect();
        (all.len(), all.first().map_or(0, |b| s.before[b.0 as usize].len()))
    }

    /// Runs only this pass, then all of them, and checks both.
    fn alone(before: &Func, name: &str) -> Func {
        let mut f = before.clone();
        assert!(super::run(&mut f, &Settings::default()) > 0, "{name}");
        let mut g = before.clone();
        simplify(&mut g, &Settings::default()).unwrap();
        for f in [&f, &g] {
            assert_eq!(check(f), Vec::<String>::new(), "{name}\n{}", text::print(f));
            (0..24).for_each(|i| assert!(same(before, f, i).is_ok(), "{name}\n{}", text::print(f)))
        }
        f
    }

    /// A comparison becomes the number of the next part by arithmetic, as compilers write it for small numbers. The
    /// parts are long enough that looking at all of them seems to cost more than the function has.
    #[test]
    fn numbers_from_a_bit() {
        let sum = "  v13: i32 = con 0x4\n  v14: i32 = add v12 v13\n";
        let mask = "  v13: i32 = con 0x5\n  v14: i32 = and v12 v13\n";
        for (name, next, yes, no) in [
            ("the bit itself", "  v14: i32 = zext v11\n".to_string(), 1, 0),
            ("a sum", format!("  v12: i32 = zext v11\n{sum}"), 5, 4),
            ("a mask", format!("  v12: i32 = sext v11\n{mask}"), 5, 0),
        ] {
            let body = format!(
                "b0(v0: i32)
  v1: i32 = con 0x9
  jump b1(v1, v0)
b1(v2: i32, v3: i32)
  switch v2 {no:#x}: b3() {yes:#x}: b4() 0x7: b5() 0x9: b2() else b6()
b2()
  v10: i32 = con 0x64
  v11: i1 = ult v3 v10
{next}  jump b1(v14, v3)
b3()
  v20: i32 = con 0x9e3779b1
  v21: i32 = mul v3 v20
  v22: i32 = xor v21 v0
  v23: i32 = mul v22 v22
  v24: i32 = add v23 v3
  v25: i32 = mul v24 v22
  v26: i32 = xor v25 v23
  v27: i32 = mul v26 v24
  v28: i32 = con 0x7
  jump b1(v28, v27)
b4()
  v30: i32 = con 0x1003f
  v31: i32 = add v3 v30
  v32: i32 = mul v31 v0
  v33: i32 = xor v32 v31
  v34: i32 = mul v33 v32
  v35: i32 = add v34 v3
  v36: i32 = mul v35 v33
  v37: i32 = xor v36 v34
  v38: i32 = con 0x7
  jump b1(v38, v37)
b5()
  ret v3
b6()
  ret v0
"
            );
            let head = "func 0x140001000 64 ?\nabi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0\n";
            let before = text::parse(&format!("{head}{body}")).unwrap();
            let f = alone(&before, name);
            assert_eq!(hubs(&f).0, 0, "{name}\n{}", text::print(&f))
        }
    }

    /// One part takes its number from the input. The others still follow each other, and the rest of the code stays once.
    #[test]
    fn a_number_that_is_not_known_on_one_way() {
        let numbers = ["con 0x1", "con 0x2", "con 0x3"];
        let steps = ["add v2 v9"; 3];
        for (name, [first, second, third]) in [("numbers", numbers), ("steps", steps)] {
            let body = format!(
                "b0(v0: i32)
  v1: i32 = con 0x0
  v9: i32 = con 0x1
  jump b1(v1, v0)
b1(v2: i32, v3: i32)
  switch v2 0x0: b2() 0x1: b3() 0x2: b4() 0x3: b5() 0x4: b6() else b7()
b2()
  v10: i32 = mul v3 v3
  v11: i32 = {first}
  jump b1(v11, v10)
b3()
  v12: i32 = xor v3 v0
  v13: i32 = {second}
  jump b1(v13, v12)
b4()
  v14: i32 = add v3 v0
  v15: i32 = {third}
  jump b1(v15, v14)
b5()
  v16: i32 = and v3 v9
  v17: i32 = con 0x4
  v18: i32 = or v16 v17
  jump b1(v18, v3)
b6()
  ret v3
b7()
  ret v0
"
            );
            let head = "func 0x140001000 64 ?\nabi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0\n";
            let before = text::parse(&format!("{head}{body}")).unwrap();
            assert_eq!(hubs(&before), (1, 5));
            let f = alone(&before, name);
            assert_eq!(hubs(&f), (1, 1), "{name}\n{}", text::print(&f));
            let muls = f.blocks.iter().flat_map(|b| &b.insts).filter(|v| f.op(**v) == Op::Mul).count();
            assert_eq!(muls, 1, "{name}\n{}", text::print(&f))
        }
    }

    /// The number is in memory, and a function that knows an address of the frame is called after it was stored.
    #[test]
    fn a_number_in_memory_that_a_call_may_change() {
        let call = "call code 0x140002000 sp -0x48 (rcx: v2) -> () keeps f0e8 ffc0 reads writes";
        let before = text::parse(&format!(
            "func 0x140001000 64 f
abi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64)
  v1: i64 = stack -0x18
  v2: i64 = stack -0x28
  v3: i32 = con 0x0
  v4: i32 = store v1 v3
  jump b1()
b1()
  v5: i32 = load v1
  switch v5 0x0: b2() 0x1: b3() 0x2: b4() 0x3: b5() 0x4: b6() else b7()
b2()
  v10 = {call}
  v11: i32 = con 0x1
  v12: i32 = store v1 v11
  jump b1()
b3()
  v13: i32 = con 0x2
  v14: i32 = store v1 v13
  v15 = {call}
  jump b1()
b4()
  v16: i32 = con 0x3
  v17: i32 = store v1 v16
  jump b1()
b5()
  v18: i32 = con 0x4
  v19: i32 = store v1 v18
  jump b1()
b6()
  ret v0
b7()
  v20: i64 = con 0x7
  ret v20
"
        ))
        .unwrap();
        assert_eq!(hubs(&before), (1, 5));
        let f = alone(&before, "memory");
        assert_eq!(hubs(&f), (1, 1), "{}", text::print(&f));
        let loads = f.blocks.iter().flat_map(|b| &b.insts).filter(|v| matches!(f.op(**v), Op::Load(_))).count();
        assert_eq!(loads, 1, "{}", text::print(&f))
    }

    /// One variable chooses a second place that decides with another one.
    #[test]
    fn two_levels() {
        let (before, f) = simple(
            "b0(v0: i32)
  v1: i32 = con 0x1
  v5: i32 = con 0x0
  v6: i32 = con 0x2
  jump b1(v1, v5, v0)
b1(v2: i32, v3: i32, v4: i32)
  switch v2 0x1: b2() 0x2: b3() else b4()
b2()
  switch v3 0x0: b5() 0x1: b6() 0x2: b7() else b4()
b3()
  switch v3 0x0: b8() 0x1: b9() else b4()
b4()
  ret v0
b5()
  v10: i32 = mul v4 v0
  jump b1(v1, v1, v10)
b6()
  v11: i32 = xor v4 v0
  jump b1(v6, v5, v11)
b7()
  ret v4
b8()
  v12: i32 = add v4 v0
  jump b1(v6, v1, v12)
b9()
  v13: i32 = mul v4 v4
  jump b1(v1, v6, v13)
",
            &Settings::default(),
        );
        assert_eq!(f.blocks.len(), 1, "{}", text::print(&f));
        assert!((0..20).all(|i| same(&before, &f, i) == Ok(true)))
    }

    /// Each choice depends on the one before, and each address is the sum of the two before.
    #[test]
    fn long_rows_come_to_an_end() {
        let mut rows = String::new();
        for i in 0..8_000 {
            let last = if i == 0 { 2 } else { 9 + 2 * i };
            rows += &format!(
                "  v{}: i1 = eq v{last} v4\n  v{}: i32 = select v{} v4 v5\n",
                10 + 2 * i,
                11 + 2 * i,
                10 + 2 * i
            )
        }
        let choices = format!("  v4: i32 = con 0x3\n  v5: i32 = con 0x4\n{rows}  v8: i32 = xor v16009 v2\n");
        let mut sums = "  v10: i64 = image 0x140005000\n  v11: i64 = zext v2\n".to_string();
        for i in 12..90 {
            sums += &format!("  v{i}: i64 = add v{} v{}\n", i - 1, i - 2)
        }
        let sums = format!("{sums}  v8: i32 = load v89\n");
        let set = Settings { fixed: vec![(0x140005000, vec![0; 64])], ..Settings::default() };
        for rows in [choices, sums] {
            let mut f = text::parse(&format!(
                "func 0x140001000 64 ?
abi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32)
  v1: i32 = con 0x1
  jump b1(v1)
b1(v2: i32)
{rows}  v9: i32 = con 0x7
  v7: i1 = eq v8 v9
  if v7 b2() b1(v9)
b2()
  ret v0
"
            ))
            .unwrap();
            super::run(&mut f, &set);
            assert_eq!(check(&f), Vec::<String>::new())
        }
    }

    /// A loop that does nothing but count is not followed to its end.
    #[test]
    fn empty_loop() {
        let text = "b0(v0: i32)
  v1: i32 = con 0x0
  jump b1(v1)
b1(v2: i32)
  v3: i32 = con 0x3
  v4: i32 = add v2 v3
  v5: i32 = con 0xfffffff0
  v6: i1 = eq v4 v5
  if v6 b2() b1(v4)
b2()
  ret v0
";
        let head = "func 0x140001000 64 ?\nabi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0\n";
        let mut f = text::parse(&format!("{head}{text}")).unwrap();
        assert_eq!(super::run(&mut f, &Settings::default()), 0);
        assert_eq!(f.blocks.len(), 3)
    }

    /// A loop with a fixed number of rounds stays one.
    #[test]
    fn counter() {
        for rounds in [2, 3, 16] {
            let (before, f) = simple(
                &format!(
                    "b0(v0: i32)
  v1: i32 = con 0x0
  jump b1(v1, v0)
b1(v2: i32, v3: i32)
  v4: i32 = mul v3 v3
  v5: i32 = con 0x7
  v6: i32 = xor v4 v5
  v7: i32 = add v6 v0
  v8: i32 = con 0x1
  v9: i32 = add v2 v8
  v10: i32 = con {rounds:#x}
  v11: i1 = ult v9 v10
  if v11 b1(v9, v7) b2()
b2()
  ret v7
"
                ),
                &Settings::default(),
            );
            let muls = f.blocks.iter().flat_map(|b| &b.insts).filter(|v| f.op(**v) == Op::Mul).count();
            assert_eq!(muls, 1, "{}", text::print(&f));
            assert!((0..20).all(|i| same(&before, &f, i) == Ok(true)))
        }
    }
}
