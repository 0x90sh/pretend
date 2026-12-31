//! Blocks and jumps as nested statements. Every block is written once, behind the last block that
//! all ways to it have in common, and what cannot be reached from there without a jump gets a label.

use crate::ex::{Arena, B, E};
use crate::graph::{Graph, NONE};
use crate::kind::INT;
use std::collections::HashMap;

/// Number of a list of statements.
pub type List = u32;

#[derive(Clone, Debug)]
pub struct Item {
    pub what: What,
    /// Address of the original instruction.
    pub from: u64,
}

#[derive(Clone, Debug)]
pub enum What {
    Set(u32, E),
    /// Place in memory and value.
    Put(E, E),
    /// The variables for several results.
    Many(Vec<Option<u32>>, E),
    Do(E),
    Note(String),
    If(E, List, List),
    Loop(Loop),
    Switch(E, Vec<Case>),
    Break,
    Continue,
    Goto(u32),
    Label(u32),
    Return(Vec<E>),
    Lost(E),
    Stop,
    /// The statements of another list in this place.
    Flat(List),
}

#[derive(Clone, Debug)]
pub struct Loop {
    /// Endless without one.
    pub test: Option<E>,
    /// The test comes after the first round.
    pub last: bool,
    pub init: Option<(u32, E)>,
    pub step: Option<(u32, E)>,
    pub body: List,
}

#[derive(Clone, Debug)]
pub struct Case {
    pub values: Vec<u64>,
    pub other: bool,
    pub body: List,
}

#[derive(Default)]
pub struct Way {
    pub to: u32,
    pub set: Vec<Item>,
}

#[derive(Default)]
pub struct Body {
    pub items: Vec<Item>,
    pub exit: Exit,
    /// Address of the end.
    pub from: u64,
}

pub enum Exit {
    Jump(Way),
    If(E, Way, Way),
    Switch(E, Vec<(u64, Way)>, Option<Way>),
    Leave(Vec<Item>),
}

impl Default for Exit {
    fn default() -> Exit {
        Exit::Leave(vec![])
    }
}

impl Exit {
    fn ways(&self) -> Vec<&Way> {
        match self {
            Exit::Jump(w) => vec![w],
            Exit::If(_, a, b) => vec![a, b],
            Exit::Switch(_, all, other) => all.iter().map(|x| &x.1).chain(other).collect(),
            Exit::Leave(_) => vec![],
        }
    }

    fn ways_mut(&mut self) -> Vec<&mut Way> {
        match self {
            Exit::Jump(w) => vec![w],
            Exit::If(_, a, b) => vec![a, b],
            Exit::Switch(_, all, other) => all.iter_mut().map(|x| &mut x.1).chain(other).collect(),
            Exit::Leave(_) => vec![],
        }
    }
}

fn same_set(x: &Arena, a: &[Item], b: &[Item]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(a, b)| match (&a.what, &b.what) {
            (What::Set(v, e), What::Set(w, f)) => v == w && x.same(*e, *f),
            _ => false,
        })
}

fn same_way(x: &Arena, a: &Way, b: &Way) -> bool {
    a.to == b.to && same_set(x, &a.set, &b.set)
}

/// Largest condition that is made of several blocks.
const LARGEST_TEST: usize = 80;

/// A test whose ways are the same decides nothing. As every block is written once, only one of its
/// branches would have the statements.
fn drop_test(x: &Arena, b: &mut Body) {
    if !matches!(&b.exit, Exit::If(_, p, q) if same_way(x, p, q)) {
        return;
    }
    if let Exit::If(c, p, _) = std::mem::take(&mut b.exit) {
        if x.does(c) {
            b.items.push(Item { what: What::Do(c), from: b.from })
        }
        b.exit = Exit::Jump(p)
    }
}

/// Conditions that follow each other become one with `&&` and `||`.
pub fn join_tests(x: &mut Arena, all: &mut [Body], g: &Graph) {
    for b in &g.order {
        drop_test(x, &mut all[*b as usize])
    }
    let mut ins = vec![0u32; all.len()];
    for b in &g.order {
        all[*b as usize].exit.ways().iter().for_each(|w| ins[w.to as usize] += 1)
    }
    ins[0] += 1;
    for b in g.order.iter().rev() {
        let b = *b as usize;
        while let Exit::If(c, yes, no) = &all[b].exit {
            // the second test is where the first one goes to, and nothing else comes from there
            let inner = |w: &Way| {
                let t = &all[w.to as usize];
                let free = w.set.is_empty() && ins[w.to as usize] == 1 && w.to as usize != b && t.items.is_empty();
                if let (Exit::If(d, p, q), true) = (&t.exit, free) {
                    Some((*d, p, q))
                } else {
                    None
                }
            };
            let c = *c;
            // both conditions, whether the first or the second must be turned, and the block that goes
            let found = match (inner(yes), inner(no)) {
                (Some((d, p, _)), _) if same_way(x, p, no) => Some((d, true, B::Either, yes.to, false)),
                (Some((d, _, q)), _) if same_way(x, q, no) => Some((d, false, B::Both, yes.to, true)),
                (_, Some((d, p, _))) if same_way(x, p, yes) => Some((d, false, B::Either, no.to, false)),
                (_, Some((d, _, q))) if same_way(x, q, yes) => Some((d, true, B::Both, no.to, true)),
                _ => None,
            };
            let Some((d, turn, how, gone, keep_first)) = found else { break };
            if x.size(c) + x.size(d) > LARGEST_TEST {
                break;
            }
            let c = if turn { x.negated(c) } else { c };
            let e = x.bin(how, c, d, INT);
            let old = std::mem::take(&mut all[gone as usize]);
            let Exit::If(_, p, q) = old.exit else { break };
            // one way of the second test is the same as the other way of the first
            ins[if keep_first { q.to } else { p.to } as usize] -= 1;
            ins[gone as usize] = 0;
            all[b].exit = Exit::If(e, p, q)
        }
    }
}

/// The largest return that is written once for every way to it.
const TINY: usize = 8;

/// The statements of a block that only leaves the function.
fn tiny(x: &Arena, b: &Body) -> Option<Vec<Item>> {
    let Exit::Leave(l) = &b.exit else { return None };
    let size = |i: &Item| match &i.what {
        What::Set(_, e) if !x.does(*e) => x.size(*e),
        What::Return(l) => l.iter().map(|e| x.size(*e)).sum(),
        _ => TINY,
    };
    let all: Vec<Item> = b.items.iter().chain(l).cloned().collect();
    (!l.is_empty() && all.iter().map(size).sum::<usize>() < TINY).then_some(all)
}

/// Every way that sets what a short return gives back gets a return of its own.
pub fn split_returns(x: &Arena, all: &mut Vec<Body>, g: &Graph) {
    let short: Vec<Option<Vec<Item>>> = all.iter().map(|b| tiny(x, b).filter(|_| b.items.is_empty())).collect();
    let mut more = vec![];
    let next = all.len() as u32;
    for b in &g.order {
        for w in all[*b as usize].exit.ways_mut() {
            if let (Some(l), false) = (&short[w.to as usize], w.set.is_empty()) {
                let items = std::mem::take(&mut w.set);
                more.push(Body { items, exit: Exit::Leave(l.clone()), from: 0 });
                w.to = next + more.len() as u32 - 1
            }
        }
    }
    all.extend(more)
}

pub fn next_of(all: &[Body]) -> Vec<Vec<u32>> {
    all.iter().map(|b| b.exit.ways().iter().map(|w| w.to).collect()).collect()
}

/// Where control goes from the end of a list, and what `break` and `continue` mean in it.
#[derive(Clone, Copy)]
struct Around {
    next: u32,
    out: u32,
    again: u32,
}

struct Task {
    block: u32,
    to: List,
    around: Around,
}

pub struct Tree {
    pub lists: Vec<Vec<Item>>,
}

struct Maker<'a> {
    x: &'a Arena,
    g: &'a Graph,
    all: Vec<Body>,
    lists: Vec<Vec<Item>>,
    /// Different ways into a block, those back to the head of a loop left out.
    ins: Vec<u32>,
    /// The blocks that follow a block, and those that follow the loop with this head.
    after: Vec<Vec<u32>>,
    behind: Vec<Vec<u32>>,
    /// Written where the only jump to it is.
    inside: Vec<bool>,
    /// The statements of blocks that are short enough to be written several times.
    tiny: Vec<Option<Vec<Item>>>,
    work: Vec<Task>,
}

/// Nested statements for all blocks. The first list is the function.
pub fn build(x: &Arena, all: Vec<Body>, g: &Graph) -> Tree {
    let n = all.len();
    let mut m = Maker {
        x,
        g,
        all,
        lists: vec![vec![]],
        ins: vec![0; n],
        after: vec![vec![]; n],
        behind: vec![vec![]; n],
        inside: vec![false; n],
        tiny: vec![None; n],
        work: vec![],
    };
    m.tiny = m.all.iter().map(|b| tiny(x, b)).collect();
    m.count_ways();
    m.assign_places();
    let around = Around { next: NONE, out: NONE, again: NONE };
    m.work.push(Task { block: 0, to: 0, around });
    while let Some(t) = m.work.pop() {
        m.region(t)
    }
    Tree { lists: m.lists }
}

impl Maker<'_> {
    /// Ways of a block to the same place with the same assignments count once.
    fn count_ways(&mut self) {
        for b in &self.g.order {
            let ways = self.all[*b as usize].exit.ways();
            let mut seen: HashMap<u32, Vec<&Way>> = HashMap::new();
            for w in ways.into_iter().filter(|w| !self.g.is_back(*b, w.to)) {
                let l = seen.entry(w.to).or_default();
                if !l.iter().any(|o| same_set(self.x, &o.set, &w.set)) {
                    l.push(w);
                    self.ins[w.to as usize] += 1
                }
            }
        }
    }

    fn is_tiny(&self, b: u32) -> bool {
        self.tiny[b as usize].is_some()
    }

    /// The outermost loop that has a block but not the other one.
    fn left_loop(&self, from: u32, b: u32) -> u32 {
        let (mut h, mut found) = (self.g.home(from), NONE);
        while h != NONE && !self.g.is_inside(h, b) {
            found = h;
            h = self.g.around[h as usize]
        }
        found
    }

    fn assign_places(&mut self) {
        let mut exits: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
        for b in &self.g.order[1..] {
            let over = self.g.over[*b as usize];
            let out = self.left_loop(over, *b);
            if self.ins[*b as usize] <= 1 {
                self.inside[*b as usize] = true;
                if out != NONE {
                    exits.entry(out).or_default().push((over, *b))
                }
            } else if out != NONE {
                self.behind[out as usize].push(*b)
            } else {
                self.after[over as usize].push(*b)
            }
        }
        for h in 0..self.behind.len() as u32 {
            let mut l = std::mem::take(&mut self.behind[h as usize]);
            let large = l.iter().any(|b| !self.is_tiny(*b));
            // the code behind the loop: where its test goes, or the largest part
            let by_test = |x: &(u32, u32)| x.0 == h && self.all[x.0 as usize].items.is_empty();
            let rank = |x: &(u32, u32)| {
                let last = self.g.under[x.0 as usize].len() == 1;
                let place = std::cmp::Reverse(self.g.place[x.1 as usize]);
                (by_test(x), !self.is_tiny(x.1), last, self.g.size_of(x.1), place)
            };
            let all = exits.get(&h).map_or(&[][..], |l| l);
            let best = all.iter().max_by_key(|x| rank(x)).copied();
            let good = |x: &(u32, u32)| by_test(x) && !(large && self.is_tiny(x.1)) || l.is_empty();
            let best = best.filter(good).map(|x| x.1);
            if let Some(b) = best {
                self.inside[b as usize] = false;
                l.push(b)
            }
            l.sort_by_key(|b| (self.is_tiny(*b) && (large || best != Some(*b)), self.g.place[*b as usize]));
            self.behind[h as usize] = l
        }
    }

    fn new_list(&mut self) -> List {
        self.lists.push(vec![]);
        self.lists.len() as u32 - 1
    }

    fn push(&mut self, to: List, what: What, from: u64) {
        self.lists[to as usize].push(Item { what, from })
    }

    fn later(&mut self, block: u32, around: Around) -> List {
        let to = self.new_list();
        self.work.push(Task { block, to, around });
        to
    }

    /// A block and everything that is written behind it.
    fn region(&mut self, t: Task) {
        let b = t.block;
        let mut to = t.to;
        self.push(to, What::Label(b), 0);
        let mut around = t.around;
        let after = std::mem::take(&mut self.after[b as usize]);
        if self.g.is_head[b as usize] {
            let behind = std::mem::take(&mut self.behind[b as usize]);
            let body = self.new_list();
            let l = Loop { test: None, last: false, init: None, step: None, body };
            self.push(to, What::Loop(l), self.all[b as usize].from);
            let mut first = behind.first().copied().unwrap_or(around.next);
            if behind.is_empty() && around.next == NONE && around.out != NONE {
                // at the end of a case, behind the loop is the end of the switch
                self.push(to, What::Break, 0);
                first = around.out
            }
            self.follow(to, &behind, around);
            around = Around { next: b, out: first, again: b };
            to = body
        }
        self.block(b, to, after, around)
    }

    fn follow(&mut self, to: List, all: &[u32], around: Around) {
        for (i, b) in all.iter().enumerate() {
            let next = all.get(i + 1).copied().unwrap_or(around.next);
            let l = self.later(*b, Around { next, ..around });
            self.push(to, What::Flat(l), 0)
        }
    }

    fn block(&mut self, b: u32, to: List, mut after: Vec<u32>, around: Around) {
        let x = std::mem::take(&mut self.all[b as usize]);
        let from = x.from;
        self.lists[to as usize].extend(x.items);
        match x.exit {
            Exit::Jump(w) => {
                let next = after.first().copied().unwrap_or(around.next);
                self.way(b, w, to, Around { next, ..around });
                self.follow(to, &after, around)
            }
            Exit::Leave(l) => self.lists[to as usize].extend(l),
            Exit::If(c, p, q) => {
                let next = after.first().copied().unwrap_or(around.next);
                let inner = Around { next, ..around };
                let (yes, no) = (self.new_list(), self.new_list());
                self.way(b, p, yes, inner);
                self.way(b, q, no, inner);
                self.push(to, What::If(c, yes, no), from);
                self.follow(to, &after, around)
            }
            Exit::Switch(e, all, other) => {
                let cases = self.cases(b, all, other, &mut after, around);
                self.push(to, What::Switch(e, cases), from);
                self.follow(to, &after, around)
            }
        }
    }

    fn cases(
        &mut self,
        b: u32,
        all: Vec<(u64, Way)>,
        other: Option<Way>,
        after: &mut Vec<u32>,
        around: Around,
    ) -> Vec<Case> {
        // the values that do the same
        let mut groups: Vec<(Vec<u64>, bool, Way)> = vec![];
        let mut by: HashMap<u32, Vec<usize>> = HashMap::new();
        for (n, w) in all.into_iter().map(|(n, w)| (Some(n), w)).chain(other.map(|w| (None, w))) {
            let l = by.entry(w.to).or_default();
            let i = l.iter().copied().find(|i| same_set(self.x, &groups[*i].2.set, &w.set)).unwrap_or_else(|| {
                l.push(groups.len());
                groups.push((vec![], false, w));
                groups.len() - 1
            });
            match n {
                Some(n) => groups[i].0.push(n),
                None => groups[i].1 = true,
            }
        }
        // a case that is reached from the end of exactly one other case comes right behind it
        let mut then: HashMap<usize, usize> = HashMap::new();
        let place = |l: &[(Vec<u64>, bool, Way)], t: u32| -> Option<usize> {
            let mut all = l.iter().enumerate().filter(|g| g.1 .2.to == t);
            let first = all.next()?.0;
            all.next().is_none().then_some(first)
        };
        after.retain(|t| {
            let Some(i) = place(&groups, *t).filter(|i| groups[*i].2.set.is_empty()) else { return true };
            let mut before = None;
            for p in self.g.before[*t as usize].iter().filter(|p| **p != b) {
                let over = |g: &usize| self.inside[groups[*g].2.to as usize] && self.g.dominates(groups[*g].2.to, *p);
                let Some(g) = (0..groups.len()).find(over) else { return true };
                if before.is_some_and(|o| o != g) {
                    return true;
                }
                before = Some(g)
            }
            let Some(g) = before.filter(|g| !then.contains_key(g)) else { return true };
            then.insert(g, i);
            false
        });
        let next = after.first().copied().unwrap_or(around.next);
        // the default case comes last if nothing else decides
        let second: Vec<usize> = then.values().copied().collect();
        let mut order: Vec<usize> = (0..groups.len()).filter(|i| !second.contains(i)).collect();
        order.sort_by_key(|i| groups[*i].1);
        let mut line = vec![];
        for i in order {
            let mut at = Some(i);
            while let Some(i) = at {
                line.push(i);
                at = then.get(&i).copied()
            }
        }
        let mut ways: Vec<Option<(Vec<u64>, bool, Way)>> = groups.into_iter().map(Some).collect();
        let mut out = vec![];
        for (k, i) in line.iter().enumerate() {
            let Some((mut values, other, w)) = ways[*i].take() else { continue };
            values.sort();
            let follows = line.get(k + 1).filter(|n| then.get(i) == Some(n));
            let next_case = follows.and_then(|n| ways[*n].as_ref()).map(|g| g.2.to);
            // nothing to do for all other values
            if other && values.is_empty() && w.to == next && w.set.is_empty() && follows.is_none() {
                continue;
            }
            let body = self.new_list();
            let inner = Around { next: next_case.unwrap_or(NONE), out: next, again: around.again };
            if second.contains(i) {
                let l = self.later(w.to, inner);
                self.push(body, What::Flat(l), 0)
            } else {
                self.way(b, w, body, inner)
            }
            out.push(Case { values, other, body })
        }
        out
    }

    fn way(&mut self, b: u32, w: Way, to: List, around: Around) {
        let from = w.set.last().map_or(0, |i| i.from);
        self.lists[to as usize].extend(w.set);
        let t = w.to;
        let what = if t == around.next {
            return;
        } else if self.inside[t as usize] && !self.g.is_back(b, t) {
            let l = self.later(t, around);
            What::Flat(l)
        } else if t == around.out {
            What::Break
        } else if t == around.again {
            What::Continue
        } else if let Some(l) = &self.tiny[t as usize] {
            let l = l.clone();
            self.lists[to as usize].extend(l);
            return;
        } else {
            What::Goto(t)
        };
        self.push(to, what, from)
    }
}

/// The lists that belong to a statement.
pub fn lists_of(w: &What) -> Vec<List> {
    match w {
        What::If(_, a, b) => vec![*a, *b],
        What::Loop(l) => vec![l.body],
        What::Switch(_, all) => all.iter().map(|c| c.body).collect(),
        What::Flat(l) => vec![*l],
        _ => vec![],
    }
}

/// The same expressions as in [`parts_of`], to be changed.
pub fn parts_mut(w: &mut What) -> Vec<&mut E> {
    match w {
        What::Set(_, e) | What::Many(_, e) | What::Do(e) | What::Lost(e) | What::If(e, ..) | What::Switch(e, _) => {
            vec![e]
        }
        What::Put(a, b) => vec![a, b],
        What::Loop(l) => {
            let ends = [l.init.as_mut().map(|x| &mut x.1), l.test.as_mut(), l.step.as_mut().map(|x| &mut x.1)];
            ends.into_iter().flatten().collect()
        }
        What::Return(l) => l.iter_mut().collect(),
        _ => vec![],
    }
}

/// The expressions that belong to a statement itself.
pub fn parts_of(w: &What) -> Vec<E> {
    match w {
        What::Set(_, e) | What::Many(_, e) | What::Do(e) | What::Lost(e) | What::If(e, ..) | What::Switch(e, _) => {
            vec![*e]
        }
        What::Put(a, b) => vec![*a, *b],
        What::Loop(l) => [l.init.map(|x| x.1), l.test, l.step.map(|x| x.1)].into_iter().flatten().collect(),
        What::Return(l) => l.clone(),
        _ => vec![],
    }
}
