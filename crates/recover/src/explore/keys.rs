//! Which places tell copies of the same code apart. A place is a key where its constant decides the
//! target of a later jump. Places that only decide comparisons are keys in a loop that assigns them
//! constants, like the state of flattened code, but not if they count.

use super::code::{Code, End, From};
use super::state::{At, State};
use super::value::{Facts, Leaf, Point, Slot, MOST_CASES};
use super::{overlap, Access, Effect, Node, Run, Walk};
use crate::Area;
use pretend_core::code::FxMap;
use pretend_ssa::{Mem, Op, Ty, Val};
use std::collections::{BTreeSet, VecDeque};

/// Rounds of a loop that moves a part of the stack somewhere else, and stretches of code in one of them.
const MOST_MOVES: usize = 512;
const MOST_PARTS: usize = 8;

/// Nodes that are looked at to count the comparisons that a place decides.
const AHEAD: usize = 2000;
/// Copies of the same code for places that only decide comparisons and receive constants.
const COPIES: usize = 5000;

/// How often code at the same address is followed again because a way to it is gone.
const RENEWALS: u8 = 8;
/// How often copies of the same code are put together.
const UNIONS: u8 = 4;

/// Rounds of a loop that calculates how much stack is taken.
const MOST_SIZES: usize = 512;

/// Places that hand a value on until it decides a target.
const MOST_JOINS: usize = 64;

/// How often more values may turn up for a target.
const MOST_GROWN: u8 = 8;

/// Places between which the value of a counter may move from round to round.
const ROUNDS: usize = 4;

/// Places that are looked at to find out whether one is calculated from its last value.
const MOST_WALK: usize = 100_000;

/// Copies of the same code that only differ in how much of the stack is in use.
const FRAMES: usize = 4;

/// Whether a state belongs to a node.
#[derive(Clone, Copy, PartialEq)]
enum Match {
    Yes,
    /// Only stack addresses are different.
    Frame,
    No,
}

#[derive(Clone, Copy, PartialEq)]
enum Ask {
    /// The place before this instruction of the stretch.
    Place(Slot, u32),
    /// These bits of a value.
    Of(Val, u64),
}

const ALL: u64 = u64::MAX;

fn lowest(bytes: u32) -> u64 {
    if bytes < 8 {
        (1 << (8 * bytes)) - 1
    } else {
        ALL
    }
}

/// A place at the start of a node, and whether a target depends on it and not only a comparison.
type Demand = (u32, Slot, bool);

impl Walk<'_> {
    /// Leads a state to the node that it belongs to.
    pub(super) fn arrive(&mut self, r: &mut Run, a: u64, content: u8, s: State) -> u32 {
        let a = (a, s.top | content << 4);
        let s = self.with_keys(r, a, s);
        self.start(a);
        let inside = |x: &Self| x.nodes[r.n as usize].moves && x.was_at(a, r.n);
        self.moves = if r.sure { self.is_move(a, r, &s) } else { inside(self) };
        let to = self.choose(a, r.n, &s, &r.old);
        self.nodes[to as usize].moves = self.moves;
        let again = r.old.iter().copied().find(|e| self.edges[*e as usize].to == to && !r.outs.contains(e));
        let e = match again {
            Some(e) => {
                self.edges[e as usize].state = s;
                self.origins.forget();
                e
            }
            None => {
                self.edges.push(super::Edge { from: r.n, to, state: s });
                let e = self.edges.len() as u32 - 1;
                if !self.nodes[to as usize].ways.is_empty() {
                    self.origins.forget()
                }
                self.nodes[to as usize].ways.push(e);
                e
            }
        };
        r.outs.push(e);
        self.meet(e);
        e
    }

    fn meet(&mut self, e: u32) {
        let edge = &self.edges[e as usize];
        if !self.nodes[edge.to as usize].state.covers(&mut self.g, edge.to, &edge.state, &self.shared) {
            self.dirty.insert(edge.to);
        }
    }

    fn choose(&mut self, a: Point, from: u32, s: &State, old: &[u32]) -> u32 {
        self.counted.clear();
        for e in old {
            let w = self.edges[*e as usize].to;
            let node = &self.nodes[w as usize];
            if node.at == a && !node.dead && (node.ways == [*e] || self.fits(w, from, s)) {
                return w;
            }
        }
        let mut found = None;
        let mut frames = vec![];
        for w in self.candidates(a, s) {
            match self.compare(w, from, s) {
                Match::Yes => {
                    found = Some(w);
                    break;
                }
                Match::Frame => frames.push(w),
                Match::No => {}
            }
        }
        if found.is_none() && frames.len() >= FRAMES {
            found = self.join_frames(a, &frames, from, s)
        }
        match found {
            Some(w) if !self.repeats(w, from, s) => w,
            _ => {
                if self.at.get(&a).is_some_and(|l| l.len() >= MOST_SIZES) {
                    let all = self.sizes.iter().filter(|x| x.0 == a && !self.needs.loops.contains(x));
                    let all: Vec<_> = all.copied().collect();
                    self.anew |= !all.is_empty();
                    self.needs.loops.extend(all)
                }
                self.new_node(a, s.clone())
            }
        }
    }

    /// Whether a loop with constant bounds is to be repeated once more.
    fn repeats(&mut self, w: u32, from: u32, s: &State) -> bool {
        let a = self.nodes[w as usize].at;
        if self.o.unroll < 2 || self.at[&a].len() >= self.o.unroll as usize || !self.reaches(w, from) {
            return false;
        }
        let weak = self.nodes[w as usize].weak.clone();
        weak.iter().any(|slot| self.differs(w, *slot, s) == Some(true))
    }

    /// Whether a place has another value than at the start of a node, `None` if they are the same or
    /// nothing is lost by joining them, and whether both are constants.
    fn differs(&mut self, w: u32, slot: Slot, s: &State) -> Option<bool> {
        let (a, b) = match slot {
            Slot::Reg(r) => (self.nodes[w as usize].state.r[r as usize], s.r[r as usize]),
            _ => {
                let a = self.nodes[w as usize].state.get(&mut self.g, &self.shared, slot);
                let b = s.get(&mut self.g, &self.shared, slot);
                (a.unwrap_or(Val::NONE), b.unwrap_or(Val::NONE))
            }
        };
        if a == b {
            return None;
        }
        let known = |x: &mut Self, v: Val| v != Val::NONE && x.g.is_known(v);
        let (mut p, mut q) = (known(self, a), known(self, b));
        if matches!(slot, Slot::Vec(_)) && !p && !q && self.keys.contains(&slot) {
            // older instructions leave the upper half as it was, and nothing may be known about it
            let (a, b) = (self.g.lane(a, 0, Ty::V128), self.g.lane(b, 0, Ty::V128));
            if a == b {
                return None;
            }
            (p, q) = (known(self, a), known(self, b))
        }
        (p || q).then_some(p && q)
    }

    fn fits(&mut self, w: u32, from: u32, s: &State) -> bool {
        self.compare(w, from, s) == Match::Yes
    }

    /// Joins nodes that only differ in stack addresses that change with every round, such as a
    /// pointer that runs over an array. Kept apart, there would be a copy for every round.
    fn join_frames(&mut self, a: Point, nodes: &[u32], from: u32, s: &State) -> Option<u32> {
        // the place with the most different addresses is the one that runs
        let mut most: Option<(usize, Slot)> = None;
        let strong = self.nodes[nodes[0] as usize].strong.clone();
        for slot in strong.into_iter().chain([Slot::Reg(4)]) {
            if self.frames.get(&(a, slot)) == Some(&true) {
                continue;
            }
            let states = nodes.iter().map(|n| &self.nodes[*n as usize].state).chain([s]);
            let mut all: Vec<_> = states.map(|s| s.get(&mut self.g, &self.shared, slot)).collect();
            all.sort_unstable();
            all.dedup();
            if all.len() > most.map_or(1, |m| m.0) {
                most = Some((all.len(), slot))
            }
        }
        let slot = most?.1;
        self.frames.insert((a, slot), true);
        if let Some(l) = self.forced.get_mut(&a) {
            l.retain(|x| *x != slot)
        }
        for n in &nodes[1..] {
            self.redo(*n)
        }
        self.candidates(a, s).into_iter().find(|w| self.fits(*w, from, s))
    }

    /// Whether a way leads back to the start of a loop that moves words from constant places on the stack
    /// to others, a constant number of times. Interpreters make room for themselves like this, and what
    /// they moved is only known if the rounds stay apart.
    fn is_move(&mut self, a: Point, r: &Run, s: &State) -> bool {
        if self.w.area(a.0) != Area::Hidden {
            return false;
        }
        let on_stack = |x: &Self, e: &Effect| match e {
            Effect::Load(m, at, _) | Effect::Store(m, at, _) => {
                *m == Mem::FLAT && matches!(x.g.inst(*at).op, Op::Stack(_))
            }
            // `pushf` and `popf` of the kernel do nothing to memory here
            Effect::Native(n, _) => crate::sem::is_about_flags(n),
            _ => false,
        };
        let (mut n, mut all) = (r.n, vec![]);
        for _ in 0..MOST_PARTS {
            let node = &self.nodes[n as usize];
            let effects = if n == r.n { &r.effects } else { &node.effects };
            if !effects.iter().all(|e| on_stack(self, &e.1)) {
                return false;
            }
            // the last ones first
            if n == r.n {
                all.extend(r.access.iter().rev().copied())
            }
            all.extend(node.access.iter().rev().copied());
            if node.at == a {
                let old = node.state.clone();
                all.reverse();
                return self.rounds(n) < MOST_MOVES && self.has_moved(&old, &all, s);
            }
            let [e] = node.ways[..] else { return false };
            n = self.edges[e as usize].from
        }
        false
    }

    /// Whether a word is read from the stack and written there again, at the same or another place.
    fn has_moved(&mut self, old: &State, all: &[Access], new: &State) -> bool {
        let slot = |x: &Access| match x.at {
            At::Stack(at) => Slot::Stack(at, x.size),
            At::Private(at) => Slot::Private(at, x.size),
        };
        for (i, from) in all.iter().enumerate().filter(|x| !x.1.store) {
            if all[..i].iter().any(|x| x.store && overlap(slot(x), slot(from))) {
                continue;
            }
            let was = old.get(&mut self.g, &self.shared, slot(from));
            for to in all[i..].iter().filter(|x| x.store && x.size == from.size) {
                let Some(v) = new.get(&mut self.g, &self.shared, slot(to)) else { continue };
                if was.map_or(matches!(self.g.leaf_of(v), Some(Leaf::Load(..))), |x| x == v) {
                    return true;
                }
            }
        }
        false
    }

    /// Whether the way to a node came through an address a few stretches ago.
    fn was_at(&self, a: Point, mut n: u32) -> bool {
        for _ in 0..2 * MOST_PARTS {
            let node = &self.nodes[n as usize];
            if node.at == a {
                return true;
            }
            let [e] = node.ways[..] else { return false };
            n = self.edges[e as usize].from
        }
        false
    }

    /// How often the way to a node came through its address without a break.
    fn rounds(&self, mut n: u32) -> usize {
        let (a, mut count, mut since) = (self.nodes[n as usize].at, 0, 0);
        while since < MOST_PARTS && count < MOST_MOVES {
            let node = &self.nodes[n as usize];
            since = if node.at == a { 0 } else { since + 1 };
            count += (since == 0) as usize;
            let [e] = node.ways[..] else { break };
            n = self.edges[e as usize].from
        }
        count
    }

    fn compare(&mut self, w: u32, from: u32, s: &State) -> Match {
        let a = self.nodes[w as usize].at;
        if self.is_apart(self.nodes[w as usize].state.r[4], s.r[4]) {
            return Match::No;
        }
        if self.moves && (0..16).any(|r| self.differs(w, Slot::Reg(r), s) == Some(true)) {
            return Match::No;
        }
        let mut frame = false;
        for i in 0..self.nodes[w as usize].strong.len() {
            let slot = self.nodes[w as usize].strong[i];
            if self.differs(w, slot, s).is_some() {
                let own = self.nodes[w as usize].state.get(&mut self.g, &self.shared, slot);
                let new = s.get(&mut self.g, &self.shared, slot);
                let on_stack = |v: Option<Val>| v.is_some_and(|v| self.g.base(v).is_some());
                if on_stack(own) && on_stack(new) {
                    frame |= self.frames.get(&(a, slot)) != Some(&true);
                    continue;
                }
                // the place that tells most copies apart is compared first
                self.nodes[w as usize].strong[..=i].rotate_right(1);
                return Match::No;
            }
        }
        for i in 0..self.nodes[w as usize].weak.len() {
            let slot = self.nodes[w as usize].weak[i];
            if self.differs(w, slot, s) == Some(true) && self.is_state(w, slot, from, s) {
                return Match::No;
            }
        }
        // code that runs an interpreter has all of its data relative to the stack pointer
        let (own, new) = (self.nodes[w as usize].state.r[4], s.r[4]);
        frame |= own != new
            && self.w.area(a.0) == Area::Hidden
            && self.g.base(own).is_some()
            && self.g.base(new).is_some()
            && self.frames.get(&(a, Slot::Reg(4))) != Some(&true);
        if frame {
            Match::Frame
        } else {
            Match::Yes
        }
    }

    fn is_state(&mut self, w: u32, slot: Slot, from: u32, s: &State) -> bool {
        let a = self.nodes[w as usize].at;
        if s.get(&mut self.g, &self.shared, slot).is_some_and(|v| matches!(self.g.inst(v).op, Op::Stack(_))) {
            return false;
        }
        if !self.cyclic.contains(&a) {
            if !self.reaches(w, from) {
                return false;
            }
            self.cyclic.insert(a);
        }
        // a place that is calculated from its last value is a counter if it takes far more values
        // than there are comparisons
        let copies = self.at[&a].len();
        let enough = (copies / 4 + 1).max(3);
        let (found, before) = self.decisions.get(&(a, slot)).copied().unwrap_or((0, 0));
        if found >= enough || copies < COPIES && !self.counts(a, from, slot) {
            return true;
        }
        if copies < 2 * before {
            return false;
        }
        let found = self.count_decisions(w, slot, enough);
        self.decisions.insert((a, slot), (found, copies));
        found >= enough
    }

    /// Comparisons that depend on a place at the start of a node, before the same code is reached
    /// again.
    fn count_decisions(&self, w: u32, slot: Slot, enough: usize) -> usize {
        let a = self.nodes[w as usize].at;
        let mut found = BTreeSet::new();
        let mut seen: FxMap<(u32, Slot), ()> = FxMap::default();
        let mut work = VecDeque::from([(w, slot)]);
        while let Some((n, s)) = work.pop_front() {
            if found.len() >= enough || seen.len() > AHEAD {
                break;
            }
            let node = &self.nodes[n as usize];
            if seen.insert((n, s), ()).is_some() || !node.done {
                continue;
            }
            let from = |ask: Ask| self.trace(n, ask, true).iter().any(|x| overlap(x.0, s));
            if let Some(v) = node.code.as_deref().and_then(|c| decides(c)) {
                if from(Ask::Of(v, ALL)) {
                    found.insert(n);
                }
            }
            for e in &node.outs {
                let to = self.edges[*e as usize].to;
                let next = &self.nodes[to as usize];
                if next.at == a || next.dead {
                    continue;
                }
                for q in next.strong.iter().chain(&next.weak) {
                    if !seen.contains_key(&(to, *q)) && from(Ask::Place(*q, u32::MAX)) {
                        work.push_back((to, *q))
                    }
                }
            }
        }
        found.len()
    }

    /// Whether a way leads from one node to another.
    fn reaches(&self, a: u32, b: u32) -> bool {
        let mut seen = pretend_core::code::FxMap::default();
        let mut work = vec![b];
        while let Some(n) = work.pop() {
            if n == a {
                return true;
            }
            if seen.insert(n, ()).is_none() {
                work.extend(self.nodes[n as usize].ways.iter().map(|e| self.edges[*e as usize].from))
            }
        }
        false
    }

    /// Whether the value of a place at the end of a node comes from the value that it had when this
    /// address was reached before, or a few rounds ago through other places.
    fn counts(&mut self, a: Point, from: u32, slot: Slot) -> bool {
        if let Some(x) = self.counted.iter().find(|x| (x.0, x.1, x.2) == (a, from, slot)) {
            return x.3;
        }
        let r = self.is_counter(a, from, slot);
        self.counted.push((a, from, slot, r));
        r
    }

    fn is_counter(&mut self, a: Point, from: u32, slot: Slot) -> bool {
        let mut seen: FxMap<(u32, Slot), ()> = FxMap::default();
        let start = self.trace_of(from, Ask::Place(slot, u32::MAX), true, false);
        let mut work: VecDeque<(u32, Slot, Vec<(Slot, Option<Val>)>)> =
            start.into_iter().map(|x| (from, x.0, vec![])).collect();
        while let Some((n, s, mut rounds)) = work.pop_front() {
            if seen.insert((n, s), ()).is_some() || seen.len() > 20_000 {
                continue;
            }
            if self.nodes[n as usize].at == a {
                if overlap(s, slot) {
                    return true;
                }
                // another place that comes back with a different value counts, and this one with it
                let v = self.nodes[n as usize].state.get(&mut self.g, &self.shared, s);
                if let Some(old) = rounds.iter().find(|r| overlap(r.0, s)) {
                    if old.1 != v {
                        return true;
                    }
                    continue;
                }
                if rounds.len() >= ROUNDS {
                    continue;
                }
                rounds.push((s, v))
            }
            // what tells copies apart anyway, like the position in byte code, does not count on
            let v = self.nodes[n as usize].state.get(&mut self.g, &self.shared, s);
            if !v.is_some_and(|v| self.g.is_known(v)) || self.nodes[n as usize].strong.contains(&s) {
                continue;
            }
            for e in self.nodes[n as usize].ways.clone() {
                let from = self.edges[e as usize].from;
                if self.nodes[from as usize].done {
                    let all = self.trace_of(from, Ask::Place(s, u32::MAX), true, false);
                    work.extend(all.into_iter().map(|x| (from, x.0, rounds.clone())))
                }
            }
        }
        false
    }

    /// The places at the start of a node that a value in it was calculated from.
    fn trace(&self, n: u32, ask: Ask, strong: bool) -> Vec<(Slot, bool)> {
        self.trace_of(n, ask, strong, true)
    }

    /// The same without the addresses of memory that only the function sees, if `places` is false. They
    /// decide where a value is, not what it is made of.
    fn trace_of(&self, n: u32, ask: Ask, strong: bool, places: bool) -> Vec<(Slot, bool)> {
        let node = &self.nodes[n as usize];
        let Some(code) = node.code.as_deref() else { return vec![] };
        let (mut out, mut seen, mut work): (Vec<(Slot, bool)>, Vec<(Ask, bool)>, _) =
            (vec![], vec![], vec![(ask, strong)]);
        let mut leave = |slot: Slot, strong: bool| match out.iter_mut().find(|x| x.0 == slot) {
            Some(x) => x.1 |= strong,
            None => out.push((slot, strong)),
        };
        while let Some((ask, strong)) = work.pop() {
            if seen.contains(&(ask, strong)) || seen.len() > 2000 {
                continue;
            }
            seen.push((ask, strong));
            match ask {
                Ask::Of(v, n) => {
                    for (from, own) in code.origins(v, n).iter() {
                        let strong = strong && *own;
                        match from {
                            From::Slot(s) => leave(*s, strong),
                            From::Pick(v, bits) => {
                                let [c, yes, no] = code.f.inst(*v).a;
                                work.push((Ask::Of(c, ALL), strong));
                                let side = node.picked.binary_search_by_key(&v.0, |p| p.0).map(|i| node.picked[i].1);
                                work.extend((side != Ok(false)).then_some((Ask::Of(yes, *bits), strong)));
                                work.extend((side != Ok(true)).then_some((Ask::Of(no, *bits), strong)))
                            }
                            From::Load(l, n) => {
                                let mut own = node.access.iter().filter(|a| a.by == l.0 && !a.store).peekable();
                                if places || own.peek().is_none() {
                                    work.push((Ask::Of(code.f.args(*l)[0], ALL), strong))
                                }
                                for a in own {
                                    work.push((Ask::Place(a.at.slot(a.size.min(*n)), l.0), strong))
                                }
                            }
                        }
                    }
                }
                Ask::Place(slot, _) if node.single.is_some() && node.copied.is_none() => {
                    let one = node.single.as_ref().unwrap();
                    let written = one.wrote.iter().any(|w| overlap(*w, slot))
                        || node.access.iter().any(|a| a.store && overlap(a.at.slot(a.size), slot));
                    if written {
                        // what only changes places does not depend on the other side
                        let (own, loads) = match one.swaps {
                            Some((r, _)) if overlap(Slot::Reg(r), slot) => (Some(Slot::Reg(r)), true),
                            Some((_, true)) => (None, false),
                            _ => (None, true),
                        };
                        one.reads.iter().filter(|s| Some(**s) != own).for_each(|s| leave(*s, strong));
                        let loads = node.access.iter().filter(|a| loads && !a.store);
                        loads.for_each(|a| leave(a.at.slot(a.size), strong))
                    } else {
                        leave(slot, strong)
                    }
                }
                Ask::Place(slot @ (Slot::Stack(..) | Slot::Private(..)), before) => {
                    if let Some((to, from, size)) = node.copied {
                        let whole = |at: At| match (at, slot) {
                            (At::Stack(a), Slot::Stack(b, n)) => {
                                (b >= a && b + n as i64 <= a + size as i64).then(|| b - a)
                            }
                            (At::Private(a), Slot::Private(b, n)) => {
                                (b >= a && b + n as u64 <= a + size as u64).then(|| (b - a) as i64)
                            }
                            _ => None,
                        };
                        if let Some(d) = whole(to) {
                            [1, 6, 7].into_iter().for_each(|i| leave(Slot::Reg(i), strong));
                            match (from, slot) {
                                (Some(f), Slot::Stack(_, n) | Slot::Private(_, n)) => leave(f.plus(d).slot(n), strong),
                                _ => leave(Slot::Reg(0), strong),
                            }
                            continue;
                        }
                    }
                    let mut whole = false;
                    for a in node.access.iter().rev().filter(|a| a.store && a.by < before) {
                        if !overlap(a.at.slot(a.size), slot) {
                            continue;
                        }
                        let args = code.f.args(Val(a.by));
                        let end = match (a.at, slot) {
                            (At::Stack(a), Slot::Stack(b, n)) => b + n as i64 - a,
                            (At::Private(a), Slot::Private(b, n)) => (b + n as u64).wrapping_sub(a) as i64,
                            _ => 32,
                        };
                        work.push((Ask::Of(args[1], lowest(end.clamp(1, 32) as u32)), strong));
                        if places {
                            work.push((Ask::Of(args[0], ALL), strong))
                        }
                        whole = match (a.at.slot(a.size), slot) {
                            (Slot::Stack(a, n), Slot::Stack(b, m)) => a <= b && a + n as i64 >= b + m as i64,
                            (Slot::Private(a, n), Slot::Private(b, m)) => a <= b && a + n as u64 >= b + m as u64,
                            _ => false,
                        };
                        if whole {
                            break;
                        }
                    }
                    if !whole {
                        leave(slot, strong)
                    }
                }
                Ask::Place(slot, _) => match code.left(slot) {
                    Val::NONE => leave(slot, strong),
                    v => {
                        let n = if let Slot::Low(_, n) = slot { lowest(n as u32) } else { ALL };
                        work.push((Ask::Of(v, n), strong))
                    }
                },
            }
        }
        out
    }

    /// Finds the places that decided how a node ends.
    pub(super) fn decide(&mut self, n: u32, code: &Code) {
        let Some(v) = decides(code) else { return };
        let list = self.trace(n, Ask::Of(v, ALL), true);
        let mut work = vec![];
        for (slot, strong) in list {
            let v = self.nodes[n as usize].state.get(&mut self.g, &self.shared, slot);
            if v.is_some_and(|v| self.g.is_known(v)) {
                work.push((n, slot, strong))
            }
        }
        self.demand(work)
    }

    /// All values of a part of a joined value that decides where a node goes on, if every way there
    /// brings one that is known, is bounded by a condition, or comes from such a place itself. In
    /// hidden code this only means that its position is lost, which a key brings back.
    pub(super) fn spread(&mut self, r: &Run, t: Val, s: &State) -> Option<(Val, Vec<u64>)> {
        let often = self.grown.get(&self.nodes[r.n as usize].at).is_some_and(|k| *k >= MOST_GROWN);
        if often || self.w.area(r.from) == Area::Hidden {
            return None;
        }
        // addresses are other numbers when the program is loaded somewhere else
        let moves = |x: &Self, l: &[u64]| l.iter().any(|v| x.w.is_address(*v));
        let necks = self.g.joined_necks(t);
        necks.into_iter().find_map(|x| {
            let list = self.values_of(x, &s.facts)?;
            (self.g.ty(x) != self.g.word || !moves(self, &list)).then_some((x, list))
        })
    }

    fn values_of(&mut self, x: Val, facts: &Facts) -> Option<Vec<u64>> {
        let ty = self.g.ty(x);
        let whole = if self.g.inst(x).op == Op::Trunc { self.g.inst(x).a[0] } else { x };
        let Some(Leaf::Join(n, slot)) = self.g.leaf_of(whole) else { return None };
        let (mut seen, mut work, mut all) = (vec![(n, slot)], vec![(n, slot)], BTreeSet::new());
        while let Some((n, slot)) = work.pop() {
            if n == 0 || self.nodes[n as usize].dead {
                return None;
            }
            for e in self.nodes[n as usize].ways.clone() {
                let from = &self.edges[e as usize].state;
                let known = from.facts.clone();
                let v = from.get(&mut self.g, &self.shared, slot)?;
                let part = self.g.piece(v, 0, ty);
                if let Some(list) = self.g.allowed(part, &known, MOST_CASES) {
                    all.extend(list);
                    if all.len() as u64 > MOST_CASES {
                        return None;
                    }
                    continue;
                }
                let Some(Leaf::Join(m, slot)) = self.g.leaf_of(v) else { return None };
                if !seen.contains(&(m, slot)) {
                    if seen.len() >= MOST_JOINS {
                        return None;
                    }
                    seen.push((m, slot));
                    work.push((m, slot))
                }
            }
        }
        // what is certain at the end can leave out some of them
        let own = self.g.range(x, facts)?;
        let list: Vec<u64> = all.into_iter().filter(|v| own.iter().any(|r| r.0 <= *v && *v <= r.1)).collect();
        (!list.is_empty()).then_some(list)
    }

    /// Follows nodes again to which ways came later that bring more values.
    pub(super) fn spread_again(&mut self) {
        for (n, list) in self.spreads.clone() {
            if self.nodes[n as usize].dead {
                self.spreads.remove(&n);
                continue;
            }
            let fits = |x: &mut Self, (v, facts, had): &(Val, Facts, Vec<u64>)| {
                x.values_of(*v, facts).is_some_and(|l| l.iter().all(|k| had.binary_search(k).is_ok()))
            };
            if !list.iter().all(|x| fits(self, x)) {
                *self.grown.entry(self.nodes[n as usize].at).or_default() += 1;
                self.nodes[n as usize].again = true;
                self.dirty.insert(n);
            }
        }
    }

    fn is_no_key(&self, at: Point, slot: Slot) -> bool {
        self.no_keys.iter().any(|k| overlap(*k, slot))
            || self.needs.loops.iter().any(|(a, k)| *a == at && overlap(*k, slot))
    }

    fn demand(&mut self, mut work: Vec<Demand>) {
        while let Some((n, slot, strong)) = work.pop() {
            if self.is_no_key(self.nodes[n as usize].at, slot) {
                continue;
            }
            let node = &mut self.nodes[n as usize];
            if node.strong.contains(&slot) {
                continue;
            }
            let old = node.weak.iter().position(|x| *x == slot);
            if strong {
                old.map(|i| node.weak.swap_remove(i));
                node.strong.push(slot)
            } else if old.is_some() {
                continue;
            } else {
                node.weak.push(slot)
            }
            for e in self.nodes[n as usize].ways.clone() {
                self.before(e, slot, strong, &mut work)
            }
        }
    }

    /// What a place at the start of a node was made of in the node before it.
    fn before(&mut self, e: u32, slot: Slot, strong: bool, work: &mut Vec<Demand>) {
        let from = self.edges[e as usize].from;
        if !self.nodes[from as usize].done || self.nodes[from as usize].dead {
            return;
        }
        let v = self.edges[e as usize].state.get(&mut self.g, &self.shared, slot);
        if !v.is_some_and(|v| self.g.is_known(v)) {
            return;
        }
        // a condition can be calculated without any comparison, but only one bit of it goes on then
        let bit = v.and_then(|v| Some((self.g.number(v)?, self.g.ty(v).mask())));
        let bit = strong && bit.is_some_and(|(n, all)| n <= 1 || n == all);
        let made = if bit { self.trace_of(from, Ask::Place(slot, u32::MAX), true, false) } else { vec![] };
        for (s, strong) in self.trace(from, Ask::Place(slot, u32::MAX), strong) {
            let node = &self.nodes[from as usize];
            if node.strong.contains(&s) {
                continue;
            }
            let own = node.state.get(&mut self.g, &self.shared, s);
            if own.is_some_and(|v| self.g.is_known(v)) {
                work.push((from, s, strong && (own == v || made.iter().all(|m| m.0 != s))))
            }
        }
    }

    /// Hands the keys of a node on to the node that a way comes from.
    pub(super) fn carry_keys(&mut self, e: u32) {
        let node = &self.nodes[self.edges[e as usize].to as usize];
        let list: Vec<(Slot, bool)> =
            node.strong.iter().map(|s| (*s, true)).chain(node.weak.iter().map(|s| (*s, false))).collect();
        let mut work = vec![];
        for (slot, strong) in list {
            self.before(e, slot, strong, &mut work)
        }
        self.demand(work)
    }

    /// The widest part of a place that became unknown although these ways bring different constants
    /// for it. With `all`, every way has to bring one.
    fn lost(&mut self, n: u32, slot: Slot, all: bool) -> Option<Slot> {
        let ways = self.nodes[n as usize].ways.clone();
        let parts = match slot {
            Slot::Reg(r) => vec![slot, Slot::Low(r, 4), Slot::Low(r, 2), Slot::Low(r, 1)],
            _ => vec![slot],
        };
        for part in parts {
            if self.g.slot_type(part).bytes() == self.g.word.bytes() && part != slot {
                continue;
            }
            let own = self.nodes[n as usize].state.get(&mut self.g, &self.shared, part);
            let (mut known, mut open) = (vec![], 0);
            for e in &ways {
                let Some(x) = self.edges[*e as usize].state.get(&mut self.g, &self.shared, part) else { continue };
                if Some(x) == own {
                    continue;
                }
                if self.g.is_known(x) {
                    if !known.contains(&x) {
                        known.push(x)
                    }
                } else {
                    open += 1
                }
            }
            if known.len() > 1 && open == 0 || !all && !known.is_empty() {
                return Some(part);
            }
        }
        None
    }

    /// The places where ways meet that a value depends on, with or without those that it only
    /// depends on through a condition.
    fn joins(&mut self, t: Val, most: usize, through: bool, conditions: bool) -> Vec<(u32, Slot)> {
        let (mut work, mut seen, mut found) = (vec![t], FxMap::default(), vec![]);
        while let Some(v) = work.pop() {
            if seen.insert(v, ()).is_some() || seen.len() > most {
                continue;
            }
            if !conditions && self.g.ty(v) == Ty::I1 {
                continue;
            }
            match self.g.leaf_of(v) {
                Some(Leaf::Load(_, _, at, m)) if m == Mem::FLAT => work.push(at),
                Some(Leaf::Join(n, slot)) if !self.nodes[n as usize].dead => {
                    found.push((n, slot));
                    if through {
                        for e in self.nodes[n as usize].ways.clone() {
                            work.extend(self.edges[e as usize].state.get(&mut self.g, &self.shared, slot))
                        }
                    }
                }
                Some(_) => {}
                None => {
                    let i = self.g.inst(v);
                    work.extend(&i.a[..i.op.count()])
                }
            }
        }
        found
    }

    /// Finds places that became unknown although an unresolved target depends on them, and follows
    /// the code after them again with a copy for each value. Returns whether there were any.
    pub(super) fn blame(&mut self, t: Val, all: bool) -> bool {
        let mut found = vec![];
        for (n, slot) in self.joins(t, 5000, true, !all) {
            let at = self.nodes[n as usize].at;
            if self.forced.get(&at).is_some_and(|l| l.contains(&slot)) {
                continue;
            }
            let Some(part) = self.lost(n, slot, all) else { continue };
            if !self.is_no_key(at, part) && !self.forced.get(&at).is_some_and(|l| l.contains(&part)) {
                found.push((n, part))
            }
        }
        for (n, slot) in &found {
            self.force(self.nodes[*n as usize].at, *slot, all)
        }
        !found.is_empty()
    }

    /// Makes a place a key of an address. That holds for all copies of the code there, also for those
    /// in which ways with different values met before.
    fn force(&mut self, at: Point, slot: Slot, all: bool) {
        let forced = self.forced.entry(at).or_default();
        if forced.contains(&slot) {
            return;
        }
        forced.push(slot);
        for n in self.at.get(&at).cloned().unwrap_or_default() {
            if self.nodes[n as usize].dead {
                continue;
            }
            if self.lost(n, slot, all).is_some() || self.is_mixed(n, slot) {
                self.redo(n)
            } else {
                self.demand(vec![(n, slot, true)])
            }
        }
    }

    /// Whether a node that waits for its ways to be joined still has the value of one of them, and
    /// others bring different ones.
    fn is_mixed(&mut self, n: u32, slot: Slot) -> bool {
        let own = self.nodes[n as usize].state.get(&mut self.g, &self.shared, slot);
        own.is_some_and(|v| self.g.is_known(v))
            && self.nodes[n as usize].ways.clone().into_iter().any(|e| {
                let x = self.edges[e as usize].state.get(&mut self.g, &self.shared, slot);
                x != own && x.is_some_and(|x| self.g.is_known(x))
            })
    }

    /// The same for a stack pointer that a loop calculated, if everything in it starts with a constant.
    /// Such a loop ends with a constant too.
    pub(super) fn blame_size(&mut self, v: Val) -> bool {
        let all = self.joins(v, 200, false, false);
        if self.is_counted(all.clone()) && self.blame(v, false) {
            let places = all.iter().map(|(n, slot)| (self.nodes[*n as usize].at, *slot));
            self.sizes.extend(places);
            return true;
        }
        self.blame_falling(v, &all)
    }

    /// Tells the rounds of a loop apart in which a stack address gets lower, as long as they do not
    /// become too many.
    fn blame_falling(&mut self, v: Val, all: &[(u32, Slot)]) -> bool {
        if self.g.below(v, 6).is_none() {
            return false;
        }
        let mut any = false;
        for (n, slot) in all {
            let a = self.nodes[*n as usize].at;
            let own = self.nodes[*n as usize].state.get(&mut self.g, &self.shared, *slot);
            if self.nodes[*n as usize].dead
                || !own.is_some_and(|v| self.g.is_falling(v))
                || self.frames.contains_key(&(a, *slot))
                || self.no_keys.iter().any(|k| overlap(*k, *slot))
            {
                continue;
            }
            self.frames.insert((a, *slot), false);
            self.forced.entry(a).or_default().push(*slot);
            self.redo(*n);
            any = true
        }
        any
    }

    /// Whether loops give these places values that all start with a constant.
    fn is_counted(&mut self, mut work: Vec<(u32, Slot)>) -> bool {
        let mut seen = vec![];
        while let Some((n, slot)) = work.pop() {
            if seen.contains(&(n, slot)) {
                continue;
            }
            seen.push((n, slot));
            let Some(all) = self.sources(n, slot) else { return false };
            for x in all {
                let i = *self.g.inst(x);
                let counts = matches!(i.op, Op::Add | Op::Sub) && self.g.number(i.a[1]).is_some();
                match self.g.leaf_of(if counts { i.a[0] } else { x }) {
                    Some(Leaf::Join(n, slot)) if seen.len() < 50 => work.push((n, slot)),
                    _ if self.g.is_known(x) => {}
                    _ => return false,
                }
            }
        }
        !seen.is_empty()
    }

    /// The same for the address of an access: only places that receive different stack addresses.
    pub(super) fn blame_address(&mut self, at: Val) -> bool {
        let mut found = vec![];
        for (n, slot) in self.joins(at, 500, true, false) {
            let a = self.nodes[n as usize].at;
            if self.frames.contains_key(&(a, slot)) || self.no_keys.iter().any(|k| overlap(*k, slot)) {
                continue;
            }
            let mut all = vec![];
            for e in self.nodes[n as usize].ways.clone() {
                all.extend(self.edges[e as usize].state.get(&mut self.g, &self.shared, slot))
            }
            // the way back of a loop that does not change the place brings the place itself
            all.retain(|v| self.g.leaf_of(*v) != Some(Leaf::Join(n, slot)));
            all.sort_unstable();
            all.dedup();
            let on_stack = all.len() > 1 && all.iter().all(|v| matches!(self.g.inst(*v).op, Op::Stack(_)));
            if on_stack && !self.walks(n, slot) {
                found.push((n, slot))
            }
        }
        for (n, slot) in &found {
            let a = self.nodes[*n as usize].at;
            self.frames.insert((a, *slot), false);
            self.forced.entry(a).or_default().push(*slot);
            self.redo(*n)
        }
        !found.is_empty()
    }

    /// Whether a place gets its value at a node from the one that it had there a round before, like a
    /// pointer that goes through an array.
    fn walks(&mut self, n: u32, slot: Slot) -> bool {
        let (mut seen, mut work): (FxMap<(u32, Slot), ()>, _) = (FxMap::default(), vec![(n, slot)]);
        while let Some((m, s)) = work.pop() {
            if seen.insert((m, s), ()).is_some() || seen.len() > MOST_WALK {
                continue;
            }
            for e in self.nodes[m as usize].ways.clone() {
                let from = self.edges[e as usize].from;
                if !self.nodes[from as usize].done {
                    continue;
                }
                for (x, _) in self.trace_of(from, Ask::Place(s, u32::MAX), true, false) {
                    if from == n && overlap(x, slot) {
                        return true;
                    }
                    // the position in byte code and the like are not what the address is made of
                    let v = self.nodes[from as usize].state.get(&mut self.g, &self.shared, x);
                    if v.is_some_and(|v| self.g.base(v).is_some()) {
                        work.push((from, x))
                    }
                }
            }
        }
        false
    }

    /// The same for a condition: only places in a loop that receive constants, like the state of
    /// flattened code. `by` is the node that ends with the condition.
    pub(super) fn blame_state(&mut self, c: Val, by: u32) -> bool {
        let mut found = vec![];
        for (n, slot) in self.joins(c, 200, false, true) {
            let at = self.nodes[n as usize].at;
            let Some(part) = self.lost(n, slot, true) else { continue };
            if self.states.get(&at).is_some_and(|l| l.contains(&part)) || self.no_keys.iter().any(|k| overlap(*k, part))
            {
                continue;
            }
            let ways = self.nodes[n as usize].ways.clone();
            let from: Vec<u32> = ways.iter().map(|e| self.edges[*e as usize].from).collect();
            if !self.cyclic.contains(&at) {
                if !from.iter().any(|f| self.reaches(n, *f)) {
                    continue;
                }
                self.cyclic.insert(at);
            }
            if !from.iter().any(|f| self.counts(at, *f, part)) {
                found.push((n, part))
            }
        }
        for (n, slot) in &found {
            self.keep_apart(*n, *slot, by);
            self.redo(*n)
        }
        !found.is_empty()
    }

    /// Makes a place a key at a node and wherever its value is still there on the way to the
    /// condition. The copies would meet again at each of these nodes, and be told apart one by one.
    fn keep_apart(&mut self, n: u32, slot: Slot, by: u32) {
        let value = self.nodes[n as usize].state.get(&mut self.g, &self.shared, slot);
        let (mut seen, mut work): (FxMap<u32, ()>, _) = (FxMap::default(), vec![by, n]);
        while let Some(m) = work.pop() {
            if seen.insert(m, ()).is_some() {
                continue;
            }
            if self.nodes[m as usize].state.get(&mut self.g, &self.shared, slot) == value {
                let list = self.states.entry(self.nodes[m as usize].at).or_default();
                if !list.contains(&slot) {
                    list.push(slot)
                }
            }
            if m != n {
                work.extend(self.nodes[m as usize].ways.iter().map(|e| self.edges[*e as usize].from))
            }
        }
    }

    /// Looks at all conditions that stayed. Returns whether the code has to be followed again.
    pub(super) fn find_states(&mut self) -> bool {
        let mut any = false;
        for n in 0..self.nodes.len() {
            if self.nodes[n].dead {
                continue;
            }
            let mut all = vec![];
            conditions(&self.nodes[n].tree, &mut all);
            for c in all {
                any |= self.blame_state(c, n as u32)
            }
        }
        any
    }

    /// Puts copies of the same code together whose keys are the same by now, such as those of a loop
    /// whose counter was a constant in its first rounds. Returns whether there were any.
    pub(super) fn unite(&mut self) -> bool {
        let mut all: Vec<Point> = self.at.iter().filter(|x| x.1.len() > 1).map(|x| *x.0).collect();
        all.sort_unstable();
        let mut found = vec![];
        for a in all {
            let mut list = self.at[&a].clone();
            list.sort_unstable();
            let mut gone: FxMap<u32, ()> = FxMap::default();
            for n in list.into_iter().filter(|n| *n != 0) {
                let s = self.nodes[n as usize].state.clone();
                let older = self.candidates(a, &s).into_iter().take_while(|w| *w < n);
                let same = older.filter(|w| !gone.contains_key(w)).collect::<Vec<_>>();
                if let Some(w) = same.into_iter().find(|w| self.is_same(*w, n)) {
                    gone.insert(n, ());
                    found.push((n, w))
                }
            }
            if !gone.is_empty() {
                let count = self.united.entry(a).or_default();
                *count += 1;
                if *count > UNIONS {
                    found.retain(|x| !gone.contains_key(&x.0))
                }
            }
        }
        let mut any = false;
        for (n, w) in found {
            if self.nodes[n as usize].dead || self.nodes[w as usize].dead {
                continue;
            }
            any = true;
            self.origins.forget();
            let ways = std::mem::take(&mut self.nodes[n as usize].ways);
            for e in &ways {
                self.edges[*e as usize].to = w;
                self.nodes[w as usize].ways.push(*e)
            }
            self.kill(n);
            for e in ways {
                let super::Edge { from, to, .. } = self.edges[e as usize];
                if !self.nodes[from as usize].dead && !self.nodes[to as usize].dead {
                    self.meet(e);
                    self.carry_keys(e)
                }
            }
        }
        any
    }

    /// Whether no key of two nodes of the same code tells them apart.
    fn is_same(&mut self, w: u32, n: u32) -> bool {
        let s = self.nodes[n as usize].state.clone();
        if self.nodes[w as usize].state.r[4] != s.r[4] {
            return false;
        }
        let of = |x: &Self, strong: bool| {
            let list = |n: u32| if strong { &x.nodes[n as usize].strong } else { &x.nodes[n as usize].weak };
            list(w).iter().chain(list(n)).copied().collect::<Vec<_>>()
        };
        let (strong, weak) = (of(self, true), of(self, false));
        strong.into_iter().all(|slot| self.differs(w, slot, &s).is_none())
            && weak.into_iter().all(|slot| self.differs(w, slot, &s) != Some(true))
    }

    /// Follows code again whose places became unknown because of a way that is gone since, where an
    /// open end or the stack pointer depends on it. Returns whether there was any.
    pub(super) fn renew(&mut self) -> bool {
        let mut found = vec![];
        for n in 0..self.nodes.len() {
            let node = &self.nodes[n];
            if node.dead {
                continue;
            }
            let mut all = vec![node.state.r[4]];
            ends(&node.tree, &mut all);
            for v in all {
                for (n, slot) in self.joins(v, 200, true, true) {
                    if !found.contains(&n) && self.sources(n, slot).is_some_and(|l| l.len() == 1) {
                        found.push(n)
                    }
                }
            }
        }
        for n in self.stale_before_ends() {
            if !found.contains(&n) {
                found.push(n)
            }
        }
        let mut any = false;
        for n in found {
            let count = self.renewed.entry(self.nodes[n as usize].at).or_default();
            if *count < RENEWALS && !self.nodes[n as usize].dead {
                *count += 1;
                any = true;
                self.redo(n)
            }
        }
        any
    }

    /// Nodes on the ways to open ends that have a single way in, but still values of ways that are
    /// gone. A condition may depend on them and lead to an end that is never reached.
    fn stale_before_ends(&self) -> Vec<u32> {
        let open = |n: &Node| {
            let mut all = vec![];
            ends(&n.tree, &mut all);
            !n.dead && !all.is_empty()
        };
        let mut work: VecDeque<u32> = (0..self.nodes.len() as u32).filter(|n| open(&self.nodes[*n as usize])).collect();
        let (mut seen, mut found) = (work.iter().copied().collect::<BTreeSet<u32>>(), vec![]);
        while let Some(n) = work.pop_front() {
            let node = &self.nodes[n as usize];
            if let [e] = node.ways[..] {
                let e = &self.edges[e as usize];
                if n != 0 && e.from != n && !e.state.same_values(&node.state) {
                    found.push(n);
                    continue;
                }
            }
            for e in &node.ways {
                let from = self.edges[*e as usize].from;
                if seen.len() < AHEAD && seen.insert(from) {
                    work.push_back(from)
                }
            }
        }
        found
    }

    /// The values that ways bring for a place where they meet, looking through other joins.
    fn sources(&mut self, n: u32, slot: Slot) -> Option<Vec<Val>> {
        let (mut work, mut seen, mut all) = (vec![(n, slot)], vec![], vec![]);
        while let Some((n, slot)) = work.pop() {
            if seen.contains(&(n, slot)) {
                continue;
            }
            seen.push((n, slot));
            if seen.len() > 50 || self.nodes[n as usize].dead {
                return None;
            }
            for e in self.nodes[n as usize].ways.clone() {
                let x = self.edges[e as usize].state.get(&mut self.g, &self.shared, slot)?;
                match self.g.leaf_of(x) {
                    Some(Leaf::Join(n, slot)) => work.push((n, slot)),
                    _ => all.push(x),
                }
            }
        }
        all.sort_unstable();
        all.dedup();
        Some(all)
    }

    /// Gives every way to a node the chance to find another one.
    fn redo(&mut self, n: u32) {
        if self.nodes[n as usize].dead || n == 0 {
            return;
        }
        let ways = std::mem::take(&mut self.nodes[n as usize].ways);
        let a = self.nodes[n as usize].at;
        self.kill(n);
        for e in ways {
            let from = self.edges[e as usize].from;
            if self.nodes[from as usize].dead {
                continue;
            }
            let s = self.edges[e as usize].state.clone();
            let to = self.choose(a, from, &s, &[]);
            self.edges[e as usize].to = to;
            self.nodes[to as usize].ways.push(e);
            self.meet(e);
            self.carry_keys(e)
        }
    }
}

/// The value that decides where a stretch goes.
fn decides(code: &Code) -> Option<Val> {
    match &code.end {
        End::Jump(v) | End::Ret(v) | End::Call(v, _) | End::If(v, ..) => Some(*v),
        _ => None,
    }
}

/// The targets that could not be resolved.
fn ends(t: &super::Tree, to: &mut Vec<Val>) {
    match t {
        super::Tree::Lost(v, ..) => to.push(*v),
        super::Tree::If(_, a, b) => {
            ends(a, to);
            ends(b, to)
        }
        super::Tree::Switch(_, all, _) => all.iter().for_each(|x| ends(&x.1, to)),
        super::Tree::Call(_, _, t) => ends(t, to),
        _ => {}
    }
}

fn conditions(t: &super::Tree, to: &mut Vec<Val>) {
    match t {
        super::Tree::If(c, a, b) => {
            to.push(*c);
            conditions(a, to);
            conditions(b, to)
        }
        super::Tree::Switch(_, all, _) => all.iter().for_each(|x| conditions(&x.1, to)),
        super::Tree::Call(_, _, t) => conditions(t, to),
        _ => {}
    }
}
