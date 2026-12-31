//! Values that the clock goes into and that are always the same. A protector lets the clock choose a
//! block of its own memory and calculates from the sum of that block where the code goes on. No key
//! explains such a value, only the runs show it. It counts as constant if nothing goes into it but the
//! clock, random numbers and memory, and the result names it as an assumption.

use super::state::At;
use super::value::{is_near, room_of, Leaf, Slot};
use super::{Effect, Point, Run, State, Tree, Walk};
use crate::world::{Ask, Known, Setup, Source, Steady};
use crate::{Check, Loc};
use iced_x86::{Decoder, DecoderOptions, Mnemonic};
use pretend_core::code::FxMap;
use pretend_ssa::{Op, Space, Spot, Ty, Val};
use std::collections::{BTreeSet, VecDeque};

/// Values that are looked at to find out where one comes from.
const MOST: usize = 5000;
/// Nodes in which it can be decided which way is taken to a join.
const MOST_NODES: usize = 5000;
/// Values between a target and the places that are asked for, and the number of these places.
const NEAR: usize = 300;
const ASKED: usize = 8;
/// The same for calculated values that a place holds, how many are looked for, and the copies of the
/// code that calculates them.
const HELD: usize = 4;
const MADE: usize = 32;
const BEFORE: usize = 5000;
/// Other clocks with which a value has to be the same before it decides about a way.
const SURE: u32 = 8;
/// Other clocks with which a value has to be the same to count as constant at all. The longest recorded
/// calls are not repeated with more.
const LEAST: u32 = 4;
/// Copies of the same code that are looked at for the value of a key.
const COPIES: usize = 8;
/// Places where the clock is read that code is started from.
const STARTS: usize = 4;

/// What goes into a value: instructions that bring something from outside, and loads.
#[derive(Default, Clone)]
pub struct Origin {
    outside: BTreeSet<u64>,
    loads: BTreeSet<u64>,
    /// The nodes with the instructions of the first kind.
    starts: BTreeSet<u32>,
}

/// What was found out about where values come from, for as long as only new nodes are added.
#[derive(Default)]
pub struct Origins {
    known: FxMap<Val, Option<Origin>>,
    /// The dominators of the nodes that there were at that time.
    above: Vec<u32>,
}

impl Origins {
    /// Nodes that were there before have changed.
    pub fn forget(&mut self) {
        self.known.clear();
        self.above.clear()
    }
}

/// A question, and the nodes that code can be started from to answer it.
type Asked = (Ask, BTreeSet<u32>);

impl Origin {
    fn fill(self, ask: Ask) -> Asked {
        let (outside, loads) = (self.outside.into_iter().collect(), self.loads.into_iter().collect());
        (Ask { outside, loads, ..ask }, self.starts)
    }
}

/// A place that the runs can be asked about.
fn place_of(slot: Slot) -> Option<Loc> {
    match slot {
        Slot::Reg(r) | Slot::Low(r, _) => Some(Loc::Spot(Spot::Reg(r))),
        Slot::Stack(a, n) if is_near(a) && room_of(a).is_none() => Some(Loc::Stack(a, n)),
        Slot::Private(a, n) => Some(Loc::Private(a, n)),
        _ => None,
    }
}

/// Whether an answer leaves open what the value is. One that was only seen with the clock of the run may be
/// what this clock brings.
fn is_unsure(s: Steady) -> bool {
    match s {
        Steady::Unknown => true,
        Steady::Same { clocks, .. } => clocks < LEAST,
        Steady::Differs => false,
    }
}

/// A value that a node goes on with as a constant.
pub struct Pin {
    by: u32,
    leaf: Val,
    /// It is calculated, and a place holds it at the end of the node or somewhere before.
    held: bool,
    /// The node at whose start a place holds it, nothing for the end of this one.
    from: Option<u32>,
    ask: Ask,
    check: Check,
}

impl Pin {
    pub fn is_of(&self, n: u32) -> bool {
        self.by == n
    }
}

pub enum Found {
    Nothing,
    /// The runs show different values.
    Differs,
    Is(Val, Val),
}

pub(super) fn name(code: &[u8], bits: u32) -> Mnemonic {
    Decoder::new(bits, code, DecoderOptions::NONE).decode().mnemonic()
}

/// Whether an instruction only reads the clock or something like it, so that nothing is lost without
/// it if nobody needs what it read.
pub fn is_look(code: &[u8], bits: u32) -> bool {
    looks(name(code, bits))
}

pub fn looks(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(m, Rdtsc | Rdtscp | Rdrand | Rdseed | Rdpid | Rdpmc | Xgetbv)
}

/// Whether an instruction brings something from outside of the program.
fn is_outside(code: &[u8], bits: u32) -> bool {
    is_look(code, bits) || name(code, bits) == Mnemonic::Cpuid
}

/// All conditions and values that a node ends with a decision about.
fn decisions(t: &Tree, to: &mut Vec<Val>) {
    match t {
        Tree::If(c, a, b) => {
            to.push(*c);
            decisions(a, to);
            decisions(b, to)
        }
        Tree::Switch(v, all, other) => {
            to.push(*v);
            all.iter().for_each(|x| decisions(&x.1, to));
            other.iter().for_each(|t| decisions(t, to))
        }
        Tree::Call(_, _, t) => decisions(t, to),
        _ => {}
    }
}

fn brings(e: &Effect, v: Val) -> bool {
    match e {
        Effect::Load(_, _, x) | Effect::Other(_, _, x) => *x == v,
        Effect::Native(_, outs) => outs.contains(&v),
        Effect::Store(..) => false,
    }
}

fn brought(t: &Tree, v: Val) -> Option<&(u64, Effect)> {
    match t {
        Tree::Call(all, _, t) => all.iter().find(|e| brings(&e.1, v)).or_else(|| brought(t, v)),
        Tree::If(_, a, b) => brought(a, v).or_else(|| brought(b, v)),
        _ => None,
    }
}

impl Walk<'_> {
    /// Notes that something from outside of the program can be in the values from now on.
    pub(super) fn note_clock(&mut self, code: &[u8]) {
        self.clocked |= is_outside(code, self.w.bits())
    }

    /// Looks for a value that `t` is calculated from and that was always the same in the runs. If the
    /// code can go on without it, it may also be what the program wants to know from the clock. Then
    /// it has to come from memory and to be the same with other clocks.
    pub(super) fn steady(&mut self, r: &Run, t: Val, strict: bool) -> Found {
        if !self.clocked {
            return Found::Nothing;
        }
        let mut asks = vec![];
        let (leaves, made) = self.near(t);
        for leaf in leaves {
            if !self.refused.contains(&leaf) {
                asks.extend(self.question(Some(r), leaf).map(|a| (leaf, false, None, a)))
            }
        }
        // both ways of a condition can be followed, so a calculated value only counts for a target
        let made = made.into_iter().filter(|v| !strict && !self.refused.contains(v)).collect();
        let leaves = asks.len();
        for (v, from, slot) in self.held(r, made) {
            if asks.len() < leaves + HELD {
                asks.extend(self.held_question(r, v, from, slot).map(|a| (v, true, from, a)))
            }
        }
        if asks.is_empty() {
            return Found::Nothing;
        }
        let answers = self.answers(&asks.iter().map(|a| a.3.clone()).collect::<Vec<_>>());
        let mut found = Found::Nothing;
        for ((leaf, held, from, (ask, _)), s) in asks.into_iter().zip(answers) {
            match s {
                Steady::Same { value, times, clocks }
                    if !strict && !held || clocks >= SURE && !ask.loads.is_empty() =>
                {
                    let ty = self.g.ty(leaf);
                    let k = self.g.con(ty, value & ty.mask());
                    let memory = !ask.loads.is_empty();
                    let check = Check { at: ask.at, value: value & ty.mask(), times, clocks, memory };
                    self.pins.push(Pin { by: r.n, leaf, held, from, ask, check });
                    return Found::Is(leaf, k);
                }
                Steady::Differs => found = Found::Differs,
                _ => {}
            }
        }
        found
    }

    /// What the runs say. Where no run came to, or too few with other clocks, the code is started where the
    /// clock is read.
    fn answers(&mut self, all: &[Asked]) -> Vec<Steady> {
        let mut out = self.w.steady(&all.iter().map(|a| a.0.clone()).collect::<Vec<_>>());
        let starts: BTreeSet<u32> =
            (0..all.len()).filter(|i| is_unsure(out[*i])).flat_map(|i| all[i].1.iter().copied()).collect();
        for n in starts.into_iter().take(STARTS) {
            let open: Vec<usize> = (0..all.len()).filter(|i| is_unsure(out[*i]) && all[*i].1.contains(&n)).collect();
            if open.is_empty() {
                continue;
            }
            let Some(m) = self.setup(n) else { continue };
            let asks: Vec<Ask> = open.iter().map(|i| all[*i].0.clone()).collect();
            for (i, s) in open.into_iter().zip(self.w.steady_from(&m, &asks)) {
                // different values may only come from a clock that was read before
                let Steady::Same { value, .. } = s else { continue };
                out[i] = match out[i] {
                    Steady::Same { value: seen, .. } if seen != value => Steady::Differs,
                    _ => s,
                }
            }
        }
        out.iter_mut().filter(|s| is_unsure(**s)).for_each(|s| *s = Steady::Unknown);
        out
    }

    /// What is known at the start of a node. Nothing if the stack pointer is not.
    fn setup(&mut self, n: u32) -> Option<Setup> {
        let node = &self.nodes[n as usize];
        let (at, s) = (node.at.0, node.state.clone());
        let own = if self.g.b.f.bits == 64 { 16 } else { 8 };
        let regs: Vec<_> = (0..own).map(|i| (i as u8, self.holds(s.r[i]))).collect();
        if !matches!(regs[4].1, Some(Known::Stack(_))) {
            return None;
        }
        let mut words = vec![];
        for (at, v) in s.written(&mut self.g, &self.shared) {
            let n = self.g.ty(v).bytes() as u8;
            let place = match at {
                At::Stack(a) if is_near(a) && room_of(a).is_none() => Loc::Stack(a, n),
                At::Stack(_) => continue,
                At::Private(a) => Loc::Private(a, n),
            };
            words.push((place, self.holds(v)))
        }
        Some(Setup { at, regs, words })
    }

    /// A value and a state with a constant in place of something that they are calculated from.
    pub(super) fn pinned(&mut self, v: Val, s: &State, leaf: Val, k: Val) -> (Val, State) {
        let mut new = FxMap::default();
        new.insert(leaf, k);
        let v = self.g.swap(v, &mut new, leaf);
        let mut s = s.clone();
        s.swap(&mut self.g, &mut new);
        (v, s)
    }

    /// A state on its way to code that has copies. If a key is known in the copies and only the clock
    /// makes it unknown here, it stays known.
    pub(super) fn with_keys(&mut self, r: &Run, to: Point, mut s: State) -> State {
        if !self.clocked {
            return s;
        }
        let copies: Vec<u32> = self.at.get(&to).into_iter().flatten().take(COPIES).copied().collect();
        let keys: Vec<Slot> = self.keys.iter().chain(self.forced.get(&to).into_iter().flatten()).copied().collect();
        for slot in keys {
            let Some(v) = s.get(&mut self.g, &self.shared, slot).filter(|v| !self.g.is_known(*v)) else { continue };
            let is_known = |x: &mut Self, n: u32| {
                let v = x.nodes[n as usize].state.get(&mut x.g, &x.shared, slot);
                v.is_some_and(|v| x.g.is_known(v))
            };
            if !copies.iter().any(|n| is_known(self, *n)) {
                continue;
            }
            if let Found::Is(leaf, k) = self.steady(r, v, true) {
                s = self.pinned(v, &s, leaf, k).1
            }
        }
        s
    }

    /// Looks once more at all values that count as constant, now that all ways are known. Returns
    /// whether code has to be followed again without one.
    pub(super) fn is_unsteady(&mut self) -> bool {
        let mut open = vec![];
        for p in std::mem::take(&mut self.pins) {
            if self.nodes[p.by as usize].dead || self.home(&p).is_none_or(|n| self.nodes[n as usize].dead) {
                continue;
            }
            let now = if p.held {
                // the node was not followed again, or the constant would be gone
                let words = self.held_keys_now(&p);
                self.origin(None, p.leaf).map(|o| o.fill(Ask { words, ..p.ask.clone() }))
            } else {
                self.question(None, p.leaf)
            };
            // what is known where code was started may have changed as well
            if now.as_ref().is_some_and(|now| now.0 == p.ask) && p.check.times > 0 {
                self.pins.push(p)
            } else {
                open.push((p, now))
            }
        }
        // asked together, the recorded calls are repeated once for all of them and not for each
        let asks: Vec<Ask> = open.iter().filter_map(|x| x.1.as_ref().map(|now| now.0.clone())).collect();
        if asks.len() > 1 {
            self.w.steady(&asks);
        }
        let mut any = false;
        for (p, now) in open {
            let ok = now.is_some_and(|now| {
                matches!(self.answers(&[now])[..], [Steady::Same { value, clocks, .. }]
                    if value == p.check.value && (clocks >= SURE || p.check.clocks < SURE))
            });
            if ok {
                self.pins.push(p);
                continue;
            }
            self.refused.insert(p.leaf);
            self.nodes[p.by as usize].again = true;
            self.dirty.insert(p.by);
            any = true
        }
        any
    }

    pub(super) fn checks(&self) -> Vec<Check> {
        let all: BTreeSet<Check> =
            self.pins.iter().filter(|p| !self.nodes[p.by as usize].dead).map(|p| p.check).collect();
        all.into_iter().collect()
    }

    fn home(&self, p: &Pin) -> Option<u32> {
        if p.held {
            return Some(p.by);
        }
        match self.g.leaf_of(p.leaf)? {
            Leaf::Join(n, _) | Leaf::Load(n, ..) => Some(n),
            _ => None,
        }
    }

    /// The joins and loads that a value directly consists of, so that a constant in place of one makes a
    /// difference, the closest ones first. A join comes before every load, as a load often only takes
    /// what was found out to be somewhere else. The second list has the calculated values between them.
    fn near(&self, t: Val) -> (Vec<Val>, Vec<Val>) {
        let (mut work, mut seen) = (VecDeque::from([t]), vec![]);
        let (mut joins, mut loads, mut made) = (vec![], vec![], vec![]);
        while let Some(v) = work.pop_front() {
            if seen.contains(&v) || seen.len() > NEAR {
                continue;
            }
            seen.push(v);
            match self.g.leaf_of(v) {
                Some(Leaf::Join(..)) => joins.push(v),
                Some(Leaf::Load(..)) => loads.push(v),
                Some(_) => {}
                None => {
                    let i = self.g.inst(v);
                    work.extend(&i.a[..i.op.count()]);
                    if i.op.count() > 0 {
                        made.push(v)
                    }
                }
            }
        }
        joins.extend(loads);
        joins.truncate(ASKED);
        made.truncate(MADE);
        (joins, made)
    }

    /// Where calculated values are held: at the end of what is followed, or at the start of the node
    /// behind the one that calculates them. A loop with one way out leaves its sum like that, and an
    /// interpreter puts everything down before it goes on.
    fn held(&mut self, r: &Run, all: Vec<Val>) -> Vec<(Val, Option<u32>, Slot)> {
        let top = self.nodes[r.n as usize].at.1;
        let mut out = vec![];
        for v in all {
            if let Some(slot) = self.holder(&r.s, v) {
                out.push((v, None, slot));
                continue;
            }
            let code = self.cover.get(&(self.g.inst(v).from, top));
            let nodes = code.and_then(|c| self.at.get(c)).cloned().unwrap_or_default();
            // the last ones are the closest, in most cases
            let behind = nodes.into_iter().rev().take(BEFORE).flat_map(|n| self.nodes[n as usize].outs.clone());
            for to in behind.map(|e| self.edges[e as usize].to).collect::<Vec<_>>() {
                let s = self.nodes[to as usize].state.clone();
                if let Some(slot) = self.holder(&s, v) {
                    out.push((v, Some(to), slot));
                    break;
                }
            }
        }
        out
    }

    /// A place that has a value in a state.
    fn holder(&mut self, s: &State, v: Val) -> Option<Slot> {
        let reg = s.r.iter().position(|x| *x == v).map(|i| Slot::Reg(i as u8));
        let size = self.g.ty(v).bytes() as u8;
        reg.or_else(|| s.written(&mut self.g, &self.shared).iter().find(|x| x.1 == v).map(|x| x.0.slot(size)))
    }

    /// The instruction of a node that left a value.
    pub(super) fn source<'x>(&'x self, r: Option<&'x Run>, n: u32, v: Val) -> Option<&'x (u64, Effect)> {
        let node = &self.nodes[n as usize];
        let all = r.filter(|r| r.n == n).map_or(&node.effects, |r| &r.effects);
        all.iter().find(|e| brings(&e.1, v)).or_else(|| brought(&node.tree, v))
    }

    /// What to ask the runs about a place. Nothing if something else goes into its value.
    fn question(&mut self, r: Option<&Run>, leaf: Val) -> Option<Asked> {
        let (n, place) = match self.g.leaf_of(leaf)? {
            Leaf::Join(n, slot) => (n, Source::Place(place_of(slot)?)),
            Leaf::Load(n, ..) => (n, Source::Load(self.source(r, n, leaf)?.0)),
            _ => return None,
        };
        let o = self.origin(r, leaf)?;
        let node = &self.nodes[n as usize];
        let (at, s) = (node.at.0, node.state.clone());
        let (known, words) = (self.known(&s), self.memory_keys(n, &s, true));
        Some(o.fill(Ask { at, place, known, words, outside: vec![], loads: vec![], always: false }))
    }

    /// The same for a calculated value that a place holds where a node starts or, without one, when the
    /// last instruction of what is followed is reached.
    fn held_question(&mut self, r: &Run, v: Val, from: Option<u32>, slot: Slot) -> Option<Asked> {
        let place = Source::Place(place_of(slot)?);
        let o = self.origin(Some(r), v)?;
        let (at, mut known) = match from {
            Some(n) => (self.nodes[n as usize].at.0, self.known(&self.nodes[n as usize].state)),
            None => (r.from, self.known(&r.s)),
        };
        if from.is_none() {
            // a return has moved the stack pointer already
            known.retain(|k| k.0 != 4)
        }
        let words = self.held_keys(r.n, from, std::slice::from_ref(&r.s));
        Some(o.fill(Ask { at, place, known, words, outside: vec![], loads: vec![], always: true }))
    }

    /// Registers that are constant in a state.
    fn known(&self, s: &State) -> Vec<(u8, Known)> {
        // the others mean nothing to a 32-bit program
        let own = if self.g.b.f.bits == 64 { 16 } else { 8 };
        (0..own).filter_map(|i| Some((i as u8, self.holds(s.r[i])?))).collect()
    }

    /// Whether no constant in a register tells two states apart.
    fn are_alike(&self, a: &State, b: &State) -> bool {
        let differ = |x: Val, y: Val| x != y && self.holds(x).zip(self.holds(y)).is_some_and(|(p, q)| p != q);
        !a.r.iter().zip(&b.r).any(|(x, y)| differ(*x, *y))
    }

    /// Constants of a state in memory that tell the copies of a node apart. At its start (`starts`) only those
    /// copies matter that no register tells apart: each new question means to repeat the calls.
    fn memory_keys(&mut self, n: u32, s: &State, starts: bool) -> Vec<(Loc, Known)> {
        let own = &self.nodes[n as usize];
        let others = self.at.get(&own.at).into_iter().flatten().filter(|m| **m != n).map(|m| &self.nodes[*m as usize]);
        let alike: Vec<_> = others.filter(|x| !starts || self.are_alike(&x.state, s)).take(COPIES).collect();
        if alike.is_empty() {
            return vec![];
        }
        // a new copy gets its keys when what follows is known, the others have them already
        let slots = alike.into_iter().chain([own]).flat_map(|x| x.strong.iter().chain(&x.weak));
        let slots: BTreeSet<Slot> = slots.copied().collect();
        let mut out = vec![];
        for slot in slots.into_iter().filter(|k| matches!(k, Slot::Stack(..) | Slot::Private(..))) {
            let Some(v) = s.get(&mut self.g, &self.shared, slot) else { continue };
            out.extend(place_of(slot).zip(self.holds(v)))
        }
        out
    }

    /// The same where a place holds a calculated value, see [`Walk::held_question`]. The last instruction of a
    /// node has not run there, so only what stays the same from its start to all of its `ends` counts.
    fn held_keys(&mut self, n: u32, from: Option<u32>, ends: &[State]) -> Vec<(Loc, Known)> {
        let at = from.unwrap_or(n);
        let start = self.nodes[at as usize].state.clone();
        let mut words = self.memory_keys(at, &start, from.is_some());
        if from.is_none() {
            for s in ends {
                let end = self.memory_keys(n, s, false);
                words.retain(|w| end.contains(w))
            }
        }
        words
    }

    /// The constants in memory that an answer relied on, and those of keys that were found since then.
    fn held_keys_now(&mut self, p: &Pin) -> Vec<(Loc, Known)> {
        let outs = &self.nodes[p.by as usize].outs;
        let ends: Vec<State> = outs.iter().map(|e| self.edges[*e as usize].state.clone()).collect();
        // without a way on nothing shows what stayed
        let new = if p.from.is_none() && ends.is_empty() { vec![] } else { self.held_keys(p.by, p.from, &ends) };
        let all: BTreeSet<(Loc, Known)> = p.ask.words.iter().copied().chain(new).collect();
        all.into_iter().collect()
    }

    fn holds(&self, v: Val) -> Option<Known> {
        if v == Val::NONE {
            return None;
        }
        match (self.g.number(v), self.g.inst(v).op) {
            (Some(k), _) => Some(Known::Is(k)),
            (_, Op::Stack(a)) if is_near(a) && room_of(a).is_none() => Some(Known::Stack(a)),
            _ => None,
        }
    }

    /// Everything that goes into a value, also through the conditions that decide which way is taken
    /// to a join. Nothing if that is more than the clock and memory at addresses that depend on it.
    fn origin(&mut self, r: Option<&Run>, leaf: Val) -> Option<Origin> {
        if !matches!(self.g.ty(leaf), Ty::I8 | Ty::I16 | Ty::I32 | Ty::I64) {
            return None;
        }
        if let (Some(o), true) = (self.origins.known.get(&leaf), r.is_some()) {
            return o.clone();
        }
        let mut open = false;
        let o = self.origin_of(r, leaf, &mut open);
        if r.is_some() && !open {
            self.origins.known.insert(leaf, o.clone());
        }
        o
    }

    /// `open` is set if the node that is followed right now has something to do with it.
    fn origin_of(&mut self, r: Option<&Run>, leaf: Val, open: &mut bool) -> Option<Origin> {
        let now = r.map(|r| r.n);
        let (mut o, mut seen) = (Origin::default(), FxMap::default());
        let (mut work, mut joined) = (vec![leaf], vec![]);
        loop {
            while let Some(v) = work.pop() {
                if seen.insert(v, ()).is_some() {
                    continue;
                }
                if seen.len() > MOST {
                    return None;
                }
                match self.g.leaf_of(v) {
                    Some(Leaf::Start(_) | Leaf::After(..)) => return None,
                    Some(Leaf::Join(n, slot)) => {
                        *open |= now == Some(n);
                        for e in self.nodes[n as usize].ways.clone() {
                            work.push(self.edges[e as usize].state.get(&mut self.g, &self.shared, slot)?)
                        }
                        joined.push(n)
                    }
                    Some(Leaf::Load(n, _, at, m)) => {
                        *open |= now == Some(n);
                        // memory at a known address would be constant if it kept its value
                        if m.space != Space::Flat || self.g.number(at).is_some() || self.g.base(at).is_some() {
                            return None;
                        }
                        o.loads.insert(self.source(r, n, v)?.0);
                        work.push(at)
                    }
                    Some(Leaf::Out(at, _)) => {
                        *open |= now == Some(at);
                        let (from, Effect::Native(n, _)) = self.source(r, at, v)? else { return None };
                        if is_outside(&n.code, self.g.b.f.bits) {
                            o.outside.insert(*from);
                            o.starts.insert(at);
                        } else if n.effects.reads || n.effects.writes || n.effects.state {
                            return None;
                        }
                        work.extend(&n.args)
                    }
                    None => {
                        let i = self.g.inst(v);
                        if matches!(i.op, Op::Undef | Op::Param) {
                            return None;
                        }
                        work.extend(&i.a[..i.op.count()])
                    }
                }
            }
            if o.outside.is_empty() && o.loads.is_empty() {
                // only the choice between constants depends on something, a key tells them apart
                return None;
            }
            let Some(n) = joined.pop() else { break };
            self.find_dominators();
            work.extend(self.choices(r, n, open)?)
        }
        (!o.outside.is_empty()).then_some(o)
    }

    /// The conditions between a join and the closest node that all ways to it come from.
    fn choices(&self, r: Option<&Run>, n: u32, open: &mut bool) -> Option<Vec<Val>> {
        let top = self.origins.above.get(n as usize).copied().filter(|t| *t != u32::MAX)?;
        let (mut out, mut seen) = (vec![], FxMap::default());
        let mut work = vec![n];
        while let Some(m) = work.pop() {
            for e in &self.nodes[m as usize].ways {
                let from = self.edges[*e as usize].from;
                if seen.insert(from, ()).is_some() {
                    continue;
                }
                if seen.len() > MOST_NODES {
                    return None;
                }
                // what is followed right now is looked at again at the end
                if r.is_none_or(|r| r.n != from) {
                    decisions(&self.nodes[from as usize].tree, &mut out)
                } else {
                    *open = true
                }
                if from != top {
                    work.push(from)
                }
            }
        }
        Some(out)
    }

    /// Every way to a new node comes through the one that leads to it, as long as that is the only one.
    fn find_dominators(&mut self) {
        if self.origins.above.is_empty() {
            self.origins.above = self.dominators()
        }
        for n in self.origins.above.len()..self.nodes.len() {
            let from = self.nodes[n].ways.first().map_or(u32::MAX, |e| self.edges[*e as usize].from);
            let is_reached = self.origins.above.get(from as usize).is_some_and(|a| *a != u32::MAX);
            self.origins.above.push(if is_reached { from } else { u32::MAX })
        }
    }

    /// For each node the closest one that every way to it comes through.
    fn dominators(&self) -> Vec<u32> {
        let mut place = vec![u32::MAX; self.nodes.len()];
        let (mut list, mut work) = (vec![], vec![(0u32, 0usize)]);
        place[0] = 0;
        while let Some((n, i)) = work.last_mut() {
            match self.nodes[*n as usize].outs.get(*i) {
                Some(e) => {
                    *i += 1;
                    let to = self.edges[*e as usize].to;
                    if place[to as usize] == u32::MAX {
                        place[to as usize] = 0;
                        work.push((to, 0))
                    }
                }
                None => {
                    list.push(*n);
                    work.pop();
                }
            }
        }
        list.reverse();
        list.iter().enumerate().for_each(|(i, n)| place[*n as usize] = i as u32);
        let mut above = vec![u32::MAX; self.nodes.len()];
        above[0] = 0;
        let mut changed = true;
        while std::mem::take(&mut changed) {
            for n in &list[1..] {
                let mut new = u32::MAX;
                for e in &self.nodes[*n as usize].ways {
                    let mut p = self.edges[*e as usize].from;
                    if above[p as usize] == u32::MAX {
                        continue;
                    }
                    if new == u32::MAX {
                        new = p;
                        continue;
                    }
                    while p != new {
                        while place[p as usize] > place[new as usize] {
                            p = above[p as usize]
                        }
                        while place[new as usize] > place[p as usize] {
                            new = above[new as usize]
                        }
                    }
                }
                if new != above[*n as usize] {
                    above[*n as usize] = new;
                    changed = true
                }
            }
        }
        above
    }
}

#[cfg(test)]
mod tests {
    use crate::world::{Plain, Setup};
    use crate::*;
    use pretend_ssa::text::print;
    use std::sync::Mutex;

    /// The clock chooses one of eight blocks, and `jmp rax` goes 1 byte too far for a sum that is too
    /// large by one. Behind it the function returns its first argument times 7. In the second function
    /// the sum is only made if the argument is not 0, in the third one the caller gives the memory.
    const CODE: &str = concat!(
        "0f3101d083e0074c8d04c50000300041b940003000450fb7104d01d1410fb74802458b580485c9741cb8c59d0000450fb611",
        "4431d069c09301000149ffc1ffc975ec4129c3488d05070000004a8d4418ffffe06bc707c3cccccccccccccccccc0f3101d0",
        "83e0074c8d04c50000300041b940003000450fb7104d01d1410fb74802458b580485ff742085c9741cb8c59d0000450fb611",
        "4431d069c09301000149ffc1ffc975ec4129c3488d05070000004a8d4418ffffe06bc707c3cccccccccc0f3101d083e0074c",
        "8d04c5000030004989f1450fb7104d01d1410fb74802458b580485c9741cb8c59d0000450fb6114431d069c09301000149ff",
        "c1ffc975ec4129c3488d05070000004a8d4418ffffe06bc707c3cccccccccccccccccccccccc",
    );
    const AT: u64 = 0x10_0000;
    const NUMBERS: u64 = 0x30_0000;
    /// Where the sum is complete in each function.
    const BEHIND: [u64; 3] = [AT + 0x45, AT + 0xa9, AT + 0x102];
    /// The jump in the first one, whose target comes from the sum.
    const JUMP: u64 = AT + 0x51;
    const TARGET: u64 = AT + 0x53;
    const SAME: Steady = Steady::Same { value: 1, times: 3, clocks: 32 };

    /// What the runs show, what every code shows that is started by itself, and what was asked.
    struct Shows {
        w: Plain,
        runs: Box<dyn Fn(&Ask) -> Steady + Sync>,
        alone: Steady,
        asked: Mutex<Vec<Ask>>,
    }

    impl World for Shows {
        fn bits(&self) -> u32 {
            64
        }
        fn windows(&self) -> bool {
            false
        }
        fn area(&self, at: u64) -> Area {
            self.w.area(at)
        }
        fn code(&self, at: u64, to: &mut [u8]) -> usize {
            self.w.code(at, to)
        }
        fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
            self.w.fixed(at, to)
        }
        fn private(&self, _: u64, _: &mut [u8]) -> bool {
            false
        }
        fn import(&self, _: u64) -> Option<u64> {
            None
        }
        fn abi(&self, _: u64) -> Option<pretend_ssa::Abi> {
            None
        }
        fn steady(&self, all: &[Ask]) -> Vec<Steady> {
            self.asked.lock().unwrap().extend(all.iter().cloned());
            all.iter().map(|a| (self.runs)(a)).collect()
        }
        fn steady_from(&self, _: &Setup, all: &[Ask]) -> Vec<Steady> {
            vec![self.alone; all.len()]
        }
    }

    /// Eight entries with the distance of a block, its length and its sum, and the blocks behind them.
    fn numbers(lengths: [u8; 2], distance: usize) -> Vec<u8> {
        let mut all: Vec<u8> = (0..0x100).map(|i: u32| (i.wrapping_mul(0x9e37_79b1) >> 13) as u8).collect();
        for i in 0..8 {
            let (at, n) = (i * distance, lengths.get(i).map_or(5 + i, |n| *n as usize));
            let sum = |s: u32, b: &u8| (s ^ *b as u32).wrapping_mul(0x100_0193);
            let sum = if n == 0 { 0 } else { all[0x40 + at..][..n].iter().fold(0x9dc5, sum) };
            all[8 * i..8 * i + 4].copy_from_slice(&[at as u8, 0, n as u8, 0]);
            all[8 * i + 4..8 * i + 8].copy_from_slice(&(sum + 1).to_le_bytes())
        }
        all
    }

    /// One block is empty and one has a single byte, so that every way exists.
    fn follow(at: u64, answer: Steady) -> (Recovered, Vec<Ask>) {
        follow_with(at, answer, numbers([0, 1], 17))
    }

    fn follow_with(at: u64, answer: Steady, numbers: Vec<u8>) -> (Recovered, Vec<Ask>) {
        // only what the sum leaves behind the loop is always the same, and the target made of it
        let runs = move |a: &Ask| match (a.place, answer) {
            (Source::Place(Loc::Spot(Spot::Reg(0))), Steady::Same { times, clocks, .. }) if a.at == JUMP => {
                Steady::Same { value: TARGET, times, clocks }
            }
            (Source::Place(Loc::Spot(Spot::Reg(11))), same) if a.at == JUMP || BEHIND.contains(&a.at) => same,
            _ => Steady::Differs,
        };
        recovered(CODE, vec![(NUMBERS, numbers, Area::None, true)], at, Box::new(runs), Steady::Unknown)
    }

    fn recovered(
        code: &str,
        mut parts: Vec<(u64, Vec<u8>, Area, bool)>,
        at: u64,
        runs: Box<dyn Fn(&Ask) -> Steady + Sync>,
        alone: Steady,
    ) -> (Recovered, Vec<Ask>) {
        let code = (0..code.len() / 2).map(|i| u8::from_str_radix(&code[2 * i..2 * i + 2], 16).unwrap()).collect();
        parts.push((AT, code, Area::Hidden, true));
        let w = Shows { w: Plain { bits: 64, windows: false, parts }, runs, alone, asked: Mutex::default() };
        let r = recover(&w, at, &Options { most_blocks: 11_000, ..Options::default() }).unwrap();
        (r, w.asked.into_inner().unwrap())
    }

    #[test]
    fn sum_that_is_always_the_same() {
        let (r, asked) = follow(AT, SAME);
        assert!(r.open.is_empty(), "{:?}\n{asked:?}\n{}", r.open, print(&r.f));
        assert_eq!(r.checks, [Check { at: JUMP, value: TARGET, times: 3, clocks: 32, memory: true }]);
        assert!(r.f.notes.iter().any(|n| n.contains("is read from the clock at 0x100000")), "{:?}", r.f.notes);
        assert!(asked.iter().all(|a| a.outside == [AT]), "{asked:?}");
        assert!(asked.iter().any(|a| a.loads.len() == 4), "{asked:?}")
    }

    #[test]
    fn sum_behind_a_loop_with_one_way_out() {
        let (r, asked) = follow_with(AT, SAME, numbers([9, 9], 17));
        assert!(r.open.is_empty(), "{:?}\n{asked:?}\n{}", r.open, print(&r.f));
        assert_eq!(r.checks, [Check { at: JUMP, value: TARGET, times: 3, clocks: 32, memory: true }]);
        let (r, _) = follow_with(AT, Steady::Differs, numbers([9, 9], 17));
        assert!(r.checks.is_empty() && r.open.len() == 1, "{:?}", r.open)
    }

    /// The address in such a loop is a constant in every round, but nothing tells when it ends.
    #[test]
    fn sum_of_one_block_whose_length_is_not_known() {
        let (r, asked) = follow_with(AT, SAME, numbers([9, 9], 0).repeat(0x80));
        assert!(r.open.is_empty(), "{:?}\n{asked:?}\n{}", r.open, print(&r.f));
        assert_eq!(r.checks, [Check { at: JUMP, value: TARGET, times: 3, clocks: 32, memory: true }])
    }

    #[test]
    fn target_that_changes_with_the_clock() {
        let (r, _) = follow(AT, Steady::Differs);
        assert!(r.checks.is_empty());
        assert!(r.open.len() == 1 && r.open[0].why.contains("changes with the clock"), "{:?}", r.open)
    }

    #[test]
    fn what_arguments_decide_is_never_taken_from_a_run() {
        for at in [AT + 0x60, AT + 0xc0] {
            let (r, asked) = follow(at, SAME);
            assert!(r.checks.is_empty() && r.open.len() == 1, "{:?} {:?}\n{}", r.checks, r.open, print(&r.f));
            assert!(!asked.iter().any(|a| BEHIND.contains(&a.at)), "{asked:?}");
            for lengths in [[0, 9], [9, 9]] {
                let (r, _) = follow_with(at, SAME, numbers(lengths, 17));
                assert!(r.checks.is_empty() && r.open.len() == 1, "{:?} {:?}\n{}", r.checks, r.open, print(&r.f))
            }
        }
    }

    /// The clock chooses one of eight addresses in memory that may change, and the code goes on there. The
    /// function returns its first argument times 7.
    const CHOOSES: &str = "0f3183e007488b04c500003000ffe06bc707c3";

    #[test]
    fn a_value_that_too_few_clocks_lead_to_is_no_constant() {
        let to = AT + 15;
        let started = |value| Steady::Same { value, times: 0, clocks: 8 };
        let of = |times, clocks| Some(Check { at: AT, value: to, times, clocks, memory: true });
        for (clocks, alone, want) in [
            (0, Steady::Unknown, None),
            (3, Steady::Unknown, None),
            (4, Steady::Unknown, of(2, 4)),
            // code that is started by itself can settle it in both ways
            (0, started(to), of(0, 8)),
            (0, started(to + 1), None),
        ] {
            let runs = move |a: &Ask| match a.place {
                Source::Load(at) if at == AT + 5 => Steady::Same { value: to, times: 2, clocks },
                _ => Steady::Unknown,
            };
            let numbers = vec![(NUMBERS, vec![0; 0x40], Area::None, false)];
            let (r, _) = recovered(CHOOSES, numbers, AT, Box::new(runs), alone);
            assert_eq!(r.checks, Vec::from_iter(want), "{clocks} {alone:?}");
            assert_eq!(r.open.len(), want.is_none() as usize, "{clocks} {alone:?} {:?}", r.open);
            let differs = r.open.iter().any(|o| o.why.contains("changes with the clock"));
            assert_eq!(differs, alone == started(to + 1), "{:?}", r.open)
        }
    }

    /// The same choice in code that is reached twice. The registers are the same both times, only a word on the
    /// stack tells how often: with 1 it goes back once more, and with 2 it returns the first argument times 7.
    const TWICE: &str = concat!(
        "6a01",                 // push 1
        "4889f84889f9",         // mov rax, rdi / mov rcx, rdi
        "0f3183e007",           // rdtsc / and eax, 7
        "488b04c500003000ffe0", // mov rax, [rax*8 + numbers] / jmp rax
        "59ff24cd00004000",     // pop rcx / jmp [rcx*8 + ways]
        "6a024889f84889f9ebdf", // push 2 / mov rax, rdi / mov rcx, rdi / jmp to rdtsc
        "596bc707c3",           // pop rcx / imul eax, edi, 7 / ret
        "8d4701c3",             // lea eax, [rdi + 1] / ret
    );
    const WAYS: u64 = 0x40_0000;
    const CLOCK: u64 = AT + 8;
    const GOES_BACK: u64 = AT + 23;
    const AGAIN: u64 = AT + 31;
    const LEAVES: u64 = AT + 41;
    const WRONG: u64 = AT + 46;

    fn twice(code: &str, second: Steady) -> (Recovered, Vec<Ask>) {
        let runs = move |a: &Ask| {
            let is_second =
                a.words.contains(&(Loc::Stack(-8, 8), Known::Is(2))) || a.known.contains(&(1, Known::Is(2)));
            match a.place {
                Source::Load(at) if at == CLOCK + 5 && is_second => second,
                Source::Load(at) if at == CLOCK + 5 => Steady::Same { value: GOES_BACK, times: 3, clocks: 32 },
                _ => Steady::Unknown,
            }
        };
        let ways = [0, AGAIN, WRONG].map(u64::to_le_bytes).concat();
        let parts = vec![(NUMBERS, vec![0; 0x40], Area::None, false), (WAYS, ways, Area::None, true)];
        recovered(code, parts, AT, Box::new(runs), Steady::Unknown)
    }

    #[test]
    fn copies_have_their_own_answers() {
        let first = Check { at: CLOCK, value: GOES_BACK, times: 3, clocks: 32, memory: true };
        // pop rcx / push rcx / nop: a register tells them apart as well, and nothing else has to be asked
        for (code, in_register) in [(TWICE.to_string(), false), (TWICE.replace("4889f9", "595190"), true)] {
            // no run came to the second copy
            let (r, asked) = twice(&code, Steady::Unknown);
            assert_eq!((&r.checks[..], r.open.len()), (&[first][..], 1), "{asked:?}\n{}", print(&r.f));
            assert_eq!(asked.iter().all(|a| a.words.is_empty()), in_register, "{asked:?}");
            let (r, asked) = twice(&code, Steady::Same { value: LEAVES, times: 1, clocks: 32 });
            assert_eq!(r.checks, [first, Check { value: LEAVES, times: 1, ..first }], "{asked:?}\n{}", print(&r.f));
            assert!(r.open.is_empty(), "{:?}\n{}", r.open, print(&r.f))
        }
    }

    /// Two ways to the same choice that only differ in a word on the stack. It goes on where a number from
    /// memory says, plus 1, and from there where that word says.
    const MEETS: &str = concat!(
        "85ff7404",         // test edi, edi / je to push 2
        "6a01eb02",         // push 1 / jmp to rdtsc
        "6a02",             // push 2
        "0f3183e007",       // rdtsc / and eax, 7
        "488b04c500003000", // mov rax, [rax*8 + numbers]
        "4883c001ffe0",     // add rax, 1 / jmp rax
        "59ff24cd00004000", // pop rcx / jmp [rcx*8 + ways]
        "c389f8c3",         // ret / mov eax, edi / ret
    );

    #[test]
    fn a_calculated_target_only_counts_for_the_copy_that_the_runs_came_to() {
        let (jump, behind) = (AT + 27, AT + 29);
        // one of them is followed first, when nothing shows yet that there are two
        for never in [1, 2] {
            let runs = move |a: &Ask| {
                let is_never = a.words.contains(&(Loc::Stack(-8, 8), Known::Is(never)));
                match a.place {
                    Source::Place(Loc::Spot(Spot::Reg(0))) if a.at == jump && !is_never => {
                        Steady::Same { value: behind, times: 1, clocks: 32 }
                    }
                    _ => Steady::Unknown,
                }
            };
            let ways = [0, AT + 37, AT + 38].map(u64::to_le_bytes).concat();
            let parts = vec![(NUMBERS, vec![0; 0x40], Area::None, false), (WAYS, ways, Area::None, true)];
            let (r, asked) = recovered(MEETS, parts, AT, Box::new(runs), Steady::Unknown);
            let check = Check { at: jump, value: behind, times: 1, clocks: 32, memory: true };
            assert_eq!((&r.checks[..], r.open.len()), (&[check][..], 1), "{never} {asked:?}\n{}", print(&r.f))
        }
    }
}
