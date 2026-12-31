//! How far an address on the stack leads that was rounded, has an index or differs between ways. That depends
//! on all ways to a loop, so what an address was taken for is compared again when they are known.

use super::value::{end_of, first_of, room_of, Leaf, Slot, Values, FAR};
use super::{is_open, Again, Effect, Point, Run, Walk};
use crate::Area;
use pretend_core::code::FxMap;
use pretend_ssa::{Op, Space, Ty, Val};
use std::collections::{BTreeMap, BTreeSet};

/// The largest distance below the constant part of an address that counts at once. Everything else may
/// only seem to be possible until a key is found.
const NEAR: i64 = 1 << 12;
/// How often the nodes are followed again because of lower places.
const MOST_SINKS: u32 = 64;
/// How often the ways to loops are looked at before the nodes are followed again.
const MOST_ROUNDS: u32 = 64;
/// Operations between an address and the one that it is made of.
const MOST_STEPS: usize = 64;
/// Values that are looked at to find out whether a number in memory is made smaller.
const MOST_PARTS: usize = 1 << 12;
/// Bytes of the largest value.
const WIDEST: i64 = 64;

/// Places of the stack and the values that are stored there.
type Stored = BTreeSet<(i64, Val)>;

/// The part of the stack that an address leads to, and where the address starts, see [`Values::starts_at`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Reach {
    pub first: i64,
    pub top: i64,
    pub lo: i64,
    pub hi: i64,
}

impl Reach {
    /// Everything that a value in memory with an address counted from `base` leads to.
    pub fn of(g: &Values, v: Val, base: i64) -> Reach {
        let starts = if g.ty(v) == g.word { g.starts_at(v) } else { None };
        let [first, top] = starts.unwrap_or([base; 2]);
        let lo = if starts.is_some() { near_low(g, v, base).unwrap_or(base) } else { base };
        Reach { first, top, lo, hi: end_of(base).max(end_of(first)).max(g.end_from(top)) }
    }
}

/// An address that is not constant, as a node used it, and the part of the stack that it was taken to lead to.
#[derive(Clone, Copy, PartialEq)]
pub struct Indexed {
    at: Val,
    reach: Reach,
}

/// The lowest place that an address leads to which is counted from `base`, unless that is far away.
pub fn near_low(g: &Values, at: Val, base: i64) -> Option<i64> {
    let low = g.span(at).map_or(base, |s| s.0.min(base));
    (base.saturating_sub(low) <= NEAR).then_some(low)
}

/// The lowest place in use with this stack pointer, in the same part of the stack as another place.
pub fn floor(g: &Values, sp: Val, at: i64) -> Option<i64> {
    let Op::Stack(mut low) = g.inst(sp).op else { return None };
    while room_of(low) != room_of(at) {
        low = g.rooms.get(room_of(low)?)?.under
    }
    Some(low)
}

/// The addresses that differ between ways and that one is made of, and whether something that is not
/// constant is subtracted from them.
fn sources(g: &Values, v: Val) -> Vec<(Val, bool)> {
    let (mut all, mut work) = (vec![], vec![(v, false)]);
    for _ in 0..MOST_STEPS {
        let Some((v, down)) = work.pop() else { break };
        let i = g.inst(v);
        let on = |n: usize| g.base(i.a[n]).is_some();
        match i.op {
            Op::Param => all.push((v, down)),
            Op::Sub if on(0) => work.push((i.a[0], down || g.number(i.a[1]).is_none())),
            Op::Add | Op::And | Op::Or => {
                if let Some(n) = (0..2).find(|n| on(*n)) {
                    let is_negated = i.op == Op::Add && matches!(g.inst(i.a[1 - n]).op, Op::Neg | Op::Not);
                    work.push((i.a[n], down || is_negated))
                }
            }
            Op::Select => work.extend((1..3).filter(|n| on(*n)).map(|n| (i.a[n], down))),
            _ => {}
        }
    }
    all
}

fn leads_to(links: &FxMap<Val, Vec<Val>>, from: Val, to: Val) -> bool {
    let (mut seen, mut work) = (BTreeSet::new(), vec![from]);
    while let Some(v) = work.pop() {
        if v == to {
            return true;
        }
        if seen.insert(v) {
            work.extend(links.get(&v).into_iter().flatten())
        }
    }
    false
}

impl Walk<'_> {
    /// The part of the stack that an address leads to at a node, as far as that is known.
    pub(super) fn reach_at(&mut self, r: &mut Run, at: Val, base: i64) -> Reach {
        let [first, top] = self.g.starts_at(at).unwrap_or([base; 2]);
        // what a loop takes from it only counts once all ways are known, because only then the words are known that decide
        // where the code goes
        let lo = near_low(&self.g, at, base).unwrap_or(base).saturating_add(first.saturating_sub(base).max(0));
        let hi = end_of(base).max(end_of(first));
        let (lo, hi) = self.lows.get(&(r.n, base)).map_or((lo, hi), |l| (lo.min(l.0), hi.max(l.1)));
        let reach = Reach { first, top, lo, hi };
        let new = Indexed { at, reach };
        if !r.indexed.contains(&new) {
            r.indexed.push(new)
        }
        reach
    }

    /// Lets others see what an address leads to that is not constant or that something unknown receives, which `gives`
    /// tells. In hidden code that is often so only until a key brings its position back, so it takes effect at the
    /// end.
    pub(super) fn share_reach(&mut self, r: &mut Run, x: Reach, gives: bool) -> Result<(), Again> {
        r.wild = true;
        if self.w.area(r.from) == Area::Hidden {
            r.shares.push((x, gives));
            return Ok(());
        }
        if gives {
            self.give(x.first)
        }
        let mut new = false;
        for (lo, hi) in self.pieces(x) {
            new |= self.share_words(r, lo, hi)
        }
        if new {
            return self.all_again();
        }
        Ok(())
    }

    /// What others see of such a part. The address counts upward from where it starts. Below that, and between two
    /// parts of the stack, words that decide where the code goes are only used by their own address.
    pub(super) fn pieces(&self, x: Reach) -> Vec<(i64, i64)> {
        let mut all = self.without_keys(x.lo, x.first.min(x.hi));
        let (from, end) = (x.lo.max(x.first), end_of(x.first));
        if x.top <= end || x.hi <= end {
            all.push((from, x.hi))
        } else {
            all.push((from, end));
            all.extend(self.without_keys(end, x.top.min(x.hi)));
            all.push((x.top, x.hi))
        }
        all.retain(|(lo, hi)| lo < hi);
        all
    }

    /// Lets others see everything in use that is below an address.
    pub(super) fn share_down(&mut self, r: &mut Run, at: Val) -> Result<(), Again> {
        for (_, b) in self.g.bases_in(at) {
            let lo = self.end_of_use(r.s.r[4], 0, b);
            self.share_reach(r, Reach { first: b, top: b, lo, hi: b }, false)?
        }
        Ok(())
    }

    fn without_keys(&self, lo: i64, hi: i64) -> Vec<(i64, i64)> {
        let (mut all, mut from) = (vec![], lo);
        if lo < hi {
            for (a, b) in self.decisive.range(..(hi, i64::MIN)) {
                if *a > from {
                    all.push((from, *a))
                }
                from = from.max(*b)
            }
        }
        if from < hi {
            all.push((from, hi))
        }
        all
    }

    /// The code of all ends that are not known.
    pub(super) fn open_ends(&self) -> BTreeSet<Point> {
        self.nodes.iter().filter(|n| !n.dead && is_open(&n.tree)).map(|n| n.at).collect()
    }

    /// Looks at the addresses with an index again. Returns whether one leads further than it seemed.
    pub(super) fn sink(&mut self) -> bool {
        self.trusted.clear();
        self.note_starts();
        let mut any = self.sink_joined();
        for n in 0..self.nodes.len() as u32 {
            if self.nodes[n as usize].dead {
                continue;
            }
            for x in self.nodes[n as usize].indexed.clone() {
                let Some(base) = self.g.base(x.at) else { continue };
                let [first, top] = self.g.starts_at(x.at).unwrap_or([base; 2]);
                let (lo, hi) = (self.lowest(n, x.at, base), self.highest(n, top, x.reach.hi));
                if lo >= x.reach.lo && hi <= x.reach.hi && first >= x.reach.first {
                    continue;
                }
                if self.sinks >= MOST_SINKS {
                    self.trust(n);
                    continue;
                }
                let part = self.lows.entry((n, base)).or_insert((lo, hi));
                *part = (part.0.min(lo), part.1.max(hi));
                self.nodes[n as usize].again = true;
                self.dirty.insert(n);
                any = true
            }
        }
        if any {
            self.sinks += 1;
            let nodes = self.nodes.iter().filter(|n| !n.dead).flat_map(|n| &n.strong);
            let keys = nodes.chain(self.states.values().flatten()).filter_map(|s| match s {
                Slot::Stack(a, n) => Some(self.words(*a, *a + *n as i64)),
                _ => None,
            });
            let keys: Vec<(i64, i64)> = keys.collect();
            self.decisive.extend(keys)
        }
        any
    }

    /// Takes note of how far below zero an index gets that a loop makes smaller. The way back agrees with the
    /// start of the loop, where the index already differs, so its value was never joined. For one that is only in
    /// memory, what the function itself stores there counts.
    fn note_starts(&mut self) {
        let nodes = self.nodes.iter().filter(|n| !n.dead);
        let mut work: Vec<Val> = nodes.flat_map(|n| n.indexed.iter().map(|x| x.at)).collect();
        let (mut seen, mut all, mut any) = (BTreeSet::new(), vec![], false);
        let mut stored: Option<Stored> = None;
        let mut lower_places: BTreeMap<(i64, i64), bool> = BTreeMap::new();
        while let Some(v) = work.pop() {
            if !seen.insert(v) {
                continue;
            }
            let from = match self.g.leaf_of(v) {
                Some(Leaf::Join(n, slot)) => self.from_ways(n, slot),
                Some(Leaf::Load(n, ..)) => {
                    let Some(place) = self.slot_of(v) else { continue };
                    let stored = stored.get_or_insert_with(|| self.stored());
                    if *lower_places.entry(place).or_insert_with(|| self.gets_lower(n, place, stored)) {
                        self.g.starts_anywhere(v)
                    }
                    self.from_stores(place, stored)
                }
                _ => {
                    let i = self.g.inst(v);
                    work.extend(&i.a[..i.op.count()]);
                    continue;
                }
            };
            for x in from {
                any |= self.g.starts_from(v, x);
                all.push((v, x));
                work.push(x)
            }
        }
        // what was found last is what the others are made of
        for _ in 0..MOST_ROUNDS {
            if !std::mem::take(&mut any) {
                break;
            }
            for &(v, x) in all.iter().rev() {
                any |= self.g.starts_from(v, x)
            }
        }
    }

    /// What a place has on the ways to a node.
    fn from_ways(&mut self, n: u32, slot: Slot) -> Vec<Val> {
        if self.nodes[n as usize].dead {
            return vec![];
        }
        let ways = self.nodes[n as usize].ways.iter();
        ways.filter_map(|e| self.edges[*e as usize].state.get(&mut self.g, &self.shared, slot)).collect()
    }

    /// The place of the stack that a number was loaded from.
    fn slot_of(&self, v: Val) -> Option<(i64, i64)> {
        let Some(Leaf::Load(_, _, at, m)) = self.g.leaf_of(v) else { return None };
        match self.g.inst(at).op {
            Op::Stack(a) if m.space == Space::Flat && self.g.ty(v).is_int() => {
                Some((a, a.saturating_add(self.g.ty(v).bytes() as i64)))
            }
            _ => None,
        }
    }

    /// Everything that the function stores at constant places of the stack that others can reach.
    fn stored(&self) -> Stored {
        let effects = self.nodes.iter().filter(|n| !n.dead).flat_map(|n| &n.effects);
        let stores = effects.filter_map(|(_, e)| match e {
            Effect::Store(m, at, v) if m.space == Space::Flat => match self.g.inst(*at).op {
                Op::Stack(a) => Some((a, *v)),
                _ => None,
            },
            _ => None,
        });
        stores.collect()
    }

    /// What the function stores in a place, as far as a single store writes all of it.
    fn from_stores(&mut self, (lo, hi): (i64, i64), stored: &Stored) -> Vec<Val> {
        let Some(ty) = Ty::of_bytes((hi - lo) as u32) else { return vec![] };
        let near = stored.range((lo.saturating_sub(WIDEST), Val(0))..=(lo, Val::NONE));
        let whole = near.filter(|(a, v)| a.saturating_add(self.g.ty(*v).bytes() as i64) >= hi);
        let whole: Vec<(i64, Val)> = whole.copied().collect();
        whole.into_iter().map(|(a, v)| self.g.lane(v, (lo - a) as u32, ty)).collect()
    }

    /// Whether the function stores in a place what was there before, with something taken from it. A loop may do
    /// that in every round, and nothing shows where it ends.
    fn gets_lower(&mut self, n: u32, place: (i64, i64), stored: &Stored) -> bool {
        let mut work: Vec<(Val, bool)> = self.from_stores(place, stored).into_iter().map(|x| (x, false)).collect();
        let mut seen = BTreeSet::new();
        while let Some((v, down)) = work.pop() {
            if !seen.insert((v, down)) {
                continue;
            }
            if seen.len() > MOST_PARTS {
                self.trust(n);
                return false;
            }
            let from = match (self.g.leaf_of(v), self.slot_of(v)) {
                (_, Some((lo, hi))) if down && lo < place.1 && place.0 < hi => return true,
                (_, Some(place)) => self.from_stores(place, stored),
                (Some(Leaf::Join(n, slot)), _) => self.from_ways(n, slot),
                _ => {
                    work.extend(self.g.counts_from(v).into_iter().map(|(x, less)| (x, down || less)));
                    continue;
                }
            };
            work.extend(from.into_iter().map(|x| (x, down)))
        }
        false
    }

    /// The same as [`Walk::sink`] for addresses that differ between ways, whose places only follow from those
    /// of the ways.
    fn sink_joined(&mut self) -> bool {
        let mut all: Vec<Val> = self.g.bases.keys().copied().collect();
        all.sort_unstable();
        let mut links: FxMap<Val, Vec<Val>> = FxMap::default();
        let (mut ways, mut falls) = (vec![], vec![]);
        for v in all {
            let Some(Leaf::Join(n, slot)) = self.g.leaf_of(v) else { continue };
            // nothing below the stack pointer itself is in use
            if self.nodes[n as usize].dead || slot == Slot::Reg(4) {
                continue;
            }
            for e in self.nodes[n as usize].ways.clone() {
                let s = &self.edges[e as usize].state;
                let sp = s.r[4];
                let Some(x) = s.get(&mut self.g, &self.shared, slot) else { continue };
                if self.g.base(x).is_none() {
                    continue;
                }
                let from = sources(&self.g, x);
                for &(from, down) in &from {
                    links.entry(v).or_default().push(from);
                    if down {
                        falls.push((v, from, sp))
                    }
                }
                let from: Vec<Val> = from.into_iter().map(|f| f.0).collect();
                ways.push((v, x, sp, from))
            }
        }
        let mut any = false;
        for (v, from, sp) in falls {
            // what a loop subtracts in every round has no limit, although a single time only leads back
            if leads_to(&links, from, v) {
                any |= self.lower_joined(v, i64::MIN, sp)
            }
        }
        for _ in 0..MOST_ROUNDS {
            let mut more = false;
            for (v, x, sp, from) in &ways {
                let low = self.g.span(*x).map_or(i64::MAX, |s| s.0);
                more |= self.lower_joined(*v, low, *sp);
                more |= self.g.starts_also(*v, *x, from)
            }
            any |= more;
            if !more {
                break;
            }
        }
        any
    }

    /// Lets an address that differs between ways start lower, but not below what is in use with this stack
    /// pointer.
    fn lower_joined(&mut self, v: Val, low: i64, sp: Val) -> bool {
        let (Some(had), Some(Leaf::Join(n, _))) = (self.g.base(v), self.g.leaf_of(v)) else { return false };
        let end = self.end_of_use(sp, 0, had);
        let low = low.max(end);
        if low >= had {
            return false;
        }
        if self.needs.trusts || self.sinks >= MOST_SINKS {
            self.trust(n);
            return false;
        }
        self.before_sink();
        // a loop may go on like that in every round
        let low = self.g.lower(v, had, low, Some(end + self.g.free()));
        self.g.bases.insert(v, low);
        true
    }

    /// The lowest place in use in the part of the stack that an address belongs to, after the stack pointer
    /// went down by some bytes.
    fn end_of_use(&self, sp: Val, down: i64, at: i64) -> i64 {
        let part = room_of(at);
        match floor(&self.g, sp, at) {
            Some(n) => {
                let is_there = matches!(self.g.inst(sp).op, Op::Stack(n) if room_of(n) == part);
                n.saturating_add(if is_there { down } else { 0 }).saturating_sub(self.g.free())
            }
            None => part.map_or(0, first_of) - FAR as i64 / 2,
        }
    }

    /// The lowest place that an address leads to at a node when all ways are known.
    fn lowest(&mut self, n: u32, at: Val, base: i64) -> i64 {
        if let Some(low) = near_low(&self.g, at, base) {
            return low;
        }
        let node = &self.nodes[n as usize];
        let down = node.code.as_ref().map_or(0, |c| c.low);
        let end = self.end_of_use(node.state.r[4], down, base);
        let low = self.g.span(at).map_or(end, |s| s.0.max(end)).min(base);
        if low < base {
            if self.needs.trusts {
                self.trust(n);
                return base;
            }
            self.before_sink()
        }
        low
    }

    /// Where the part of the stack ends that an address leads to at a node when all ways are known, if it starts at
    /// `top` in the highest one.
    fn highest(&mut self, n: u32, top: i64, known: i64) -> i64 {
        let end = self.g.end_from(top);
        if end <= known {
            return known;
        }
        if self.needs.trusts {
            self.trust(n);
            return known;
        }
        self.before_sink();
        end
    }

    /// Takes note of code whose addresses are not followed further.
    fn trust(&mut self, n: u32) {
        let node = &self.nodes[n as usize];
        let last = node.code.as_ref().map_or(node.at.0, |c| c.last);
        self.trusted.insert(last);
    }

    /// Remembers which ends were not known before a place is shared that only a missing limit or one of the ways
    /// reaches.
    fn before_sink(&mut self) {
        if self.sunk.is_none() {
            self.sunk = Some(self.open_ends())
        }
    }

    pub(super) fn note_trusted(&mut self) {
        let list: Vec<String> = self.trusted.iter().take(4).map(|a| format!("{a:#x}")).collect();
        if !list.is_empty() {
            let more = if self.trusted.len() > list.len() { " and other places" } else { "" };
            self.notes.push(format!(
                "an address on the stack has no limit or differs between ways at {}{more}, and what is outside of the \
                 memory where it starts is expected to stay as it is",
                list.join(", ")
            ))
        }
    }
}
