//! Places that only pointers lead to, such as the registers of an interpreter in a structure: one load in front
//! of a loop instead of one in each round, one store behind it, and stores that are overwritten in other blocks.

use super::cycles::{inside, Cycles};
use super::{slot, split, Fill, Forward, Id, Node, Point, Wish, LONG};
use crate::edit::{Addr, Root};
use crate::places::{Event, Hit, Place, Places, What, AREA, FRAME};
use crate::Settings;
use pretend_core::code::FxMap;
use pretend_ssa::shape::{Loop, Shape};
use pretend_ssa::{Bb, Effects, Func, Mem, Op, Space, Ty, Val, ENTRY};

/// Blocks on the ways to a place where a load or store has to be allowed.
const FAR: usize = 256;
/// Loads in front of loops, and how often useless ones are looked for.
const MOST_LOADS: usize = 256;
const MOST_TRIES: u32 = 4;
/// Places of one loop that are written behind it, and its ways out.
const MOST_PLACES: usize = 64;
const MOST_OUTS: usize = 64;
/// Accesses that are looked at for one loop, and accesses and blocks for all stores that later ones overwrite.
const MOST_STEPS: usize = 1 << 22;

/// Whether the address of a place can be calculated again elsewhere.
fn is_plain(q: &Place) -> bool {
    let one = q.addr.root == Root::None || q.addr.var == Val::NONE;
    q.space == Space::Flat && one && !matches!(q.addr.root, Root::Area(_)) && !q.is_in(AREA)
}

/// A load that goes in front of a loop.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Early {
    pub place: Place,
    pub from: Bb,
    pub head: Bb,
    /// It is not allowed on the other ways out of the block in front.
    pub alone: bool,
}

#[derive(Default)]
pub struct Loads {
    /// For the head of a loop its places, 1 if it loads them, 2 if it stores to them.
    used: FxMap<Bb, FxMap<(Addr, i64), u8>>,
    refused: Vec<(Place, Bb)>,
    count: usize,
    tries: u32,
}

fn used(p: &Places, l: &Loop) -> FxMap<(Addr, i64), u8> {
    let mut all = FxMap::default();
    for e in l.blocks.iter().flat_map(|b| &p.events[b.0 as usize]) {
        let (q, how) = match e.what {
            What::Load(q, false) => (q, 1),
            What::Store(q, false, _) => (q, 2),
            _ => continue,
        };
        if q.space == Space::Flat {
            *all.entry((q.addr, q.size)).or_insert(0) |= how
        }
    }
    all
}

impl Forward<'_> {
    /// A load on the way into a loop, of a place that the loop loads and stores to, so that it can be a variable
    /// there. What a loop only loads stays, because others may change it.
    pub(super) fn early(&mut self, q: &Place, from: Bb, head: Bb) -> Option<Early> {
        let l = &self.c.all[self.c.at[head.0 as usize]?];
        let most = self.loads.count == MOST_LOADS || self.loads.tries == MOST_TRIES;
        if most || q.size == LONG || !is_plain(q) || inside(l, from) || self.loads.refused.contains(&(*q, head)) {
            return None;
        }
        let used = self.loads.used.entry(head).or_insert_with(|| used(&self.p, l));
        if used.get(&(q.addr, q.size)) != Some(&3) {
            return None;
        }
        let edges = self.f.edges(from);
        let ways = edges.iter().filter(|e| e.to == head).count();
        // the frame is always there, anything else only if the function uses it in any case
        let own = q.is_fixed() && !q.is_outside();
        let alone = !own && !self.is_behind(q, &[from], true);
        let others = ways < edges.len();
        if alone && (others && ways > 1 || !self.is_ahead(q, head)) {
            return None;
        }
        self.loads.count += 1;
        Some(Early { place: *q, from, head, alone: alone && others })
    }

    /// Whether every way to the end of these blocks has a store to all of a place, or a load if that is enough,
    /// with nothing behind it that lets others go on or changes which memory there is.
    fn is_behind(&self, q: &Place, blocks: &[Bb], load: bool) -> bool {
        let home = self.home.get(q.addr.var.0 as usize).copied();
        let (mut work, mut had) = (blocks.to_vec(), vec![]);
        while let Some(b) = work.pop() {
            if had.contains(&b) {
                continue;
            }
            if had.len() == FAR {
                return false;
            }
            had.push(b);
            // in front of its base there is no such place
            let first = home.filter(|h| h.0 == b.0).map(|h| h.1);
            let mut found = false;
            for e in self.p.events[b.0 as usize].iter().rev().take_while(|e| first.is_none_or(|n| e.at >= n)) {
                found = match e.what {
                    What::Store(r, false, _) => r.covers(q),
                    What::Load(r, false) => load && r.covers(q),
                    _ => false,
                };
                let x = e.around(self.f);
                if found {
                    break;
                }
                if x.writes || x.stops || x.state {
                    return false;
                }
            }
            if found {
                continue;
            }
            if b == ENTRY || first.is_some() || self.c.waits[b.0 as usize] {
                return false;
            }
            work.extend(&self.p.s.before[b.0 as usize])
        }
        true
    }

    /// Whether every way on from the start of a block comes to an access to all of a place, with nothing in front
    /// of it but accesses to other places.
    fn is_ahead(&self, q: &Place, b: Bb) -> bool {
        let (mut work, mut had) = (vec![b], vec![]);
        while let Some(b) = work.pop() {
            if had.contains(&b) {
                continue;
            }
            if had.len() == FAR {
                return false;
            }
            had.push(b);
            let mut found = false;
            for e in &self.p.events[b.0 as usize] {
                found = matches!(e.what, What::Load(r, false) | What::Store(r, false, _) if r.covers(q));
                if found {
                    break;
                }
                if e.around(self.f) != Effects::NONE {
                    return false;
                }
            }
            if found {
                continue;
            }
            let next = self.f.edges(b);
            let place = |b: Bb| self.p.s.place[b.0 as usize];
            // a loop on the way may never end
            if next.is_empty() || next.iter().any(|e| place(e.to) <= place(b)) {
                return false;
            }
            work.extend(next.iter().map(|e| e.to))
        }
        true
    }

    /// The ways into loops that need a block for a load. Nothing if there are loads that take none out of their
    /// loop, then everything has to be looked at again without them.
    pub(super) fn early_loads(&mut self, wishes: &[Wish], same: &[Id]) -> Option<Vec<(Bb, Bb)>> {
        let mut all: Vec<(Id, Early)> = vec![];
        for (i, n) in self.nodes.iter().enumerate() {
            if let Node::Early(e, known) = n {
                if self.nodes[*known as usize] == Node::Unknown && same[i] == i as Id {
                    all.push((i as Id, **e))
                }
            }
        }
        if all.is_empty() {
            return Some(vec![]);
        }
        let mut users: Vec<Vec<Id>> = vec![vec![]; self.nodes.len()];
        for (i, n) in self.nodes.iter().enumerate().filter(|x| same[x.0] == x.0 as Id) {
            let from: Vec<Id> = match n {
                Node::Join(_, ways, _) => ways.clone(),
                Node::Pieces(parts) => parts.iter().map(|p| p.2).collect(),
                _ => continue,
            };
            for w in from {
                if let Some(l) = users.get_mut(same[w as usize] as usize) {
                    l.push(i as Id)
                }
            }
        }
        let (mut ways, mut idle) = (vec![], vec![]);
        // the last load that each content depends on
        let mut had = vec![0u32; self.nodes.len()];
        for (n, (id, e)) in all.into_iter().enumerate() {
            let n = n as u32 + 1;
            let mut work = vec![id];
            while let Some(i) = work.pop() {
                if std::mem::replace(&mut had[i as usize], n) != n {
                    work.extend(&users[i as usize])
                }
            }
            let is_in = |v: Val| {
                self.c.at[e.head.0 as usize].is_some_and(|l| self.c.home(v).is_some_and(|b| inside(&self.c.all[l], b)))
            };
            let depends = |w: &&Wish| had.get(same[w.node as usize] as usize) == Some(&n);
            let mut reached = wishes.iter().filter(depends).peekable();
            if reached.peek().is_none() {
                continue;
            }
            if !reached.any(|w| w.arg.is_none() && is_in(w.v)) {
                idle.push((e.place, e.head))
            } else if e.alone && !ways.contains(&(e.from, e.head)) {
                ways.push((e.from, e.head))
            }
        }
        if idle.is_empty() {
            return Some(ways);
        }
        self.loads.refused.extend(idle);
        self.loads.tries += 1;
        self.loads.count = 0;
        None
    }
}

/// Where the last value of a place is written behind a loop.
#[derive(Clone, Copy, PartialEq)]
enum Out {
    /// In a block that only the loop leads to.
    Into(Bb),
    /// On the way from one block to another.
    Over(Bb, Bb),
}

struct Job {
    place: Place,
    ty: Ty,
    from: u64,
    stores: Vec<Val>,
    outs: Vec<(Out, Id)>,
}

/// Stores to a place in the rounds of a loop become one store on each way out. Nothing in the loop may read the
/// place, call something or wait, so all rounds can be over before others look. A store comes before each way
/// out already, so the function never writes where it did not before.
pub(super) fn behind_loops(f: &mut Func, s: &Settings) -> usize {
    if s.brake.on() || Shape::of(f).loops().is_empty() {
        return 0;
    }
    let mut l = Forward::of(f, Places::of(f, s));
    l.loads.tries = MOST_TRIES;
    let mut taken = vec![false; l.f.blocks.len()];
    let mut jobs = vec![];
    // inner loops first, those around them are looked at when this pass runs again
    for n in (0..l.c.all.len()).rev() {
        if l.c.all[n].blocks.iter().any(|b| taken[b.0 as usize]) {
            continue;
        }
        if s.brake.on() {
            break;
        }
        let mut found = l.written(n);
        if found.is_empty() {
            continue;
        }
        l.finish();
        found.retain(|j| j.outs.iter().all(|o| l.nodes[o.1 as usize] != Node::Unknown));
        if !found.is_empty() {
            l.c.all[n].blocks.iter().for_each(|b| taken[b.0 as usize] = true);
            jobs.extend(found)
        }
    }
    if jobs.is_empty() {
        return 0;
    }
    let same = l.settle(&[]);
    let mut fill = Fill::of(std::mem::take(&mut l.nodes), same, std::mem::take(&mut l.p.s.before));
    let mut gone = vec![false; f.insts.len()];
    let mut shared = vec![];
    for j in &jobs {
        j.stores.iter().for_each(|v| gone[v.0 as usize] = true);
        for (out, id) in &j.outs {
            match out {
                Out::Into(b) => {
                    let v = fill.value(f, *id, j.ty, Point::First(*b));
                    fill.store(f, j, v, Point::First(*b))
                }
                Out::Over(a, b) => {
                    let v = fill.value(f, *id, j.ty, Point::Last(*a));
                    shared.push((j, (*a, *b), v))
                }
            }
        }
    }
    fill.join(f);
    fill.insert(f, &gone);
    let mut blocks: FxMap<(Bb, Bb), Bb> = FxMap::default();
    for (j, way, v) in shared {
        let b = *blocks.entry(way).or_insert_with(|| split(f, way.0, way.1));
        fill.store(f, j, v, Point::Last(b))
    }
    fill.insert(f, &[]);
    jobs.iter().map(|j| j.stores.len()).sum()
}

impl Fill {
    fn store(&mut self, f: &mut Func, j: &Job, v: Val, at: Point) {
        let to = self.address(f, &j.place, at);
        let new = self.put(f, at, Op::Store(Mem::FLAT), j.ty, &[to, v]);
        f.insts[new.0 as usize].from = j.from
    }
}

impl Forward<'_> {
    /// The places that a loop writes and never reads, with what they hold on each way out.
    fn written(&mut self, n: usize) -> Vec<Job> {
        let l = &self.c.all[n];
        let events: Vec<&Event> = l.blocks.iter().flat_map(|b| &self.p.events[b.0 as usize]).collect();
        // a loop inside can wait for an answer to what a round stored
        let waits = l.blocks.iter().any(|b| self.c.waits[b.0 as usize]);
        if waits || events.iter().any(|e| e.around(self.f) != Effects::NONE) {
            return vec![];
        }
        let Some((outs, last)) = self.outs(l) else { return vec![] };
        let leaked = last.iter().fold(0, |o, b| o | self.p.known[b.0 as usize]);
        let listed = events.iter().any(|e| e.listed);
        let mut places: Vec<(Place, Val)> = vec![];
        for e in &events {
            let What::Store(q, false, _) = e.what else { continue };
            let varies = self.c.home(q.addr.var).is_some_and(|b| inside(l, b));
            let stays = q.is_hidden(leaked) || listed && q.is_in(FRAME);
            if varies || !is_plain(&q) || stays || places.iter().any(|x| x.0.covers(&q)) {
                continue;
            }
            places.retain(|x| !q.covers(&x.0));
            places.push((q, e.v));
            if places.len() == MOST_PLACES {
                break;
            }
        }
        if places.len() * events.len() > MOST_STEPS {
            return vec![];
        }
        let mut jobs = vec![];
        for (q, v) in places {
            let Some(stores) = only_stores(&events, &q) else { continue };
            // a loop with many ways out would only get longer
            if outs.len() > 1 + stores.len() || !self.is_behind(&q, &last, false) {
                continue;
            }
            // another store may set the other bits
            let ty = if self.f.ty(v) == Ty::I1 { slot(1) } else { self.f.ty(v) };
            jobs.push(Job { place: q, ty, from: self.f.inst(v).from, stores, outs: vec![] })
        }
        jobs.retain_mut(|j| {
            for out in &outs {
                let id = match out {
                    Out::Into(b) => self.entry(&j.place, leaked, *b),
                    Out::Over(b, _) => {
                        let end = self.p.events[b.0 as usize].len();
                        self.find(&j.place, leaked, *b, end, 0)
                    }
                };
                if id == 0 {
                    return false;
                }
                j.outs.push((*out, id))
            }
            true
        });
        jobs
    }

    /// The ways out of a loop, and the blocks that they start from.
    fn outs(&self, l: &Loop) -> Option<(Vec<Out>, Vec<Bb>)> {
        let (mut outs, mut last) = (vec![], vec![]);
        for b in &l.blocks {
            let edges = self.f.edges(*b);
            for e in edges.iter().filter(|e| !inside(l, e.to)) {
                let own = self.p.s.before[e.to.0 as usize].iter().all(|x| inside(l, *x));
                if !own && edges.iter().filter(|x| x.to == e.to).count() > 1 {
                    return None;
                }
                let out = if own { Out::Into(e.to) } else { Out::Over(*b, e.to) };
                if !outs.contains(&out) {
                    if outs.len() == MOST_OUTS {
                        return None;
                    }
                    outs.push(out)
                }
                if last.last() != Some(b) {
                    last.push(*b)
                }
            }
        }
        (!outs.is_empty()).then_some((outs, last))
    }
}

/// The stores to a place in a loop, if nothing else there can reach it.
fn only_stores(events: &[&Event], q: &Place) -> Option<Vec<Val>> {
    let mut all = vec![];
    for e in events {
        match e.what {
            What::Store(r, ..) if q.covers(&r) => all.push(e.v),
            What::Load(r, _) | What::Store(r, ..) | What::Some(r, _) if r.hits(q, e.leaked) != Hit::No => return None,
            What::Call(_) if q.is_in(FRAME) => return None,
            _ => {}
        }
    }
    Some(all)
}

/// What follows a store on every way on.
struct Behind<'a> {
    f: &'a Func,
    p: &'a Places,
    c: Cycles,
    /// The blocks from which the function can end.
    ends: Vec<bool>,
    /// The last store for which a block was looked at.
    seen: Vec<u32>,
    now: u32,
    left: usize,
}

/// More stores that later ones overwrite on every way before anything can read them. In a loop that never ends
/// others still see what was stored before it.
pub(super) fn overwritten(f: &Func, p: &Places, s: &Settings, gone: &[(Bb, Val)]) -> Vec<(Bb, Val)> {
    let base = |q: &Place| (q.space, q.addr.root, q.addr.var);
    let mut count: FxMap<(Space, Root, Val), u32> = FxMap::default();
    for e in p.events.iter().flatten() {
        if let What::Store(q, false, _) = e.what {
            *count.entry(base(&q)).or_insert(0) += !q.is_fixed() as u32
        }
    }
    let mut all = vec![];
    if count.values().all(|n| *n < 2) {
        return all;
    }
    let mut ends = vec![false; f.blocks.len()];
    let mut work: Vec<Bb> = p.s.order.iter().copied().filter(|b| f.edges(*b).is_empty()).collect();
    while let Some(b) = work.pop() {
        if !std::mem::replace(&mut ends[b.0 as usize], true) {
            work.extend(&p.s.before[b.0 as usize])
        }
    }
    let had: FxMap<Val, ()> = gone.iter().map(|x| (x.1, ())).collect();
    let mut l = Behind { f, p, c: Cycles::of(f, p), ends, seen: vec![0; f.blocks.len()], now: 0, left: MOST_STEPS };
    for b in &p.s.order {
        for (i, e) in p.events[b.0 as usize].iter().enumerate() {
            let What::Store(q, false, _) = e.what else { continue };
            let is_read = q.is_list(f) || e.listed && q.is_in(FRAME);
            if q.is_fixed() || is_read || count[&base(&q)] < 2 || had.contains_key(&e.v) {
                continue;
            }
            if l.left == 0 || s.brake.on() {
                return all;
            }
            if l.overwrites(&q, *b, i + 1, e.leaked) {
                all.push((*b, e.v))
            }
        }
    }
    all
}

impl Behind<'_> {
    /// Whether the place is written again on every way from an access of a block on, before anything reads it.
    fn overwrites(&mut self, q: &Place, b: Bb, first: usize, leaked: u8) -> bool {
        self.now += 1;
        // from there on the same address is another place
        let homes = [Some(q.addr.var), q.near.map(|n| n.0)].map(|v| v.and_then(|v| self.c.home(v)));
        let mut work = vec![(b, first)];
        while let Some((b, first)) = work.pop() {
            let k = b.0 as usize;
            if first == 0 {
                if std::mem::replace(&mut self.seen[k], self.now) == self.now {
                    continue;
                }
                if homes.contains(&Some(b)) || self.c.waits[k] || !self.ends[k] {
                    return false;
                }
            }
            let mut over = false;
            for e in &self.p.events[k][first..] {
                self.left = self.left.saturating_sub(1);
                over = matches!(e.what, What::Store(r, false, _) if r.covers(q));
                if over {
                    break;
                }
                if e.reads(self.f, q, leaked) {
                    return false;
                }
            }
            if over {
                continue;
            }
            let next = self.f.edges(b);
            self.left = self.left.saturating_sub(1 + next.len());
            if next.is_empty() || self.left == 0 {
                return false;
            }
            work.extend(next.iter().map(|e| (e.to, 0)))
        }
        true
    }
}

#[cfg(test)]
mod tests;
