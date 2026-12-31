//! Rounds of a loop after which everything is as before, or that only count. Flattened code waits that way: one part
//! looks at memory that others can reach, and chooses itself again until something is there.

use super::cycles::{inside, parts, pieces, Cycles, Seen, Stores};
use crate::edit::Addr;
use crate::places::{Event, Hit, Place, Places, What};
use pretend_core::code::FxMap;
use pretend_ssa::fold::number;
use pretend_ssa::shape::Loop;
use pretend_ssa::{Bb, Edge, End, Func, Op, Ty, Val};
use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// Steps for one loop and for all of a function. A loop that is not looked through by then counts as one that waits.
pub const MOST_FOR_ONE: usize = 1 << 19;
pub const MOST_STEPS: usize = 1 << 22;
/// Operations that are looked at for one value.
const MOST_OPS: u32 = 256;
/// Numbers that a value can be at one point, and those of one variable in all rounds.
const MOST_CHOICES: usize = 8;
const MOST_NUMBERS: usize = 1 << 12;
/// Values whose numbers are followed through rounds that are all different.
const MOST_TRIED: usize = 4;

/// The loads of a function by their values.
pub fn loads(p: &Places) -> FxMap<Val, Event> {
    p.events.iter().flatten().filter(|e| matches!(e.what, What::Load(..))).map(|e| (e.v, *e)).collect()
}

/// Stores in the loop by their blocks, each with the value if it is all that it leaves.
type Stored = FxMap<Bb, Vec<(Place, Option<Val>)>>;

/// Something that has a number from one round to the next, such as the one that tells which part comes next.
struct Kept {
    /// The parameter of the head, or the first load of the place.
    first: Val,
    at: Option<(Place, Stored)>,
    /// The blocks that get a new number for the parameter, each with its own parameter for that. The head is one.
    chain: FxMap<Bb, Val>,
    /// The code decides between several parts with it.
    decides: bool,
    /// With how many numbers it is compared, or something that is only calculated from it.
    compares: usize,
    /// Edges and blocks that set it to something that is calculated from what it was. If the code does not decide with
    /// it, the numbers are not followed there, because a counter goes through all of them.
    edges: BTreeSet<(Bb, usize)>,
    blocks: BTreeSet<Bb>,
}

impl Kept {
    fn of(first: Val, at: Option<(Place, Stored)>) -> Kept {
        let (edges, blocks) = (BTreeSet::new(), BTreeSet::new());
        Kept { first, at, chain: FxMap::default(), decides: false, compares: 0, edges, blocks }
    }

    fn is_stored(&self, b: Bb) -> bool {
        self.at.as_ref().is_some_and(|x| x.1.contains_key(&b))
    }

    fn is_moved(&self, how: How) -> bool {
        how == How::On || how == How::Fed && !self.decides
    }
}

/// The start of a block in some round.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Point {
    b: Bb,
    /// The number that is kept, if it is known.
    number: Option<u64>,
    /// It was stored in this round, so what was loaded before that is another one.
    is_new: bool,
}

/// Edges by their blocks and numbers, with the rings that something happens to there.
type Ways = FxMap<(Bb, usize), Vec<usize>>;

/// What no idle round goes through.
#[derive(Default)]
struct Shut {
    edges: BTreeSet<(Bb, usize)>,
    blocks: BTreeSet<Bb>,
    /// Where a ring goes on that can start anew as well, and where it does. Rounds with both can be idle.
    on: Ways,
    anew: Ways,
}

/// What a value of a ring becomes.
#[derive(Clone, Copy, PartialEq)]
enum How {
    /// Another one, calculated from what it was.
    On,
    Same,
    /// Calculated from what it was, but memory of others decides whether that is another one.
    Fed,
    /// Something else, so it can be what it was before.
    Anew,
}

/// The points of a loop that rounds can come to.
struct Graph {
    nodes: Vec<Point>,
    place: FxMap<Point, usize>,
    /// Where each of them leads to, with the number of the edge.
    next: Vec<Vec<(usize, usize)>>,
}

impl Graph {
    /// Numbers for the points, the same for those that lead to each other through these blocks.
    fn rings(&self, goes_on: impl Fn(Bb) -> bool) -> Vec<usize> {
        let to = |(i, list): (usize, &Vec<(usize, usize)>)| -> Vec<usize> {
            list.iter().filter(|_| goes_on(self.nodes[i].b)).map(|x| x.0).collect()
        };
        rings(&self.next.iter().enumerate().map(to).collect::<Vec<_>>())
    }

    fn repeats(&self, ring: &[usize], i: usize) -> bool {
        self.next[i].iter().any(|x| ring[x.0] == ring[i])
    }

    /// The blocks that rounds can come to from a point on these ways.
    fn met(&self, first: usize, is_way: impl Fn(usize, usize) -> bool) -> BTreeSet<Bb> {
        let (mut all, mut had, mut work) = (BTreeSet::new(), vec![false; self.nodes.len()], vec![first]);
        while let Some(i) = work.pop() {
            if !std::mem::replace(&mut had[i], true) {
                all.insert(self.nodes[i].b);
                work.extend(self.next[i].iter().map(|x| x.0).filter(|to| is_way(i, *to)))
            }
        }
        all
    }
}

pub struct Rounds<'a> {
    f: &'a Func,
    p: &'a Places,
    c: &'a Cycles,
    stores: &'a Stores,
    loads: &'a FxMap<Val, Event>,
    l: &'a Loop,
    left: &'a Cell<usize>,
    /// What the values that conditions depend on are calculated from. Of all loads of a place the first one has what
    /// the loop stores there, and the others have that load.
    from: FxMap<Val, Vec<Val>>,
    /// Values that are calculated from each other have the same number.
    ring: FxMap<Val, usize>,
    /// Values that depend on memory which others can change, and those that addresses of loads are calculated from.
    seen: BTreeSet<Val>,
    leads: BTreeSet<Val>,
    /// The rings with a way on which they go on, and those with one where others decide about that.
    moved: BTreeSet<usize>,
    fed: BTreeSet<usize>,
    /// Some rounds look at other memory than those before, as those of an interpreter do.
    walks: bool,
    /// A number that counts as what is at a place.
    held: Cell<Option<(Addr, i64, u64)>>,
}

impl<'a> Rounds<'a> {
    pub fn of(
        f: &'a Func,
        p: &'a Places,
        c: &'a Cycles,
        stores: &'a Stores,
        loads: &'a FxMap<Val, Event>,
        l: &'a Loop,
        left: &'a Cell<usize>,
    ) -> Rounds<'a> {
        let (from, ring, held) = (FxMap::default(), FxMap::default(), Cell::new(None));
        let (seen, leads) = (BTreeSet::new(), BTreeSet::new());
        let (moved, fed, walks) = (BTreeSet::new(), BTreeSet::new(), false);
        Rounds { f, p, c, stores, loads, l, left, from, ring, seen, leads, moved, fed, walks, held }
    }

    /// Whether some rounds can come back to where they started with nothing changed that a condition of the loop
    /// depends on, and look at memory which others can change. What is calculated from itself counts as changed,
    /// unless the code decides with it what to do next and the numbers are known, or others decide whether it changes.
    /// Rounds that all differ count as well if others can end them.
    pub fn can_be_idle(&mut self) -> bool {
        self.found().unwrap_or(true)
    }

    fn step(&self, n: usize) -> Option<()> {
        self.left.set(self.left.get().checked_sub(n)?);
        Some(())
    }

    /// Nothing if there are too many steps.
    fn found(&mut self) -> Option<bool> {
        let (f, p, l) = (self.f, self.p, self.l);
        let mut kept: Vec<Kept> = vec![];
        let looks = self.gather(&mut kept)?;
        if looks.is_empty() {
            return Some(false);
        }
        self.join();
        self.follow(&looks);
        let looks: BTreeSet<Bb> = looks.into_iter().map(|x| x.1).collect();
        for first in f.block(l.head).params.iter().filter(|v| self.from.contains_key(v)).copied().collect::<Vec<Val>>()
        {
            kept.push(Kept { chain: self.chain(first)?, ..Kept::of(first, None) })
        }
        self.decide(&mut kept);
        let mut shut = self.moves(&mut kept)?;
        // what others write ends everything that is known, so a round with them needs no care
        let writes = |b: &&Bb| p.events[b.0 as usize].iter().any(|e| e.around(f).writes);
        shut.blocks.extend(l.blocks.iter().filter(writes));
        let mut is_idle = self.comes_back(None, &shut, &looks)?;
        // what is most likely to tell comes first
        kept.sort_by_key(|k| Reverse(k.compares));
        for k in &kept {
            is_idle = is_idle && self.comes_back(Some(k), &shut, &looks)?
        }
        if is_idle || self.moved.is_empty() {
            return Some(is_idle);
        }
        self.is_ended(&kept, &shut.blocks)
    }

    /// Finds the ways on which something becomes another value that is calculated from what it was.
    fn moves(&mut self, kept: &mut [Kept]) -> Option<Shut> {
        let (f, l) = (self.f, self.l);
        let mut all: Vec<(Val, How, bool, Vec<(Bb, usize)>)> = vec![];
        for k in kept.iter_mut() {
            for (b, stored) in k.at.iter().flat_map(|x| &x.1) {
                for s in stored {
                    let how = s.1.map_or(How::Anew, |x| self.goes(x, k.first));
                    if k.is_moved(how) {
                        k.blocks.insert(*b);
                    }
                    all.push((k.first, how, k.decides, (0..f.edges(*b).len()).map(|n| (*b, n)).collect()))
                }
            }
        }
        for b in &l.blocks {
            for v in f.block(*b).params.iter().filter(|v| self.from.contains_key(v)) {
                let own: Vec<usize> = (0..kept.len()).filter(|i| kept[*i].chain.get(b) == Some(v)).collect();
                let decides = own.iter().any(|i| kept[*i].decides);
                for (x, n, a) in self.given(*b, *v)? {
                    let how = self.goes(a, *v);
                    for i in &own {
                        if kept[*i].is_moved(how) {
                            kept[*i].edges.insert((x, n));
                        }
                    }
                    all.push((*v, how, decides, vec![(x, n)]))
                }
            }
        }
        let starts = all.iter().filter(|x| matches!(x.1, How::Fed | How::Anew));
        let starts: BTreeSet<usize> = starts.map(|x| self.ring[&x.0]).collect();
        let mut shut = Shut::default();
        for (v, how, decides, ways) in all {
            let (r, leads) = (self.ring[&v], self.leads.contains(&v));
            match how {
                How::Same => continue,
                How::On => {
                    self.moved.insert(r);
                    self.walks |= leads;
                    if decides {
                        continue;
                    }
                    if leads || !starts.contains(&r) {
                        shut.edges.extend(ways);
                        continue;
                    }
                }
                How::Fed => {
                    self.fed.insert(r);
                }
                How::Anew => {}
            }
            let to = if how == How::On { &mut shut.on } else { &mut shut.anew };
            ways.into_iter().for_each(|w| to.entry(w).or_default().push(r))
        }
        Some(shut)
    }

    /// Follows all conditions of the loop back to where they come from. Gives the loads that others can change with
    /// their blocks, and the places that the loop stores to.
    fn gather(&mut self, kept: &mut Vec<Kept>) -> Option<Vec<(Val, Bb)>> {
        let (f, l, mut looks) = (self.f, self.l, vec![]);
        let condition = |b: &Bb| match &f.block(*b).end {
            End::If(c, ..) | End::Switch(c, ..) => Some(*c),
            _ => None,
        };
        let mut work: Vec<Val> = l.blocks.iter().filter_map(condition).collect();
        let mut places: FxMap<(Addr, i64), Val> = FxMap::default();
        while let Some(v) = work.pop() {
            let Some(b) = self.c.home(v).filter(|b| inside(l, *b)) else { continue };
            if self.from.contains_key(&v) {
                continue;
            }
            let list = match f.op(v) {
                Op::Param => self.given(b, v)?.into_iter().map(|x| x.2).filter(|a| *a != v).collect(),
                Op::Get(_) => match f.op(f.args(v)[0]) {
                    Op::Call(c) => f.calls[c as usize].args.clone(),
                    Op::Native(n) => f.natives[n as usize].args.clone(),
                    _ => vec![],
                },
                Op::Load(_) => {
                    let mut list = f.args(v).to_vec();
                    if let Some(Event { what: What::Load(q, hard), leaked, .. }) = self.loads.get(&v).copied() {
                        if hard || !q.still && !q.is_hidden(leaked) {
                            looks.push((v, b))
                        }
                        let first = *places.entry((q.addr, q.size)).or_insert(v);
                        if first != v {
                            list.push(first)
                        } else {
                            let all = self.stored(&q, leaked);
                            list.extend(all.values().flatten().filter_map(|s| s.1));
                            if !hard && !all.is_empty() {
                                kept.push(Kept::of(first, Some((q, all))))
                            }
                        }
                    }
                    list
                }
                _ => f.args(v).to_vec(),
            };
            self.step(1 + list.len())?;
            work.extend(&list);
            self.from.insert(v, list);
        }
        Some(looks)
    }

    /// The edges in the loop that lead to a block, each with its number and what it gives a parameter.
    fn given(&self, b: Bb, v: Val) -> Option<Vec<(Bb, usize, Val)>> {
        let (f, l, p) = (self.f, self.l, self.p);
        let Some(i) = f.block(b).params.iter().position(|x| *x == v) else { return Some(vec![]) };
        let mut all = vec![];
        for x in p.s.before[b.0 as usize].iter().filter(|x| inside(l, **x)) {
            let edges = f.edges(*x);
            self.step(edges.len())?;
            all.extend(edges.iter().enumerate().filter(|(_, e)| e.to == b).map(|(n, e)| (*x, n, e.args[i])))
        }
        Some(all)
    }

    fn stored(&self, q: &Place, leaked: u8) -> Stored {
        let start = |q: &Place| q.addr.off >> 3;
        let mut all = Stored::default();
        for n in pieces(q) {
            for (b, r, x) in self.stores.get(&n).into_iter().flatten().filter(|s| inside(self.l, s.0)) {
                // one that is longer is in the list of each of its pieces
                if n.3 == start(q).max(start(r)) && r.hits(q, leaked) == Hit::Exact {
                    all.entry(*b).or_default().push((*r, *x))
                }
            }
        }
        all
    }

    fn join(&mut self) {
        let all: Vec<Val> = self.from.keys().copied().collect();
        let place: FxMap<Val, usize> = all.iter().enumerate().map(|(i, v)| (*v, i)).collect();
        let next: Vec<Vec<usize>> =
            all.iter().map(|v| self.from[v].iter().filter_map(|a| place.get(a).copied()).collect()).collect();
        self.ring = all.into_iter().zip(rings(&next)).collect()
    }

    /// Finds what depends on these loads, and what addresses of loads are calculated from.
    fn follow(&mut self, looks: &[(Val, Bb)]) {
        let mut users: FxMap<Val, Vec<Val>> = FxMap::default();
        for (v, from) in &self.from {
            from.iter().for_each(|a| users.entry(*a).or_default().push(*v))
        }
        self.seen = reached(looks.iter().map(|x| x.0).collect(), |v| users.get(&v));
        let loads = self.from.keys().filter(|v| matches!(self.f.op(**v), Op::Load(_)));
        self.leads = reached(loads.map(|v| self.f.args(*v)[0]).collect(), |v| self.from.get(&v))
    }

    fn is_with(&self, a: Val, b: Val) -> bool {
        self.ring.get(&a).is_some_and(|n| self.ring.get(&b) == Some(n))
    }

    /// What `v` becomes with a new value.
    fn goes(&self, new: Val, v: Val) -> How {
        if !self.is_with(new, v) {
            How::Anew
        } else if !self.leads.contains(&new) && self.is_fed(new, &mut { MOST_OPS }) {
            How::Fed
        } else if self.is_changed(new, &mut { MOST_OPS }) {
            How::On
        } else {
            How::Same
        }
    }

    /// Whether memory of others goes into what a value becomes, so that it may stay the same until they write.
    fn is_fed(&self, v: Val, left: &mut u32) -> bool {
        let Some(n) = left.checked_sub(1) else { return false };
        *left = n;
        let mut a = self.f.args(v);
        match self.f.op(v) {
            Op::Param | Op::Load(_) => return false,
            // whichever of them it is
            Op::Select if a[1..].iter().all(|a| self.is_with(*a, v)) => a = &a[1..],
            _ => {}
        }
        a.iter().any(|a| {
            if self.is_with(*a, v) {
                self.is_fed(*a, left)
            } else {
                self.seen.contains(a) && !self.is_set(*a)
            }
        })
    }

    /// Whether it is one of some numbers that are not 0.
    fn is_set(&self, v: Val) -> bool {
        let is = |v: &Val| self.f.con(*v).is_some_and(|n| n != 0);
        is(&v) || self.f.op(v) == Op::Select && self.f.args(v)[1..].iter().all(is)
    }

    /// Whether the rounds leave a value as it is that is calculated from itself, unless others write to memory. With
    /// `all` that is also said of one that others have no part in.
    fn is_still(&self, v: Val, all: bool) -> bool {
        let Some(r) = self.ring.get(&v).filter(|r| !self.moved.contains(*r)) else { return false };
        if self.fed.contains(r) {
            !self.walks
        } else {
            all
        }
    }

    /// Whether a value is calculated from what it was in the round before.
    fn is_changed(&self, v: Val, left: &mut u32) -> bool {
        let Some(n) = left.checked_sub(1) else { return false };
        *left = n;
        let a = self.f.args(v);
        match self.f.op(v) {
            Op::Param => false,
            Op::Load(_) => self.is_with(a[0], v),
            Op::Select => a[1..].iter().all(|a| self.is_changed(*a, left)),
            Op::And | Op::Or | Op::Zext | Op::Sext | Op::Trunc | Op::Raw => a.iter().any(|a| self.is_changed(*a, left)),
            _ => self.from.get(&v).is_some_and(|all| all.iter().any(|a| self.is_with(*a, v))),
        }
    }

    /// The head and the blocks in front of it that only pass on what the parameter is in the next round.
    fn chain(&self, first: Val) -> Option<FxMap<Bb, Val>> {
        let (f, l) = (self.f, self.l);
        let mut chain = FxMap::from_iter([(l.head, first)]);
        let mut work = vec![(l.head, first)];
        while let Some((b, v)) = work.pop() {
            for (x, _, a) in self.given(b, v)? {
                let is_own = f.op(a) == Op::Param && self.c.home(a) == Some(x) && !chain.contains_key(&x);
                if is_own && f.edges(x).iter().filter(|e| inside(l, e.to)).count() == 1 {
                    chain.insert(x, a);
                    work.push((x, a))
                }
            }
        }
        Some(chain)
    }

    /// Whether a value is what is kept, as it is at this point.
    fn is_kept(&self, k: &Kept, now: Point, v: Val) -> bool {
        match (&k.at, self.loads.get(&v)) {
            (None, _) => v == k.chain.get(&now.b).copied().unwrap_or(k.first),
            (Some((q, _)), Some(Event { what: What::Load(r, false), .. })) if (r.addr, r.size) == (q.addr, q.size) => {
                self.c.home(v).is_some_and(|b| b == now.b || !now.is_new && inside(self.l, b))
            }
            _ => false,
        }
    }

    /// The number that the first of two edges stands for, or the second one, if the block compares what is kept.
    fn compared(&self, k: &Kept, now: Point) -> Option<(u64, bool)> {
        let End::If(c, ..) = &self.f.block(now.b).end else { return None };
        let a = self.f.args(*c);
        let is_equal = match self.f.op(*c) {
            Op::Eq => true,
            Op::Ne => false,
            _ => return None,
        };
        [(a[0], a[1]), (a[1], a[0])]
            .into_iter()
            .find_map(|(v, n)| self.f.con(n).filter(|_| self.is_kept(k, now, v)).map(|n| (n, is_equal)))
    }

    /// Finds out what the code decides with: by a switch, or by comparisons with several numbers.
    fn decide(&self, kept: &mut [Kept]) {
        let mut params: FxMap<Val, usize> = FxMap::default();
        let mut places: FxMap<(Addr, i64), usize> = FxMap::default();
        for (i, k) in kept.iter().enumerate() {
            match &k.at {
                Some((q, _)) => places.insert((q.addr, q.size), i),
                None => params.insert(k.first, i),
            };
        }
        let which = |v: Val| match self.loads.get(&v) {
            Some(Event { what: What::Load(q, false), .. }) => places.get(&(q.addr, q.size)).copied(),
            _ => params.get(&v).copied(),
        };
        // the numbers for the value itself, and those for what is calculated from it
        let mut numbers: Vec<[BTreeSet<u64>; 2]> = vec![Default::default(); kept.len()];
        for b in &self.l.blocks {
            match &self.f.block(*b).end {
                End::Switch(c, list, _) => {
                    if let Some(i) = which(*c) {
                        kept[i].decides = true
                    }
                    if let Some(i) = self.source(*c).and_then(&which) {
                        numbers[i][1].extend(list.iter().map(|x| x.0))
                    }
                }
                End::If(c, ..) if self.f.op(*c).is_compare() => {
                    let (a, is_equal) = (self.f.args(*c), matches!(self.f.op(*c), Op::Eq | Op::Ne));
                    for (v, n) in [(a[0], a[1]), (a[1], a[0])] {
                        let Some(n) = self.f.con(n) else { continue };
                        if let Some(i) = which(v).filter(|_| is_equal) {
                            numbers[i][0].insert(n);
                        }
                        if let Some(i) = self.source(v).and_then(&which) {
                            numbers[i][1].insert(n);
                        }
                    }
                }
                _ => {}
            }
        }
        for (k, [own, all]) in kept.iter_mut().zip(numbers) {
            k.decides |= own.len() > 1;
            k.compares = all.len()
        }
    }

    /// The only parameter or load that a value is calculated from.
    fn source(&self, v: Val) -> Option<Val> {
        let (mut work, mut one) = (vec![v], None);
        for _ in 0..MOST_OPS {
            let Some(v) = work.pop() else { return one };
            if self.f.op(v).is_pure() {
                work.extend(self.f.args(v))
            } else if one.replace(v).is_some_and(|other| other != v) {
                return None;
            }
        }
        None
    }

    /// Whether rounds that go through nothing that is shut can come back to a block with one of the loads. With
    /// something that is kept its number has to be the same as well.
    fn comes_back(&self, k: Option<&Kept>, shut: &Shut, looks: &BTreeSet<Bb>) -> Option<bool> {
        let mut g = self.graph(k, Some(shut))?;
        loop {
            let ring = g.rings(|_| true);
            let mut anew: BTreeSet<(usize, usize)> = BTreeSet::new();
            for (i, list) in g.next.iter().enumerate() {
                for (_, n) in list.iter().filter(|x| ring[x.0] == ring[i]) {
                    let all = shut.anew.get(&(g.nodes[i].b, *n)).into_iter().flatten();
                    anew.extend(all.map(|r| (ring[i], *r)))
                }
            }
            // what goes on and never starts anew makes all of these rounds different
            let mut is_less = false;
            for (i, list) in g.next.iter_mut().enumerate() {
                let (b, old) = (g.nodes[i].b, list.len());
                list.retain(|(to, n)| {
                    let mut on = shut.on.get(&(b, *n)).into_iter().flatten();
                    ring[*to] != ring[i] || on.all(|r| anew.contains(&(ring[i], *r)))
                });
                is_less |= list.len() < old
            }
            if !is_less {
                return Some((0..ring.len()).any(|i| looks.contains(&g.nodes[i].b) && g.repeats(&ring, i)));
            }
            self.step(ring.len())?
        }
    }

    fn graph(&self, k: Option<&Kept>, shut: Option<&Shut>) -> Option<Graph> {
        let start = Point { b: self.l.head, number: None, is_new: false };
        let (mut nodes, mut place) = (vec![start], FxMap::from_iter([(start, 0)]));
        let mut next: Vec<Vec<(usize, usize)>> = vec![];
        let mut numbers: BTreeSet<u64> = BTreeSet::new();
        while let Some(now) = nodes.get(next.len()).copied() {
            let mut list = vec![];
            for (mut x, n) in self.behind(k, now, shut)? {
                numbers.extend(x.number);
                if numbers.len() > MOST_NUMBERS {
                    x.number = None
                }
                let i = *place.entry(x).or_insert_with(|| {
                    nodes.push(x);
                    nodes.len() - 1
                });
                list.push((i, n))
            }
            next.push(list)
        }
        Some(Graph { nodes, place, next })
    }

    /// The points that one leads to, each with the number of the edge. Without something that is shut they are all
    /// there, also with a number that is not known any more.
    fn behind(&self, k: Option<&Kept>, now: Point, shut: Option<&Shut>) -> Option<Vec<(Point, usize)>> {
        let (f, l, b) = (self.f, self.l, now.b);
        let ways = match k {
            _ if shut.is_some_and(|s| s.blocks.contains(&b)) => vec![],
            Some(k) => self.taken(k, now)?,
            None => (0..f.edges(b).len()).map(|n| (n, now)).collect(),
        };
        self.step(1 + ways.len())?;
        let mut to = vec![];
        for (n, now) in ways {
            let Some(e) = edge(&f.block(b).end, n).filter(|e| inside(l, e.to)) else { continue };
            if shut.is_some_and(|s| s.edges.contains(&(b, n))) {
                continue;
            }
            let Some(k) = k else {
                to.push((Point { b: e.to, ..now }, n));
                continue;
            };
            let is_new = (now.is_new || k.is_stored(b)) && e.to != l.head;
            let all = self.passed(k, now, (n, e), shut.is_none());
            to.extend(all.into_iter().map(|number| (Point { b: e.to, number, is_new }, n)))
        }
        self.step(to.len())?;
        Some(to)
    }

    /// The numbers of the edges that a block can take, each with the point and what the edge tells about it.
    fn taken(&self, k: &Kept, now: Point) -> Option<Vec<(usize, Point)>> {
        let end = &self.f.block(now.b).end;
        let told = |n: Option<u64>| Point { number: now.number.or(n), ..now };
        // the condition may be about what was there before a store or behind it
        let is_stored = k.is_stored(now.b);
        let known = Point { number: now.number.filter(|_| !is_stored), ..now };
        Some(match end {
            End::If(c, ..) => {
                let all = self.numbers(*c, k, known);
                let is = self.compared(k, now).filter(|_| !is_stored);
                let can = |i: &usize| all.as_ref().is_none_or(|all| all.contains(&(*i as u64 ^ 1)));
                let of = |i: usize| told(is.filter(|x| x.1 == (i == 0)).map(|x| x.0));
                (0..2).filter(can).map(|i| (i, of(i))).collect()
            }
            End::Switch(c, list, other) => match self.numbers(*c, k, known) {
                Some(all) => {
                    self.step(list.len() / 16)?;
                    let place = |n: u64| list.iter().position(|x| x.0 == n).or(other.as_ref().map(|_| list.len()));
                    all.into_iter().filter_map(place).map(|i| (i, now)).collect()
                }
                None => {
                    let is = !is_stored && self.is_kept(k, now, *c);
                    let of = |i: usize| told(list.get(i).filter(|_| is).map(|x| x.0));
                    (0..list.len() + other.is_some() as usize).map(|i| (i, of(i))).collect()
                }
            },
            _ => (0..end.edges().len()).map(|i| (i, now)).collect(),
        })
    }

    /// What is kept behind an edge if the block or the edge sets it, without a value if that is not known.
    fn handed(&self, k: &Kept, b: Bb, e: &Edge) -> Option<Option<Val>> {
        match &k.at {
            None => {
                let v = k.chain.get(&e.to)?;
                Some(self.f.block(e.to).params.iter().position(|x| x == v).map(|i| e.args[i]))
            }
            Some((q, all)) => Some(match &all.get(&b)?[..] {
                [(r, x)] if (r.addr, r.size) == (q.addr, q.size) => *x,
                _ => None,
            }),
        }
    }

    /// What the number is behind an edge: one of several, one that is not known, or none if it is another one than
    /// before in any case and such rounds do not count.
    fn passed(&self, k: &Kept, now: Point, (n, e): (usize, &Edge), all_count: bool) -> Vec<Option<u64>> {
        let Some(new) = self.handed(k, now.b, e) else { return vec![now.number] };
        let is_changed = new.is_some() && (k.edges.contains(&(now.b, n)) || k.blocks.contains(&now.b));
        if is_changed && !k.decides {
            return vec![None];
        }
        match new.and_then(|v| self.numbers(v, k, now)) {
            Some(all) => all.into_iter().map(Some).collect(),
            None if is_changed && !all_count => vec![],
            None => vec![None],
        }
    }

    /// Whether others can end rounds that are all different: a way out depends on memory that they can change and on
    /// nothing that these rounds do. That is looked at for each number of what tells most about where the code goes.
    fn is_ended(&self, kept: &[Kept], writes: &BTreeSet<Bb>) -> Option<bool> {
        let (f, p, stores, l) = (self.f, self.p, self.stores, self.l);
        if self.c.is_waiting(f, p, stores, l, &|v| self.is_still(v, false)) {
            return Some(true);
        }
        let most = kept.iter().map(|k| k.compares).max().filter(|n| *n > 0);
        for k in kept.iter().filter(|k| Some(k.compares) == most).take(MOST_TRIED) {
            let g = self.graph(Some(k), None)?;
            let (ring, free) = (g.rings(|_| true), g.rings(|b| !writes.contains(&b)));
            let mut whole: BTreeMap<usize, Vec<Bb>> = BTreeMap::new();
            let mut rounds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for (i, now) in g.nodes.iter().enumerate() {
                whole.entry(ring[i]).or_default().push(now.b);
                if !writes.contains(&now.b) && g.repeats(&free, i) {
                    rounds.entry(free[i]).or_default().push(i)
                }
            }
            for list in rounds.values().filter(|list| list.iter().any(|i| g.nodes[*i].b == l.head)) {
                let mut blocks = whole[&ring[list[0]]].clone();
                blocks.sort_unstable();
                blocks.dedup();
                self.step(blocks.len() / 16)?;
                let part = Loop { head: l.head, blocks, back: vec![] };
                let still = |v: Val| self.is_still(v, true);
                let mut seen = Seen::of(&part, &still);
                for i in list {
                    let out: Vec<(usize, usize)> =
                        g.next[*i].iter().filter(|x| ring[x.0] != ring[*i]).copied().collect();
                    for c in self.choices(k, g.nodes[*i], &out) {
                        let is_others = self.c.is_up_to_others(f, p, stores, &mut seen, c);
                        let is_out = is_others && self.is_left(&g, &part, *i, &out)?;
                        if is_out && !self.is_own(kept, k, &g, &ring, *i, c)? {
                            return Some(true);
                        }
                    }
                }
                self.step(seen.had.len() * (1 + p.s.before[l.head.0 as usize].len() / 16))?
            }
        }
        Some(false)
    }

    /// Whether one of these ways to other points does not come back to the same block, or the code takes another way
    /// out if the number that is kept changes. A flag that is only set in some round is no way out.
    fn is_left(&self, g: &Graph, part: &Loop, i: usize, out: &[(usize, usize)]) -> Option<bool> {
        let (b, edges) = (g.nodes[i].b, self.f.edges(g.nodes[i].b));
        if edges.iter().enumerate().any(|(n, e)| !inside(part, e.to) && g.next[i].iter().all(|x| x.1 != n)) {
            return Some(true);
        }
        for (to, _) in out {
            self.step(1 + g.nodes.len() / 16)?;
            if !g.met(*to, |_, _| true).contains(&b) {
                return Some(true);
            }
        }
        Some(false)
    }

    /// The conditions that decide where the code goes on behind a point, and with which number on these ways.
    fn choices(&self, k: &Kept, now: Point, out: &[(usize, usize)]) -> Vec<Val> {
        let (f, end) = (self.f, &self.f.block(now.b).end);
        let handed = |x: &(usize, usize)| self.handed(k, now.b, edge(end, x.1)?).flatten();
        let (mut work, mut all): (Vec<Val>, Vec<Val>) = (out.iter().filter_map(handed).collect(), vec![]);
        if let End::If(c, ..) | End::Switch(c, ..) = end {
            // a number that is known has decided already, but others may change it in memory
            if k.at.is_some() || self.numbers(*c, k, now).is_none_or(|n| n.len() > 1) {
                all.push(*c)
            }
        }
        for _ in 0..MOST_OPS {
            let Some(v) = work.pop() else { break };
            if f.ty(v) == Ty::I1 {
                all.push(v)
            } else if f.op(v).is_pure() {
                work.extend(f.args(v))
            }
        }
        all.into_iter().flat_map(|c| parts(f, c)).collect()
    }

    /// Whether the loop itself stores what makes a condition end these rounds, such as a handler that stores that it
    /// is over. A store of something that is not known counts as well.
    fn is_own(&self, kept: &[Kept], k: &Kept, g: &Graph, ring: &[usize], i: usize, c: Val) -> Option<bool> {
        let (now, from) = (g.nodes[i], reached(vec![c], |v| self.from.get(&v)));
        // what is stored behind this way out does not lead to it
        let met = g.met(i, |from, to| from != i || ring[to] == ring[i]);
        self.step((from.len() + g.nodes.len()) / 16)?;
        for o in kept.iter().filter(|o| from.contains(&o.first)) {
            let Some((q, all)) = &o.at else { continue };
            for (r, x) in all.iter().filter(|x| met.contains(x.0)).flat_map(|x| x.1) {
                let x = x.filter(|_| (r.addr, r.size) == (q.addr, q.size));
                let Some(numbers) = x.and_then(|x| self.numbers(x, o, Point { number: None, ..now })) else {
                    return Some(true);
                };
                for n in numbers {
                    self.held.set(Some((q.addr, q.size, n)));
                    let next = self.behind(Some(k), now, None);
                    self.held.set(None);
                    let stays = |x: &(Point, usize)| g.place.get(&x.0).is_some_and(|j| ring[*j] == ring[i]);
                    if !next?.iter().any(stays) {
                        return Some(true);
                    }
                }
            }
        }
        Some(false)
    }

    /// The numbers that a value can be, if there are only a few.
    fn numbers(&self, v: Val, k: &Kept, now: Point) -> Option<Vec<u64>> {
        self.calculated(v, k, now, &mut { MOST_OPS })
    }

    fn calculated(&self, v: Val, k: &Kept, now: Point, left: &mut u32) -> Option<Vec<u64>> {
        let (f, ty) = (self.f, self.f.ty(v));
        self.step(1)?;
        *left = left.checked_sub(1)?;
        if !ty.is_int() {
            return None;
        }
        let place = match self.loads.get(&v) {
            Some(Event { what: What::Load(q, _), .. }) => Some((q.addr, q.size)),
            _ => None,
        };
        if let Some((.., n)) = self.held.get().filter(|x| place == Some((x.0, x.1))) {
            return Some(vec![n & ty.mask()]);
        }
        if self.is_kept(k, now, v) {
            return now.number.map(|n| vec![n & ty.mask()]);
        }
        let a = f.args(v);
        if let Op::Con(n) = f.op(v) {
            return Some(vec![n]);
        }
        if !f.op(v).is_pure() || !a.iter().all(|a| f.ty(*a).is_int()) {
            return None;
        }
        let mut of = |n: usize| self.calculated(a[n], k, now, left);
        let mut all = vec![];
        match (f.op(v), a.len()) {
            (Op::Select, _) => {
                let c = of(0).unwrap_or_else(|| vec![0, 1]);
                for (n, i) in [(1, 1), (0, 2)] {
                    if c.contains(&n) {
                        all.extend(of(i)?)
                    }
                }
            }
            (op, 1) => {
                for x in of(0)? {
                    all.push(number(op, ty, f.ty(a[0]), x, 0, 0)?)
                }
            }
            (op, 2) => {
                let (left, right) = (of(0)?, of(1)?);
                for x in &left {
                    for y in &right {
                        all.push(number(op, ty, f.ty(a[0]), *x, *y, 0)?)
                    }
                }
            }
            _ => return None,
        }
        all.sort_unstable();
        all.dedup();
        (all.len() <= MOST_CHOICES).then_some(all)
    }
}

/// An edge by its number in [`End::edges`].
fn edge(end: &End, n: usize) -> Option<&Edge> {
    match end {
        End::Switch(_, list, other) => list.get(n).map(|x| &x.1).or(other.as_ref()),
        _ => end.edges().get(n).copied(),
    }
}

/// These values and all that can be reached from them.
fn reached<'a>(mut work: Vec<Val>, next: impl Fn(Val) -> Option<&'a Vec<Val>>) -> BTreeSet<Val> {
    let mut all = BTreeSet::new();
    while let Some(v) = work.pop() {
        if all.insert(v) {
            work.extend(next(v).into_iter().flatten())
        }
    }
    all
}

/// Numbers nodes so that those which lead to each other have the same one, with the algorithm of Tarjan.
fn rings(next: &[Vec<usize>]) -> Vec<usize> {
    const NEW: usize = usize::MAX;
    let n = next.len();
    let (mut ring, mut low, mut order, mut open) = (vec![NEW; n], vec![NEW; n], vec![NEW; n], vec![]);
    let mut count = 0;
    for first in 0..n {
        let mut work = vec![(first, 0)];
        while let Some((v, i)) = work.pop() {
            if i == 0 {
                if order[v] != NEW {
                    continue;
                }
                (order[v], low[v]) = (count, count);
                count += 1;
                open.push(v)
            } else {
                let a = next[v][i - 1];
                if ring[a] == NEW {
                    low[v] = low[v].min(low[a])
                }
            }
            if let Some(a) = next[v].get(i) {
                work.extend([(v, i + 1), (*a, 0)]);
                continue;
            }
            if low[v] == order[v] {
                while let Some(x) = open.pop() {
                    ring[x] = v;
                    if x == v {
                        break;
                    }
                }
            }
        }
    }
    ring
}

#[cfg(test)]
mod tests {
    use super::rings;

    #[test]
    fn nodes_that_lead_to_each_other() {
        // 0 -> 1 -> 2 -> 1, 2 -> 3 -> 4 -> 5 -> 3, 6 to itself, and 7 to both
        let next = [vec![1], vec![2], vec![1, 3], vec![4], vec![5], vec![3], vec![6], vec![2, 6]];
        let r = rings(&next);
        assert!(r[1] == r[2] && r[3] == r[4] && r[4] == r[5]);
        assert_eq!(r.iter().collect::<std::collections::BTreeSet<_>>().len(), 5, "{r:?}")
    }
}
