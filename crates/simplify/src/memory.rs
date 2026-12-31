//! Memory: loads whose value is known, places on the stack and behind pointers that become values, and
//! stores that are never read.

mod cycles;
mod fields;
mod idle;

use crate::edit::{address, sweep, New, Root};
use crate::places::{ends_open, given, keeps_place, Event, Hit, Place, Places, What, FRAME};
use crate::Settings;
use cycles::Cycles;
use fields::{Early, Loads};
use pretend_core::code::FxMap;
use pretend_ssa::{Bb, Call, Edge, End, Func, Mem, Op, Space, Spot, Ty, Val, ENTRY};
use std::ops::Range;

pub fn run(f: &mut Func, s: &Settings) -> usize {
    let mut n = sweep(f) + constant(f, s) + halves(f);
    n += Forward::run(f, s);
    let stores = unread(f, s, MOST_AT_ONCE);
    if stores > 0 {
        // what was only calculated for these stores may divide by a number that is gone
        crate::dead::run(f, s);
    }
    n + stores + overwritten(f, s) + fields::behind_loops(f, s) + areas(f)
}

fn constant(f: &mut Func, s: &Settings) -> usize {
    if s.fixed.is_empty() {
        return 0;
    }
    let mut n = 0;
    for b in f.ids() {
        for i in 0..f.block(b).insts.len() {
            let v = f.block(b).insts[i];
            let Op::Load(m) = f.op(v) else { continue };
            if m.hard || m.space != Space::Flat {
                continue;
            }
            if let Some(op) = content(f, s, f.args(v)[0], f.ty(v)) {
                f.insts[v.0 as usize].op = op;
                f.insts[v.0 as usize].a = [Val::NONE; 3];
                n += 1
            }
        }
    }
    n
}

/// The constant at an address in memory that keeps its value.
pub fn content(f: &mut Func, s: &Settings, at: Val, ty: Ty) -> Option<Op> {
    let at = address(f, at);
    if at.var != Val::NONE || !matches!(at.root, Root::Image | Root::Con) {
        return None;
    }
    let at = at.off as u64 & f.word().mask();
    if ty.is_int() {
        return number_at(f, s, at, ty).map(Op::Con);
    }
    let bytes = bytes_at(s, at, ty)?;
    let mut all = [0; 8];
    all.iter_mut()
        .zip(bytes.chunks_exact(8))
        .for_each(|(w, b)| *w = u64::from_le_bytes(b.try_into().unwrap_or_default()));
    Some(f.constant(ty, &all))
}

fn bytes_at(s: &Settings, at: u64, ty: Ty) -> Option<[u8; 64]> {
    let size = ty.bytes() as u64;
    let (start, all) = s.fixed.iter().find(|x| at >= x.0 && at - x.0 + size <= x.1.len() as u64)?;
    let from = (at - start) as usize;
    let mut bytes = [0; 64];
    bytes[..size as usize].copy_from_slice(&all[from..from + size as usize]);
    Some(bytes)
}

/// The number in memory that keeps its value.
pub fn number_at(f: &Func, s: &Settings, at: u64, ty: Ty) -> Option<u64> {
    let bytes = bytes_at(s, at, ty).filter(|_| ty.is_int())?;
    let k = u64::from_le_bytes(bytes[..8].try_into().unwrap_or_default()) & ty.mask();
    let (mut low, mut high) = (f.at, f.at);
    for (at, b) in &s.fixed {
        low = low.min(*at);
        high = high.max(at.saturating_add(b.len() as u64))
    }
    // an address of the program moves with it, so the load that is relocated has to stay
    let moves = (low & !0xffff)..high.saturating_add(0x10_0000);
    (ty != f.word() || !moves.contains(&k)).then_some(k)
}

/// Two values that are next to each other in memory are often loaded as one. When every use takes one
/// half of it, they become two loads.
fn halves(f: &mut Func) -> usize {
    const HALF: u64 = 32;
    // how each half is used, or nothing if a use needs more
    let mut loads: FxMap<Val, Option<[bool; 2]>> = FxMap::default();
    for b in &f.blocks {
        for v in &b.insts {
            if matches!(f.op(*v), Op::Load(m) if !m.hard && f.ty(*v) == Ty::I64) {
                loads.insert(*v, Some([false; 2]));
            }
        }
    }
    if loads.is_empty() {
        return 0;
    }
    let whole = |loads: &mut FxMap<Val, Option<[bool; 2]>>, v: Val| {
        if let Some(l) = loads.get_mut(&v) {
            *l = None
        }
    };
    for b in &f.blocks {
        for v in &b.insts {
            let i = f.inst(*v);
            let half = match i.op {
                Op::Trunc if i.ty.bits() as u64 <= HALF => Some(0),
                Op::Shr if f.con(i.a[1]).is_some_and(|k| (HALF..2 * HALF).contains(&k)) => Some(1),
                _ => None,
            };
            match half {
                Some(k) => {
                    if let Some(Some(l)) = loads.get_mut(&i.a[0]) {
                        l[k] = true
                    }
                }
                None => f.args(*v).iter().for_each(|a| whole(&mut loads, *a)),
            }
        }
        b.end.each(|v| whole(&mut loads, v));
        if let End::Tail(c) = b.end {
            f.calls[c as usize].args.iter().for_each(|v| whole(&mut loads, *v))
        }
    }
    loads.retain(|_, l| *l == Some([true; 2]));
    if loads.is_empty() {
        return 0;
    }
    let mut parts: FxMap<Val, (Val, Val)> = FxMap::default();
    for b in f.ids().collect::<Vec<Bb>>() {
        for v in f.block(b).insts.clone().into_iter().filter(|v| loads.contains_key(v)) {
            let i = *f.inst(v);
            let word = f.ty(i.a[0]);
            let low = f.new_inst(i.op, Ty::I32, &i.a[..1], i.from);
            let far = f.new_inst(Op::Con(HALF / 8), word, &[], i.from);
            let next = f.new_inst(Op::Add, word, &[i.a[0], far], i.from);
            let high = f.new_inst(i.op, Ty::I32, &[next], i.from);
            let wide = f.new_inst(Op::Zext, Ty::I64, &[high], i.from);
            let at = f.block(b).insts.iter().position(|x| *x == v).unwrap_or(0);
            f.block_mut(b).insts.splice(at..=at, [low, far, next, high, wide]);
            parts.insert(v, (low, wide));
            if let Some(name) = f.names.remove(&v) {
                f.names.insert(low, name);
            }
        }
    }
    let mut same: FxMap<Val, Val> = FxMap::default();
    for b in f.ids().collect::<Vec<Bb>>() {
        for v in f.block(b).insts.clone() {
            let i = *f.inst(v);
            let Some((low, high)) = parts.get(&i.a[0]).copied().filter(|_| matches!(i.op, Op::Trunc | Op::Shr)) else {
                continue;
            };
            if i.op == Op::Trunc {
                f.insts[v.0 as usize].a[0] = low;
                if i.ty == Ty::I32 {
                    same.insert(v, low);
                }
                continue;
            }
            let k = f.con(i.a[1]).unwrap_or(HALF) - HALF;
            if k == 0 {
                same.insert(v, high);
                continue;
            }
            let k = f.new_inst(Op::Con(k), f.ty(i.a[1]), &[], i.from);
            let at = f.block(b).insts.iter().position(|x| *x == v).unwrap_or(0);
            f.block_mut(b).insts.insert(at, k);
            f.insts[v.0 as usize].a = [high, k, Val::NONE]
        }
        f.block_mut(b).insts.retain(|v| !same.contains_key(v))
    }
    pretend_ssa::shape::replace(f, &same);
    parts.len()
}

type Id = u32;

/// Bytes of a register of x87 in memory.
const LONG: i64 = 10;

/// The content of a place at one point.
#[derive(Clone, PartialEq, Debug)]
enum Node {
    Open,
    Unknown,
    Nothing,
    /// Bytes of a value from this one on.
    Part(Val, u8, u8),
    /// At the start of a block, by the block and the content at the end of those before it.
    Join(Bb, Vec<Id>, u8),
    /// Pieces, each with its distance and size.
    Pieces(Vec<(u8, u8, Id)>),
    /// In front of a loop: the content there if it is known, otherwise that of a load.
    Early(Box<Early>, Id),
}

/// The bytes that are left of a span without some at both ends. An end that was too far away to be a number
/// stays there.
fn narrowed((low, high): (i64, i64), first: i64, last: i64) -> (i64, i64) {
    let low = if low == i64::MIN { low } else { low.saturating_add(first) };
    (low, if high == i64::MAX { high } else { high.saturating_sub(last) })
}

struct Forward<'a> {
    f: &'a Func,
    p: Places,
    c: Cycles,
    loads: Loads,
    home: Vec<(u32, u32)>,
    nodes: Vec<Node>,
    starts: FxMap<(Place, u8, Bb), Id>,
    work: Vec<(Place, u8, Bb, Id)>,
    most: usize,
}

struct Wish {
    v: Val,
    /// The argument of a call that is to be filled, or the load itself.
    arg: Option<usize>,
    node: Id,
}

impl<'a> Forward<'a> {
    fn of(f: &'a Func, p: Places) -> Forward<'a> {
        let mut home = vec![(u32::MAX, 0); f.insts.len()];
        for b in f.ids() {
            let x = f.block(b);
            x.params.iter().for_each(|v| home[v.0 as usize] = (b.0, 0));
            x.insts.iter().enumerate().for_each(|(i, v)| home[v.0 as usize] = (b.0, i as u32 + 1))
        }
        let (c, loads, starts) = (Cycles::of(f, &p), Loads::default(), FxMap::default());
        let most = 40_000 + 16 * f.insts.len();
        Forward { f, p, c, loads, home, nodes: vec![Node::Unknown], starts, work: vec![], most }
    }

    fn run(f: &mut Func, s: &Settings) -> usize {
        let mut l = Forward::of(f, Places::of(f, s));
        let (wishes, same, ways) = loop {
            let wishes = l.wishes();
            if wishes.is_empty() {
                return 0;
            }
            l.finish();
            let same = l.settle(&wishes);
            match l.early_loads(&wishes, &same) {
                Some(ways) => break (wishes, same, ways),
                None => (l.nodes, l.starts) = (vec![Node::Unknown], FxMap::default()),
            }
        };
        let mut fill = Fill::of(std::mem::take(&mut l.nodes), same, std::mem::take(&mut l.p.s.before));
        fill.run(f, &wishes, &ways)
    }

    /// Finds the content at the start of blocks that was left open.
    fn finish(&mut self) {
        while let Some((q, leaked, b, id)) = self.work.pop() {
            self.nodes[id as usize] = self.start(&q, leaked, b)
        }
        self.spread()
    }

    fn wishes(&mut self) -> Vec<Wish> {
        let mut all = vec![];
        for b in self.p.s.order.clone() {
            for i in 0..self.p.events[b.0 as usize].len() {
                let e = self.p.events[b.0 as usize][i];
                match e.what {
                    What::Load(q, false) => {
                        let node = self.find(&q, e.leaked, b, i, 0);
                        all.push(Wish { v: e.v, arg: None, node })
                    }
                    What::Call(c) => {
                        let c = &self.f.calls[c as usize];
                        let (skip, word) = (c.args.len() - c.abi.params.len(), self.f.word().bytes() as i64);
                        for (k, p) in c.abi.params.iter().enumerate() {
                            if let (Spot::Stack(n), Op::Undef) = (p.at, self.f.op(c.args[skip + k])) {
                                let q = Place::stack(c.sp + n as i64 - word, p.ty.bytes() as i64, self.p.top);
                                let node = self.find(&q, e.leaked, b, i, 0);
                                all.push(Wish { v: e.v, arg: Some(skip + k), node })
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        all.retain(|w| self.nodes[w.node as usize] != Node::Unknown);
        all
    }

    fn node(&mut self, n: Node) -> Id {
        if n == Node::Unknown || self.nodes.len() > self.most {
            return 0;
        }
        self.nodes.push(n);
        self.nodes.len() as Id - 1
    }

    /// The content of a place before an event of a block.
    fn find(&mut self, q: &Place, leaked: u8, b: Bb, before: usize, deep: u32) -> Id {
        let k = b.0 as usize;
        let var = q.addr.var;
        // the same variable had another value before it was set
        let own = var != Val::NONE && self.home[var.0 as usize].0 == b.0;
        let first = if own { self.home[var.0 as usize].1 } else { 0 };
        let mut now = before as u32;
        // for a place without a number of its own everything is looked at, also what is about others
        let most = if q.is_fixed() { 64 } else { 256 };
        for _ in 0..most {
            let Some(i) = self.previous(q, leaked, k, now) else {
                return if own { 0 } else { self.entry(q, leaked, b) };
            };
            now = i;
            let e = self.p.events[k][i as usize];
            if own && e.at + 1 <= first {
                return 0;
            }
            if let What::Load(r, false) = e.what {
                // a load of a single bit does not tell the rest of the byte
                if r.covers(q) && r.hits(q, 0) == Hit::Exact && self.f.ty(e.v) != Ty::I1 {
                    return self.part(e.v, q.addr.off - r.addr.off, q.size);
                }
                continue;
            }
            match e.writes(self.f, q, &self.p.derived, leaked) {
                Hit::No => continue,
                Hit::May => return 0,
                Hit::Exact => return self.stored(q, leaked, b, i, e, deep),
            }
        }
        0
    }

    fn previous(&self, q: &Place, leaked: u8, k: usize, now: u32) -> Option<u32> {
        let last = |l: &Vec<u32>| l.partition_point(|i| *i < now).checked_sub(1).map(|i| l[i]);
        let mut best = last(&self.p.other[k]);
        if q.is_fixed() {
            for g in q.addr.off >> 3..=(q.addr.off + q.size - 1) >> 3 {
                best = best.max(self.p.fixed[k].get(&g).and_then(last))
            }
        } else if q.is_in(FRAME) || leaked & FRAME != 0 && q.is_foreign() {
            best = best.max(last(&self.p.stores[k]))
        } else if q.is_foreign() {
            best = best.max(last(&self.p.outer[k]))
        }
        best
    }

    fn part(&mut self, v: Val, off: i64, size: i64) -> Id {
        // a register of x87 only comes back as itself
        if (self.f.ty(v) == Ty::F80 || size == LONG) && (off, size, self.f.ty(v)) != (0, LONG, Ty::F80) {
            return 0;
        }
        self.node(Node::Part(v, off as u8, size as u8))
    }

    /// A store that sets at least a part of the place.
    fn stored(&mut self, q: &Place, leaked: u8, b: Bb, i: u32, e: Event, deep: u32) -> Id {
        let What::Store(r, _, v) = e.what else {
            // new memory has no content yet
            return if e.what == What::Alloc { self.node(Node::Nothing) } else { 0 };
        };
        let from = q.addr.off;
        let Some((to, end)) = from.checked_add(q.size).zip(r.addr.off.checked_add(r.size)) else { return 0 };
        let (low, high) = (r.addr.off.max(from), end.min(to));
        if (low, high) == (from, to) {
            return self.part(v, from - r.addr.off, q.size);
        }
        if deep > 8 || q.size == LONG {
            return 0;
        }
        let mut list = vec![];
        for (start, end, here) in [(from, low, false), (low, high, true), (high, to, false)] {
            let mut at = start;
            while at < end {
                let mut size = 1 << (end - at).ilog2();
                while at % size != 0 {
                    size /= 2
                }
                let id = if here {
                    self.part(v, at - r.addr.off, size)
                } else {
                    let mut less = *q;
                    less.span = q.span.map(|s| narrowed(s, at - from, to - at - size));
                    less.near = q.near.map(|(v, s)| (v, narrowed(s, at - from, to - at - size)));
                    (less.addr.off, less.size) = (at, size);
                    self.find(&less, leaked, b, i as usize, deep + 1)
                };
                if id == 0 {
                    return 0;
                }
                list.push(((at - from) as u8, size as u8, id));
                at += size
            }
        }
        self.node(Node::Pieces(list))
    }

    /// The content at the start of a block, found later.
    fn entry(&mut self, q: &Place, leaked: u8, b: Bb) -> Id {
        if let Some(id) = self.starts.get(&(*q, leaked, b)) {
            return *id;
        }
        let id = self.node(Node::Open);
        self.starts.insert((*q, leaked, b), id);
        if id != 0 {
            self.work.push((*q, leaked, b, id))
        }
        id
    }

    fn start(&mut self, q: &Place, leaked: u8, b: Bb) -> Node {
        if b != ENTRY {
            if self.c.waits[b.0 as usize] && !q.still && !q.is_hidden(leaked) {
                return Node::Unknown;
            }
            let before = self.p.s.before[b.0 as usize].clone();
            let mut ways = vec![];
            for p in before {
                let mut id = self.find(q, leaked, p, self.p.events[p.0 as usize].len(), 0);
                if let Some(e) = self.early(q, p, b) {
                    id = self.node(Node::Early(Box::new(e), id))
                }
                if id == 0 {
                    return Node::Unknown;
                }
                ways.push(id)
            }
            return Node::Join(b, ways, q.size as u8);
        }
        if !q.is_fixed() {
            return Node::Unknown;
        }
        if q.addr.off + q.size <= 0 {
            return Node::Nothing;
        }
        for (p, v) in self.f.abi.params.iter().zip(&self.f.block(ENTRY).params) {
            if let Spot::Stack(n) = p.at {
                let off = q.addr.off - n as i64;
                let long = q.size == LONG || p.ty == Ty::F80;
                if off >= 0 && off + q.size <= p.ty.bytes() as i64 && (!long || (q.size, p.ty) == (LONG, Ty::F80)) {
                    return Node::Part(*v, off as u8, q.size as u8);
                }
            }
        }
        Node::Unknown
    }

    /// What depends on something unknown is unknown.
    fn spread(&mut self) {
        let mut users: Vec<Vec<Id>> = vec![vec![]; self.nodes.len()];
        let mut work = vec![];
        for (i, n) in self.nodes.iter().enumerate() {
            match n {
                Node::Join(_, ways, _) => ways.iter().for_each(|w| users[*w as usize].push(i as Id)),
                Node::Pieces(all) => all.iter().for_each(|w| users[w.2 as usize].push(i as Id)),
                Node::Unknown | Node::Open => work.push(i as Id),
                _ => {}
            }
        }
        while let Some(i) = work.pop() {
            self.nodes[i as usize] = Node::Unknown;
            for u in std::mem::take(&mut users[i as usize]) {
                if self.nodes[u as usize] != Node::Unknown {
                    work.push(u)
                }
            }
        }
    }

    /// Joins where every way brings the same content are that content.
    fn settle(&self, wishes: &[Wish]) -> Vec<Id> {
        const OPEN: Id = Id::MAX;
        let mut loads: FxMap<Val, Id> = FxMap::default();
        for w in wishes.iter().filter(|w| w.arg.is_none() && self.nodes[w.node as usize] != Node::Unknown) {
            loads.insert(w.v, w.node);
        }
        let mut first: FxMap<(Val, u8, u8), Id> = FxMap::default();
        let nothing = self.nodes.iter().position(|n| *n == Node::Nothing).unwrap_or(0) as Id;
        let mut same = vec![OPEN; self.nodes.len()];
        loop {
            let mut changed = false;
            for i in (0..self.nodes.len()).rev() {
                let me = i as Id;
                if same[i] == me {
                    continue;
                }
                let new = match &self.nodes[i] {
                    Node::Part(v, off, size) => match loads.get(v) {
                        Some(n) if *off == 0 && *size as u32 == self.f.ty(*v).bytes() => same[*n as usize],
                        _ => *first.entry((*v, *off, *size)).or_insert(me),
                    },
                    Node::Join(_, ways, _) => {
                        let mut known = ways.iter().map(|w| same[*w as usize]).filter(|w| *w != OPEN);
                        let a = known.next().unwrap_or(OPEN);
                        if known.all(|b| b == a) {
                            a
                        } else {
                            me
                        }
                    }
                    Node::Nothing => nothing,
                    Node::Early(_, known) if self.nodes[*known as usize] != Node::Unknown => same[*known as usize],
                    _ => me,
                };
                changed |= std::mem::replace(&mut same[i], new) != new
            }
            if !changed {
                return same;
            }
        }
    }
}

/// The type of a place that nothing else is known of.
fn slot(size: u8) -> Ty {
    match size as i64 {
        LONG => Ty::F80,
        _ => Ty::of_bytes(size as u32).unwrap_or(Ty::I64),
    }
}

/// Where new instructions go: before an instruction, or at the start or end of a block.
#[derive(Clone, Copy)]
enum Point {
    Before(Val),
    First(Bb),
    Last(Bb),
}

struct Fill {
    nodes: Vec<Node>,
    same: Vec<Id>,
    /// The blocks before each block, in the order of the joins.
    ways: Vec<Vec<Bb>>,
    params: FxMap<Id, Val>,
    /// The loads in front of loops, and the blocks for them on the way there.
    early: FxMap<Id, Val>,
    split: FxMap<(Bb, Bb), Bb>,
    work: Vec<Id>,
    before: FxMap<Val, Vec<Val>>,
    first: FxMap<Bb, Vec<Val>>,
    last: FxMap<Bb, Vec<Val>>,
}

impl Fill {
    fn of(nodes: Vec<Node>, same: Vec<Id>, ways: Vec<Vec<Bb>>) -> Fill {
        Fill {
            nodes,
            same,
            ways,
            params: FxMap::default(),
            early: FxMap::default(),
            split: FxMap::default(),
            work: vec![],
            before: FxMap::default(),
            first: FxMap::default(),
            last: FxMap::default(),
        }
    }

    /// Each of the ways gets a block for the loads that only it may do.
    fn run(&mut self, f: &mut Func, wishes: &[Wish], ways: &[(Bb, Bb)]) -> usize {
        for (from, to) in ways {
            let new = split(f, *from, *to);
            self.ways[to.0 as usize].iter_mut().filter(|b| **b == *from).for_each(|b| *b = new);
            self.split.insert((*from, *to), new);
        }
        let mut new = New::of(f);
        let mut gone = vec![false; f.insts.len()];
        let mut n = 0;
        for w in wishes {
            let node = &self.nodes[self.same[w.node as usize] as usize];
            let useless = match node {
                Node::Unknown | Node::Open => true,
                Node::Nothing => w.arg.is_some(),
                node => *node == Node::Part(w.v, 0, f.ty(w.v).bytes() as u8),
            };
            if useless {
                continue;
            }
            let ty = w.arg.map_or(f.ty(w.v), |k| f.ty(f.args(w.v)[k]));
            let v = self.value(f, w.node, ty, Point::Before(w.v));
            n += (w.arg.is_none() || f.op(v) != Op::Undef) as usize;
            match w.arg {
                Some(k) => f.args_mut(w.v)[k] = v,
                None => {
                    new.set(w.v, v);
                    gone[w.v.0 as usize] = true
                }
            }
        }
        self.join(f);
        self.insert(f, &gone);
        new.apply(f);
        n
    }

    /// Adds the values for new parameters to the ways that lead there.
    fn join(&mut self, f: &mut Func) {
        // parameters and the values for them are added in the same order
        let mut next = 0;
        while let Some(id) = self.work.get(next).copied() {
            next += 1;
            let (Node::Join(b, ways, _), Some(p)) = (self.nodes[id as usize].clone(), self.params.get(&id)) else {
                continue;
            };
            let ty = f.ty(*p);
            for (i, way) in ways.into_iter().enumerate() {
                let from = self.ways[b.0 as usize][i];
                let v = self.value(f, way, ty, Point::Last(from));
                f.block_mut(from).end.edges_mut().into_iter().filter(|e| e.to == b).for_each(|e| e.args.push(v))
            }
        }
    }

    /// Puts new instructions into their blocks and takes out those that are gone.
    fn insert(&mut self, f: &mut Func, gone: &[bool]) {
        for b in f.ids() {
            let list = std::mem::take(&mut f.block_mut(b).insts);
            let mut all = self.first.remove(&b).unwrap_or_default();
            all.reserve(list.len());
            for v in list {
                all.extend(self.before.remove(&v).unwrap_or_default());
                if gone.get(v.0 as usize) != Some(&true) {
                    all.push(v)
                }
            }
            all.extend(self.last.remove(&b).unwrap_or_default());
            f.block_mut(b).insts = all
        }
    }

    fn put(&mut self, f: &mut Func, at: Point, op: Op, ty: Ty, a: &[Val]) -> Val {
        let v = f.new_inst(op, ty, a, 0);
        match at {
            Point::Before(x) => self.before.entry(x).or_default().push(v),
            Point::First(b) => self.first.entry(b).or_default().push(v),
            Point::Last(b) => self.last.entry(b).or_default().push(v),
        }
        v
    }

    /// The address of a place, for one that is not in new memory.
    fn address(&mut self, f: &mut Func, q: &Place, at: Point) -> Val {
        let (word, off, var) = (f.word(), q.addr.off, q.addr.var);
        let root = match q.addr.root {
            Root::Stack => Op::Stack(off),
            Root::Image => Op::Image(off as u64 & word.mask()),
            _ => Op::Con(off as u64 & word.mask()),
        };
        if var != Val::NONE && root == Op::Con(0) {
            return var;
        }
        let v = self.put(f, at, root, word, &[]);
        if var == Val::NONE {
            v
        } else {
            self.put(f, at, Op::Add, word, &[var, v])
        }
    }

    fn value(&mut self, f: &mut Func, id: Id, ty: Ty, at: Point) -> Val {
        let id = self.same[id as usize];
        match self.nodes[id as usize].clone() {
            Node::Part(v, off, size) => self.cut(f, v, off as u32, size as u32, ty, at),
            Node::Join(b, _, size) => {
                let v = match self.params.get(&id) {
                    Some(v) => *v,
                    None => {
                        let own = ty.bytes() == size as u32 && ty != Ty::I1;
                        let ty = if own { ty } else { slot(size) };
                        let v = f.new_param(b, ty);
                        self.params.insert(id, v);
                        self.work.push(id);
                        v
                    }
                };
                self.cut(f, v, 0, size as u32, ty, at)
            }
            Node::Early(e, _) => {
                let v = match self.early.get(&id) {
                    Some(v) => *v,
                    None => {
                        let own = self.split.get(&(e.from, e.head)).filter(|_| e.alone);
                        let last = Point::Last(own.copied().unwrap_or(e.from));
                        let to = self.address(f, &e.place, last);
                        let v = self.put(f, last, Op::Load(Mem::FLAT), slot(e.place.size as u8), &[to]);
                        self.early.insert(id, v);
                        v
                    }
                };
                self.cut(f, v, 0, e.place.size as u32, ty, at)
            }
            Node::Pieces(_) if ty.is_float() => {
                let v = self.value(f, id, slot(ty.bytes() as u8), at);
                self.put(f, at, Op::Raw, ty, &[v])
            }
            Node::Pieces(all) if ty.is_int() => {
                let whole = Ty::int(8 * ty.bytes()).unwrap_or(Ty::I64);
                let mut sum = None;
                for (off, size, id) in all {
                    let v = self.value(f, id, Ty::of_bytes(size as u32).unwrap_or(Ty::I8), at);
                    let mut v = self.put(f, at, Op::Zext, whole, &[v]);
                    if off > 0 {
                        let k = self.put(f, at, Op::Con(8 * off as u64), whole, &[]);
                        v = self.put(f, at, Op::Shl, whole, &[v, k])
                    }
                    sum = Some(match sum {
                        Some(s) => self.put(f, at, Op::Or, whole, &[s, v]),
                        None => v,
                    })
                }
                let v = sum.unwrap_or(Val::NONE);
                if whole == ty {
                    v
                } else {
                    self.put(f, at, Op::Trunc, ty, &[v])
                }
            }
            Node::Pieces(all) => {
                let mut v = self.put(f, at, Op::Undef, ty, &[]);
                for (off, size, id) in all {
                    let x = self.value(f, id, Ty::of_bytes(size as u32).unwrap_or(Ty::I8), at);
                    v = self.put(f, at, Op::Put(off), ty, &[v, x])
                }
                v
            }
            _ => self.put(f, at, Op::Undef, ty, &[]),
        }
    }

    fn cut(&mut self, f: &mut Func, v: Val, off: u32, size: u32, ty: Ty, at: Point) -> Val {
        let from = f.ty(v);
        if from == ty && off == 0 {
            return v;
        }
        if from.is_vector() {
            return self.put(f, at, Op::Lane(off as u8), ty, &[v]);
        }
        if from.is_float() || ty.is_float() {
            // the same bits, and parts of them as those of an integer
            let whole = slot(from.bytes() as u8);
            let mut v = if from.is_float() { self.put(f, at, Op::Raw, whole, &[v]) } else { v };
            if !ty.is_float() {
                return self.cut(f, v, off, size, ty, at);
            }
            let same = slot(ty.bytes() as u8);
            v = self.cut(f, v, off, size, same, at);
            return self.put(f, at, Op::Raw, ty, &[v]);
        }
        let mut v = v;
        let mut now = from;
        if from == Ty::I1 {
            v = self.put(f, at, Op::Zext, Ty::I8, &[v]);
            now = Ty::I8
        }
        if off > 0 {
            let k = self.put(f, at, Op::Con(8 * off as u64), now, &[]);
            v = self.put(f, at, Op::Shr, now, &[v, k])
        }
        debug_assert!(size == ty.bytes());
        if now == ty {
            v
        } else {
            self.put(f, at, Op::Trunc, ty, &[v])
        }
    }
}

/// Puts a new block on the only way from one block to another.
fn split(f: &mut Func, from: Bb, to: Bb) -> Bb {
    let at = f.block(to).from;
    let new = f.new_block(at);
    let mut way = Edge::new(new);
    if let Some(e) = f.block_mut(from).end.edges_mut().into_iter().find(|e| e.to == to) {
        std::mem::swap(e, &mut way)
    }
    f.block_mut(new).end = End::Jump(way);
    new
}

/// The values that something outside of the frame depends on.
struct Needed {
    is: Vec<bool>,
    given: FxMap<Val, Vec<Val>>,
}

impl Needed {
    /// Everything that is used apart from the stores that may go.
    fn of(f: &Func, p: &Places, may_go: impl Fn(&Place) -> bool) -> Needed {
        let mut n = Needed { is: vec![false; f.insts.len()], given: FxMap::default() };
        let mut open: FxMap<Val, ()> = FxMap::default();
        for e in p.events.iter().flatten() {
            if matches!(e.what, What::Store(q, false, _) | What::Some(q, true) if may_go(&q)) {
                open.insert(e.v, ());
            }
        }
        for e in p.s.order.iter().flat_map(|b| f.edges(*b)) {
            for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                n.given.entry(*p).or_default().push(*a)
            }
        }
        for b in &p.s.order {
            let x = f.block(*b);
            for v in x.insts.iter().filter(|v| !f.may_drop(**v) && !open.contains_key(v)) {
                n.args(f, *v);
            }
            match &x.end {
                End::Jump(_) => {}
                End::If(c, ..) | End::Switch(c, ..) => {
                    n.add(f, *c);
                }
                End::Tail(c) => f.calls[*c as usize].args.iter().for_each(|a| {
                    n.add(f, *a);
                }),
                end => end.each(|v| {
                    n.add(f, v);
                }),
            }
        }
        n
    }

    fn has(&self, v: Val) -> bool {
        self.is[v.0 as usize]
    }

    fn args(&mut self, f: &Func, v: Val) -> bool {
        f.args(v).iter().fold(false, |new, a| new | self.add(f, *a))
    }

    /// Whether that was new.
    fn add(&mut self, f: &Func, v: Val) -> bool {
        let mut work = vec![v];
        let mut new = false;
        while let Some(v) = work.pop() {
            if !std::mem::replace(&mut self.is[v.0 as usize], true) {
                new = true;
                work.extend(f.args(v));
                work.extend(self.given.get(&v).into_iter().flatten())
            }
        }
        new
    }
}

/// Words with 64 parts of the stack each, for all blocks together: those that are followed at the same time, those that
/// a function may have, and those that are looked at before it is left as it is.
const MOST_AT_ONCE: usize = 1 << 22;
const MOST_WORDS: usize = 1 << 25;
const MOST_LOOKS: u64 = 1 << 32;

/// Removes stores to the stack that no way on reads.
fn unread(f: &mut Func, s: &Settings, at_once: usize) -> usize {
    let p = Places::of(f, s);
    // the places are cut where a store begins or ends
    let mut cuts: Vec<i64> = vec![];
    for e in p.events.iter().flatten() {
        if let What::Store(q, ..) | What::Some(q, true) = e.what {
            cuts.extend(q.on_stack().into_iter().flat_map(|(low, high)| [low, high.saturating_add(1)]))
        }
    }
    if cuts.is_empty() {
        return 0;
    }
    // and where the memory of the caller begins or ends, because the caller reads what a wide store leaves there
    let own = given(f);
    cuts.extend(own.iter().flat_map(|x| [x.0, x.1]).chain([0, p.top]));
    cuts.sort_unstable();
    cuts.dedup();
    let words = cuts.len().div_ceil(64);
    if words * f.blocks.len() > MOST_WORDS {
        return 0;
    }
    let mut kept = vec![0u64; words];
    for (i, c) in cuts.iter().enumerate() {
        if *c >= 0 && !own.iter().any(|x| (x.0..x.1).contains(c)) {
            kept[i / 64] |= 1 << (i % 64)
        }
    }
    // only a load whose result matters keeps a store, so a loop cannot keep itself
    let mut needed = Needed::of(f, &p, |q| q.on_stack().is_some());
    let mut stays = vec![false; f.insts.len()];
    let once = (at_once / f.blocks.len()).clamp(1, words);
    let waits = Cycles::of(f, &p).waits;
    let mut later = Later { f, p: &p, waits, cuts, kept, now: 0..0, left: MOST_LOOKS };
    loop {
        let mut new = false;
        for first in (0..words).step_by(once) {
            later.now = 64 * first..(64 * (first + once)).min(later.cuts.len());
            match later.follow(s, &mut needed, &mut stays) {
                Some(more) => new |= more,
                None => return 0,
            }
        }
        // what is needed for one piece can keep a store in another one
        if !new || once == words {
            break;
        }
    }
    let mut gone = vec![];
    for b in &p.s.order {
        for e in &p.events[b.0 as usize] {
            if matches!(e.what, What::Store(_, false, _) | What::Some(_, true)) && !stays[e.v.0 as usize] {
                gone.push((*b, e.v))
            }
        }
    }
    remove(f, gone)
}

/// Finds which parts of the stack are read later.
struct Later<'a> {
    f: &'a Func,
    p: &'a Places,
    /// The heads of loops in which others go on.
    waits: Vec<bool>,
    /// Where each part begins.
    cuts: Vec<i64>,
    /// The parts that the caller can read after a return.
    kept: Vec<u64>,
    /// The parts that are followed now, from a multiple of 64 on.
    now: Range<usize>,
    /// Words that may still be looked at.
    left: u64,
}

impl Later<'_> {
    /// Goes through the blocks until nothing changes, and marks the stores that stay. Returns whether more values
    /// are needed than before, or nothing if it was stopped.
    fn follow(&mut self, s: &Settings, needed: &mut Needed, stays: &mut [bool]) -> Option<bool> {
        let (f, p, words) = (self.f, self.p, self.now.len().div_ceil(64));
        let mut start = vec![vec![0u64; words]; f.blocks.len()];
        let mut new = false;
        loop {
            s.brake.check().ok()?;
            self.left = self.left.checked_sub((words * f.blocks.len()) as u64)?;
            let mut changed = false;
            for b in p.s.order.iter().rev() {
                let mut live = self.after(*b, &start);
                for e in p.events[b.0 as usize].iter().rev() {
                    if e.listed {
                        self.others(&mut live, true)
                    }
                    match e.what {
                        What::Load(_, false) | What::Some(_, false) if !needed.has(e.v) => continue,
                        What::Store(q, false, _) | What::Some(q, true) if self.is_live(&live, &q) => {
                            stays[e.v.0 as usize] = true;
                            let more = needed.args(f, e.v);
                            changed |= more;
                            new |= more
                        }
                        _ => {}
                    }
                    self.step(&mut live, e)
                }
                if self.waits[b.0 as usize] {
                    self.others(&mut live, p.known[b.0 as usize] & FRAME != 0)
                }
                if live != start[b.0 as usize] {
                    start[b.0 as usize] = live;
                    changed = true
                }
            }
            if !changed {
                return Some(new);
            }
        }
    }

    /// The parts from the one that holds the first byte to the one that holds the last.
    fn parts(&self, low: i64, high: i64) -> Range<usize> {
        let end = high.saturating_add(1);
        self.cuts.partition_point(|c| *c <= low).saturating_sub(1)..self.cuts.partition_point(|c| *c < end)
    }

    fn mark(&self, live: &mut [u64], parts: Range<usize>, on: bool) {
        let (mut i, end) = (parts.start.max(self.now.start), parts.end.min(self.now.end));
        while i < end {
            let at = i - self.now.start;
            let n = (64 - at % 64).min(end - i);
            let bits = u64::MAX >> (64 - n) << (at % 64);
            if on {
                live[at / 64] |= bits
            } else {
                live[at / 64] &= !bits
            }
            i += n
        }
    }

    /// Whether something may read what a store leaves. Only the stack is known that well.
    fn is_live(&self, live: &[u64], q: &Place) -> bool {
        let Some((low, high)) = q.on_stack() else { return true };
        let parts = self.parts(low, high);
        let mut now = parts.start.max(self.now.start)..parts.end.min(self.now.end);
        now.any(|i| live[(i - self.now.start) / 64] >> (i % 64) & 1 == 1)
    }

    /// Code outside of the function reads the stack of the caller, and the frame if it knows an address there.
    fn others(&self, live: &mut [u64], frame: bool) {
        self.mark(live, self.parts(if frame { i64::MIN } else { self.p.top }, i64::MAX), true)
    }

    fn load(&self, live: &mut [u64], q: &Place, leaked: bool) {
        match q.span.filter(|_| q.addr.root == Root::Stack) {
            Some((low, high)) if q.is_in(FRAME) => self.mark(live, self.parts(low, high), true),
            _ if q.is_in(FRAME) => self.others(live, true),
            _ if q.is_foreign() => self.others(live, leaked),
            _ => {}
        }
    }

    /// The arguments of a call that are only in memory.
    fn arguments(&self, live: &mut [u64], c: &Call) {
        let skip = c.args.len() - c.abi.params.len();
        for (p, a) in c.abi.params.iter().zip(&c.args[skip..]) {
            if let (Spot::Stack(n), Op::Undef) = (p.at, self.f.op(*a)) {
                let at = c.sp + n as i64 - self.f.word().bytes() as i64;
                self.mark(live, self.parts(at, at + p.ty.bytes() as i64 - 1), true)
            }
        }
        if c.abi.more {
            // those that are not listed can be anywhere above, also with gaps
            self.mark(live, self.parts(c.sp.min(0), i64::MAX), true)
        }
    }

    fn step(&self, live: &mut [u64], e: &Event) {
        let leaked = e.leaked & FRAME != 0;
        let (x, given) = match e.what {
            What::Store(q, hard, _) => {
                if let (true, Some((low, high))) = (q.is_fixed(), q.on_stack()) {
                    self.mark(live, self.parts(low, high), false)
                }
                if hard {
                    self.others(live, leaked)
                }
                return;
            }
            What::Load(q, hard) => {
                self.load(live, &q, leaked);
                if hard {
                    self.others(live, leaked)
                }
                return;
            }
            What::Some(q, false) => return self.load(live, &q, leaked),
            What::Some(_, true) | What::Alloc | What::Release => return,
            What::Call(c) => {
                let c = &self.f.calls[c as usize];
                self.arguments(live, c);
                (c.effects, false)
            }
            What::Native(n) => {
                let n = &self.f.natives[n as usize];
                (n.effects, n.args.iter().any(|a| self.p.derived[a.0 as usize] & FRAME != 0))
            }
        };
        if x.reads || x.stops || x.state {
            self.others(live, x.reads && (leaked || given))
        }
    }

    /// What is read behind a block.
    fn after(&self, b: Bb, start: &[Vec<u64>]) -> Vec<u64> {
        let mut live = vec![0u64; self.now.len().div_ceil(64)];
        for e in self.f.edges(b) {
            live.iter_mut().zip(&start[e.to.0 as usize]).for_each(|(a, b)| *a |= b)
        }
        let end = &self.f.block(b).end;
        if matches!(end, End::Ret(_) | End::Tail(_)) {
            live.iter_mut().zip(&self.kept[self.now.start / 64..]).for_each(|(a, b)| *a |= b)
        }
        if let End::Tail(c) = end {
            self.arguments(&mut live, &self.f.calls[*c as usize])
        }
        if ends_open(self.f, b, &self.p.derived) & FRAME != 0 {
            self.others(&mut live, true)
        }
        live
    }
}

fn remove(f: &mut Func, gone: Vec<(Bb, Val)>) -> usize {
    let mut by: FxMap<Bb, std::collections::BTreeSet<Val>> = FxMap::default();
    let n = gone.len();
    gone.into_iter().for_each(|(b, v)| {
        by.entry(b).or_default().insert(v);
    });
    by.into_iter().for_each(|(b, all)| f.block_mut(b).insts.retain(|v| !all.contains(v)));
    n
}

/// Removes stores to other memory that are overwritten before they can be read.
fn overwritten(f: &mut Func, s: &Settings) -> usize {
    let p = Places::of(f, s);
    let mut gone = vec![];
    for b in &p.s.order {
        let mut later: Vec<Place> = vec![];
        for e in p.events[b.0 as usize].iter().rev() {
            if e.listed {
                later.retain(|r| !r.is_in(FRAME))
            }
            match e.what {
                // a handler that is installed counts for everything up to the next one
                What::Store(q, false, _) if !q.is_fixed() && !q.is_list(f) => {
                    if later.iter().any(|r| r.covers(&q)) {
                        gone.push((*b, e.v));
                        continue;
                    }
                    if later.len() == 16 {
                        later.remove(0);
                    }
                    later.push(q)
                }
                What::Store(_, false, _) | What::Some(_, true) => {}
                What::Load(q, false) | What::Some(q, false) => later.retain(|r| r.hits(&q, e.leaked) == Hit::No),
                What::Call(c) => {
                    let e = f.calls[c as usize].effects;
                    if e.reads || e.stops || e.state {
                        later.clear()
                    }
                }
                What::Native(n) => {
                    let e = f.natives[n as usize].effects;
                    if e.reads || e.stops || e.state {
                        later.clear()
                    }
                }
                _ => later.clear(),
            }
        }
    }
    let more = fields::overwritten(f, &p, s, &gone);
    gone.extend(more);
    remove(f, gone)
}

/// The largest piece of memory with a known size that becomes a part of the frame.
const MOST_AREA: u64 = 0x1_0000;

/// Memory from [`Op::Alloc`] that is only written is not needed, and what always has the same size is
/// an ordinary part of the frame.
fn areas(f: &mut Func) -> usize {
    let mut all: Vec<(Bb, Val)> = vec![];
    for b in f.ids() {
        all.extend(f.block(b).insts.iter().filter(|v| f.op(**v) == Op::Alloc).map(|v| (b, *v)))
    }
    if all.is_empty() {
        return 0;
    }
    let mut n = 0;
    let mut gone = vec![];
    for (_, at) in &all {
        gone.extend(only_written(f, *at).unwrap_or_default())
    }
    n += gone.len();
    remove(f, gone);
    // with a release the memory of later ones goes as well, so it cannot be left out alone
    if all.len() > 1 && f.ids().any(|b| f.block(b).insts.iter().any(|v| f.op(*v) == Op::Release)) {
        return n;
    }
    for (b, at) in all {
        let size = f.con(f.args(at)[0]).filter(|k| *k <= MOST_AREA);
        let Some(low) = size.filter(|_| !repeats(f, b)).and_then(|k| room(f, k)) else { continue };
        f.insts[at.0 as usize].op = Op::Stack(low);
        f.insts[at.0 as usize].a = [Val::NONE; 3];
        for b in f.ids() {
            let is = |v: &Val| f.op(*v) == Op::Release && f.args(*v)[0] == at;
            let list: Vec<Val> = f.block(b).insts.iter().copied().filter(|v| !is(v)).collect();
            f.block_mut(b).insts = list
        }
        n += 1
    }
    n
}

/// The stores to new memory if nothing else is done with its address.
fn only_written(f: &Func, at: Val) -> Option<Vec<(Bb, Val)>> {
    let mut from = vec![false; f.insts.len()];
    from[at.0 as usize] = true;
    let mut stores = vec![];
    loop {
        let mut changed = false;
        stores.clear();
        for b in f.ids() {
            for v in &f.block(b).insts {
                let a = f.args(*v);
                if !a.iter().any(|a| from[a.0 as usize]) {
                    continue;
                }
                match f.op(*v) {
                    Op::Release => {}
                    Op::Store(m) | Op::StoreMask(m, _) if !m.hard && !from[a[a.len() - 1].0 as usize] => {
                        stores.push((b, *v))
                    }
                    op if op.is_compare() => return None,
                    _ if keeps_place(f, *v) => changed |= !std::mem::replace(&mut from[v.0 as usize], true),
                    _ => return None,
                }
            }
            let end = &f.block(b).end;
            let mut used = false;
            match end {
                End::Jump(_) => {}
                End::If(c, ..) | End::Switch(c, ..) => used = from[c.0 as usize],
                End::Tail(c) => used = f.calls[*c as usize].args.iter().any(|v| from[v.0 as usize]),
                end => end.each(|v| used |= from[v.0 as usize]),
            }
            if used {
                return None;
            }
            for e in end.edges() {
                for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
                    if from[a.0 as usize] {
                        changed |= !std::mem::replace(&mut from[p.0 as usize], true)
                    }
                }
            }
        }
        if !changed {
            // a pointer that is one of two leads somewhere else as well
            let edges = f.ids().flat_map(|b| f.edges(b));
            let all = edges.flat_map(|e| f.block(e.to).params.iter().zip(&e.args));
            return all.into_iter().all(|(p, a)| !from[p.0 as usize] || from[a.0 as usize]).then_some(stores);
        }
    }
}

/// Whether a block can run more than once.
fn repeats(f: &Func, b: Bb) -> bool {
    let mut had = vec![false; f.blocks.len()];
    let mut work: Vec<Bb> = f.edges(b).iter().map(|e| e.to).collect();
    while let Some(x) = work.pop() {
        if x == b {
            return true;
        }
        if !std::mem::replace(&mut had[x.0 as usize], true) {
            work.extend(f.edges(x).iter().map(|e| e.to))
        }
    }
    false
}

/// Makes room in the frame, below everything that is used and above what called functions own.
fn room(f: &mut Func, size: u64) -> Option<i64> {
    let call = |v: &Val| if let Op::Call(c) = f.op(*v) { Some(c as usize) } else { None };
    let calls: Vec<usize> = f.ids().flat_map(|b| f.block(b).insts.iter().filter_map(call)).collect();
    // arguments in memory have their place at the stack pointer of the call
    let in_memory = |c: &usize| {
        let c = &f.calls[*c];
        let skip = c.args.len() - c.abi.params.len();
        c.abi.more
            || c.abi
                .params
                .iter()
                .zip(&c.args[skip..])
                .any(|(p, a)| matches!(p.at, Spot::Stack(_)) && f.op(*a) == Op::Undef)
    };
    if calls.iter().any(in_memory) {
        return None;
    }
    // an address that was rounded down can be below every place that is visible
    let mut low = calls.iter().map(|c| f.calls[*c].sp).min().unwrap_or(0).min(f.low);
    for i in f.ids().flat_map(|b| &f.block(b).insts) {
        if let Op::Stack(n) = f.op(*i) {
            low = low.min(n)
        }
    }
    // the return address is at 0, and before the call the stack was aligned
    let (unit, first) = if f.bits == 64 { (16, 8) } else { (4, 0) };
    let at = (low - size as i64 + first).div_euclid(unit) * unit - first;
    if f.low != 0 {
        f.low = at
    }
    for c in &calls {
        let c = &mut f.calls[*c];
        let above = c.abi.params.iter().filter_map(|p| if let Spot::Stack(n) = p.at { Some(n as i64) } else { None });
        let above = above.max().map_or(0, |n| n + 8).max(if f.bits == 64 { 0x20 } else { 0 });
        c.sp = c.sp.min((at - above - first).div_euclid(unit) * unit + first)
    }
    Some(at)
}

#[cfg(test)]
mod tests {
    use super::{run, unread, MOST_AT_ONCE};
    use crate::{simplify, Settings};
    use pretend_ssa::eval::{self, word, Left, Outside, W};
    use pretend_ssa::random::{self, Around};
    use pretend_ssa::{check::check, text, Bb, Func, Mem, Op, Spot, Val};

    const WIN: &str = "keeps f0e8 ffc0";
    const DATA: u64 = 0x1_4001_0000;

    fn parsed(abi: &str, body: &str) -> Func {
        text::parse(&format!("func 0x140001000 64 f\nabi {abi}\n{body}")).unwrap()
    }

    fn stack() -> u64 {
        Around::new(0, 64).stack()
    }

    /// What a function returns, and the memory of its caller behind the places for the first five arguments.
    fn ran(f: &Func, args: &[(Spot, u64)]) -> (Left, Vec<u8>) {
        let mut out = Around::new(5, 64);
        let args: Vec<W> =
            f.abi.params.iter().map(|p| word(args.iter().find(|a| a.0 == p.at).map_or(0, |a| a.1))).collect();
        let end = eval::run(f, &args, &mut out, 1000).unwrap();
        let mut bytes = vec![0; 0x60];
        out.load(Mem::FLAT, stack() + 0x30, &mut bytes).unwrap();
        (end, bytes)
    }

    /// The function after this pass alone. Compares it and the result of all passes with the function itself.
    fn after(f: &Func, args: &[(Spot, u64)]) -> String {
        let set = Settings::default();
        let (mut one, mut all) = (f.clone(), f.clone());
        run(&mut one, &set);
        simplify(&mut all, &set).unwrap();
        for g in [&one, &all] {
            assert_eq!(check(g), Vec::<String>::new());
            assert_eq!(ran(f, args), ran(g, args), "{}", text::print(g))
        }
        text::print(&one)
    }

    #[test]
    fn a_pointer_can_lead_to_the_stack_of_the_caller() {
        let abi = format!("(rcx: i64, rdx: i64) -> (rax: i64) {WIN}");
        for (place, own) in [("-0x10", true), ("0x10", true), ("0x28", false), ("0x40", false)] {
            let start = format!("b0(v0: i64, v1: i64)\n  v2: i64 = stack {place}\n  v3: i64 = store v2 v1\n");
            let written = "  v4: i64 = con 0x1\n  v5: i64 = store v0 v4\n  v6: i64 = load v2\n  ret v6\n";
            let read = "  v4: i64 = load v0\n  v5: i64 = con 0x1\n  v6: i64 = store v2 v5\n  ret v4\n";
            let called = "  v4 = call code 0x140002000 sp -0x38 () -> () keeps f0e8 ffc0 reads writes
  v5: i64 = load v2
  ret v5
";
            let at = if own { DATA } else { stack() + u64::from_str_radix(&place[2..], 16).unwrap() };
            let args = [(Spot::Reg(1), at), (Spot::Reg(2), 7)];
            for (body, stores) in [(written, [1, 2]), (read, [0, 2]), (called, [0, 1])] {
                let t = after(&parsed(&abi, &format!("{start}{body}")), &args);
                assert_eq!(t.matches(" = store ").count(), stores[!own as usize], "{place}\n{t}");
                assert_eq!(t.contains(" = load v2"), !own && body != read, "{place}\n{t}")
            }
        }
    }

    /// An index whose numbers are not known, added behind the frame, and a loop over one of two arrays. The other
    /// pointer leads to the same bytes.
    #[test]
    fn an_index_can_start_in_memory_of_the_caller() {
        let far = "  v2: i64 = stack 0x0
  v3: i64 = add v2 v1
  v4: i64 = con 0x40
  v5: i64 = add v3 v4
  v6: i64 = store v5 v4
  v7: i64 = store v0 v1
  v8: i64 = load v5
  ret v8
";
        let walked = "  v2: i64 = stack -0x20
  v3: i64 = stack 0x40
  v4: i64 = con 0x2
  v5: i1 = trunc v1
  if v5 b1(v2, v4) b1(v3, v4)
b1(v6: i64, v7: i64)
  v8: i64 = store v6 v7
  v9: i64 = store v0 v1
  v10: i64 = load v6
  v11: i64 = con 0x8
  v12: i64 = add v6 v11
  v13: i64 = con 0xffffffffffffffff
  v14: i64 = add v7 v13
  v15: i64 = con 0x1
  v16: i1 = eq v7 v15
  if v16 b2() b1(v12, v14)
b2()
  ret v10
";
        for (body, at, given) in [(far, 0x40, 0), (walked, 0x48, 6)] {
            let f =
                parsed(&format!("(rcx: i64, rdx: i64) -> (rax: i64) {WIN}"), &format!("b0(v0: i64, v1: i64)\n{body}"));
            let args = [(Spot::Reg(1), stack() + at), (Spot::Reg(2), given)];
            let t = after(&f, &args);
            assert_eq!(ran(&f, &args).0, Left::Ret(vec![word(given)]));
            assert!(t.contains(" = load "), "{t}")
        }
    }

    /// Others may change memory at an access that has to keep its place, wherever that is.
    #[test]
    fn nothing_is_known_behind_a_hard_access() {
        for (store, stays) in [("store", false), ("store.hard", true)] {
            let body = format!(
                "b0(v0: i64, v1: i64)
  v2: i64 = load v0
  v3: i64 = stack -0x10
  v4: i64 = {store} v3 v1
  v5: i64 = load v0
  v6: i64 = sub v5 v2
  ret v6
"
            );
            let f = parsed(&format!("(rcx: i64, rdx: i64) -> (rax: i64) {WIN}"), &body);
            let t = after(&f, &[(Spot::Reg(1), DATA)]);
            assert_eq!(t.matches(" = load v0").count(), 1 + stays as usize, "{t}")
        }
    }

    /// The address of the frame comes back from memory of others, and the pointer is that or new memory.
    #[test]
    fn a_pointer_to_new_memory_or_to_a_known_place() {
        let start = "b0(v0: i64, v1: i64, v2: i64)
  v3: i64 = stack -0x20
  v4: i64 = store v0 v3
  v5: i64 = con 0x10
  v6: i64 = alloc v5
  v7: i64 = load v1
";
        let chosen = "  v8: i64 = con 0x7
  v9: i1 = eq v2 v8
  v10: i64 = select v9 v7 v6
  v11: i64 = store v3 v2
  v12: i64 = load v10
  ret v12
";
        let counted = "  v8: i64 = sub v7 v6
  v9: i64 = add v6 v8
  v10: i64 = load v9
  v11: i64 = store v3 v2
  v12: i64 = load v9
  v13: i64 = sub v12 v10
  ret v13
";
        let args = [(Spot::Reg(1), DATA), (Spot::Reg(2), DATA), (Spot::Reg(8), 7)];
        for body in [chosen, counted] {
            let f = parsed(&format!("(rcx: i64, rdx: i64, r8: i64) -> (rax: i64) {WIN}"), &format!("{start}{body}"));
            after(&f, &args);
            assert_eq!(ran(&f, &args).0, Left::Ret(vec![word(7)]))
        }
    }

    /// The first bytes belong to the function and the others to its caller.
    #[test]
    fn a_store_that_goes_on_in_memory_of_the_caller() {
        for (abi, more, at) in [
            ("(rcx: i64, xmm1: v256) -> (rax: i64) keeps f0e8 ffc0", "", 0x20),
            ("(rdi: i64, xmm0: v256, stack+40: i64) -> (rax: i64) keeps f028 0", ", v4: i64", 0x28),
        ] {
            let body = format!("  v2: i64 = stack {at:#x}\n  v3: v256 = store v2 v1\n  ret v0\n");
            let t = after(&parsed(abi, &format!("b0(v0: i64, v1: v256{more})\n{body}")), &[]);
            assert!(t.contains(" = store "), "{t}")
        }
    }

    /// The registers that are kept tell whether there is a place above the return address.
    #[test]
    fn only_windows_leaves_a_place_for_the_called_function() {
        for (first, keeps, stays) in [("rcx", "f0e8 ffc0", false), ("rdi", "f028 0", true), ("rdi", "f028 ffc0", true)]
        {
            let body = "b0(v0: i64)\n  v1: i64 = stack 0x10\n  v2: i64 = store v1 v0\n  ret v0\n";
            let t = after(&parsed(&format!("({first}: i64) -> (rax: i64) keeps {keeps}"), body), &[]);
            assert_eq!(t.contains(" = store "), stays, "{t}")
        }
    }

    #[test]
    fn an_argument_in_memory_for_the_last_call() {
        let f = parsed(
            &format!("(rcx: i64, stack+40: i64) -> (rax: i64) {WIN}"),
            &format!(
                "b0(v0: i64, v1: i64)
  v2: i64 = stack 0x28
  v3: i64 = store v2 v0
  v4: i64 = undef
  tail code 0x140002000 sp 0x8 (rcx: v1, stack+40: v4) -> (rax: i64) {WIN} reads writes
"
            ),
        );
        let mut g = f.clone();
        simplify(&mut g, &Settings::default()).unwrap();
        for input in 0..10 {
            assert_eq!(random::same(&f, &g, input), Ok(true), "{}", text::print(&g))
        }
    }

    /// A function with 32 bits that gets a pointer in ecx.
    fn with_records(body: &str) -> Func {
        text::parse(&format!("func 0x401000 32 f\nabi (rcx: i32) -> () keeps e8 0\nb0(v0: i32)\n{body}")).unwrap()
    }

    /// Only the system reads the record of a handler. A call may change what is at fs:[0], and the function puts back
    /// what it found there afterwards.
    #[test]
    fn a_record_in_the_list_of_handlers_is_read() {
        let start = "  v1: i32 = stack -0x8
  v2: i32 = con 0x11
  v3: i32 = store v1 v2
  v4: i32 = con 0x0
  v5: i32 = load.fs v4
  v6: i32 = stack -0xc
  v7: i32 = store v6 v5
  v8: i32 = store.fs v4 v6
";
        let one = "  v9: i32 = store v0 v4\n";
        let two = "  v9 = call code 0x402000 sp -0x20 () -> () keeps e8 0 reads writes
  v10: i32 = load.fs v4
  v11: i32 = stack -0x18
  v12: i32 = store v11 v10
  v13: i32 = store.fs v4 v11
  v14: i32 = store.fs v4 v10
";
        let end = "  v20: i32 = con 0x22
  v21: i32 = store v1 v20
  v22: i32 = store v0 v4
  v23: i32 = store.fs v4 v5
  v24: i32 = con 0x33
  v25: i32 = store v1 v24
  ret
";
        for (middle, lists) in [(one, 2), (two, 4)] {
            let f = with_records(&format!("{start}{middle}{end}"));
            let mut g = f.clone();
            simplify(&mut g, &Settings::default()).unwrap();
            let t = text::print(&g);
            assert_eq!(t.matches(" = store.fs ").count(), lists, "{t}");
            assert_eq!(["0x11", "0x22", "0x33"].map(|n| t.contains(&format!("con {n}\n"))), [true, true, false], "{t}");
            assert!((0..20).filter(|i| random::same(&f, &g, *i).unwrap()).count() > 0, "{t}")
        }
    }

    /// Each round stores to the record and then to data of the program, which may not be there.
    #[test]
    fn a_record_changes_in_each_round() {
        let mut f = with_records(
            "  v1: i32 = con 0x0
  v2: i32 = load.fs v1
  v3: i32 = stack -0xc
  v4: i32 = store v3 v2
  v5: i32 = stack -0x8
  v6: i32 = store v5 v1
  v7: i32 = store.fs v1 v3
  jump b1(v0)
b1(v8: i32)
  v9: i32 = store v5 v8
  v10: i32 = image 0x402000
  v11: i32 = store v10 v8
  v12: i32 = con 0xffffffff
  v13: i32 = add v8 v12
  v14: i1 = eq v13 v1
  if v14 b2() b1(v13)
b2()
  v15: i32 = store.fs v1 v2
  ret
",
        );
        run(&mut f, &Settings::default());
        let is_changed = |v: &Val| matches!(f.op(*v), Op::Store(_)) && f.op(f.args(*v)[0]) == Op::Stack(-8);
        let (changes, t) = (f.block(Bb(1)).insts.iter().filter(|v| is_changed(v)).count(), text::print(&f));
        assert_eq!((changes, t.matches(" = store.fs ").count()), (1, 2), "{t}")
    }

    /// A value goes through places far from each other, some others are never read.
    #[test]
    fn a_large_frame_in_pieces() {
        let place = |i: usize| -8 - 8 * (i * 37 % 200) as i64;
        let mut body = "b0(v0: i64)\n".to_string();
        let mut next = 1;
        let mut put = |line: String| {
            body += &format!("  v{next}: i64 = {line}\n");
            next += 1;
            next - 1
        };
        let mut now = 0;
        for i in 0..200 {
            let at = put(format!("stack -{:#x}", -place(i)));
            put(format!("store v{at} v{now}"));
            now = put(format!("load v{at}"));
            if i % 10 == 0 {
                let at = put(format!("stack -{:#x}", 0x1000 + 8 * i));
                put(format!("store v{at} v{now}"));
            }
        }
        let f = parsed(&format!("(rcx: i64) -> (rax: i64) {WIN}"), &format!("{body}  ret v{now}\n"));
        let left = |at_once: usize| {
            let mut g = f.clone();
            (unread(&mut g, &Settings::default(), at_once), text::print(&g))
        };
        let whole = left(MOST_AT_ONCE);
        assert_eq!(whole.0, 20);
        assert_eq!(whole, left(1))
    }
}
