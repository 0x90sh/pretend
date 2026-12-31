//! Writes what is left of the code as a function: only what the outside can see, and the conditions
//! that decide about it. Values are calculated where they are used first, outside of loops if
//! possible.

use super::state::{At, State};
use super::steady::is_look;
use super::value::{carried, end_of, first_of, room_of, Extent, Extents, Leaf, Room, Slot, Values};
use super::{callee, name, Call, Effect, Node, Tree, Walk, HOME};
use crate::{Area, Loc, Open, Recovered};
use iced_x86::{Decoder, Mnemonic};
use pretend_core::code::FxMap;
use pretend_ssa::abi::Conv;
use pretend_ssa::shape::{is_free, Shape};
use pretend_ssa::{
    Abi, Bb, Build, Edge, Effects, End, Func, Mem, Native, Op, Part, Place, RegSet, Space, Spot, To, Turn, Ty, Val,
    ENTRY,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;

#[cfg(test)]
mod tests;

/// The most memory for finding out which words of the stack are read, in units of 8 bytes.
const MOST_LIVE: usize = 1 << 24;

/// A way to a block. The edge has the values for places that differ there.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Link {
    to: u32,
    edge: Option<u32>,
}

#[derive(Clone)]
enum Do {
    Effect(Effect),
    /// Node and number of the call in it.
    Call(Rc<Call>, u32, u8, bool),
}

#[derive(Clone)]
enum Out {
    Jump(Link),
    If(Val, Link, Link),
    Switch(Val, Vec<(u64, Link)>, Option<Link>),
    Ret(Rc<State>),
    Tail(Rc<Call>),
    Stop,
    Lost(Val, Rc<State>),
}

impl Out {
    fn links(&self) -> Vec<Link> {
        match self {
            Out::Jump(l) => vec![*l],
            Out::If(_, a, b) => vec![*a, *b],
            Out::Switch(_, all, other) => all.iter().map(|x| x.1).chain(*other).collect(),
            _ => vec![],
        }
    }

    fn links_mut(&mut self) -> Vec<&mut Link> {
        match self {
            Out::Jump(l) => vec![l],
            Out::If(_, a, b) => vec![a, b],
            Out::Switch(_, all, other) => all.iter_mut().map(|x| &mut x.1).chain(other).collect(),
            _ => vec![],
        }
    }
}

struct Block {
    /// The node that starts here, if the block is not only a part of one.
    node: Option<u32>,
    from: u64,
    steps: Vec<(u64, Do)>,
    out: Out,
}

#[derive(Default)]
struct Rets {
    parts: Vec<Part>,
    keeps: RegSet,
    pops: u32,
    loose: bool,
}

struct Plan<'x, 'a> {
    x: &'x mut Walk<'a>,
    blocks: Vec<Block>,
    /// Blocks of nodes.
    of: FxMap<u32, u32>,
    before: Vec<Vec<(u32, Link)>>,
    reached: Vec<bool>,
    /// Values that turned out to be the same as others.
    same: FxMap<Val, Val>,
    /// The values that a place receives from each way.
    joins: FxMap<Val, Vec<(u32, Val)>>,
    rets: Rets,
    live: Vec<bool>,
    /// Steps that stay, by block.
    stays: Vec<Vec<bool>>,
    needed: FxMap<Val, ()>,
    /// How many of the lowest bytes of a vector are used.
    widths: FxMap<Val, u32>,
    /// Branches that decide about something that stays.
    decides: Vec<bool>,
    /// What a node receives from the ways to it.
    params: FxMap<u32, Vec<(Slot, Val)>>,
    /// The lowest and highest distance in each room that is used.
    rooms: FxMap<usize, (i64, i64)>,
    notes: Vec<String>,
    /// Code that uses a value which is not there on every way to it.
    missing: BTreeSet<u64>,
    /// Calls after which a number on x87 is used that is neither their result nor known.
    numbers: BTreeSet<u64>,
}

/// The function, and the state at each return.
pub fn write(x: &mut Walk, at: u64) -> Result<(Recovered, Vec<Rc<State>>), String> {
    name_rooms(x);
    x.note_gates();
    x.note_contents();
    let mut open = vec![];
    for n in x.nodes.iter().filter(|n| !n.dead) {
        collect(&n.tree, x.codes.get(&n.at).map_or(n.at.0, |c| c.last), &mut open)
    }
    open.sort_by_key(|o: &Open| o.from);
    open.dedup();
    let keys = found_keys(x);
    let (steps, hidden, checks, ruled) = (x.steps, x.hidden, x.checks(), x.ruled());
    let mut code: Vec<u64> = x.cover.keys().map(|p| p.0).filter(|a| !x.is_hidden(*a)).chain(x.stepped()).collect();
    code.sort_unstable();
    code.dedup();
    let mut p = Plan {
        blocks: vec![],
        of: FxMap::default(),
        before: vec![],
        reached: vec![],
        same: FxMap::default(),
        joins: FxMap::default(),
        rets: Rets::default(),
        live: vec![],
        stays: vec![],
        needed: FxMap::default(),
        widths: FxMap::default(),
        decides: vec![],
        params: FxMap::default(),
        rooms: FxMap::default(),
        notes: std::mem::take(&mut x.notes),
        missing: BTreeSet::new(),
        numbers: BTreeSet::new(),
        x,
    };
    p.build();
    p.connect();
    let returned = p.returns(at);
    p.drop_stores();
    p.find_same();
    if p.drop_junk() {
        p.find_same()
    }
    for _ in 0..2 {
        p.find_live();
        if !p.cut_branches() {
            break;
        }
        p.connect();
        p.find_same()
    }
    p.find_live();
    p.note_looks();
    p.note_releases();
    p.shorten();
    p.connect();
    p.note_constants();
    let bare = |v: &Val| p.x.g.room(*v).filter(|r| *v != Val::NONE && p.x.g.rooms[*r].base == Val::NONE);
    let bare: BTreeSet<usize> = p.needed.keys().filter_map(bare).collect();
    let first = |v: &Val| match p.x.g.leaf_of(*v) {
        Some(Leaf::Start(Slot::Stack(n, _))) => room_of(n),
        _ => None,
    };
    let first: Vec<usize> = p.needed.keys().filter(|v| **v != Val::NONE).filter_map(first).collect();
    p.x.used = Some(bare.iter().copied().chain(first).collect());
    if !bare.is_empty() {
        return Err(
            "an address in stack memory whose size is not known before is used where that memory is lost".into()
        );
    }
    let (mut f, idle) = (p.finish(at)?, std::mem::take(&mut p.x.idle));
    crate::sem::settle_flags(&mut f);
    let why = "uses a value that is not known on the way there";
    open.extend(p.missing.iter().map(|from| Open { from: *from, why: why.into() }));
    let why = "which numbers are on the x87 stack after this call is not known";
    open.extend(p.numbers.iter().map(|from| Open { from: *from, why: why.into() }));
    Ok((Recovered { f, open, steps, hidden, code, keys, checks, ruled, idle }, returned))
}

/// Gives every address that a room has somewhere a room of its own, so that addresses in it say
/// which one they were calculated from.
fn name_rooms(x: &mut Walk) {
    if x.g.rooms.is_empty() {
        return;
    }
    let mut names: Vec<(usize, Val, usize)> = vec![];
    let list: Vec<Vec<(i64, Val)>> = (0..x.g.rooms.len()).map(|i| x.g.addresses(i)).collect();
    for n in 0..x.nodes.len() {
        if x.nodes[n].dead {
            continue;
        }
        let mut map = |g: &mut Values, a: &Extents| {
            let mut new = FxMap::default();
            for a in a.iter().flat_map(|l| l.iter()) {
                let room = a.room as usize;
                let known = names.iter().find(|x| (x.0, x.1) == (room, a.base)).map(|x| x.2);
                let to = known.unwrap_or_else(|| {
                    let to = if g.rooms[room].base == Val::NONE { room } else { g.rooms.len() };
                    if to == room {
                        g.rooms[room].base = a.base
                    } else {
                        let align = g.rooms[room].align;
                        g.rooms.push(Room {
                            under: i64::MIN,
                            sites: vec![],
                            align,
                            loose: false,
                            low: 0,
                            of: room,
                            base: a.base,
                            call: None,
                        })
                    }
                    names.push((room, a.base, to));
                    to
                });
                if to != room {
                    for (k, v) in &list[room] {
                        new.insert(*v, g.op(Op::Stack(first_of(to) + k), g.word, &[]));
                    }
                }
            }
            new
        };
        let areas = x.nodes[n].state.areas.clone();
        let mut new = map(&mut x.g, &areas);
        let last = x.nodes[n].areas.clone();
        let mut after = map(&mut x.g, &last);
        if new.is_empty() && after.is_empty() {
            continue;
        }
        let mut effects = std::mem::take(&mut x.nodes[n].effects);
        for (_, e) in &mut effects {
            rename(x, e, &mut new);
            if let Effect::Other(Op::Alloc, _, leaf) = e {
                let (room, base) = x.g.made[leaf];
                let mut now = areas.as_ref().map_or(vec![], |l| l.to_vec());
                now.retain(|a| a.room as usize != room);
                now.push(Extent { room: room as u16, value: base, base });
                new = map(&mut x.g, &Some(Rc::new(now)))
            }
        }
        x.nodes[n].effects = effects;
        let mut tree = std::mem::take(&mut x.nodes[n].tree);
        rename_tree(x, &mut tree, &mut after);
        x.nodes[n].tree = tree;
        for e in x.nodes[n].outs.clone() {
            let mut s = x.edges[e as usize].state.clone();
            s.swap(&mut x.g, &mut after);
            x.edges[e as usize].state = s
        }
    }
}

fn rename(x: &mut Walk, e: &mut Effect, new: &mut FxMap<Val, Val>) {
    let Some(least) = new.keys().min().copied() else { return };
    let mut to = |v: &mut Val| {
        if *v != Val::NONE {
            *v = x.g.swap(*v, new, least)
        }
    };
    match e {
        Effect::Load(_, at, v) => {
            let old = *at;
            to(at);
            if *at != old {
                x.loads.insert(*v, *at);
            }
        }
        Effect::Store(_, at, v) => {
            to(at);
            to(v)
        }
        Effect::Native(_, args) => args.iter_mut().for_each(to),
        Effect::Other(_, args, _) => args.iter_mut().for_each(to),
    }
}

fn rename_tree(x: &mut Walk, t: &mut Tree, new: &mut FxMap<Val, Val>) {
    let Some(least) = new.keys().min().copied() else { return };
    let call = |x: &mut Walk, extra: &mut Vec<(u64, Effect)>, c: &mut Call, new: &mut FxMap<Val, Val>| {
        extra.iter_mut().for_each(|e| rename(x, &mut e.1, new));
        for v in c.args.iter_mut().chain(&mut c.by) {
            *v = x.g.swap(*v, new, least)
        }
    };
    match t {
        Tree::If(c, a, b) => {
            *c = x.g.swap(*c, new, least);
            rename_tree(x, a, new);
            rename_tree(x, b, new)
        }
        Tree::Switch(v, all, other) => {
            *v = x.g.swap(*v, new, least);
            all.iter_mut().for_each(|t| rename_tree(x, &mut t.1, new));
            other.iter_mut().for_each(|t| rename_tree(x, t, new))
        }
        Tree::Call(extra, c, rest) => {
            call(x, extra, c, new);
            rename_tree(x, rest, new)
        }
        Tree::Tail(extra, c) => call(x, extra, c, new),
        Tree::Return(extra, s) => {
            extra.iter_mut().for_each(|e| rename(x, &mut e.1, new));
            s.swap(&mut x.g, new)
        }
        Tree::Lost(v, s, _) => {
            *v = x.g.swap(*v, new, least);
            s.swap(&mut x.g, new)
        }
        Tree::Open | Tree::Go(_) | Tree::Stop => {}
    }
}

fn collect(t: &Tree, from: u64, to: &mut Vec<Open>) {
    match t {
        Tree::Lost(_, _, why) => to.push(Open { from, why: why.clone() }),
        Tree::If(_, a, b) => {
            collect(a, from, to);
            collect(b, from, to)
        }
        Tree::Switch(_, all, other) => {
            all.iter().for_each(|x| collect(&x.1, from, to));
            if let Some(o) = other {
                collect(o, from, to)
            }
        }
        Tree::Call(_, _, t) => collect(t, from, to),
        _ => {}
    }
}

/// The places in which copies of the same code differ. `weak` are those that only decide comparisons.
pub(super) fn apart(x: &mut Walk, list: &[u32], weak: bool) -> Vec<Slot> {
    let Some((first, others)) = list.split_first() else { return vec![] };
    let node = &x.nodes[*first as usize];
    let mut all = node.strong.clone();
    all.extend(node.weak.iter().filter(|s| weak && !node.strong.contains(s)));
    all.retain(|slot| {
        let a = x.nodes[*first as usize].state.get(&mut x.g, &x.shared, *slot);
        others.iter().take(8).any(|n| {
            let n = &x.nodes[*n as usize];
            (n.strong.contains(slot) || weak && n.weak.contains(slot)) && n.state.get(&mut x.g, &x.shared, *slot) != a
        })
    });
    all
}

pub(super) fn place_of(s: Slot) -> Loc {
    match s {
        Slot::Reg(r) | Slot::Low(r, _) => Loc::Spot(Spot::Reg(r)),
        Slot::Flag(_) => Loc::Spot(Spot::Flags),
        Slot::Vec(r) => Loc::Spot(Spot::Vec(r)),
        Slot::Stack(n, s) => Loc::Stack(n, s),
        Slot::Private(a, s) => Loc::Private(a, s),
        Slot::Room(..) => Loc::Spot(Spot::Reg(4)),
        Slot::St(r) => Loc::Spot(Spot::St(r)),
        Slot::Status(_) => Loc::Spot(Spot::Status),
        Slot::Control | Slot::Real(0) => Loc::Spot(Spot::Control),
        Slot::Mxcsr | Slot::Real(_) => Loc::Spot(Spot::Mxcsr),
        Slot::Mask(k) => Loc::Spot(Spot::Mask(k)),
    }
}

/// The places in which copies of the same code differ, the most frequent ones first.
fn found_keys(x: &mut Walk) -> Vec<Loc> {
    let mut count: Vec<(Slot, u32)> = vec![];
    let mut all: Vec<Vec<u32>> = x.at.values().filter(|l| l.len() > 1).cloned().collect();
    all.sort_unstable();
    for list in all {
        for slot in apart(x, &list, false) {
            match count.iter_mut().find(|c| c.0 == slot) {
                Some(c) => c.1 += 1,
                None => count.push((slot, 1)),
            }
        }
    }
    count.sort_by_key(|c| (std::cmp::Reverse(c.1), c.0));
    let all = count.into_iter().map(|c| place_of(c.0)).fold(vec![], |mut all: Vec<Loc>, l| {
        if !all.contains(&l) {
            all.push(l)
        }
        all
    });
    all.into_iter().take(16).collect()
}

/// The lowest bytes, one bit for each.
fn low_bytes(n: u32) -> u64 {
    1u64.checked_shl(n).map_or(u64::MAX, |b| b - 1)
}

/// The type for some of the lowest bytes of a value.
fn smaller(ty: Ty, bytes: u32) -> Ty {
    match bytes {
        _ if ty.is_int() => super::int(bytes as u8, ty),
        0..=4 => Ty::F32,
        5..=8 => Ty::F64,
        9..=16 => Ty::V128,
        _ => ty,
    }
}

/// Where a function leaves what a place holds after the call.
fn result(c: &Call, s: Slot) -> Option<Spot> {
    match s {
        Slot::Reg(r) => Some(Spot::Reg(r)),
        Slot::Vec(r) => Some(Spot::Vec(r)),
        Slot::St(r) => (c.float == Some(r)).then_some(Spot::St(0)),
        Slot::Mask(k) => Some(Spot::Mask(k)),
        _ => None,
    }
}

/// Makes what was in a register before a call an argument, because the function may leave it there and
/// what is there afterwards is used.
fn pass(c: &mut Call, at: Spot, g: &Values) -> Option<Val> {
    let v = c.old.iter().find(|x| x.0 == at)?.1?;
    if c.passed.has(at) {
        return None;
    }
    match at {
        Spot::Reg(_) | Spot::Vec(_) | Spot::Mask(_) => c.passed.add(at),
        _ => return None,
    }
    let ty = g.ty(v);
    match c.abi.params.iter().position(|p| p.at == at) {
        Some(i) if c.abi.params[i].ty.bytes() < ty.bytes() => (c.abi.params[i].ty, c.args[i]) = (ty, v),
        Some(_) => return None,
        None => {
            c.abi.params.push(Part { at, ty });
            c.args.push(v)
        }
    }
    Some(v)
}

/// Words of the stack by their distance from the entry, counted in words.
struct Words {
    size: i64,
    all: Vec<i64>,
}

impl Words {
    fn first(&self, n: i64) -> usize {
        self.all.partition_point(|w| *w < n)
    }

    /// The number of the first word that starts at this distance or above it.
    fn above(&self, at: i64) -> i64 {
        at.div_euclid(self.size) + (at.rem_euclid(self.size) != 0) as i64
    }

    /// Those with a byte in a range.
    fn touched(&self, lo: i64, hi: i64) -> Range<usize> {
        self.first(lo.div_euclid(self.size))..self.first(self.above(hi))
    }

    /// Those that a range contains as a whole.
    fn covered(&self, lo: i64, hi: i64) -> Range<usize> {
        self.first(self.above(lo))..self.first(hi.div_euclid(self.size))
    }
}

/// Ranges that touch or overlap become one.
fn merged(mut all: Vec<(i64, i64)>) -> Vec<(i64, i64)> {
    all.sort_unstable();
    let mut out: Vec<(i64, i64)> = vec![];
    for (lo, hi) in all {
        match out.last_mut() {
            Some(l) if lo <= l.1 => l.1 = l.1.max(hi),
            _ => out.push((lo, hi)),
        }
    }
    out
}

/// The bytes of a register that a store left on the stack: where they start and end, and the value.
type Saved = (i64, i64, Val);

/// The size of a record for exceptions: the next one and the handler.
const RECORD: i64 = 8;

/// Records of the function in the list of handlers of its thread, which starts at fs:[0] in code with 32 bits.
struct Listed {
    /// Where they are on the stack.
    at: BTreeSet<i64>,
    /// By block, whether one may be in the list behind each step.
    under: Vec<Vec<bool>>,
}

impl Plan<'_, '_> {
    fn build(&mut self) {
        let nodes: Vec<u32> = {
            let mut l: Vec<u32> = (0..self.x.nodes.len() as u32).filter(|n| !self.x.nodes[*n as usize].dead).collect();
            l.sort_by_key(|n| self.x.order[*n as usize]);
            l
        };
        for n in &nodes {
            self.of.insert(*n, self.blocks.len() as u32);
            self.blocks.push(Block {
                node: Some(*n),
                from: self.x.nodes[*n as usize].at.0,
                steps: vec![],
                out: Out::Stop,
            })
        }
        for n in &nodes {
            let node = &mut self.x.nodes[*n as usize];
            let (tree, effects) = (std::mem::take(&mut node.tree), std::mem::take(&mut node.effects));
            let b = self.of[n];
            self.blocks[b as usize].steps = effects.into_iter().map(|(a, e)| (a, Do::Effect(e))).collect();
            let mut calls = 0;
            self.tree(b, *n, tree, &mut calls)
        }
    }

    fn link(&mut self, n: u32, t: Tree, from: u64, calls: &mut u8) -> Link {
        if let Tree::Go(e) = t {
            return Link { to: self.of[&self.x.edges[e as usize].to], edge: Some(e) };
        }
        let b = self.blocks.len() as u32;
        self.blocks.push(Block { node: None, from, steps: vec![], out: Out::Stop });
        self.tree(b, n, t, calls);
        Link { to: b, edge: None }
    }

    fn tree(&mut self, b: u32, n: u32, mut t: Tree, calls: &mut u8) {
        let from = self.x.codes.get(&self.x.nodes[n as usize].at).map_or(0, |c| c.last);
        loop {
            let out = match t {
                Tree::Open | Tree::Stop => Out::Stop,
                Tree::Go(_) => Out::Jump(self.link(n, t, from, calls)),
                Tree::If(c, yes, no) => {
                    let yes = self.link(n, *yes, from, calls);
                    Out::If(c, yes, self.link(n, *no, from, calls))
                }
                Tree::Switch(v, all, other) => {
                    let mut list = vec![];
                    for (numbers, t) in all {
                        let l = self.link(n, t, from, calls);
                        list.extend(numbers.into_iter().map(|k| (k, l)))
                    }
                    list.sort_by_key(|x| x.0);
                    Out::Switch(v, list, other.map(|t| self.link(n, *t, from, calls)))
                }
                Tree::Return(extra, s) => {
                    self.blocks[b as usize].steps.extend(extra.into_iter().map(|(a, e)| (a, Do::Effect(e))));
                    Out::Ret(Rc::from(s))
                }
                Tree::Lost(v, s, _) => {
                    let s: Rc<State> = Rc::from(s);
                    let sp = match self.x.g.inst(s.r[4]).op {
                        Op::Stack(n) => n,
                        _ => i64::MIN,
                    };
                    if room_of(sp).is_some() {
                        self.notes.push(
                            "the original code goes on where its stack has a size that is only known at run time"
                                .into(),
                        )
                    }
                    for (at, v) in s.written(&mut self.x.g, &self.x.shared) {
                        let to = match at {
                            At::Stack(a) if a < sp.saturating_sub(self.x.g.free()) => continue,
                            At::Stack(a) => self.x.g.op(Op::Stack(a), self.x.g.word, &[]),
                            At::Private(a) => self.x.g.con(self.x.g.word, a),
                        };
                        self.blocks[b as usize].steps.push((from, Do::Effect(Effect::Store(Mem::FLAT, to, v))))
                    }
                    Out::Lost(v, s)
                }
                Tree::Tail(extra, c) => {
                    self.blocks[b as usize].steps.extend(extra.into_iter().map(|(a, e)| (a, Do::Effect(e))));
                    Out::Tail(Rc::from(c))
                }
                Tree::Call(extra, c, rest) => {
                    let steps = &mut self.blocks[b as usize].steps;
                    steps.extend(extra.into_iter().map(|(a, e)| (a, Do::Effect(e))));
                    steps.push((from, Do::Call(Rc::from(c), n, *calls, matches!(*rest, Tree::Stop))));
                    *calls += 1;
                    t = *rest;
                    continue;
                }
            };
            self.blocks[b as usize].out = out;
            return;
        }
    }

    fn connect(&mut self) {
        self.before = vec![vec![]; self.blocks.len()];
        self.reached = vec![false; self.blocks.len()];
        let mut work = vec![0u32];
        self.reached[0] = true;
        while let Some(b) = work.pop() {
            for l in self.blocks[b as usize].out.links() {
                self.before[l.to as usize].push((b, l));
                if !std::mem::replace(&mut self.reached[l.to as usize], true) {
                    work.push(l.to)
                }
            }
        }
        for l in &mut self.before {
            l.sort_by_key(|x| (x.0, x.1.edge));
            l.dedup()
        }
    }

    /// Finds the results of the function, and the registers that it changes against the convention.
    fn returns(&mut self, at: u64) -> Vec<Rc<State>> {
        // joins of equal values count as the value itself
        let more = self.x.more;
        let every = (0..16).flat_map(|i| [Spot::Reg(i), Spot::Vec(i)]);
        let every = every.chain(RegSet::RARE.spots().filter(|_| more));
        self.rets.parts = every.map(|at| Part { at, ty: self.x.g.word }).collect();
        self.find_same();
        let mut states = vec![];
        for (i, b) in self.blocks.iter().enumerate() {
            if let (Out::Ret(s), true) = (&b.out, self.reached[i]) {
                let mut s = State::clone(s);
                s.r = s.r.map(|v| self.last(v));
                s.v = s.v.map(|v| self.last(v));
                if more {
                    s.more = Rc::new(s.more.map(|v| self.last(v)))
                }
                states.push(Rc::new(s))
            }
        }
        let known = self.x.w.abi(at);
        let conv = self.x.conv;
        let mut keeps = conv.keeps();
        let word = self.x.g.word;
        let mut parts = known.as_ref().map_or(vec![], |a| a.rets.clone());
        let start = |x: &mut Walk, s: Slot| {
            let ty = x.g.slot_type(s);
            x.g.leaf(Leaf::Start(s), ty)
        };
        if known.is_none() {
            let (r, v) = (start(self.x, Slot::Reg(0)), start(self.x, Slot::Vec(0)));
            let ends = |all: Vec<Val>, x: &mut Self| {
                all.into_iter().filter_map(|v| x.given_bytes(v, |x, l| x.is_unset(l))).max()
            };
            if let Some(n) = ends(states.iter().map(|s| s.r[0]).filter(|x| *x != r).collect(), self) {
                parts.push(Part { at: Spot::Reg(0), ty: smaller(word, n) })
            }
            if let Some(n) = ends(states.iter().map(|s| s.v[0]).filter(|x| *x != v).collect(), self) {
                parts.push(Part { at: Spot::Vec(0), ty: smaller(Ty::V128, n) })
            }
        }
        // the numbers that stay on the stack of x87
        let left = |s: &Rc<State>| s.top().map_or(0, |t| (8 - t) % 8);
        let count = states.iter().map(left).max().unwrap_or(0);
        if states.iter().any(|s| left(s) != count) {
            self.notes.push("leaves a different count of numbers on the x87 stack on some ways".into())
        }
        for n in (0..count).map(Spot::St).filter(|n| !parts.iter().any(|p| p.at == *n)).collect::<Vec<_>>() {
            parts.push(Part { at: n, ty: Ty::F80 })
        }
        if known.is_none() {
            // a function that ends with a call returns what that one does
            for (i, b) in self.blocks.iter().enumerate() {
                if let (Out::Tail(c), true) = (&b.out, self.reached[i]) {
                    let own = [Part { at: Spot::Reg(0), ty: word }, Part { at: Spot::St(0), ty: Ty::F80 }];
                    let new = if c.known { &c.abi.rets[..] } else { &own[..1 + c.float.is_some() as usize] };
                    for p in new {
                        if !parts.iter().any(|q| q.at == p.at) {
                            parts.push(*p)
                        }
                    }
                }
            }
        }
        let mut changed = vec![];
        let mut give = |parts: &mut Vec<Part>, at: Spot, ty: Ty| {
            changed.push(at);
            // a convention that is known may already have it as a result
            if parts.iter().all(|p| p.at != at) {
                parts.push(Part { at, ty })
            }
        };
        for i in 0..16u8 {
            if keeps.has(Spot::Reg(i)) && i != 4 && (word == Ty::I64 || i < 8) {
                let r = start(self.x, Slot::Reg(i));
                if states.iter().any(|s| s.r[i as usize] != r) {
                    keeps.r &= !(1 << i);
                    give(&mut parts, Spot::Reg(i), word)
                }
            }
            if keeps.has(Spot::Vec(i)) {
                let r = start(self.x, Slot::Vec(i));
                let r = self.x.g.lane(r, 0, Ty::V128);
                let mut other = false;
                for s in &states {
                    other |= self.x.g.lane(s.v[i as usize], 0, Ty::V128) != r
                }
                if other {
                    keeps.v &= !(1 << i);
                    give(&mut parts, Spot::Vec(i), Ty::V128)
                }
            }
        }
        if !changed.is_empty() {
            let list: Vec<String> = changed.iter().map(|s| s.to_string()).collect();
            self.notes.push(format!("changes {}, which the convention keeps", list.join(", ")))
        }
        let mut pops: Vec<i64> = states
            .iter()
            .filter_map(|s| match self.x.g.inst(s.r[4]).op {
                Op::Stack(n) => Some(n - self.x.word),
                _ => None,
            })
            .collect();
        let mut loose = false;
        if self.x.word == 4 {
            // a function that it goes to instead of a return removes the arguments of this one
            let tail = |b: &Block| match &b.out {
                Out::Tail(c) => Some((!c.abi.loose).then_some(c.abi.pops)),
                _ => None,
            };
            let live = (0..self.blocks.len()).filter(|b| self.reached[*b]);
            let tails: BTreeSet<Option<u32>> = live.filter_map(|b| tail(&self.blocks[b])).collect();
            loose = states.is_empty() && tails.contains(&None);
            pops.extend(tails.into_iter().flatten().map(i64::from))
        }
        pops.sort_unstable();
        pops.dedup();
        if pops.len() > 1 {
            self.notes.push("removes a different number of bytes from the stack on some ways".into())
        }
        self.rets = Rets { parts, keeps, pops: pops.first().map_or(0, |n| *n as u32), loose };
        if self.x.inner && !states.is_empty() {
            self.x.sets = self.sets(&states);
            self.x.leaves = self.left(&states)
        }
        states
    }

    /// Registers that do not have their old value at any return, not even in a part of them.
    fn sets(&mut self, states: &[Rc<State>]) -> callee::Sets {
        let mut sets = callee::Sets::default();
        for i in (0..if self.x.word == 8 { 16u8 } else { 8 }).filter(|i| *i != 4) {
            if states.iter().all(|s| self.is_new(s.r[i as usize], Slot::Reg(i), self.x.word as u32)) {
                sets.r |= 1 << i
            }
        }
        for i in 0..16u8 {
            for ty in [Ty::V128, Ty::V256, Ty::V512] {
                if ty.bits() > self.x.g.full.bits() {
                    break;
                }
                let all: Vec<Val> = states.iter().map(|s| self.x.g.lane(s.v[i as usize], 0, ty)).collect();
                if !all.into_iter().all(|v| self.is_new(v, Slot::Vec(i), ty.bytes() as u32)) {
                    break;
                }
                sets.v[i as usize] = ty.bytes() as u8
            }
        }
        for (at, slot) in RegSet::RARE.spots().filter_map(|at| Some((at, callee::rare(at)?))) {
            let bytes = self.x.g.slot_type(slot).bytes() as u32;
            if slot.more().is_some_and(|i| states.iter().all(|s| self.is_new(s.more[i], slot, bytes))) {
                match at {
                    Spot::Vec(n) => sets.v[n as usize] = bytes as u8,
                    at => sets.k |= RegSet::of(at).k,
                }
            }
        }
        sets
    }

    /// Registers that still have their first value on some way to a return.
    fn left(&mut self, states: &[Rc<State>]) -> RegSet {
        let mut left = RegSet::default();
        for i in 0..16u8 {
            left.r |= (states.iter().any(|s| self.is_old(s.r[i as usize], Slot::Reg(i))) as u32) << i;
            left.v |= (states.iter().any(|s| self.is_old(s.v[i as usize], Slot::Vec(i))) as u32) << i
        }
        for (at, slot) in RegSet::RARE.spots().filter_map(|at| Some((at, callee::rare(at)?))) {
            if slot.more().is_some_and(|i| states.iter().any(|s| self.is_old(s.more[i], slot))) {
                left.add(at)
            }
        }
        left
    }

    /// Whether some way brings the whole first value of a place here.
    fn is_old(&self, v: Val, at: Slot) -> bool {
        let (mut work, mut seen) = (vec![v], FxMap::default());
        while let Some(v) = work.pop() {
            let v = self.last(v);
            if seen.len() > 1000 || seen.insert(v, ()).is_some() {
                continue;
            }
            let i = self.x.g.inst(v);
            match self.x.g.leaf_of(v) {
                Some(Leaf::Start(s)) if s == at => return true,
                Some(Leaf::After(n, k, s)) if s == at => {
                    let call = self.call_at(n, k);
                    if call.is_some_and(|c| result(c, s).is_some_and(|p| c.old.iter().any(|x| x.0 == p))) {
                        return true;
                    }
                }
                Some(Leaf::Join(..)) => work.extend(self.joins.get(&v).into_iter().flatten().map(|x| x.1)),
                None if i.op == Op::Select => work.extend(&i.a[1..3]),
                _ => {}
            }
        }
        false
    }

    /// Whether a place has no part of its first value here, and nothing that a call may have left as
    /// it was.
    fn is_new(&self, v: Val, at: Slot, bytes: u32) -> bool {
        let old = |l| match l {
            Leaf::Start(s) => s == at,
            Leaf::After(n, k, s) if s == at => {
                let call = self.call_at(n, k);
                !call.is_some_and(|c| result(c, s).is_some_and(|p| self.leaves(c, p, bytes)))
            }
            _ => false,
        };
        self.brings(v, old) == Some(false)
    }

    /// Whether a function certainly leaves a result there.
    fn leaves(&self, c: &Call, at: Spot, bytes: u32) -> bool {
        if c.old.iter().any(|x| x.0 == at) {
            return false;
        }
        let seen = if let To::Code(a) = c.to { self.x.callees.get(&a).copied().flatten() } else { None };
        let fits = |p: &Part| p.at == at && (!matches!(at, Spot::Vec(_)) || p.ty.bytes().max(16) as u32 >= bytes);
        let usual = match at {
            _ if c.known => c.abi.rets.iter().any(fits),
            Spot::Vec(0) => bytes <= 16,
            at => matches!(at, Spot::Reg(0) | Spot::St(_)),
        };
        usual || seen.is_some_and(|s| s.sets.has(at, bytes))
    }

    fn call_at(&self, n: u32, k: u8) -> Option<&Call> {
        self.blocks.iter().flat_map(|b| &b.steps).find_map(|s| match &s.1 {
            Do::Call(c, m, j, _) if *m == n && *j == k => Some(&**c),
            _ => None,
        })
    }

    /// A function that ends with another one returns what that one leaves.
    fn pass_results(&mut self) {
        let rets: Vec<Spot> = self.rets.parts.iter().map(|p| p.at).collect();
        for b in &mut self.blocks {
            if let Out::Tail(c) = &mut b.out {
                if c.old.iter().any(|x| rets.contains(&x.0)) {
                    let c = Rc::make_mut(c);
                    for at in &rets {
                        pass(c, *at, &self.x.g);
                    }
                }
            }
        }
    }

    /// How many of the lowest bytes of a value the code has set, nothing if all of them only hold what
    /// `old` stands for. Other bytes mean nothing to a function that gets the value.
    fn given_bytes(&mut self, v: Val, old: impl Fn(&Self, Leaf) -> bool) -> Option<u32> {
        let whole = self.x.g.ty(v).bytes() as u32;
        let Some(stale) = self.stale(v, old) else { return Some(whole) };
        let (mut work, mut seen) = (vec![v], FxMap::default());
        let (mut any, mut some, mut most) = (false, false, 1);
        while let Some(v) = work.pop() {
            let v = self.last(v);
            if seen.insert(v, ()).is_some() {
                continue;
            }
            if let (Some(Leaf::Join(..)), Some(all)) = (self.x.g.leaf_of(v), self.joins.get(&v)) {
                work.extend(all.iter().map(|x| x.1));
                continue;
            }
            let (all, left) = (low_bytes(whole), stale.get(&v).copied().unwrap_or(0));
            if left == all {
                continue;
            }
            any = true;
            some |= left != 0;
            // a way that extends the value with zeros says nothing about its size
            most = most.max(64 - (all & !left & !self.known_bytes(v).0).leading_zeros())
        }
        any.then_some(if some { most } else { whole })
    }

    /// The bytes that are certainly 0, and those with all bits set.
    fn known_bytes(&mut self, v: Val) -> (u64, u64) {
        if !self.x.g.ty(v).is_int() {
            return (0, 0);
        }
        let b = self.x.g.bits(v);
        let of = |m: u64| (0..8).filter(|i| m >> (8 * i) & 0xff == 0xff).fold(0, |a, i| a | 1 << i);
        (of(b.zero), of(b.one))
    }

    /// For a value and all that it is put together from the bytes that only hold what `old` stands
    /// for, one bit for each. Nothing if there is too much to look at.
    fn stale(&mut self, v: Val, old: impl Fn(&Self, Leaf) -> bool) -> Option<FxMap<Val, u64>> {
        let (mut work, mut order, mut all) = (vec![v], vec![], FxMap::default());
        while let Some(v) = work.pop() {
            let v = self.last(v);
            if all.insert(v, low_bytes(self.x.g.ty(v).bytes() as u32)).is_some() {
                continue;
            }
            if order.len() > 1000 {
                return None;
            }
            order.push(v);
            let i = self.x.g.inst(v);
            match self.x.g.leaf_of(v) {
                Some(Leaf::Join(..)) => work.extend(self.joins.get(&v).into_iter().flatten().map(|x| x.1)),
                Some(_) => {}
                None => work.extend(&i.a[..i.op.count()]),
            }
        }
        // starts with everything and takes away, so what only goes around in a loop stays
        for _ in 0..100 {
            let mut changed = false;
            for v in order.iter().rev() {
                let new = self.stale_bytes(*v, &all, &old);
                changed |= all.insert(*v, new) != Some(new)
            }
            if !changed {
                return Some(all);
            }
        }
        None
    }

    fn stale_bytes(&mut self, v: Val, all: &FxMap<Val, u64>, old: &impl Fn(&Self, Leaf) -> bool) -> u64 {
        let i = *self.x.g.inst(v);
        let whole = low_bytes(i.ty.bytes() as u32);
        let of = |x: &Self, v: Val| all.get(&x.last(v)).copied().unwrap_or(0);
        match self.x.g.leaf_of(v) {
            Some(l) if old(self, l) => return whole,
            Some(Leaf::Join(..)) => {
                let ways = self.joins.get(&v).filter(|w| !w.is_empty());
                return ways.map_or(0, |w| w.iter().fold(whole, |m, x| m & of(self, x.1)));
            }
            Some(_) => return 0,
            None => {}
        }
        let [a, b] = [0, 1].map(|k| if i.op.count() > k { of(self, i.a[k]) } else { 0 });
        let count = |x: &Self| x.x.g.number(i.a[1]).filter(|n| n % 8 == 0 && *n < 64).map(|n| n / 8);
        whole
            & match i.op {
                Op::Zext | Op::Trunc | Op::Raw => a,
                Op::Lane(k) => a >> k,
                Op::Put(k) => a & !(low_bytes(self.x.g.ty(i.a[1]).bytes() as u32) << k) | b << k,
                Op::Select => b & of(self, i.a[2]),
                Op::Shl => count(self).map_or(0, |n| a << n),
                Op::Shr => count(self).map_or(0, |n| a >> n),
                Op::Or | Op::Xor => a & b | a & self.known_bytes(i.a[1]).0 | b & self.known_bytes(i.a[0]).0,
                Op::And => a & b | a & self.known_bytes(i.a[1]).1 | b & self.known_bytes(i.a[0]).1,
                _ => 0,
            }
    }

    /// Whether some way brings such a value here, as a whole or as a part. Nothing if there is too
    /// much to look at.
    fn brings(&self, v: Val, is: impl Fn(Leaf) -> bool) -> Option<bool> {
        let (mut work, mut seen) = (vec![v], FxMap::default());
        while let Some(v) = work.pop() {
            let v = self.last(v);
            if seen.insert(v, ()).is_some() {
                continue;
            }
            if seen.len() > 1000 {
                return None;
            }
            let i = self.x.g.inst(v);
            match self.x.g.leaf_of(v) {
                Some(l) if is(l) => return Some(true),
                Some(Leaf::Join(..)) => work.extend(self.joins.get(&v).into_iter().flatten().map(|x| x.1)),
                Some(_) => {}
                None if matches!(i.op, Op::Lane(_) | Op::Put(_) | Op::Zext | Op::Trunc | Op::And | Op::Or) => {
                    work.extend(&i.a[..i.op.count()])
                }
                None => {}
            }
        }
        Some(false)
    }

    /// Leaves out arguments that only happened to be in the registers for them.
    fn drop_junk(&mut self) -> bool {
        let mut changed = false;
        let any = callee::any(self.x.conv).maybe;
        let (mut own, mut passed, mut extra): (Option<RegSet>, Vec<String>, Vec<String>) = (None, vec![], vec![]);
        for b in 0..self.blocks.len() {
            if !self.reached[b] {
                continue;
            }
            let mut calls: Vec<(usize, Rc<Call>)> = vec![];
            for (i, (_, s)) in self.blocks[b].steps.iter().enumerate() {
                if let Do::Call(c, ..) = s {
                    calls.push((i, c.clone()))
                }
            }
            if let Out::Tail(c) = &self.blocks[b].out {
                calls.push((usize::MAX, c.clone()))
            }
            for (i, c) in calls.into_iter().filter(|c| !c.1.known) {
                let seen = if let To::Code(a) = c.to { self.x.callees.get(&a).copied().flatten() } else { None };
                let on_stack = |p: &Part| matches!(p.at, Spot::Stack(_));
                let read =
                    |p: &Part| seen.is_some_and(|s| if on_stack(p) { s.stack.is_some() } else { s.reads.has(p.at) });
                let destroyed = |l: Leaf| {
                    let usual = |s| matches!(s, Slot::Reg(0) | Slot::Vec(0) | Slot::St(_));
                    matches!(l, Leaf::After(_, _, s) if !usual(s))
                };
                let (mut args, mut params) = (vec![], vec![]);
                for (v, p) in c.args.iter().zip(&c.abi.params) {
                    let (mut v, mut p) = (*v, *p);
                    if !read(&p) {
                        let maybe = any.has(p.at);
                        // a call does not pass on what the function itself never uses, a jump does
                        let first = match p.at {
                            Spot::Reg(r) if maybe && i != usize::MAX => {
                                let used = own.get_or_insert_with(|| self.used()).has(p.at);
                                (!used).then_some(Leaf::Start(Slot::Reg(r)))
                            }
                            _ => None,
                        };
                        let start = match p.at {
                            Spot::Reg(r) => Some(Leaf::Start(Slot::Reg(r))),
                            Spot::Vec(r) => Some(Leaf::Start(Slot::Vec(r))),
                            _ => None,
                        };
                        let untouched = |l: Leaf| destroyed(l) || Some(l) == start;
                        if !on_stack(&p) && self.given_bytes(v, |_, l| untouched(l)).is_none() {
                            let left_over = self.brings(v, destroyed) == Some(true);
                            if maybe && !left_over && first.is_some() {
                                passed.push(p.at.to_string())
                            }
                            if left_over || first.is_some() {
                                continue;
                            }
                        }
                        let whole = self.x.g.ty(v).bytes() as u32;
                        let given = self.given_bytes(v, |_, l| destroyed(l) || Some(l) == first);
                        if let Some(n) = given.filter(|n| *n < whole) {
                            p.ty = smaller(p.ty, n);
                            v = self.x.g.lane(v, 0, p.ty)
                        }
                        if maybe {
                            extra.push(p.at.to_string())
                        }
                    }
                    args.push(v);
                    params.push(p)
                }
                if args == c.args && params.len() == c.abi.params.len() {
                    continue;
                }
                let mut new = (*c).clone();
                (new.args, new.abi.params) = (args, params);
                changed = true;
                if i == usize::MAX {
                    self.blocks[b].out = Out::Tail(Rc::new(new))
                } else if let Do::Call(c, ..) = &mut self.blocks[b].steps[i].1 {
                    *c = Rc::new(new)
                }
            }
        }
        for list in [&mut passed, &mut extra] {
            list.sort_unstable();
            list.dedup()
        }
        if !extra.is_empty() {
            self.notes.push(format!(
                "calls functions that are not known with {}, and what calculates that may be left over",
                extra.join(", ")
            ))
        }
        if !passed.is_empty() {
            self.notes.push(format!(
                "calls functions that are not known, and {} as the caller left it may be missing there",
                passed.join(", ")
            ))
        }
        changed
    }

    /// Registers with a first value that the code of the function uses.
    fn used(&self) -> RegSet {
        match callee::scan(self.x.w, self.x.conv, self.x.nodes[0].at.0) {
            callee::Found::Function(c) => c.reads,
            // it calls something that is not known, what it reads itself is sure
            callee::Found::Unknown(takes) => takes,
            callee::Found::Jump => RegSet::default(),
        }
    }

    /// Left in a register by a function that is known not to return anything there, or by the system.
    fn is_unset(&self, l: Leaf) -> bool {
        let Leaf::After(n, k, s) = l else { return super::gates::is_unknown(l) };
        self.call_at(n, k).is_some_and(|c| {
            let Some(spot) = result(c, s) else { return true };
            c.known && !c.abi.rets.iter().any(|p| p.at == spot)
        })
    }

    /// The bytes of the stack that an access at a constant distance uses.
    fn bytes_at(&self, m: Mem, at: Val, v: Val) -> Option<(i64, i64)> {
        match self.x.g.inst(at).op {
            Op::Stack(a) if m.space == Space::Flat => Some((a, a.saturating_add(self.x.g.ty(v).bytes() as i64))),
            _ => None,
        }
    }

    fn remove(&mut self, mut steps: Vec<(u32, usize)>) {
        steps.sort_unstable();
        for (b, i) in steps.into_iter().rev() {
            self.blocks[b as usize].steps.remove(i);
        }
    }

    /// Removes stores to the stack that nothing can read afterwards.
    fn drop_stores(&mut self) {
        let words = self.stored_words();
        let size = words.all.len().div_ceil(64);
        if size > 0 && size.saturating_mul(self.blocks.len()) <= MOST_LIVE {
            let dead = self.dead_stores(&words);
            self.remove(dead)
        }
        self.drop_saved()
    }

    /// Whether others may read some of these bytes of the own stack. Memory whose size is not constant does
    /// not count, because the same distance is another place in each round of a loop.
    fn is_shared(&self, (lo, hi): (i64, i64)) -> bool {
        lo < 0 && room_of(lo).is_none() && self.x.shared.has(At::Stack(lo), (hi - lo) as u32)
    }

    /// The words of the own stack that such stores write to.
    fn stored_words(&self) -> Words {
        let size = self.x.word;
        let mut all = BTreeSet::new();
        for (block, _) in self.blocks.iter().zip(&self.reached).filter(|b| *b.1) {
            for (_, s) in &block.steps {
                let Do::Effect(Effect::Store(m, at, v)) = s else { continue };
                if let Some((lo, hi)) = self.bytes_at(*m, *at, *v).filter(|p| self.is_shared(*p)) {
                    all.extend(lo.div_euclid(size)..=(hi - 1).min(-1).div_euclid(size))
                }
            }
        }
        Words { size, all: all.into_iter().collect() }
    }

    /// Finds out where a record of the function may be in the list of handlers. What the function puts back there is
    /// another one of its records if it loaded that while one was in the list.
    fn listed(&self) -> Option<Listed> {
        if self.x.word != 4 {
            return None;
        }
        let is_list = |m: &Mem, at: &Val| m.space == Space::Fs && self.x.g.number(*at) == Some(0);
        let records = |v: Val| self.x.g.bases_in(self.last(v)).into_iter().map(|x| x.1);
        let mut at = BTreeSet::new();
        for (_, s) in self.blocks.iter().zip(&self.reached).filter(|b| *b.1).flat_map(|b| &b.0.steps) {
            match s {
                Do::Effect(Effect::Store(m, to, v)) if is_list(m, to) => at.extend(records(*v)),
                _ => {}
            }
        }
        if at.is_empty() {
            return None;
        }
        let reached = || (0..self.blocks.len() as u32).filter(|b| self.reached[*b as usize]);
        let mut under: Vec<Vec<bool>> = self.blocks.iter().map(|b| vec![false; b.steps.len()]).collect();
        let (mut start, mut held) = (vec![false; self.blocks.len()], BTreeSet::new());
        let mut work: Vec<u32> = reached().collect();
        while let Some(b) = work.pop() {
            let (block, mut now) = (&self.blocks[b as usize], start[b as usize]);
            for (i, (_, s)) in block.steps.iter().enumerate() {
                match s {
                    Do::Effect(Effect::Store(m, to, v)) if is_list(m, to) => {
                        let old = self.last(*v);
                        let is_first = matches!(self.x.g.leaf_of(old), Some(Leaf::Load(.., m)) if m.space == Space::Fs);
                        let is_again = if is_first { held.contains(&old) } else { !held.is_empty() };
                        now = is_again || records(*v).next().is_some()
                    }
                    Do::Effect(Effect::Load(m, from, v)) if now && is_list(m, from) && held.insert(self.last(*v)) => {
                        work.extend(reached())
                    }
                    _ => {}
                }
                under[b as usize][i] = now
            }
            for l in block.out.links() {
                if now && !std::mem::replace(&mut start[l.to as usize], true) {
                    work.push(l.to)
                }
            }
        }
        Some(Listed { at, under })
    }

    /// Whether bytes of the stack are as a step left them while a record is in the list of handlers.
    fn stays_under(&self, (b, i): (u32, usize), (lo, hi, _): Saved, under: &[Vec<bool>]) -> bool {
        if under[b as usize][i] {
            return true;
        }
        let covers = |s: &Do| match s {
            Do::Effect(Effect::Store(m, at, v)) => self.bytes_at(*m, *at, *v).is_some_and(|s| s.0 <= lo && hi <= s.1),
            _ => false,
        };
        let (mut work, mut seen) = (vec![(b, i + 1)], vec![false; self.blocks.len()]);
        while let Some((b, first)) = work.pop() {
            let block = &self.blocks[b as usize];
            let end = block.steps.iter().skip(first).position(|s| covers(&s.1)).map(|n| first + n);
            if under[b as usize][first..end.unwrap_or(block.steps.len())].contains(&true) {
                return true;
            }
            for l in block.out.links().into_iter().filter(|_| end.is_none()) {
                if !std::mem::replace(&mut seen[l.to as usize], true) {
                    work.push((l.to, 0))
                }
            }
        }
        false
    }

    fn dead_stores(&self, words: &Words) -> Vec<(u32, usize)> {
        let (n, listed) = (self.blocks.len(), self.listed());
        let holds = |v: Val| !self.x.g.bases_in(v).is_empty();
        // an index that is only in memory by now does not show any more how far down it leads
        let mut lows: FxMap<i64, i64> = FxMap::default();
        for ((_, base), (low, _)) in &self.x.lows {
            let had = lows.entry(*base).or_insert(*low);
            *had = (*had).min(*low)
        }
        // whether an address of the stack may be known elsewhere at the start of a block
        let gives = |d: &Do| match d {
            Do::Effect(Effect::Store(_, _, v) | Effect::Other(Op::StoreMask(..), [_, _, v], _)) => holds(*v),
            // the address of a memory operand only says where the instruction reads or writes
            Do::Effect(Effect::Native(n, _)) => {
                n.ins.iter().zip(&n.args).any(|(p, v)| !matches!(p, Place::Address(_)) && holds(*v))
            }
            Do::Effect(Effect::Load(..) | Effect::Other(..)) => false,
            Do::Call(c, ..) => c.args.iter().copied().chain(c.old.iter().filter_map(|x| x.1)).any(holds),
        };
        let mut known = vec![false; n];
        let mut work: Vec<u32> = (0..n as u32).filter(|b| self.reached[*b as usize]).collect();
        while let Some(b) = work.pop() {
            if known[b as usize] || self.blocks[b as usize].steps.iter().any(|s| gives(&s.1)) {
                for l in self.blocks[b as usize].out.links() {
                    if !std::mem::replace(&mut known[l.to as usize], true) {
                        work.push(l.to)
                    }
                }
            }
        }
        // a function with open arguments finds them right above the stack pointer
        let home = if self.x.conv == Conv::Win64 { HOME } else { 0 };
        let passed = |c: &Call| {
            let most = if c.known && c.abi.pops == 0 { 64 } else { 8 };
            words.touched(c.sp + home, c.sp + home + most * words.size)
        };
        let set = |live: &mut Vec<u64>, list: Range<usize>| list.for_each(|i| live[i / 64] |= 1 << (i % 64));
        let mut live_in = vec![vec![0u64; words.all.len().div_ceil(64)]; n];
        let mut dead: Vec<(u32, usize)> = vec![];
        for last in [false, true] {
            let mut changed = true;
            while changed {
                changed = false;
                for b in (0..n as u32).rev() {
                    if !self.reached[b as usize] {
                        continue;
                    }
                    let block = &self.blocks[b as usize];
                    let mut live = vec![0u64; words.all.len().div_ceil(64)];
                    for l in block.out.links() {
                        live.iter_mut().zip(&live_in[l.to as usize]).for_each(|(a, b)| *a |= b)
                    }
                    if matches!(block.out, Out::Lost(..) | Out::Tail(_)) {
                        live.fill(u64::MAX)
                    }
                    let mut seen: Vec<bool> = vec![];
                    let mut now = known[b as usize];
                    for s in &block.steps {
                        now |= gives(&s.1);
                        seen.push(now)
                    }
                    for (i, s) in block.steps.iter().enumerate().rev() {
                        // any step can raise an exception, and the handler reads more around its record
                        if listed.as_ref().is_some_and(|l| l.under[b as usize][i]) {
                            live.fill(u64::MAX)
                        }
                        match &s.1 {
                            Do::Effect(Effect::Store(m, at, v)) => {
                                let Some((lo, hi)) = self.bytes_at(*m, *at, *v) else { continue };
                                let used = words.touched(lo, hi).any(|i| live[i / 64] >> (i % 64) & 1 == 1);
                                if last && !m.hard && hi <= 0 && !used && self.is_shared((lo, hi)) {
                                    dead.push((b, i))
                                }
                                words.covered(lo, hi).for_each(|i| live[i / 64] &= !(1 << (i % 64)))
                            }
                            Do::Effect(Effect::Load(m, at, v)) => {
                                let size = self.x.g.ty(*v).bytes() as i64;
                                if let Some((lo, hi)) = self.bytes_at(*m, *at, *v) {
                                    set(&mut live, words.touched(lo, hi))
                                } else if let Some((lo, hi)) = self.x.g.span(*at) {
                                    let lo = self.x.g.base(*at).and_then(|b| lows.get(&b)).map_or(lo, |l| lo.min(*l));
                                    // how far a room is below the rest of the stack is not known
                                    let in_room = room_of(lo).or(room_of(hi)).is_some();
                                    let hi = if in_room { i64::MAX } else { hi.saturating_add(size) };
                                    set(&mut live, words.touched(lo, hi))
                                } else if seen[i] && m.space == Space::Flat {
                                    live.fill(u64::MAX)
                                }
                            }
                            Do::Effect(Effect::Native(n, _)) => {
                                if n.effects.reads || n.effects.writes {
                                    live.fill(u64::MAX)
                                }
                            }
                            Do::Effect(Effect::Other(op, ..)) => {
                                if matches!(op, Op::LoadMask(..) | Op::StoreMask(..)) {
                                    live.fill(u64::MAX)
                                }
                            }
                            Do::Call(c, ..) => {
                                if seen[i] {
                                    live.fill(u64::MAX)
                                } else if c.abi.more {
                                    set(&mut live, passed(c))
                                }
                            }
                        }
                    }
                    if live != live_in[b as usize] {
                        live_in[b as usize] = live;
                        changed = true
                    }
                }
                if last {
                    break;
                }
            }
        }
        dead
    }

    /// Removes stores of registers that hold nothing for this function: what is left over from entering
    /// hidden code, unless the original code goes on and takes it back, and `push` as a short way to
    /// reserve a word. A register that belongs to the caller may be there for others to read, so its store
    /// only goes if the function restores the register from it, or never comes to where it would do that.
    fn drop_saved(&mut self) {
        let goes_on = self.leads_to(|o| matches!(o, Out::Lost(..)));
        let returns = self.leads_to(|o| matches!(o, Out::Ret(_) | Out::Tail(_)));
        let read = self.certain_reads();
        // `this` and the arguments of fast calls are in registers that a plain convention does not name
        let maybe = callee::any(self.x.conv).maybe.r;
        let mut own = if maybe == 0 { 0 } else { maybe & self.used().r };
        self.x.conv.regs().iter().for_each(|r| own |= 1 << r);
        for p in self.x.w.abi(self.x.nodes[0].at.0).into_iter().flat_map(|a| a.params) {
            if let Spot::Reg(r) = p.at {
                own |= 1 << (r & 15)
            }
        }
        let mut found: Vec<(u32, usize, u64, u8, Saved)> = vec![];
        for (b, block) in self.blocks.iter().enumerate().filter(|b| self.reached[b.0] && !goes_on[b.0]) {
            for (i, (from, s)) in block.steps.iter().enumerate() {
                let Do::Effect(Effect::Store(m, at, v)) = s else { continue };
                let Some(Leaf::Start(Slot::Reg(r))) = self.x.g.leaf_of(*v) else { continue };
                let Some((lo, hi)) = self.bytes_at(*m, *at, *v).filter(|p| p.0 < 0 && !m.hard) else { continue };
                if own >> r & 1 == 0 && !read.iter().any(|l| l.0 < hi && lo < l.1) {
                    found.push((b as u32, i, *from, r, (lo, hi, *v)))
                }
            }
        }
        let back = self.taken_back(found.iter().map(|x| x.4).collect());
        let listed = self.listed();
        let records = listed.iter().flat_map(|l| &l.at).map(|a| (*a, *a + RECORD));
        // who gets the address of a saved register, of those right below it or of a record there may want all of them
        let saved = merged(found.iter().map(|x| (x.4 .0, x.4 .1)).chain(records).collect());
        let given = |x: &Saved| {
            let part = saved.iter().find(|s| s.0 <= x.0 && x.1 <= s.1);
            part.is_some_and(|s| self.x.given.range(s.0..=x.0).next().is_some())
        };
        let in_record = |at: (u32, usize), x: &Saved| {
            let is_near = |l: &Listed| l.at.iter().any(|a| x.0 < *a + RECORD && *a < x.1);
            listed.as_ref().is_some_and(|l| is_near(l) && self.stays_under(at, *x, &l.under))
        };
        let (w, kept) = (self.x.w, self.x.conv.keeps());
        let pushes = |at: u64| {
            let mut code = [0; 15];
            let n = w.code(at, &mut code);
            crate::effective(w.bits(), &code[..n], at).mnemonic() == Mnemonic::Push
        };
        found.retain(|(b, i, from, r, x)| {
            if in_record((*b, *i), x) {
                false
            } else if kept.has(Spot::Reg(*r)) {
                back.contains(x) || !returns[*b as usize] && pushes(*from) && !given(x)
            } else {
                // what nothing shares only looked like an argument for a call that is not known
                let alone = room_of(x.0).is_none() && !self.x.shared.has(At::Stack(x.0), (x.1 - x.0) as u32);
                alone || w.area(*from) == Area::Hidden || pushes(*from)
            }
        });
        self.remove(found.into_iter().map(|x| (x.0, x.1)).collect())
    }

    /// The blocks from which a way leads to such an end.
    fn leads_to(&self, is: impl Fn(&Out) -> bool) -> Vec<bool> {
        let mut found = vec![false; self.blocks.len()];
        let ends = |b: &u32| self.reached[*b as usize] && is(&self.blocks[*b as usize].out);
        let mut work: Vec<u32> = (0..self.blocks.len() as u32).filter(ends).collect();
        while let Some(b) = work.pop() {
            if !std::mem::replace(&mut found[b as usize], true) {
                work.extend(self.before[b as usize].iter().map(|x| x.0))
            }
        }
        found
    }

    /// The bytes of the stack that the function certainly uses again, wherever that is.
    fn certain_reads(&self) -> Vec<(i64, i64)> {
        let (mut stored, mut read, mut indexed) = (vec![], vec![], vec![]);
        let mut note = |at: Val, size: Option<i64>| {
            let Some((lo, hi)) = self.x.g.span(at) else { return };
            let end = size.map_or(end_of(lo), |n| hi.saturating_add(n));
            if lo == hi {
                read.push((lo, end))
            } else {
                indexed.push((lo, end))
            }
        };
        for (_, s) in self.blocks.iter().zip(&self.reached).filter(|b| *b.1).flat_map(|b| &b.0.steps) {
            match s {
                Do::Effect(Effect::Store(m, at, v)) => stored.extend(self.bytes_at(*m, *at, *v)),
                Do::Effect(Effect::Load(m, at, v)) if m.space == Space::Flat => {
                    note(*at, Some(self.x.g.ty(*v).bytes() as i64))
                }
                Do::Effect(Effect::Native(n, _)) if n.effects.reads => {
                    let i = Decoder::with_ip(self.x.w.bits(), &n.code, n.at, 0).decode();
                    // nothing tells it for some, and a vector of distances can lead anywhere
                    let size = Some(i.memory_size().size() as i64).filter(|n| *n > 0 && !i.is_vsib());
                    let all = n.ins.iter().zip(&n.args).filter(|x| matches!(x.0, Place::Address(_)));
                    all.for_each(|x| note(*x.1, size))
                }
                _ => {}
            }
        }
        // an index whose limit is not known reaches everything above an array, but one that only reaches
        // what the function stored may read all of it
        let stored = merged(stored);
        read.extend(indexed.into_iter().filter(|r| stored.iter().any(|s| s.0 <= r.0 && r.1 <= s.1)));
        read
    }

    /// Those that the function reads again as a whole, at constant distances and while they still hold
    /// the value.
    fn taken_back(&mut self, all: BTreeSet<Saved>) -> BTreeSet<Saved> {
        let mut left: BTreeMap<Saved, u64> = all.iter().map(|x| (*x, low_bytes((x.1 - x.0) as u32))).collect();
        for n in 0..self.x.nodes.len() {
            let node = &self.x.nodes[n];
            if node.dead || left.is_empty() {
                continue;
            }
            // what is read, and how many stores of the node come before
            let mut reads: Vec<(i64, i64, usize)> = vec![];
            let mut stored: Vec<(i64, i64)> = vec![];
            for a in &node.access {
                let At::Stack(at) = a.at else { continue };
                if a.store {
                    stored.push((at, at + a.size as i64))
                } else {
                    reads.push((at, at + a.size as i64, stored.len()))
                }
            }
            if let Some((_, Some(At::Stack(at)), size)) = node.copied {
                reads.push((at, at + size as i64, 0))
            }
            reads.sort_unstable();
            reads.dedup();
            for (lo, hi, count) in reads {
                let near = left.range((lo - 8, i64::MIN, Val(0))..(hi, i64::MIN, Val(0)));
                let near: Vec<Saved> = near.filter(|x| x.0 .1 > lo && *x.1 != 0).map(|x| *x.0).collect();
                for x in near.into_iter().filter(|x| self.holds_there(n, *x, &stored[..count])) {
                    let (from, to) = (lo.max(x.0), hi.min(x.1));
                    let read = low_bytes((to - from) as u32) << (from - x.0);
                    if let Some(m) = left.get_mut(&x) {
                        *m &= !read
                    }
                }
            }
        }
        left.into_iter().filter(|x| x.1 == 0).map(|x| x.0).collect()
    }

    /// Whether these bytes have this value in a node after some of its stores.
    fn holds_there(&mut self, n: usize, (lo, hi, v): Saved, stored: &[(i64, i64)]) -> bool {
        let Some(last) = stored.iter().rfind(|s| s.0 < hi && lo < s.1) else {
            let slot = Slot::Stack(lo, (hi - lo) as u8);
            return self.x.nodes[n].state.get(&mut self.x.g, &self.x.shared, slot) == Some(v);
        };
        let Some(b) = self.of.get(&(n as u32)).filter(|_| *last == (lo, hi)) else { return false };
        self.blocks[*b as usize].steps.iter().any(|(_, s)| match s {
            Do::Effect(Effect::Store(m, at, w)) => *w == v && self.bytes_at(*m, *at, *w) == Some((lo, hi)),
            _ => false,
        })
    }

    fn last(&self, mut v: Val) -> Val {
        while let Some(n) = self.same.get(&v) {
            v = *n
        }
        v
    }

    /// The values that a place gets from the ways to its node.
    fn values(&mut self, v: Val, n: u32, slot: Slot) -> Vec<(u32, Val)> {
        let b = self.of[&n];
        let ways: Vec<u32> = self.before[b as usize].iter().filter_map(|x| x.1.edge).collect();
        let mut all = vec![];
        for e in ways {
            all.push((e, self.brought(e, slot, v)))
        }
        all
    }

    /// What a way brings to a place whose value differs at its end. If only memory knows that, any value
    /// will do on this way, and the other ways keep theirs.
    fn brought(&mut self, e: u32, slot: Slot, v: Val) -> Val {
        if let Some(x) = self.x.edges[e as usize].state.get(&mut self.x.g, &self.x.shared, slot) {
            return x;
        }
        let to = self.x.edges[e as usize].to;
        self.missing.insert(self.x.nodes[to as usize].at.0);
        let ty = self.x.g.ty(v);
        self.x.g.b.undef(ty)
    }

    fn parts(&self, v: Val) -> Vec<Val> {
        let i = self.x.g.inst(v);
        match self.x.g.leaf_of(v) {
            Some(Leaf::Load(_, _, at, _)) => vec![self.x.loads.get(&v).copied().unwrap_or(at)],
            Some(_) => vec![],
            None => match self.x.g.room(v) {
                Some(r) => Some(self.x.g.rooms[r].base).filter(|b| *b != Val::NONE).into_iter().collect(),
                None => i.a[..i.op.count()].to_vec(),
            },
        }
    }

    /// Finds places that differ in name only, because every way brings the same value.
    fn find_same(&mut self) {
        self.joins.clear();
        self.same.clear();
        let mut work = vec![];
        for (i, b) in self.blocks.iter().enumerate() {
            if !self.reached[i] {
                continue;
            }
            for (_, s) in &b.steps {
                work.extend(self.uses(s));
                // these may become arguments
                if let Do::Call(c, ..) = s {
                    work.extend(c.old.iter().filter_map(|x| x.1))
                }
            }
            if let Out::Tail(c) = &b.out {
                work.extend(c.old.iter().filter_map(|x| x.1))
            }
            work.extend(self.end_uses(&b.out))
        }
        let mut seen: FxMap<Val, ()> = FxMap::default();
        let mut list = vec![];
        while let Some(v) = work.pop() {
            if seen.insert(v, ()).is_some() {
                continue;
            }
            if let Some(Leaf::Join(n, slot)) = self.x.g.leaf_of(v) {
                if !self.of.contains_key(&n) {
                    continue;
                }
                let all = self.values(v, n, slot);
                work.extend(all.iter().map(|x| x.1));
                self.joins.insert(v, all);
                list.push(v)
            } else if let Some(r) = self.x.g.written(v) {
                self.same.insert(v, r);
                work.push(r)
            } else {
                work.extend(self.parts(v))
            }
        }
        list.sort_unstable();
        let mut changed = true;
        while changed {
            changed = false;
            for v in &list {
                if self.same.contains_key(v) {
                    continue;
                }
                let mut one = None;
                let mut many = false;
                for (_, x) in &self.joins[v] {
                    let x = self.last(*x);
                    if x != *v && one.is_none_or(|o| o == x) {
                        one = Some(x)
                    } else if x != *v {
                        many = true;
                        break;
                    }
                }
                if let (Some(o), false) = (one, many) {
                    self.same.insert(*v, o);
                    changed = true
                }
            }
        }
    }

    fn uses(&self, d: &Do) -> Vec<Val> {
        match d {
            Do::Effect(Effect::Load(_, at, v)) => vec![*at, *v],
            Do::Effect(Effect::Store(_, at, v)) => vec![*at, *v],
            Do::Effect(Effect::Native(n, _)) => n.args.clone(),
            Do::Effect(Effect::Other(op, a, _)) => a[..op.count()].to_vec(),
            Do::Call(c, ..) => c.by.iter().chain(&c.args).copied().collect(),
        }
    }

    fn end_uses(&self, o: &Out) -> Vec<Val> {
        match o {
            Out::If(v, ..) | Out::Switch(v, ..) => vec![*v],
            Out::Ret(s) => self.returned(s),
            Out::Tail(c) => c.by.iter().chain(&c.args).copied().collect(),
            Out::Lost(v, s) => std::iter::once(*v).chain(self.registers(s).into_iter().map(|x| x.1)).collect(),
            _ => vec![],
        }
    }

    fn returned(&self, s: &State) -> Vec<Val> {
        let more = |at: Slot| at.more().map_or(Val::NONE, |i| s.more[i]);
        let list = self.rets.parts.iter();
        list.map(|p| match p.at {
            Spot::Reg(r) => s.r[r as usize & 15],
            Spot::Vec(r @ 16..=31) => more(Slot::Vec(r)),
            Spot::Mask(k) => more(Slot::Mask(k)),
            Spot::Vec(r) => s.v[r as usize & 15],
            Spot::St(n) => s.more[(s.top().unwrap_or(0) + n) as usize & 7],
            _ => s.r[0],
        })
        .collect()
    }

    fn registers(&self, s: &State) -> Vec<(Spot, Val)> {
        let bits = if self.x.word == 8 { 16 } else { 8 };
        let mut all: Vec<(Spot, Val)> = (0..bits).map(|i| (Spot::Reg(i as u8), s.r[i])).collect();
        all.extend((0..bits).map(|i| (Spot::Vec(i as u8), s.v[i])));
        let mut more = |at: Spot, slot: Slot| {
            let v = slot.more().map_or(Val::NONE, |i| s.more[i]);
            if self.x.g.leaf_of(v) != Some(Leaf::Start(slot)) {
                all.push((at, v))
            }
        };
        (16..32).for_each(|i| more(Spot::Vec(i), Slot::Vec(i)));
        (0..8).for_each(|k| more(Spot::Mask(k), Slot::Mask(k)));
        if let Some(top) = s.top() {
            (0..(8 - top) % 8).for_each(|n| more(Spot::St(n), Slot::St((top + n) & 7)))
        }
        for (which, at) in [Spot::Control, Spot::Mxcsr].into_iter().enumerate() {
            let (now, real) = s.control(which);
            if now != real {
                all.push((at, now))
            }
        }
        // what a call leaves where no result can be means nothing
        all.retain(|(at, v)| match self.x.g.leaf_of(*v) {
            Some(Leaf::After(_, _, Slot::Reg(i))) => i == 0 || i == 2 && bits == 8 || *at != Spot::Reg(i),
            Some(Leaf::After(_, _, Slot::Vec(i))) => i == 0 || *at != Spot::Vec(i),
            Some(Leaf::After(..)) => false,
            _ => true,
        });
        all
    }

    /// Names the reads of the clock that are left out.
    fn note_looks(&mut self) {
        let mut all = BTreeSet::new();
        for (b, block) in self.blocks.iter().enumerate().filter(|b| self.reached[b.0]) {
            for (_, (_, s)) in block.steps.iter().enumerate().filter(|s| !self.stays[b][s.0]) {
                match s {
                    Do::Effect(Effect::Native(n, _)) if is_look(&n.code, self.x.w.bits()) => all.insert(n.at),
                    _ => continue,
                };
            }
        }
        let list: Vec<String> = all.iter().take(3).map(|a| format!("{a:#x}")).collect();
        let more = if all.len() > 3 { " and more" } else { "" };
        match all.len() {
            0 => {}
            1 => self.notes.push(format!("nothing uses what is read from the clock at {}, it is left out", list[0])),
            n => self.notes.push(format!(
                "nothing uses what is read from the clock at {n} places, they are left out: {}{more}",
                list.join(", ")
            )),
        }
    }

    /// The result of the [`Op::Alloc`] that an address in new memory was calculated from.
    fn taken(&self, v: Val) -> Option<Val> {
        let mut v = self.last(v);
        // an address that the code aligned itself has one addition and one mask on top
        for _ in 0..3 {
            if self.x.g.made.contains_key(&v) {
                return Some(v);
            }
            let i = self.x.g.inst(v);
            if !matches!(i.op, Op::Add | Op::And) || self.x.g.number(i.a[1]).is_none() {
                return None;
            }
            v = self.last(i.a[0])
        }
        None
    }

    /// Whether a way leads from a block back to it.
    fn repeats(&self, b: u32) -> bool {
        let mut seen = vec![false; self.blocks.len()];
        let mut work = vec![b];
        while let Some(t) = work.pop() {
            for l in self.blocks[t as usize].out.links() {
                if l.to == b {
                    return true;
                }
                if !std::mem::replace(&mut seen[l.to as usize], true) {
                    work.push(l.to)
                }
            }
        }
        false
    }

    /// The steps that give back memory which a loop takes, with that memory. Everywhere else it may stay
    /// until the function returns.
    fn releases(&mut self) -> Vec<(Val, u32, usize)> {
        let (mut made, mut given) = (BTreeMap::new(), vec![]);
        for (b, block) in self.blocks.iter().enumerate().filter(|b| self.reached[b.0]) {
            for (i, (_, s)) in block.steps.iter().enumerate() {
                match s {
                    Do::Effect(Effect::Other(Op::Alloc, _, v)) => {
                        made.insert(*v, b as u32);
                    }
                    Do::Effect(Effect::Other(Op::Release, a, _)) => {
                        given.extend(self.taken(a[0]).map(|v| (v, b as u32, i)))
                    }
                    _ => {}
                }
            }
        }
        if given.is_empty() {
            return given;
        }
        let made: BTreeSet<Val> = made.into_iter().filter(|x| self.repeats(x.1)).map(|x| x.0).collect();
        given.retain(|x| made.contains(&x.0));
        for (v, b, i) in &given {
            if let Do::Effect(Effect::Other(_, a, _)) = &mut self.blocks[*b as usize].steps[*i].1 {
                a[0] = *v
            }
        }
        given
    }

    /// Whether memory is gone once other memory is given back: that itself, or what was taken after it.
    fn goes_with(&self, v: Val, of: Val) -> bool {
        let made = &self.x.g.made;
        let (Some((own, _)), Some((to, _))) = (made.get(&v), made.get(&of)) else { return false };
        let above = |i: usize| self.x.g.rooms.get(i).and_then(|r| room_of(r.under));
        // a room is always made after the one above it
        let mut up = above(*own);
        while let Some(i) = up.filter(|i| i > to) {
            up = above(i)
        }
        v == of || up == Some(*to)
    }

    /// Tells when memory that a loop takes in more than one place is not given back.
    fn note_releases(&mut self) {
        let (mut stays, mut open) = (false, false);
        for (b, block) in self.blocks.iter().enumerate().filter(|b| self.reached[b.0]) {
            for (i, (_, s)) in block.steps.iter().enumerate() {
                match s {
                    Do::Effect(Effect::Other(Op::Alloc, ..)) => stays |= self.stays[b][i],
                    Do::Effect(Effect::Other(Op::Release, a, _)) => {
                        open = open || self.taken(a[0]).is_none() && self.repeats(b as u32)
                    }
                    _ => {}
                }
            }
        }
        if stays && open {
            self.notes.push("a loop may not give all memory back that it takes from the stack".into())
        }
    }

    /// Marks what the outside can see, and the conditions that decide about it.
    fn find_live(&mut self) {
        let n = self.blocks.len();
        let (exit, after) = self.ends();
        let mut deciders: Vec<Vec<u32>> = vec![vec![]; n];
        for b in 0..n as u32 {
            if !self.reached[b as usize] {
                continue;
            }
            let links = self.blocks[b as usize].out.links();
            if links.len() < 2 {
                continue;
            }
            for l in links {
                let mut t = l.to;
                while t != after[b as usize] && t != exit {
                    if !deciders[t as usize].contains(&b) {
                        deciders[t as usize].push(b)
                    }
                    t = after[t as usize]
                }
            }
        }
        self.live = vec![false; n];
        self.stays = self.blocks.iter().map(|b| vec![false; b.steps.len()]).collect();
        self.needed.clear();
        // where loads and native instructions leave their results
        let mut made: FxMap<Val, (u32, usize)> = FxMap::default();
        let mut blocks: Vec<u32> = vec![];
        let mut values: Vec<Val> = vec![];
        let mut deciding: Vec<u32> = vec![];
        self.pass_results();
        let mut calls: FxMap<(u32, u8), (usize, usize)> = FxMap::default();
        let releases = self.releases();
        self.decides = vec![false; n];
        for b in 0..n {
            if !self.reached[b] {
                continue;
            }
            for (i, (_, s)) in self.blocks[b].steps.iter().enumerate() {
                let stays = match s {
                    Do::Effect(Effect::Load(m, _, v)) => {
                        made.insert(*v, (b as u32, i));
                        m.hard
                    }
                    Do::Effect(Effect::Other(op, _, v)) => {
                        made.insert(*v, (b as u32, i));
                        match op {
                            Op::LoadMask(m, _) => m.hard,
                            op => matches!(op, Op::StoreMask(..)),
                        }
                    }
                    Do::Effect(Effect::Native(n, outs)) => {
                        outs.iter().for_each(|v| {
                            made.insert(*v, (b as u32, i));
                        });
                        let looks = is_look(&n.code, self.x.w.bits()) || crate::sem::reads_flags(n);
                        n.effects.writes || n.effects.stops || n.effects.state && !looks
                    }
                    Do::Call(c, n, k, _) => {
                        if !c.old.is_empty() {
                            calls.insert((*n, *k), (b, i));
                        }
                        true
                    }
                    _ => true,
                };
                if stays {
                    self.stays[b][i] = true;
                    values.extend(self.uses(s));
                    blocks.push(b as u32)
                }
            }
            match &self.blocks[b].out {
                Out::Jump(_) | Out::If(..) | Out::Switch(..) => {}
                o => {
                    values.extend(self.end_uses(o));
                    blocks.push(b as u32)
                }
            }
        }
        blocks.extend(self.endless());
        loop {
            if let Some(v) = values.pop() {
                let v = self.last(v);
                if self.needed.insert(v, ()).is_some() {
                    continue;
                }
                if let Some((b, i)) = made.get(&v).copied() {
                    if !std::mem::replace(&mut self.stays[b as usize][i], true) {
                        let s = self.blocks[b as usize].steps[i].1.clone();
                        values.extend(self.uses(&s))
                    }
                }
                let is_memory = self.x.g.made.contains_key(&v);
                for (of, b, i) in releases.iter().filter(|_| is_memory) {
                    if self.goes_with(v, *of) && !std::mem::replace(&mut self.stays[*b as usize][*i], true) {
                        values.push(*of);
                        blocks.push(*b)
                    }
                }
                match self.x.g.leaf_of(v) {
                    Some(Leaf::Join(n, _)) => {
                        let Some(all) = self.joins.get(&v) else { continue };
                        values.extend(all.iter().map(|x| x.1));
                        for (b, _) in &self.before[self.of[&n] as usize] {
                            blocks.push(*b);
                            deciding.push(*b)
                        }
                    }
                    Some(Leaf::After(n, k, s)) if calls.contains_key(&(n, k)) => {
                        let (b, i) = calls[&(n, k)];
                        if let Do::Call(c, ..) = &mut self.blocks[b].steps[i].1 {
                            if let Some(at) = result(c, s) {
                                values.extend(pass(Rc::make_mut(c), at, &self.x.g))
                            }
                        }
                    }
                    _ => values.extend(self.parts(v)),
                }
            } else if let Some(b) = deciding.pop() {
                if !std::mem::replace(&mut self.decides[b as usize], true) {
                    if let Out::If(v, ..) | Out::Switch(v, ..) = &self.blocks[b as usize].out {
                        values.push(*v);
                        blocks.push(b)
                    }
                }
            } else if let Some(b) = blocks.pop() {
                if !std::mem::replace(&mut self.live[b as usize], true) {
                    deciding.extend(&deciders[b as usize])
                }
            } else {
                break;
            }
        }
    }

    /// Finds out how much of each vector is used, which tells how large the result of a call is.
    fn find_widths(&mut self) {
        let mut work: Vec<(Val, u32)> = vec![];
        for b in (0..self.blocks.len()).filter(|b| self.reached[*b]) {
            let steps = self.blocks[b].steps.iter().zip(&self.stays[b]).filter(|s| *s.1);
            for v in steps.flat_map(|s| self.uses(&s.0 .1)) {
                work.push((v, self.x.g.ty(v).bytes() as u32))
            }
            match &self.blocks[b].out {
                Out::Ret(s) => {
                    let sizes = self.rets.parts.iter().map(|p| p.ty.bytes() as u32);
                    work.extend(self.returned(s).into_iter().zip(sizes))
                }
                // the code that goes on there may be of any kind
                Out::Lost(v, s) => {
                    work.push((*v, 8));
                    work.extend(self.registers(s).into_iter().map(|x| (x.1, 16)))
                }
                o => work.extend(self.end_uses(o).into_iter().map(|v| (v, self.x.g.ty(v).bytes() as u32))),
            }
        }
        self.widths.clear();
        while let Some((v, bytes)) = work.pop() {
            let v = self.last(v);
            if v == Val::NONE || self.widths.get(&v).is_some_and(|b| *b >= bytes) {
                continue;
            }
            self.widths.insert(v, bytes);
            if let (Some(all), Some(Leaf::Join(..))) = (self.joins.get(&v), self.x.g.leaf_of(v)) {
                work.extend(all.iter().map(|x| (x.1, bytes)));
                continue;
            }
            let i = *self.x.g.inst(v);
            for (n, a) in self.parts(v).into_iter().enumerate() {
                let own = self.x.g.ty(a).bytes() as u32;
                let used = match i.op {
                    Op::Lane(k) if self.x.g.leaf_of(v).is_none() => k as u32 + bytes,
                    Op::Put(_) if n == 0 => bytes,
                    _ => own,
                };
                work.push((a, used.min(own)))
            }
        }
    }

    /// The smallest type with everything that is used of a vector.
    fn vector(&self, v: Val) -> Ty {
        match self.widths.get(&v).copied().unwrap_or(0) {
            0..=16 => Ty::V128,
            17..=32 => Ty::V256,
            _ => Ty::V512,
        }
    }

    /// For each block the closest one that every way to the end goes through. The number of the end
    /// itself comes first.
    fn ends(&self) -> (u32, Vec<u32>) {
        let n = self.blocks.len();
        let exit = n as u32;
        let mut next: Vec<Vec<u32>> =
            self.blocks.iter().map(|b| b.out.links().iter().map(|l| l.to).collect()).collect();
        next.push(vec![]);
        let mut before: Vec<Vec<u32>> = vec![vec![]; n + 1];
        for b in 0..n {
            if !self.reached[b] {
                next[b].clear();
                continue;
            }
            if next[b].is_empty() {
                next[b].push(exit)
            }
            next[b].iter().for_each(|t| before[*t as usize].push(b as u32))
        }
        // loops without an end are connected with it, so that every block has a way there
        let mut seen = vec![false; n + 1];
        let reach = |from: u32, seen: &mut Vec<bool>, before: &Vec<Vec<u32>>| {
            let mut work = vec![from];
            seen[from as usize] = true;
            while let Some(b) = work.pop() {
                for p in &before[b as usize] {
                    if !std::mem::replace(&mut seen[*p as usize], true) {
                        work.push(*p)
                    }
                }
            }
        };
        reach(exit, &mut seen, &before);
        for b in (0..n).rev() {
            if self.reached[b] && !seen[b] {
                next[b].push(exit);
                before[exit as usize].push(b as u32);
                reach(b as u32, &mut seen, &before)
            }
        }
        // the usual fixed point over the reversed graph
        let mut order = vec![];
        let mut state = vec![0u8; n + 1];
        let mut work = vec![(exit, 0usize)];
        state[n] = 1;
        while let Some((b, i)) = work.last_mut() {
            match before[*b as usize].get(*i) {
                Some(p) => {
                    *i += 1;
                    if std::mem::replace(&mut state[*p as usize], 1) == 0 {
                        work.push((*p, 0))
                    }
                }
                None => {
                    order.push(*b);
                    work.pop();
                }
            }
        }
        order.reverse();
        let mut place = vec![u32::MAX; n + 1];
        order.iter().enumerate().for_each(|(i, b)| place[*b as usize] = i as u32);
        let mut after = vec![u32::MAX; n + 1];
        after[n] = exit;
        let mut changed = true;
        while changed {
            changed = false;
            for b in &order[1..] {
                let mut new = u32::MAX;
                for t in &next[*b as usize] {
                    if after[*t as usize] == u32::MAX {
                        continue;
                    }
                    if new == u32::MAX {
                        new = *t;
                        continue;
                    }
                    let (mut p, mut q) = (new, *t);
                    while p != q {
                        if place[p as usize] > place[q as usize] {
                            p = after[p as usize]
                        } else {
                            q = after[q as usize]
                        }
                    }
                    new = p
                }
                if after[*b as usize] != new {
                    after[*b as usize] = new;
                    changed = true
                }
            }
        }
        (exit, after)
    }

    /// Blocks in loops that are never left. They have to stay although nothing in them is visible.
    fn endless(&self) -> Vec<u32> {
        let n = self.blocks.len();
        let mut seen = vec![false; n];
        let mut work: Vec<u32> = (0..n as u32)
            .filter(|b| self.reached[*b as usize] && self.blocks[*b as usize].out.links().is_empty())
            .collect();
        work.iter().for_each(|b| seen[*b as usize] = true);
        while let Some(b) = work.pop() {
            for (p, _) in &self.before[b as usize] {
                if !std::mem::replace(&mut seen[*p as usize], true) {
                    work.push(*p)
                }
            }
        }
        (0..n as u32).filter(|b| self.reached[*b as usize] && !seen[*b as usize]).collect()
    }

    /// Replaces branches that decide about nothing. Returns whether there were any.
    fn cut_branches(&mut self) -> bool {
        let (_, after) = self.ends();
        let mut changed = false;
        for b in 0..self.blocks.len() {
            if !self.reached[b] || self.decides[b] || self.blocks[b].out.links().len() < 2 {
                continue;
            }
            // the way that comes to the common end first, so that no loop stays
            let goal = after[b];
            let links = self.blocks[b].out.links();
            let mut near: FxMap<u32, u32> = FxMap::default();
            let mut list = std::collections::VecDeque::from([goal]);
            near.insert(goal, 0);
            while let Some(t) = list.pop_front() {
                if t as usize >= self.blocks.len() {
                    continue;
                }
                let d = near[&t];
                for (p, _) in &self.before[t as usize] {
                    if *p != b as u32 && !near.contains_key(p) {
                        near.insert(*p, d + 1);
                        list.push_back(*p)
                    }
                }
            }
            let best = links.iter().min_by_key(|l| near.get(&l.to).copied().unwrap_or(u32::MAX)).copied();
            if let Some(l) = best.filter(|l| near.contains_key(&l.to)) {
                self.blocks[b].out = Out::Jump(l);
                changed = true
            }
        }
        changed
    }

    fn has_params(&self, b: u32) -> bool {
        let Some(n) = self.blocks[b as usize].node else { return false };
        self.params.get(&n).is_some_and(|l| !l.is_empty())
    }

    /// Leaves out blocks in which nothing happens.
    fn shorten(&mut self) {
        self.params.clear();
        let mut list: Vec<Val> = self.needed.keys().copied().filter(|v| self.joins.contains_key(v)).collect();
        list.sort_unstable();
        for v in list {
            if let Some(Leaf::Join(n, slot)) = self.x.g.leaf_of(v) {
                self.params.entry(n).or_default().push((slot, v))
            }
        }
        self.params.values_mut().for_each(|l| l.sort_unstable());
        let empty: Vec<Option<Link>> = (0..self.blocks.len() as u32)
            .map(|b| match self.blocks[b as usize].out {
                Out::Jump(l) if b != 0 && !self.has_params(b) && self.stays[b as usize].iter().all(|s| !s) => Some(l),
                _ => None,
            })
            .collect();
        for b in 0..self.blocks.len() {
            for l in self.blocks[b].out.links_mut() {
                let mut left = 1000;
                while let Some(n) = empty[l.to as usize].filter(|n| n.to != l.to) {
                    *l = n;
                    left -= 1;
                    if left == 0 {
                        break;
                    }
                }
            }
            if let Out::If(_, a, c) = &self.blocks[b].out {
                if a == c {
                    self.blocks[b].out = Out::Jump(*a)
                }
            }
        }
    }

    fn free(&self, v: Val) -> bool {
        let op = self.x.g.inst(v).op;
        self.x.g.room(v).is_none() && (is_free(op) || matches!(op, Op::Real(_) | Op::Wide(_)))
    }

    /// Constants at the end of an address calculation belong to the program.
    fn note_addresses(&mut self) {
        let mut all = vec![];
        for b in &self.blocks {
            for (_, s) in &b.steps {
                if let Do::Effect(Effect::Load(_, at, _) | Effect::Store(_, at, _)) = s {
                    all.push(*at)
                }
            }
        }
        for mut v in all {
            loop {
                let i = *self.x.g.inst(v);
                match i.op {
                    Op::Con(k) => {
                        self.x.g.moved.insert(k, ());
                        break;
                    }
                    Op::Add => {
                        if let Some(k) = self.x.g.number(i.a[1]) {
                            self.x.g.moved.insert(k, ());
                        }
                        v = i.a[0]
                    }
                    _ => break,
                }
            }
        }
    }

    /// Finds out how much of each room is used. The memory that was taken starts with the lowest
    /// address, and what is above the highest pointer belongs to it.
    fn find_rooms(&mut self) {
        self.rooms.clear();
        if self.x.g.rooms.is_empty() {
            return;
        }
        let (mut direct, mut other, mut inner) = (vec![], vec![], vec![]);
        for (b, block) in self.blocks.iter().enumerate().filter(|b| self.reached[b.0]) {
            for (_, (_, s)) in block.steps.iter().enumerate().filter(|s| self.stays[b][s.0]) {
                match s {
                    Do::Effect(Effect::Load(_, at, v)) => direct.push((*at, self.x.g.ty(*v).bytes() as i64)),
                    Do::Effect(Effect::Store(_, at, v)) => {
                        direct.push((*at, self.x.g.ty(*v).bytes() as i64));
                        other.push(*v)
                    }
                    s => other.extend(self.uses(s)),
                }
            }
            other.extend(self.end_uses(&block.out))
        }
        for v in self.needed.keys() {
            let load = matches!(self.x.g.leaf_of(*v), Some(Leaf::Load(..)));
            inner.extend(self.parts(*v).into_iter().filter(|_| !load))
        }
        for all in self.joins.values() {
            other.extend(all.iter().map(|x| x.1))
        }
        let uses: Vec<Val> = other.iter().chain(&inner).copied().collect();
        let place = |x: &Self, v: Val| {
            let v = x.last(v);
            match x.x.g.inst(v).op {
                Op::Stack(n) => x.x.g.room(v).map(|i| (x.x.g.rooms[i].of, n - first_of(i))),
                _ => None,
            }
        };
        let mut all: FxMap<usize, (i64, i64)> = FxMap::default();
        // an address with an index may be below everything that the function uses, and leaf functions
        // use memory below the stack pointer on some systems
        let free = self.x.g.free();
        let low = |i: usize| self.x.g.rooms[i].low - free;
        let inner = inner.into_iter().filter_map(|v| place(self, v)).map(|(i, k)| (i, k.max(low(i))));
        let other = other.into_iter().filter_map(|v| place(self, v));
        for (i, k) in inner.chain(other) {
            // calculations with such an address reach everything between the lowest stack pointer and
            // the start, not only what other addresses show
            let x = all.entry(i).or_insert((self.x.g.rooms[i].low, 0));
            *x = (x.0.min(k), x.1.max(k))
        }
        let open = all.clone();
        for ((i, k), size) in direct.iter().filter_map(|x| Some((place(self, x.0)?, x.1))) {
            let inside = !self.x.g.rooms[i].loose && open.get(&i).is_some_and(|x| k >= x.1);
            let x = all.entry(i).or_insert((k, k));
            *x = (x.0.min(k), x.1.max(if inside { k.min(x.1) } else { k + size }))
        }
        for (i, x) in &mut all {
            let unit = self.x.g.rooms[*i].align.max(if self.x.word == 8 { 16 } else { 4 }) as i64;
            x.0 = x.0.div_euclid(unit) * unit
        }
        let constant = |v: &Val| match self.x.g.inst(self.last(*v)).op {
            Op::Stack(n) if room_of(n).is_none() => Some(n),
            _ => None,
        };
        let used: Vec<i64> = direct.iter().map(|x| &x.0).chain(&uses).filter_map(constant).collect();
        let (mut shared, known) = (false, all.keys().copied().collect::<Vec<usize>>());
        for (i, x) in all.iter_mut().filter(|x| self.x.g.rooms[*x.0].loose) {
            // the bytes that an alignment skips are not the only ones that such memory can have
            let (above, under) = self.x.g.above(*i);
            if open.contains_key(i) {
                x.1 = x.1.max(above)
            }
            shared |= x.1 > 0 && under.is_some_and(|n| used.iter().any(|u| *u >= n && *u < (n + x.1).min(0)));
            shared |= room_of(self.x.g.rooms[*i].under).is_some_and(|j| known.contains(&self.x.g.rooms[j].of))
        }
        if shared {
            self.notes.push("memory that the code aligns itself may share bytes with other places on the stack".into())
        }
        self.rooms = all
    }

    fn note_touches(&mut self) {
        for (b, block) in self.blocks.iter().enumerate().filter(|b| self.reached[b.0]) {
            for (i, (_, s)) in block.steps.iter().enumerate() {
                if let (true, Do::Effect(Effect::Load(_, _, v))) = (self.stays[b][i], s) {
                    self.x.needs.whole.extend(self.x.touches.get(v))
                }
            }
        }
    }

    /// Names the calls that a return address on the stack is expected to survive.
    fn note_constants(&mut self) {
        let steps = self.blocks.iter().zip(&self.reached).filter(|b| *b.1).flat_map(|b| &b.0.steps);
        let mut from: Vec<u64> = steps.filter(|s| matches!(s.1, Do::Call(..))).map(|s| s.0).collect();
        from.sort_unstable();
        from.dedup();
        let list: Vec<String> = from.iter().take(8).map(|a| format!("{a:#x}")).collect();
        let more = if from.len() > 8 { format!(" and {} more", from.len() - 8) } else { String::new() };
        for (a, k) in &self.x.constant {
            let what = format!("the return address {k:#x} on {}", name(Slot::Stack(*a, self.x.word as u8)));
            self.notes.push(match list[..] {
                [] => {
                    format!("{what} is expected to stay, although code writes near it at an address that is not known")
                }
                _ => format!("{what} is expected to stay the same during the calls at {}{more}", list.join(", ")),
            })
        }
    }

    /// How far the stack pointer of the original goes down where its distance is constant.
    fn lowest(&self) -> i64 {
        let one = |n: &Node| match self.x.g.inst(n.state.r[4]).op {
            Op::Stack(k) if room_of(k).is_none() => k + n.code.as_ref().map_or(0, |c| c.low),
            _ => 0,
        };
        let low = self.x.nodes.iter().filter(|n| !n.dead).map(one).min().unwrap_or(0).min(0);
        // leaf functions use memory below the stack pointer on some systems
        low - self.x.g.free()
    }

    fn finish(&mut self, at: u64) -> Result<Func, String> {
        self.note_addresses();
        self.find_rooms();
        let mut order = vec![];
        let mut seen = vec![false; self.blocks.len()];
        let mut work = vec![(0u32, 0usize)];
        seen[0] = true;
        while let Some((b, i)) = work.last_mut() {
            let links = self.blocks[*b as usize].out.links();
            match links.get(*i) {
                Some(l) => {
                    *i += 1;
                    if !std::mem::replace(&mut seen[l.to as usize], true) {
                        work.push((l.to, 0))
                    }
                }
                None => {
                    order.push(*b);
                    work.pop();
                }
            }
        }
        order.reverse();
        let mut f = Func::new(at, self.x.w.bits());
        f.modes = self.x.needs.modes != [false; 2];
        f.low = self.lowest();
        self.note_touches();
        // the first block of a function has no way back to it
        let shifted = !self.before[0].is_empty();
        let mut home: Vec<Option<Bb>> = vec![None; self.blocks.len()];
        let mut chains: Vec<Vec<u32>> = if shifted { vec![vec![]] } else { vec![] };
        for b in &order {
            let one = match &self.before[*b as usize][..] {
                [(p, _)] if *b != 0 => matches!(self.blocks[*p as usize].out, Out::Jump(_)).then_some(*p),
                _ => None,
            };
            if let Some(h) = one.and_then(|p| home[p as usize]) {
                home[*b as usize] = Some(h);
                chains[h.0 as usize].push(*b);
                continue;
            }
            if !chains.is_empty() {
                f.new_block(self.blocks[*b as usize].from);
            }
            home[*b as usize] = Some(Bb(chains.len() as u32));
            chains.push(vec![*b])
        }
        let to = |b: u32| home[b as usize].unwrap_or(ENTRY);
        for (i, c) in chains.iter().enumerate() {
            let edge = |l: &Link| Edge::new(to(l.to));
            let end = match c.last().map(|b| &self.blocks[*b as usize].out) {
                None => End::Jump(Edge::new(Bb(1))),
                Some(Out::Jump(l)) => End::Jump(edge(l)),
                Some(Out::If(_, a, b)) => End::If(Val(0), edge(a), edge(b)),
                Some(Out::Switch(_, all, other)) => {
                    End::Switch(Val(0), all.iter().map(|x| (x.0, edge(&x.1))).collect(), other.as_ref().map(edge))
                }
                _ => End::Stop,
            };
            f.blocks[i].end = end
        }
        let shape = Shape::of(&f);
        let mut w = Writer {
            deep: vec![0; f.blocks.len()],
            shape,
            place: FxMap::default(),
            made: FxMap::default(),
            plan: FxMap::default(),
            fragile: FxMap::default(),
        };
        for l in w.shape.loops() {
            l.blocks.iter().for_each(|b| w.deep[b.0 as usize] += 1)
        }
        // where values start that no expression explains
        let mut start: FxMap<Val, Bb> = FxMap::default();
        let mut after: FxMap<(u32, u8), Vec<(Slot, Val)>> = FxMap::default();
        for (i, c) in chains.iter().enumerate() {
            for b in c {
                for (_, s) in &self.blocks[*b as usize].steps {
                    match s {
                        Do::Effect(Effect::Load(_, _, v) | Effect::Other(_, _, v)) => {
                            start.insert(*v, Bb(i as u32));
                        }
                        Do::Effect(Effect::Native(_, all)) => all.iter().for_each(|v| {
                            start.insert(*v, Bb(i as u32));
                        }),
                        Do::Call(_, n, k, _) => {
                            after.insert((*n, *k), vec![]);
                        }
                        _ => {}
                    }
                }
            }
        }
        let mut all: Vec<Val> = self.needed.keys().copied().filter(|v| *v != Val::NONE).collect();
        all.sort_unstable();
        let mut call_home: FxMap<(u32, u8), Bb> = FxMap::default();
        for (i, c) in chains.iter().enumerate() {
            for b in c {
                for (_, s) in &self.blocks[*b as usize].steps {
                    if let Do::Call(_, n, k, _) = s {
                        call_home.insert((*n, *k), Bb(i as u32));
                    }
                }
            }
        }
        self.find_widths();
        for v in &all {
            match self.x.g.leaf_of(*v) {
                Some(Leaf::After(n, k, s)) => {
                    if let Some(b) = call_home.get(&(n, k)) {
                        start.insert(*v, *b);
                        after.entry((n, k)).or_default().push((s, *v))
                    }
                }
                Some(Leaf::Join(n, _)) => {
                    start.insert(*v, self.of.get(&n).map_or(ENTRY, |b| to(*b)));
                }
                _ => {}
            }
        }
        // what each block uses
        let mut uses: Vec<Vec<Val>> = vec![];
        for c in &chains {
            let mut list = vec![];
            for b in c {
                let block = &self.blocks[*b as usize];
                for (i, (_, s)) in block.steps.iter().enumerate() {
                    if self.stays[*b as usize][i] {
                        let skip = matches!(s, Do::Effect(Effect::Load(..))) as usize;
                        let u = self.uses(s);
                        list.extend(&u[..u.len() - skip])
                    }
                }
                list.extend(self.end_uses(&block.out))
            }
            if let Some(b) = c.last() {
                for l in self.blocks[*b as usize].out.links() {
                    list.extend(self.given(&l).into_iter())
                }
            }
            uses.push(list.into_iter().map(|v| self.last(v)).collect())
        }
        self.plan(&mut w, &uses, &start);
        self.fill(f, w, &chains, &home, &after, at)
    }

    /// The values that a way hands to its target.
    fn given(&mut self, l: &Link) -> Vec<Val> {
        let Some(n) = self.blocks[l.to as usize].node else { return vec![] };
        let (Some(list), Some(e)) = (self.params.get(&n).cloned(), l.edge) else { return vec![] };
        list.into_iter().map(|(slot, v)| self.brought(e, slot, v)).collect()
    }

    /// Whether an operation may fault, which a constant divisor can rule out.
    fn may_fault(&self, op: Op, by: Val, ty: Ty) -> bool {
        match op {
            Op::DivU | Op::RemU => self.x.g.number(by).is_none_or(|k| k == 0),
            // the lowest number divided by -1 does not fit
            Op::DivS | Op::RemS => self.x.g.number(by).is_none_or(|k| k == 0 || k == ty.mask()),
            _ => false,
        }
    }

    /// Chooses the block for each value: as late as possible, but not in a loop without need.
    fn plan(&mut self, w: &mut Writer, uses: &[Vec<Val>], start: &FxMap<Val, Bb>) {
        let mut order: Vec<Val> = vec![];
        let mut seen: FxMap<Val, bool> = FxMap::default();
        for v in uses.iter().flatten() {
            let mut work = vec![*v];
            while let Some(v) = work.last().copied() {
                match seen.get(&v) {
                    Some(true) => {
                        work.pop();
                    }
                    Some(false) => {
                        seen.insert(v, true);
                        order.push(v);
                        work.pop();
                    }
                    None => {
                        seen.insert(v, false);
                        if self.x.g.leaf_of(v).is_none() {
                            work.extend(
                                self.parts(v).into_iter().map(|a| self.last(a)).filter(|a| !seen.contains_key(a)),
                            )
                        }
                    }
                }
            }
        }
        let mut early: FxMap<Val, Bb> = FxMap::default();
        for (i, v) in order.iter().enumerate() {
            w.place.insert(*v, i as u32);
            let mut at = start.get(v).copied().unwrap_or(ENTRY);
            let mut breaks = false;
            if self.x.g.leaf_of(*v).is_none() {
                let i = *self.x.g.inst(*v);
                breaks = self.may_fault(i.op, i.a[1], i.ty);
                for a in self.parts(*v) {
                    let a = self.last(a);
                    let b = early.get(&a).copied().unwrap_or(ENTRY);
                    if w.shape.dominates(at, b) {
                        at = b
                    }
                    breaks |= w.fragile.contains_key(&a)
                }
            }
            if breaks {
                w.fragile.insert(*v, ());
            }
            early.insert(*v, at);
        }
        let mut late: FxMap<Val, Bb> = FxMap::default();
        for (i, list) in uses.iter().enumerate() {
            let b = Bb(i as u32);
            for v in list {
                let new = late.get(v).map_or(b, |l| w.meet(*l, b));
                late.insert(*v, new);
            }
        }
        for v in order.iter().rev() {
            let Some(last) = late.get(v).copied() else { continue };
            if self.x.g.leaf_of(*v).is_some() || self.free(*v) {
                continue;
            }
            let (first, mut best, mut b) = (early[v], last, last);
            if !w.fragile.contains_key(v) {
                while b != first && b != ENTRY {
                    b = w.shape.over[b.0 as usize];
                    if w.deep[b.0 as usize] < w.deep[best.0 as usize] {
                        best = b
                    }
                }
                w.plan.insert(*v, best);
            }
            for a in self.parts(*v) {
                let a = self.last(a);
                let new = late.get(&a).map_or(best, |l| w.meet(*l, best));
                late.insert(a, new);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fill(
        &mut self,
        mut f: Func,
        mut w: Writer,
        chains: &[Vec<u32>],
        home: &[Option<Bb>],
        after: &FxMap<(u32, u8), Vec<(Slot, Val)>>,
        at: u64,
    ) -> Result<Func, String> {
        let known = self.x.w.abi(at);
        self.parameters(&mut f, &mut w, known);
        let mut handed: Vec<(Bb, Val)> = vec![];
        for (i, c) in chains.iter().enumerate() {
            let Some(n) = c.first().and_then(|b| self.blocks[*b as usize].node) else { continue };
            for (_, v) in self.params.get(&n).cloned().unwrap_or_default() {
                let p = f.new_param(Bb(i as u32), self.x.g.ty(v));
                w.made.insert(v, (Bb(i as u32), p));
                handed.push((Bb(i as u32), p))
            }
        }
        let mut planned: Vec<Vec<Val>> = vec![vec![]; f.blocks.len()];
        for (v, b) in &w.plan {
            planned[b.0 as usize].push(*v)
        }
        planned.iter_mut().for_each(|l| l.sort_by_key(|v| w.place[v]));
        let mut b = Build::new(&mut f, ENTRY);
        for bb in w.shape.order.clone() {
            b.go(bb);
            for c in &chains[bb.0 as usize] {
                let steps = std::mem::take(&mut self.blocks[*c as usize].steps);
                for (i, (from, s)) in steps.iter().enumerate() {
                    if !self.stays[*c as usize][i] {
                        continue;
                    }
                    b.from = *from;
                    self.step(&mut b, &mut w, s, after)
                }
            }
            for v in &planned[bb.0 as usize] {
                self.emit(&mut b, &mut w, *v);
            }
            let Some(last) = chains[bb.0 as usize].last() else { continue };
            b.from = self.blocks[*last as usize].from;
            let out = self.blocks[*last as usize].out.clone();
            let edge = |p: &mut Self, b: &mut Build, w: &mut Writer, l: &Link| {
                let args = p.given(l).into_iter().map(|v| p.emit(b, w, v)).collect();
                Edge { to: home[l.to as usize].unwrap_or(ENTRY), args }
            };
            // one way of a branch gets a block of its own if a value for it can fault
            let way = |p: &mut Self, b: &mut Build, w: &mut Writer, l: &Link| {
                let list = p.given(l);
                let new = |v: &Val| w.fragile.contains_key(&p.last(*v)) && p.simple(b, w, p.last(*v)).is_none();
                if !list.iter().any(new) {
                    return edge(p, b, w, l);
                }
                let (from, made) = (b.at, w.made.clone());
                let own = b.f.new_block(b.from);
                b.go(own);
                // everything before the branch is there, and nothing of this block is outside of it
                w.shape.over.resize(own.0 as usize + 1, from);
                w.shape.over[own.0 as usize] = from;
                w.shape.place.resize(own.0 as usize + 1, u32::MAX - 1);
                let e = edge(p, b, w, l);
                b.f.block_mut(own).end = End::Jump(e);
                w.made = made;
                b.go(from);
                Edge::new(own)
            };
            let end = match &out {
                Out::Jump(l) => End::Jump(edge(self, &mut b, &mut w, l)),
                Out::If(c, x, y) => {
                    let c = self.emit(&mut b, &mut w, *c);
                    let (x, y) = (way(self, &mut b, &mut w, x), way(self, &mut b, &mut w, y));
                    match b.f.op(c) {
                        Op::Con(k) => End::Jump(if k != 0 { x } else { y }),
                        Op::Not => End::If(b.f.inst(c).a[0], y, x),
                        _ => End::If(c, x, y),
                    }
                }
                Out::Switch(v, all, other) => {
                    let v = self.emit(&mut b, &mut w, *v);
                    let mut list = vec![];
                    for (k, l) in all {
                        list.push((*k, way(self, &mut b, &mut w, l)))
                    }
                    let other = other.as_ref().map(|l| way(self, &mut b, &mut w, l));
                    End::Switch(v, list, other)
                }
                Out::Ret(s) => {
                    let mut all = vec![];
                    for (v, p) in self.returned(s).into_iter().zip(self.rets.parts.clone()) {
                        let v = match self.x.g.ty(v) {
                            ty if ty == p.ty => v,
                            Ty::F80 => self.x.g.op(Op::Turn(Turn::Real), p.ty, &[v]),
                            _ => self.x.g.lane(v, 0, p.ty),
                        };
                        all.push(self.emit(&mut b, &mut w, v))
                    }
                    End::Ret(all)
                }
                Out::Tail(c) => {
                    let mut abi = c.abi.clone();
                    if !c.known {
                        abi.rets = self.rets.parts.clone()
                    }
                    let n = self.call(&mut b, &mut w, c, abi, Effects::ALL);
                    End::Tail(n)
                }
                Out::Stop => End::Stop,
                Out::Lost(v, s) => {
                    let v = self.emit(&mut b, &mut w, *v);
                    let regs = self.registers(s);
                    End::Lost(v, regs.into_iter().map(|(p, v)| (p, self.emit(&mut b, &mut w, v))).collect())
                }
            };
            b.f.block_mut(bb).end = end
        }
        drop_unused(&mut f);
        f.abi.rets = self.rets.parts.clone();
        f.abi.keeps = self.rets.keeps;
        f.abi.pops = self.rets.pops;
        f.abi.loose = self.rets.loose;
        self.overwritten(&f);
        for n in self.x.nodes.iter().filter(|n| !n.dead) {
            if let Some(c) = &n.code {
                f.level = f.level.max(c.f.level);
                self.notes.extend(c.f.notes.iter().cloned())
            }
        }
        f.level = f.level.max(self.x.level);
        self.notes.sort();
        self.notes.dedup();
        f.notes = std::mem::take(&mut self.notes);
        Ok(f)
    }

    /// Protection keeps its own stack where a function without a frame may keep data. Writes that
    /// overlap only in part show that two parts of the code use the same bytes.
    fn overwritten(&mut self, f: &Func) {
        let mut all: Vec<(i64, i64)> = vec![];
        for i in f.blocks.iter().flat_map(|b| &b.insts).map(|v| f.inst(*v)) {
            let Op::Store(Mem::FLAT) = i.op else { continue };
            let Op::Stack(at) = f.op(i.a[0]) else { continue };
            if at < 0 && self.x.w.area(i.from) == Area::Hidden {
                all.push((at, at.saturating_add(f.ty(i.a[1]).bytes() as i64)))
            }
        }
        all.sort_unstable();
        all.dedup();
        let mut found: Option<(i64, i64)> = None;
        for (k, a) in all.iter().enumerate() {
            for b in all[k + 1..].iter().take_while(|b| b.0 < a.1).filter(|b| b.0 > a.0 && b.1 > a.1) {
                let (lo, hi) = found.unwrap_or(*a);
                found = Some((lo.min(a.0), hi.max(b.1)))
            }
        }
        if let Some((lo, hi)) = found {
            let n = hi.min(0).abs_diff(lo);
            self.notes.push(format!(
                "protection writes over {n} bytes that start {} bytes below the return address, data that the \
                 function keeps there may be lost, so it can behave differently from its source",
                lo.unsigned_abs()
            ))
        }
    }

    /// The parameters are the registers and stack slots of the caller that are read.
    fn parameters(&mut self, f: &mut Func, w: &mut Writer, known: Option<Abi>) {
        let word = self.x.g.word;
        let mut starts: Vec<(Slot, Val)> = self
            .needed
            .keys()
            .filter_map(|v| match self.x.g.leaf_of(*v) {
                Some(Leaf::Start(s)) => Some((s, *v)),
                _ => None,
            })
            .collect();
        let regs = self.x.conv.regs();
        starts.sort_by_key(|(s, _)| match s {
            Slot::Reg(r) => (0, regs.iter().position(|x| x == r).unwrap_or(20 + *r as usize) as i64),
            Slot::Vec(r) => (1, *r as i64),
            Slot::Stack(n, _) => (2, *n),
            _ => (3, 0),
        });
        let mut parts = known.as_ref().map_or(vec![], |a| a.params.clone());
        let mut spots = vec![];
        for (s, v) in &starts {
            let part = match s {
                Slot::Reg(r) => Part { at: Spot::Reg(*r), ty: word },
                Slot::Vec(r) => Part { at: Spot::Vec(*r), ty: self.vector(*v) },
                Slot::St(r) => Part { at: Spot::St(*r), ty: Ty::F80 },
                Slot::Control => Part { at: Spot::Control, ty: Ty::I16 },
                Slot::Mxcsr => Part { at: Spot::Mxcsr, ty: Ty::I32 },
                Slot::Mask(k) => Part { at: Spot::Mask(*k), ty: Ty::I64 },
                Slot::Stack(n, _) if *n >= self.x.word => Part { at: Spot::Stack(*n as i32), ty: word },
                _ => {
                    spots.push(None);
                    continue;
                }
            };
            spots.push(Some(part.at));
            if !parts.iter().any(|p| p.at == part.at) {
                parts.push(part)
            }
        }
        let mut values = vec![];
        for p in &parts {
            values.push(f.new_param(ENTRY, p.ty))
        }
        let mut b = Build::new(f, ENTRY);
        for ((s, v), spot) in starts.iter().zip(spots) {
            let ty = self.x.g.ty(*v);
            let new = match (s, spot) {
                (_, Some(spot)) => {
                    let i = parts.iter().position(|p| p.at == spot).unwrap_or(0);
                    let p = values[i];
                    if b.f.ty(p) == ty {
                        p
                    } else if ty.is_int() && b.f.ty(p).is_int() {
                        b.fit(p, ty)
                    } else if ty == Ty::F80 {
                        b.pure(Op::Turn(Turn::Real), ty, &[p])
                    } else if b.f.ty(p).is_int() {
                        b.undef(ty)
                    } else {
                        let u = b.undef(ty);
                        b.pure(Op::Put(0), ty, &[u, p])
                    }
                }
                (Slot::Stack(0, _), _) => {
                    let at = b.stack(0);
                    b.load(Mem::FLAT, ty, at)
                }
                _ => {
                    self.notes.push(format!("uses {} before it has a value", name(*s)));
                    b.undef(ty)
                }
            };
            w.made.insert(*v, (ENTRY, new));
        }
        f.abi = Abi { params: parts, more: known.is_some_and(|a| a.more), ..Abi::default() }
    }

    /// Adds the value and everything that it needs to the current block.
    fn emit(&mut self, b: &mut Build, w: &mut Writer, v: Val) -> Val {
        let v = self.last(v);
        if let Some(r) = self.simple(b, w, v) {
            return r;
        }
        let mut list = vec![];
        let mut work = vec![v];
        let mut seen: FxMap<Val, ()> = FxMap::default();
        while let Some(v) = work.pop() {
            if seen.insert(v, ()).is_some() || self.simple(b, w, v).is_some() {
                continue;
            }
            list.push(v);
            work.extend(self.parts(v).into_iter().map(|a| self.last(a)))
        }
        // arguments come before what uses them
        list.sort_by_key(|v| w.place.get(v).copied().unwrap_or(v.0));
        for v in list {
            let i = *self.x.g.inst(v);
            if self.x.g.leaf_of(v).is_some() {
                self.missing.insert(b.from);
                let u = b.undef(i.ty);
                w.made.insert(v, (b.at, u));
                continue;
            }
            let args: Vec<Val> = self
                .parts(v)
                .into_iter()
                .map(|a| {
                    let a = self.last(a);
                    self.simple(b, w, a).unwrap_or_else(|| self.lack(b, a))
                })
                .collect();
            let old = std::mem::replace(&mut b.from, i.from);
            let r = match i.op {
                Op::Stack(n) => {
                    let i = self.x.g.room(v).unwrap_or(0);
                    let from = first_of(i) + self.rooms.get(&self.x.g.rooms[i].of).map_or(0, |r| r.0);
                    b.with(Op::Add, args[0], n.wrapping_sub(from) as u64)
                }
                Op::Select if i.ty.is_int() => match (b.f.con(args[1]), b.f.con(args[2])) {
                    (Some(1), Some(0)) => b.zext(args[0], i.ty),
                    (Some(0), Some(1)) => {
                        let c = b.un(Op::Not, args[0]);
                        b.zext(c, i.ty)
                    }
                    (Some(k), Some(0)) if k == i.ty.mask() => b.sext(args[0], i.ty),
                    _ => b.pure(i.op, i.ty, &args),
                },
                Op::Lane(k) if b.f.op(args[0]) == Op::Put(k) && b.f.ty(b.f.inst(args[0]).a[1]) == i.ty => {
                    b.f.inst(args[0]).a[1]
                }
                op => {
                    let op = carried(op, self.x.g.b.f, b.f);
                    b.pure(op, i.ty, &args)
                }
            };
            b.from = old;
            w.made.insert(v, (b.at, r));
        }
        self.simple(b, w, v).unwrap_or_else(|| self.lack(b, v))
    }

    fn lack(&mut self, b: &mut Build, v: Val) -> Val {
        self.missing.insert(b.from);
        b.undef(self.x.g.ty(v))
    }

    /// A constant, or a value that exists already.
    fn simple(&self, b: &mut Build, w: &Writer, v: Val) -> Option<Val> {
        let i = self.x.g.inst(v);
        Some(match i.op {
            Op::Con(k) => {
                let moves = i.ty == self.x.g.word
                    && k > 0xffff
                    && (k > u32::MAX as u64 || self.x.g.moved.contains_key(&k))
                    && self.x.w.is_address(k);
                if moves {
                    b.image(k)
                } else {
                    b.con(i.ty, k)
                }
            }
            Op::Stack(n) if self.x.g.room(v).is_none() => b.stack(n),
            Op::Undef => b.undef(i.ty),
            Op::Real(_) => b.pure(i.op, i.ty, &[]),
            Op::Wide(n) => {
                let all = self.x.g.b.f.wide[n as usize];
                b.wide(i.ty, all)
            }
            _ => {
                let (at, r) = w.made.get(&v)?;
                w.shape.dominates(*at, b.at).then_some(*r)?
            }
        })
    }

    fn step(&mut self, b: &mut Build, w: &mut Writer, s: &Do, after: &FxMap<(u32, u8), Vec<(Slot, Val)>>) {
        match s {
            Do::Effect(Effect::Load(m, at, v)) => {
                let at = self.emit(b, w, *at);
                let r = b.load(*m, self.x.g.ty(*v), at);
                w.made.insert(*v, (b.at, r));
            }
            Do::Effect(Effect::Store(m, at, v)) => {
                let (at, v) = (self.emit(b, w, *at), self.emit(b, w, *v));
                b.store(*m, at, v);
            }
            Do::Effect(Effect::Native(n, outs)) => {
                let args = n.args.iter().map(|a| self.emit(b, w, *a)).collect();
                b.f.natives.push(Native { args, ..(**n).clone() });
                let e = b.effect(Op::Native(b.f.natives.len() as u32 - 1));
                for (k, v) in outs.iter().enumerate() {
                    if self.needed.contains_key(v) {
                        let r = b.get(e, k as u32, n.outs[k].1);
                        w.made.insert(*v, (b.at, r));
                    }
                }
            }
            Do::Effect(Effect::Other(op, a, v)) => {
                let mut args: Vec<Val> = a[..op.count()].iter().map(|a| self.emit(b, w, *a)).collect();
                if *op == Op::Alloc {
                    let room = self.x.g.made.get(v).and_then(|m| self.rooms.get(&m.0));
                    let (lo, hi) = room.copied().unwrap_or_default();
                    args[0] = b.with(Op::Add, args[0], (hi - lo) as u64)
                }
                let ty = match op {
                    Op::Release => self.x.g.word,
                    op if op.has_result() => self.x.g.ty(*v),
                    _ => self.x.g.ty(a[2]),
                };
                let r = b.add(*op, ty, &args);
                if op.has_result() {
                    w.made.insert(*v, (b.at, r));
                }
            }
            Do::Call(c, n, k, stops) => {
                if let (true, To::Code(a)) = (*stops, c.to) {
                    if self.x.w.returns(a) {
                        let what = "has no way back in its code, so nothing follows its call";
                        self.notes.push(format!("the function at {a:#x} {what}"))
                    }
                }
                let is_hidden = self.x.codes.get(&self.x.nodes[*n as usize].at).is_some_and(|c| c.hidden);
                if c.to == To::Value && is_hidden && self.x.w.went(b.from).is_empty() {
                    let what = "goes on is not known, it is taken for a call of a function";
                    self.notes.push(format!("where {:#x} {what}", b.from))
                }
                let wanted = after.get(&(*n, *k)).cloned().unwrap_or_default();
                let mut abi = c.abi.clone();
                let spot = |s: Slot| result(c, s);
                if !c.known {
                    if let To::Code(a) = c.to {
                        if self.x.callees.get(&a).is_none_or(|c| c.is_none()) {
                            self.notes.push(format!(
                                "the function at {a:#x} could not be read, what it takes and keeps is assumed"
                            ))
                        }
                    }
                }
                // nothing is known about the registers of AVX-512 after code that was not read
                let is_read = matches!(c.to, To::Code(a) if self.x.callees.get(&a).is_some_and(|c| c.is_some()));
                let mut new: Vec<Part> = vec![];
                for (s, v) in &wanted {
                    let Some(at) = spot(*s).filter(|at| is_read || !RegSet::RARE.has(*at)) else { continue };
                    let ty = match at {
                        Spot::Vec(_) => self.vector(*v),
                        Spot::St(_) => Ty::F80,
                        Spot::Mask(_) => Ty::I64,
                        _ => self.x.g.word,
                    };
                    let bytes = ty.bytes() as u32;
                    match abi.rets.iter_mut().find(|p| p.at == at) {
                        Some(p) if p.ty.bytes() >= 16 && p.ty.bytes() < ty.bytes() => p.ty = ty,
                        Some(_) => {}
                        None => new.push(Part { at, ty }),
                    }
                    let given = c.passed.has(at) && (!matches!(at, Spot::Vec(0..=15)) || bytes <= 16);
                    let sure = given || self.leaves(c, at, bytes);
                    let second = callee::second(self.x.conv).has(at);
                    if sure && (c.known || second || matches!(at, Spot::Reg(0) | Spot::Vec(0) | Spot::St(_))) {
                        continue;
                    }
                    if !sure {
                        let what = match at {
                            Spot::Vec(n) if ty != Ty::V128 => format!("{}{n}", if bytes > 32 { "zmm" } else { "ymm" }),
                            at => at.to_string(),
                        };
                        self.notes.push(format!(
                            "{what} is used after the call at {:#x}, but the function there may leave it as it was",
                            b.from
                        ))
                    }
                    if let To::Code(a) = c.to {
                        let read = c.known || self.x.callees.get(&a).is_some_and(|c| c.is_some());
                        // code that a short look cannot follow is only worth more for an unusual register
                        if read || !second {
                            let (all, unsure) = self.x.missing.entry(a).or_default();
                            *unsure |= !sure;
                            all.add(at)
                        }
                    }
                }
                // a number on the stack of x87 has to be taken away even if it is not used
                let number = Part { at: Spot::St(0), ty: Ty::F80 };
                if !c.known && c.float.is_some() && !new.contains(&number) {
                    new.push(number)
                }
                new.sort_unstable();
                abi.rets.extend(new);
                if let To::Code(a) = c.to {
                    let (conv, told) = (self.x.conv.keeps(), self.x.w.abi(a).map(|a| a.keeps));
                    let changed = |r: &Spot| conv.has(*r) && !c.abi.keeps.has(*r) && told.is_none_or(|k| k.has(*r));
                    for r in (0..16).map(Spot::Reg).chain((0..16).map(Spot::Vec)).filter(changed) {
                        self.notes.push(format!("the function at {a:#x} changes {r}, which its convention keeps"))
                    }
                }
                let rets = abi.rets.clone();
                let effects = Effects { stops: *stops, ..Effects::ALL };
                let from = b.from;
                let e = self.call(b, w, c, abi, effects);
                let e = b.effect(Op::Call(e));
                for (s, v) in wanted {
                    let ty = self.x.g.ty(v);
                    let r = match rets.iter().position(|p| spot(s) == Some(p.at)) {
                        Some(i) => {
                            let r = b.get(e, i as u32, rets[i].ty);
                            if rets[i].ty == ty {
                                r
                            } else if ty.is_int() && rets[i].ty.is_int() {
                                b.fit(r, ty)
                            } else if ty == Ty::F80 {
                                b.pure(Op::Turn(Turn::Real), ty, &[r])
                            } else {
                                let u = b.undef(ty);
                                b.pure(Op::Put(0), ty, &[u, r])
                            }
                        }
                        None => {
                            if let Slot::St(_) = s {
                                self.numbers.insert(from);
                            } else {
                                self.notes.push(format!("{} is not known after the call at {from:#x}", name(s)))
                            }
                            b.undef(ty)
                        }
                    };
                    w.made.insert(v, (b.at, r));
                }
            }
        }
    }

    fn call(&mut self, b: &mut Build, w: &mut Writer, c: &Call, abi: Abi, effects: Effects) -> u32 {
        let list: Vec<Val> = if c.to == To::Value { c.by.into_iter().collect() } else { vec![] };
        let args = list.iter().chain(&c.args).map(|v| self.emit(b, w, *v)).collect();
        b.f.calls.push(pretend_ssa::Call { to: c.to, abi, args, sp: c.sp, effects });
        b.f.calls.len() as u32 - 1
    }
}

struct Writer {
    shape: Shape,
    /// How many loops are around a block.
    deep: Vec<u32>,
    /// Arguments have lower numbers than what uses them.
    place: FxMap<Val, u32>,
    made: FxMap<Val, (Bb, Val)>,
    plan: FxMap<Val, Bb>,
    /// Values that must not be calculated earlier than in the original.
    fragile: FxMap<Val, ()>,
}

impl Writer {
    fn meet(&self, mut a: Bb, mut b: Bb) -> Bb {
        let place = |b: Bb| self.shape.place[b.0 as usize];
        while a != b {
            if place(a) > place(b) {
                a = self.shape.over[a.0 as usize]
            } else {
                b = self.shape.over[b.0 as usize]
            }
        }
        a
    }
}

fn drop_unused(f: &mut Func) {
    let s = Shape::of(f);
    let mut n = pretend_ssa::shape::uses(f, &s);
    for b in s.order.iter().rev() {
        let list = std::mem::take(&mut f.block_mut(*b).insts);
        let mut keep = vec![];
        for v in list.into_iter().rev() {
            if n[v.0 as usize] == 0 && f.may_drop(v) {
                f.args(v).iter().for_each(|a| n[a.0 as usize] -= 1);
            } else {
                keep.push(v)
            }
        }
        keep.reverse();
        f.block_mut(*b).insts = keep
    }
}
