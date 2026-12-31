//! Calculations that go through tables in constant memory. A table can hide any operation: each step
//! looks up some bits of the operands and says in which row the next one goes on. The result is followed
//! for every combination of input bits, whatever the size and the order of the table, and once it is
//! proven to be a plain operation, that operation takes its place.

use super::value::Values;
use crate::sem::table::{ternary, Logic, Step};
use pretend_core::code::FxMap;
use pretend_form::brake::Brake;
use pretend_form::diagram::{Diagrams, Field, How, Node, Part, Plain, Reach, Relation, Term, Test, NO, YES};
use pretend_ssa::fold;
use pretend_ssa::{Op, Ty, Val};
use std::rc::Rc;

/// Unknown bits of an address that still counts as one in a table.
const MOST_FREE: u32 = 24;
/// Unknown bits of a value that is still put together to one number.
const MOST_MERGED: u32 = 10;
/// Results that are told apart by one condition each.
const MOST_CASES: usize = 4;
const MOST_RESULTS: usize = 1 << 14;
/// Open bits up to which the results of a value are counted.
const COUNTED: u32 = 11;
const DEEP: u32 = 12;
/// Operations that one bit passes on its way back without any other bit, and after how many the end of
/// the way is kept.
const MOST_PASSED: u32 = 1 << 10;
const FAR: u32 = 8;
/// Operations one after the other that a flag waits for.
const MOST_WAITS: u32 = 200;
/// Open bits of a value that is no operation on whole numbers, but a part of one or a condition.
const NARROW: u32 = 2;
/// Work for putting plain values together, which often leads to nothing.
const LITTLE_WORK: u32 = 1 << 13;
const SOME_WORK: u32 = 1 << 16;
const WIDE: u32 = 8;
/// Nodes of a function that is worth keeping. A plain operation has far fewer.
const LARGE: usize = 1 << 12;
/// Nodes after which those that no value needs are removed, and the most that values may keep.
const MANY_NODES: usize = 1 << 20;
const MOST_KEPT: usize = 1 << 21;

/// A function, and what each of its results stands for. An operation on it only changes the latter.
#[derive(Clone)]
struct Whole {
    n: Node,
    to: Rc<[(u64, u64)]>,
}

impl Whole {
    fn map(&self, of: &mut dyn FnMut(u64) -> Option<u64>) -> Option<Whole> {
        let to: Option<Vec<(u64, u64)>> = self.to.iter().map(|x| Some((x.0, of(x.1)?))).collect();
        Some(Whole { n: self.n, to: to?.into() })
    }

    fn values(&self) -> Vec<u64> {
        let mut all: Vec<u64> = self.to.iter().map(|x| x.1).collect();
        all.sort_unstable();
        all.dedup();
        all
    }
}

/// What a value is for every combination of the bits that it depends on, as numbers or bit by bit.
#[derive(Clone)]
enum Is {
    Whole(Whole),
    Bits(Rc<[Node]>),
}

impl Is {
    /// The bits that are 1 in every result, and those that are 1 in any.
    fn common(&self) -> (u64, u64) {
        match self {
            Is::Whole(w) => w.to.iter().fold((u64::MAX, 0), |(all, any), x| (all & x.1, any | x.1)),
            Is::Bits(b) => b
                .iter()
                .enumerate()
                .fold((0, 0), |(all, any), (i, b)| (all | ((*b == YES) as u64) << i, any | ((*b != NO) as u64) << i)),
        }
    }
}

#[derive(Default)]
pub struct Tables {
    d: Diagrams,
    sources: Vec<Val>,
    numbers: FxMap<Val, u32>,
    /// Values that came out of a table and are nothing plain so far.
    known: FxMap<Val, Is>,
    /// Plain values that came out of a table, and what they are made of. Such a value may be the first
    /// part of a larger result.
    behind: FxMap<Val, Rc<[Node]>>,
    became: FxMap<Val, Val>,
    loads: FxMap<(Val, Ty), Option<Is>>,
    /// Single bits of known values.
    single: FxMap<(Val, u32), Node>,
    /// Where single bits come from, and whether they are turned around on the way.
    far: FxMap<(Val, u32), (Val, u32, bool)>,
    written: FxMap<Val, Option<Val>>,
    /// Operations on values from tables that only a flag needs, and what they are once it is read.
    waits: FxMap<Val, Option<Val>>,
    later: bool,
    /// Nodes that were left when room was made the last time.
    kept: usize,
    /// A plain form is being written, and its parts are plain already.
    writes: bool,
}

impl Tables {
    /// Calculations end without a result once this brake is on.
    pub(super) fn stop_by(&mut self, brake: &Brake) {
        self.d.stop_by(brake)
    }

    fn source(&mut self, v: Val) -> u32 {
        *self.numbers.entry(v).or_insert_with(|| {
            self.sources.push(v);
            self.sources.len() as u32 - 1
        })
    }

    fn reach(&self, is: &Is) -> Reach {
        match is {
            Is::Whole(w) => *self.d.reach(w.n),
            Is::Bits(b) => self.d.reach_of(b),
        }
    }

    fn whole(&self, n: Node) -> Option<Whole> {
        let to = self.d.results(n, MOST_RESULTS)?.into_iter().map(|v| (v, v)).collect();
        Some(Whole { n, to })
    }

    fn join(&mut self, a: &Whole, b: &Whole, of: &mut dyn FnMut(u64, u64) -> Option<u64>) -> Option<Whole> {
        match (&a.to[..], &b.to[..]) {
            ([x], _) => return b.map(&mut |y| of(x.1, y)),
            (_, [y]) => return a.map(&mut |x| of(x, y.1)),
            (x, y) if a.n == b.n => {
                let to: Option<Vec<(u64, u64)>> = x.iter().zip(y).map(|(x, y)| Some((x.0, of(x.1, y.1)?))).collect();
                return Some(Whole { n: a.n, to: to?.into() });
            }
            _ => {}
        }
        let (a, b) = (self.reduced(a)?, self.reduced(b)?);
        if a.to.len() * b.to.len() > MOST_RESULTS {
            return None;
        }
        let (x, y): (FxMap<u64, u64>, FxMap<u64, u64>) =
            (a.to.iter().copied().collect(), b.to.iter().copied().collect());
        let n = self.d.join(a.n, b.n, &mut |p, q| of(x[&p], y[&q]))?;
        self.whole(n)
    }

    /// The same with equal results as one, if there are many.
    fn reduced(&mut self, w: &Whole) -> Option<Whole> {
        if 2 * w.values().len() > w.to.len() {
            return Some(w.clone());
        }
        let to: FxMap<u64, u64> = w.to.iter().copied().collect();
        let n = self.d.map(w.n, &mut |v| to.get(&v).copied())?;
        self.whole(n)
    }

    fn one_bit(&mut self, w: &Whole, at: u32) -> Option<Node> {
        let to: FxMap<u64, u64> = w.to.iter().map(|x| (x.0, x.1 >> at & 1)).collect();
        match (to.values().all(|b| *b == 0), to.values().all(|b| *b == 1)) {
            (true, _) => Some(NO),
            (_, true) => Some(YES),
            _ => self.d.map(w.n, &mut |v| to.get(&v).copied()),
        }
    }

    fn bits(&mut self, is: &Is, n: u32) -> Option<Rc<[Node]>> {
        match is {
            Is::Whole(w) => (0..n).map(|i| self.one_bit(w, i)).collect(),
            Is::Bits(b) => Some(b.clone()),
        }
    }

    /// Makes room if there are many nodes. The functions of all values stay as long as there is room for
    /// them, because code that is followed again has to get the same values.
    fn sweep(&mut self) {
        if self.d.has_room() && self.d.len() < MANY_NODES.max(4 * self.kept) {
            return;
        }
        let nodes = |is: &Is| match is {
            Is::Whole(w) => vec![w.n],
            Is::Bits(b) => b.to_vec(),
        };
        let mut all: Vec<(Val, Vec<Node>)> = self.known.iter().map(|(v, is)| (*v, nodes(is))).collect();
        all.extend(self.behind.iter().map(|(v, b)| (*v, b.to_vec())));
        all.sort_unstable_by_key(|x| std::cmp::Reverse(x.0));
        let new = self.d.keep(all.iter().map(|x| &x.1[..]), MOST_KEPT);
        self.kept = self.d.len();
        let moved = |b: &[Node]| b.iter().map(|n| new.get(n).copied()).collect::<Option<Rc<[Node]>>>();
        self.known.retain(|_, is| match is {
            Is::Whole(w) => new.get(&w.n).is_some_and(|n| {
                w.n = *n;
                true
            }),
            Is::Bits(b) => moved(b).is_some_and(|n| {
                *b = n;
                true
            }),
        });
        self.behind.retain(|_, b| {
            moved(b).is_some_and(|n| {
                *b = n;
                true
            })
        });
        self.loads.clear();
        self.single.clear()
    }
}

fn nodes_of(is: &Is) -> Vec<Node> {
    match is {
        Is::Whole(w) => vec![w.n],
        Is::Bits(b) => b.to_vec(),
    }
}

const fn low(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1 << bits) - 1
    }
}

impl Values<'_> {
    /// The value from a table that this one is, or that it is some bits of.
    fn table_value(&self, mut v: Val) -> Option<Val> {
        if self.tables.known.is_empty() {
            return None;
        }
        for _ in 0..4 {
            if self.tables.known.contains_key(&v) {
                return Some(v);
            }
            let i = self.inst(v);
            match i.op {
                Op::Zext | Op::Sext | Op::Trunc | Op::Not => {}
                Op::Shl | Op::Shr | Op::Sar | Op::And if self.number(i.a[1]).is_some() => {}
                _ => return None,
            }
            v = i.a[0]
        }
        None
    }

    pub fn is_from_table(&self, v: Val) -> bool {
        self.table_value(v).is_some()
    }

    /// Whether a table decides between a few addresses.
    pub(super) fn has_cases(&self, at: Val) -> bool {
        let i = self.inst(at);
        i.op == Op::Add
            && i.a[..2].iter().any(|a| {
                let v = self.table_value(*a);
                v.is_some_and(|v| self.results(v, MOST_CASES).is_some())
            })
    }

    /// The possible values of something that came out of a table.
    pub(super) fn results(&self, v: Val, most: usize) -> Option<Vec<u64>> {
        match self.tables.known.get(&v)? {
            Is::Whole(w) => Some(w.values()).filter(|l| l.len() <= most),
            Is::Bits(_) => None,
        }
    }

    /// The condition for one of the possible values.
    pub(super) fn chooses(&mut self, v: Val, k: u64) -> Val {
        let k = self.con(self.ty(v), k);
        self.op(Op::Eq, Ty::I1, &[v, k])
    }

    /// How a value with a few results is written in the end: with the conditions for them. Before that
    /// it stays as it is, because the next lookup needs to know what all of them have in common.
    pub(super) fn written(&mut self, v: Val) -> Option<Val> {
        if !self.tables.known.contains_key(&v) || self.ty(v) == Ty::I1 {
            return None;
        }
        if let Some(r) = self.tables.written.get(&v) {
            return *r;
        }
        let mut r = self.by_cases(v);
        if let (None, Some(is)) = (r, self.tables.known.get(&v).cloned()) {
            self.tables.d.begin();
            r = self.tables.bits(&is, self.ty(v).bits()).and_then(|b| self.form(&b, self.ty(v)))
        }
        self.tables.written.insert(v, r);
        r
    }

    fn by_cases(&mut self, v: Val) -> Option<Val> {
        let (all, ty) = (self.results(v, MOST_CASES)?, self.ty(v));
        let (last, others) = all.split_last()?;
        let mut r = self.con(ty, *last);
        for k in others.iter().rev() {
            let c = self.chooses(v, *k);
            if self.tables.known.contains_key(&c) {
                return None;
            }
            let k = self.con(ty, *k);
            r = self.op(Op::Select, ty, &[c, k, r])
        }
        Some(r)
    }

    /// The plain form of an operation on something that came out of a table, or else itself.
    pub(super) fn through_tables(&mut self, v: Val) -> Val {
        if self.tables.known.is_empty() && self.tables.behind.is_empty() || self.tables.writes {
            return v;
        }
        let i = *self.inst(v);
        let args = &i.a[..i.op.count()];
        if !i.ty.is_int() || !i.op.is_pure() || self.tables.known.contains_key(&v) {
            return v;
        }
        if self.tables.later && !self.tables.became.contains_key(&v) {
            let t = &self.tables;
            if args.iter().any(|a| t.waits.contains_key(a) || t.behind.contains_key(a) || self.is_from_table(*a)) {
                self.tables.waits.entry(v).or_default();
            }
            return v;
        }
        if !args.iter().any(|a| self.is_from_table(*a)) {
            return self.put_together(v);
        }
        if let Some(r) = self.tables.became.get(&v) {
            return *r;
        }
        self.tables.sweep();
        let near = args.iter().filter_map(|a| self.tables.known.get(a)).fold(Reach::default(), |r, is| {
            let o = self.tables.reach(is);
            r.join(&o)
        });
        let r = match self.calculated(v, &near, DEEP) {
            Some(is) if !self.tables.d.is_larger(&nodes_of(&is), LARGE) => self.settled(v, i.ty, is),
            _ => v,
        };
        self.tables.became.insert(v, r);
        r
    }

    /// An operation that only a flag needs. What comes out of a table stays as it is until then.
    pub(super) fn op_later(&mut self, op: Op, ty: Ty, a: &[Val]) -> Val {
        let before = std::mem::replace(&mut self.tables.later, true);
        let v = self.op(op, ty, a);
        self.tables.later = before;
        v
    }

    /// A flag that something reads.
    pub(super) fn settled_flag(&mut self, v: Val) -> Val {
        if self.tables.waits.is_empty() {
            return v;
        }
        let before = std::mem::take(&mut self.tables.later);
        let r = self.settled_in(v, MOST_WAITS);
        self.tables.later = before;
        r
    }

    fn settled_in(&mut self, v: Val, deep: u32) -> Val {
        match self.tables.waits.get(&v) {
            Some(Some(r)) => return *r,
            Some(None) if deep > 0 => {}
            _ => return v,
        }
        let i = *self.inst(v);
        let a = i.a.map(|a| if a == Val::NONE { a } else { self.settled_in(a, deep - 1) });
        let r = self.op(i.op, i.ty, &a[..i.op.count()]);
        self.tables.waits.insert(v, Some(r));
        r
    }

    /// The plain form of an operation on plain values that are parts of the same result.
    fn put_together(&mut self, v: Val) -> Val {
        let i = *self.inst(v);
        let args = &i.a[..i.op.count()];
        let (mut near, mut parts) = (Reach::default(), 0);
        // parts of one result that were calculated in different ways
        let apart = matches!(i.op, Op::Or | Op::Add | Op::Xor)
            && !self.bits(args[0]).zero & !self.bits(args[1]).zero & i.ty.mask() == 0;
        for a in args {
            if let Some(b) = self.tables.behind.get(a) {
                near = near.join(&self.tables.d.reach_of(b));
                parts += 1
            } else if self.number(*a).is_none() {
                if self.open_bits(*a) > NARROW && !apart {
                    return v;
                }
                parts += 1
            }
        }
        if parts == 0 || near.is_wide() || self.tables.behind.contains_key(&v) {
            return v;
        }
        if let Some(r) = self.tables.became.get(&v) {
            return *r;
        }
        self.tables.sweep();
        let mut r = v;
        if self.tables.d.begin_with(LITTLE_WORK) {
            let from = self.ty(args[0]);
            if let Some(b) = self.bit_by_bit(i.op, i.ty, from, args, &near) {
                if parts == 1 {
                    self.tables.behind.insert(v, b.into());
                } else {
                    r = self.plain_of(&Is::Bits(b.into()), i.ty).unwrap_or(v)
                }
            }
        }
        self.tables.became.insert(v, r);
        r
    }

    /// The same value in another form.
    pub(super) fn is_also(&mut self, v: Val, r: Val) {
        if v != r {
            if let Some(b) = self.tables.behind.get(&v).cloned() {
                self.tables.behind.entry(r).or_insert(b);
            }
        }
    }

    /// What a load from constant memory gives, if its address has few possible values. A result
    /// without a plain form belongs to the load, which [`Values::note_load`] is told about.
    pub(super) fn from_table(&mut self, at: Val, ty: Ty) -> Option<Val> {
        let is = self.look_up(at, ty)?;
        self.plain_of(&is, ty)
    }

    pub(super) fn note_load(&mut self, v: Val, at: Val, ty: Ty) {
        if let Some(is) = self.tables.loads.get(&(at, ty)).cloned().flatten() {
            self.keep(v, ty, is)
        }
    }

    fn look_up(&mut self, at: Val, ty: Ty) -> Option<Is> {
        if !ty.is_int() {
            return None;
        }
        if let Some(done) = self.tables.loads.get(&(at, ty)) {
            return done.clone();
        }
        self.tables.sweep();
        let is = self.read_all(at, ty).map(Is::Whole);
        let is = is.filter(|is| !self.tables.d.is_larger(&nodes_of(is), LARGE));
        self.tables.loads.insert((at, ty), is.clone());
        is
    }

    fn read_all(&mut self, at: Val, ty: Ty) -> Option<Whole> {
        self.tables.d.begin().then_some(())?;
        let w = self.as_number(at, &Reach::default(), DEEP)?;
        let mut content = FxMap::default();
        for (leaf, a) in w.to.iter() {
            let v = self.fixed(*a, ty)?;
            content.insert(*leaf, self.number(v)?);
        }
        self.tables.d.begin();
        let n = self.tables.d.map(w.n, &mut |a| content.get(&a).copied())?;
        self.tables.whole(n)
    }

    fn open_bits(&mut self, v: Val) -> u32 {
        let (b, m) = (self.bits(v), self.ty(v).mask());
        (!b.zero & !b.one & m).count_ones()
    }

    /// Keeps the result of an operation: a plain value instead of it if there is one.
    fn settled(&mut self, v: Val, ty: Ty, is: Is) -> Val {
        if let Some(r) = self.plain_of(&is, ty) {
            return r;
        }
        self.keep(v, ty, is);
        v
    }

    fn keep(&mut self, v: Val, ty: Ty, is: Is) {
        let (all, any) = is.common();
        // it does not count as one of a few values, or a loop that goes on until such a value is reached would
        // be followed turn by turn
        self.learn_bits(v, fold::Bits { zero: !any | !ty.mask(), one: all & ty.mask() });
        self.tables.known.insert(v, is);
    }

    /// A value of its own for a result that is nothing but a plain operation. What the operation is
    /// made of is kept, because the value may be a part of a larger one.
    fn plain_of(&mut self, is: &Is, ty: Ty) -> Option<Val> {
        let (all, any) = is.common();
        let open = (!all & any & ty.mask()).count_ones();
        if open == 0 {
            return Some(self.con(ty, all));
        }
        let reach = self.tables.reach(is);
        if reach.is_wide() || ty != Ty::I1 && !self.is_dense(is, &reach, open) {
            return None;
        }
        self.tables.d.begin().then_some(())?;
        let bits = self.tables.bits(is, ty.bits())?;
        self.tables.d.begin_with(LITTLE_WORK);
        let more = self.expanded(&bits, false);
        if let Some(more) = more {
            if let Some(v) = self.form(&more, ty) {
                self.keep_behind(v, more);
                return Some(v);
            }
        }
        self.tables.d.begin();
        if let Some(v) = self.form(&bits, ty) {
            self.keep_behind(v, bits);
            return Some(v);
        }
        // a narrow result is a part of one that is put together later
        if open < WIDE {
            return None;
        }
        self.tables.d.begin_with(SOME_WORK);
        let more = self.expanded(&bits, true)?;
        self.tables.d.begin();
        let v = self.form(&more, ty)?;
        self.keep_behind(v, more);
        Some(v)
    }

    /// Whether most values that the open bits allow are possible. Others, such as the number of a row,
    /// say more than their bits do, and that must not get lost.
    fn is_dense(&mut self, is: &Is, reach: &Reach, open: u32) -> bool {
        if reach.list().iter().any(|s| s.1.count_ones() > open) {
            return false;
        }
        let count = match is {
            Is::Whole(w) => Some(w.values().len()),
            Is::Bits(_) if open > COUNTED => None,
            Is::Bits(b) => {
                self.tables.d.begin_with(LITTLE_WORK);
                let n = self.tables.d.merge(b);
                n.and_then(|n| self.tables.d.results(n, 1 << COUNTED)).map(|l| l.len())
            }
        };
        match count {
            Some(n) => open < 32 && 2 * n > 1 << open,
            // enough that the operands have as many bits
            None => open <= reach.list().iter().map(|s| s.1.count_ones() + 1).sum(),
        }
    }

    /// The same bits with plain values replaced by what those are made of, if there are any. With `sums`
    /// that is also done for what was added up without a table.
    fn expanded(&mut self, bits: &[Node], sums: bool) -> Option<Rc<[Node]>> {
        let mut r: Option<Vec<Node>> = None;
        loop {
            let now = r.as_deref().unwrap_or(bits);
            let reach = self.tables.d.reach_of(now);
            if reach.is_wide() {
                return None;
            }
            // the newest one first, the others may be parts of it and are always older
            let all: Vec<(Val, u32)> = reach.list().iter().map(|s| (self.tables.sources[s.0 as usize], s.0)).collect();
            let is_made = |x: &Val| self.tables.behind.contains_key(x);
            // a sum that has nothing to do with anything else stays one value
            let is_open = |x: &Val| sums && all.len() > 1 && matches!(self.inst(*x).op, Op::Add | Op::Sub | Op::Neg);
            let next = all.iter().filter(|x| is_made(&x.0) || is_open(&x.0)).max().copied();
            let Some((v, of)) = next else { return r.map(|r| r.into()) };
            let by = if let Some(b) = self.tables.behind.get(&v) {
                b.clone()
            } else {
                let i = *self.inst(v);
                self.bit_by_bit(i.op, i.ty, i.ty, &i.a[..i.op.count()], &Reach::default())?.into()
            };
            let now = r.as_deref().unwrap_or(bits);
            r = Some(self.tables.d.replace(now, of, &by)?)
        }
    }

    fn keep_behind(&mut self, v: Val, bits: Rc<[Node]>) {
        // a value that is only known by itself says nothing new
        let own = self.tables.numbers.get(&v).copied();
        let is_itself = self.tables.d.reach_of(&bits).list().iter().any(|s| Some(s.0) == own);
        if self.number(v).is_none() && !self.tables.known.contains_key(&v) && !is_itself {
            self.tables.behind.entry(v).or_insert(bits);
        }
    }

    fn form(&mut self, bits: &[Node], ty: Ty) -> Option<Val> {
        if bits.iter().all(|b| *b <= YES) {
            let k = bits.iter().enumerate().fold(0, |k, (i, b)| k | (*b as u64) << i);
            return Some(self.con(ty, k));
        }
        let before = std::mem::replace(&mut self.tables.writes, true);
        let r = if ty == Ty::I1 {
            self.tables.d.test(bits[0]).and_then(|t| self.test(&t))
        } else {
            self.tables.d.plain(bits).and_then(|p| match p {
                Plain::Bitwise(parts, ones) => self.bitwise(&parts, ones, ty),
                Plain::Sum { terms, more, bits, above } => self.sum(&terms, more, bits, above, ty),
            })
        };
        self.tables.writes = before;
        r
    }

    /// A value as numbers. `near` says which values the calculation around it is about.
    fn as_number(&mut self, v: Val, near: &Reach, deep: u32) -> Option<Whole> {
        if let Some(k) = self.number(v) {
            let n = self.tables.d.leaf(k);
            return Some(Whole { n, to: [(k, k)].into() });
        }
        if let Some(Is::Whole(w)) = self.tables.known.get(&v) {
            return Some(w.clone());
        }
        // the carry of a sum with an uneven address reaches bits that say nothing about how many results
        // there are, only the operands do
        let is_sum = self.is_sum(v);
        let open = self.open_bits(v);
        if open > MOST_FREE && !is_sum {
            return None;
        }
        if !self.tables.known.contains_key(&v) && self.behind(v, near).is_none() {
            if deep > 0 && (is_sum || self.is_from_table(v) || open > MOST_MERGED) {
                let i = *self.inst(v);
                let from = i.a[0];
                if from == Val::NONE || !i.op.is_pure() {
                    return None;
                }
                return self.as_numbers(i.op, i.ty, self.ty(from), &i.a[..i.op.count()], near, deep - 1);
            }
        }
        if open > MOST_MERGED {
            return None;
        }
        let bits = self.row(v, near)?;
        let n = self.tables.d.merge(&bits)?;
        self.tables.whole(n)
    }

    /// Whether a value is a sum, also in another type or turned around.
    fn is_sum(&self, mut v: Val) -> bool {
        for _ in 0..4 {
            let i = self.inst(v);
            match i.op {
                Op::Add | Op::Sub | Op::Mul | Op::Neg => return true,
                Op::Not | Op::Zext | Op::Sext | Op::Trunc => v = i.a[0],
                _ => return false,
            }
        }
        false
    }

    fn row(&mut self, v: Val, near: &Reach) -> Option<Rc<[Node]>> {
        if let Some(Is::Bits(b)) = self.tables.known.get(&v) {
            return Some(b.clone());
        }
        if let Some(b) = self.behind(v, near) {
            return Some(b);
        }
        (0..self.ty(v).bits()).map(|i| self.wire(v, i, near, DEEP)).collect()
    }

    /// A plain value counts as what it was made of while the rest of the same result is put together.
    /// For everything else it is a value of its own, which keeps the next operation short.
    fn behind(&self, v: Val, near: &Reach) -> Option<Rc<[Node]>> {
        let b = self.tables.behind.get(&v)?;
        (!near.is_empty() && self.tables.d.reach_of(b).is_within(near)).then(|| b.clone())
    }

    /// A bit that is the same whatever the value depends on.
    fn known_bit(&mut self, v: Val, at: u32) -> Option<bool> {
        let b = self.bits(v);
        let one = b.one >> at & 1 == 1;
        (one || b.zero >> at & 1 == 1).then_some(one)
    }

    /// What a single bit of a value is, back to the values that it comes from.
    fn wire(&mut self, mut v: Val, mut at: u32, near: &Reach, deep: u32) -> Option<Node> {
        let mut turned = false;
        let done = |s: &mut Self, turned: bool, n: Node| if turned { s.tables.d.not(n) } else { Some(n) };
        let start = (v, at);
        // what a value was made of only counts next to certain others
        if let Some(end) = self.tables.far.get(&start).filter(|_| near.is_empty()) {
            (v, at, turned) = *end
        }
        let mut passed = 0;
        while passed < MOST_PASSED {
            passed += 1;
            let i = *self.inst(v);
            if at >= i.ty.bits() {
                return Some(turned as Node);
            }
            if let Some(one) = self.known_bit(v, at) {
                return Some((one != turned) as Node);
            }
            if let Some(b) = self.behind(v, near) {
                return done(self, turned, b[at as usize]);
            }
            let is_known = match self.tables.known.get(&v) {
                Some(Is::Bits(_)) => break,
                is => is.is_some(),
            };
            let count = |s: &Self| s.number(i.a[1]).filter(|k| *k < i.ty.bits() as u64).map(|k| k as u32);
            match i.op {
                Op::Zext | Op::Trunc => v = i.a[0],
                Op::Sext => (v, at) = (i.a[0], at.min(self.ty(i.a[0]).bits() - 1)),
                Op::Not => (v, turned) = (i.a[0], !turned),
                Op::Shl | Op::Shr | Op::Rol | Op::Ror => {
                    let Some(k) = count(self) else { break };
                    let w = i.ty.bits();
                    // a bit that comes from outside is known to be 0
                    at = if matches!(i.op, Op::Shl | Op::Rol) { (at + w - k) % w } else { (at + k) % w };
                    v = i.a[0]
                }
                Op::Slt if self.number(i.a[1]) == Some(0) => (v, at) = (i.a[0], self.ty(i.a[0]).bits() - 1),
                // a side can be known by now although the result is not, because the bits of a value are kept
                // from before more was learned about what it is made of
                Op::And | Op::Or | Op::Xor => {
                    let sides = [i.a[0], i.a[1]].map(|a| self.known_bit(a, at));
                    let (k, one) = if let Some(one) = sides[0] {
                        (0, one)
                    } else if let Some(one) = sides[1] {
                        (1, one)
                    } else {
                        if is_known || deep == 0 || self.open_bits(v) > NARROW {
                            break;
                        }
                        let a = self.wire(i.a[0], at, near, deep / 2)?;
                        let b = self.wire(i.a[1], at, near, deep / 2)?;
                        let d = &mut self.tables.d;
                        let r = match i.op {
                            Op::And => d.and(a, b)?,
                            Op::Or => d.or(a, b)?,
                            _ => d.xor(a, b)?,
                        };
                        return done(self, turned, r);
                    };
                    if i.op != Op::Xor && one == (i.op == Op::Or) {
                        return Some((one != turned) as Node);
                    }
                    turned ^= i.op == Op::Xor && one;
                    v = i.a[1 - k]
                }
                Op::Select => {
                    let sides = [i.a[1], i.a[2]].map(|a| self.known_bit(a, at));
                    let [Some(yes), Some(no)] = sides else {
                        if is_known || deep == 0 || self.open_bits(v) > NARROW {
                            break;
                        }
                        let c = self.wire(i.a[0], 0, near, deep / 2)?;
                        let a = self.wire(i.a[1], at, near, deep / 2)?;
                        let b = self.wire(i.a[2], at, near, deep / 2)?;
                        let r = self.tables.d.pick(c, a, b)?;
                        return done(self, turned, r);
                    };
                    if yes == no {
                        return Some((yes != turned) as Node);
                    }
                    turned ^= no;
                    (v, at) = (i.a[0], 0)
                }
                _ => break,
            }
        }
        if passed > FAR && near.is_empty() {
            self.tables.far.insert(start, (v, at, turned));
        }
        let n = if let Some(Is::Bits(b)) = self.tables.known.get(&v) {
            b[at as usize]
        } else if let Some(n) = self.tables.single.get(&(v, at)) {
            *n
        } else if let Some(Is::Whole(w)) = self.tables.known.get(&v).cloned() {
            let n = self.tables.one_bit(&w, at)?;
            self.tables.single.insert((v, at), n);
            n
        } else {
            let of = self.tables.source(v);
            self.tables.d.bit(of, at)
        };
        done(self, turned, n)
    }

    fn calculated(&mut self, v: Val, near: &Reach, deep: u32) -> Option<Is> {
        let i = *self.inst(v);
        let args = &i.a[..i.op.count()];
        if args.is_empty() || args.iter().any(|a| !self.ty(*a).is_int()) {
            return None;
        }
        let from = self.ty(args[0]);
        self.tables.d.begin().then_some(())?;
        if let Some(w) = self.as_numbers(i.op, i.ty, from, args, near, deep) {
            return Some(Is::Whole(w));
        }
        self.tables.d.begin().then_some(())?;
        self.bit_by_bit(i.op, i.ty, from, args, near).map(|b| Is::Bits(b.into()))
    }

    fn as_numbers(&mut self, op: Op, ty: Ty, from: Ty, args: &[Val], near: &Reach, deep: u32) -> Option<Whole> {
        if args.iter().any(|a| !self.ty(*a).is_int()) {
            return None;
        }
        let a = self.as_number(args[0], near, deep)?;
        match args[1..] {
            [] => a.map(&mut |x| fold::number(op, ty, from, x, 0, 0)),
            [b] => {
                let b = self.as_number(b, near, deep)?;
                self.tables.join(&a, &b, &mut |x, y| fold::number(op, ty, from, x, y, 0))
            }
            [b, c] => {
                let (b, c) = (self.number(b)?, self.number(c)?);
                a.map(&mut |x| fold::number(op, ty, from, x, b, c))
            }
            _ => None,
        }
    }

    fn bit_by_bit(&mut self, op: Op, ty: Ty, from: Ty, args: &[Val], near: &Reach) -> Option<Vec<Node>> {
        let n = ty.bits() as usize;
        let count = args.get(1).and_then(|k| self.number(*k)).filter(|k| *k < n as u64).map(|k| k as usize);
        if matches!(op, Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror) && count.is_none() {
            return None;
        }
        let x = self.row(args[0], near)?;
        let k = count.unwrap_or(0);
        let at = |i: usize| x.get(i).copied().unwrap_or(NO);
        let moved = match op {
            Op::Zext | Op::Trunc => Some((0..n).map(at).collect()),
            Op::Sext => Some((0..n).map(|i| at(i.min(x.len() - 1))).collect()),
            Op::Shl => Some((0..n).map(|i| if i < k { NO } else { at(i - k) }).collect()),
            Op::Shr => Some((0..n).map(|i| at(i + k)).collect()),
            Op::Sar => Some((0..n).map(|i| at((i + k).min(n - 1))).collect()),
            Op::Rol => Some((0..n).map(|i| at((i + n - k) % n)).collect()),
            Op::Ror => Some((0..n).map(|i| at((i + k) % n)).collect()),
            _ => None,
        };
        if moved.is_some() {
            return moved;
        }
        let turned = |s: &mut Self, v: &[Node]| v.iter().map(|b| s.tables.d.not(*b)).collect::<Option<Vec<Node>>>();
        match op {
            Op::Not => return turned(self, &x),
            Op::Neg => {
                let x = turned(self, &x)?;
                return Some(self.tables.d.sum(&vec![NO; n], &x, YES)?.0);
            }
            _ => {}
        }
        let y = self.row(*args.get(1)?, near)?;
        let d = &mut self.tables.d;
        let each = |d: &mut Diagrams, of: fn(&mut Diagrams, Node, Node) -> Option<Node>| {
            x.iter().zip(y.iter()).map(|(a, b)| of(d, *a, *b)).collect::<Option<Vec<Node>>>()
        };
        match op {
            Op::And => return each(d, Diagrams::and),
            Op::Or => return each(d, Diagrams::or),
            Op::Xor => return each(d, Diagrams::xor),
            Op::Add => return Some(d.sum(&x, &y, NO)?.0),
            Op::Sub => {
                let y = turned(self, &y)?;
                return Some(self.tables.d.sum(&x, &y, YES)?.0);
            }
            Op::Select => {
                let z = self.row(args[2], near)?;
                return y.iter().zip(z.iter()).map(|(a, b)| self.tables.d.pick(x[0], *a, *b)).collect();
            }
            _ => {}
        }
        // signed numbers have the order of unsigned ones with the highest bit turned around
        let top = from.bits() as usize - 1;
        let shifted = |d: &mut Diagrams, v: &[Node]| {
            let mut v = v.to_vec();
            v[top] = d.not(v[top])?;
            Some(v)
        };
        let r = match op {
            Op::Eq => d.equal(&x, &y)?,
            Op::Ne => {
                let same = d.equal(&x, &y)?;
                d.not(same)?
            }
            Op::Ult => d.below(&x, &y)?,
            Op::Ule => {
                let more = d.below(&y, &x)?;
                d.not(more)?
            }
            Op::Slt | Op::Sle => {
                let (x, y) = (shifted(d, &x)?, shifted(d, &y)?);
                if op == Op::Slt {
                    d.below(&x, &y)?
                } else {
                    let more = d.below(&y, &x)?;
                    d.not(more)?
                }
            }
            _ => return None,
        };
        Some(vec![r])
    }

    /// Bits of a value from `down` on in another type, or moved up if that is negative.
    fn moved(&mut self, v: Val, down: i32, ty: Ty) -> Val {
        if down >= 0 {
            return self.piece(v, down as u32, ty);
        }
        let v = self.piece(v, 0, ty);
        self.with(Op::Shl, v, down.unsigned_abs() as u64)
    }

    fn turned(&mut self, v: Val, bits: u64) -> Val {
        match bits & self.ty(v).mask() {
            0 => v,
            all if all == self.ty(v).mask() => self.not(v),
            some => self.with(Op::Xor, v, some),
        }
    }

    /// A value with nothing but some of its bits, unless the others are known to be 0 anyway.
    fn masked_by(&mut self, v: Val, mask: u64) -> Val {
        let gone = !mask & self.ty(v).mask();
        if self.bits(v).zero & gone == gone {
            v
        } else {
            self.with(Op::And, v, mask)
        }
    }

    fn bitwise(&mut self, parts: &[Part], ones: u64, ty: Ty) -> Option<Val> {
        let mut r = None;
        for p in parts {
            let mut x: Vec<Val> =
                p.of.iter().map(|(of, down)| self.moved(self.tables.sources[*of as usize], *down, ty)).collect();
            let flips = &p.flip[..x.len()];
            let mut out = p.out;
            let mut v = match p.how {
                How::And if flips.iter().all(|f| *f == p.mask) => {
                    out ^= p.mask;
                    x.into_iter().reduce(|a, b| self.bin(Op::Or, a, b))?
                }
                How::And => {
                    for (x, f) in x.iter_mut().zip(flips) {
                        *x = self.turned(*x, if f | !p.mask & ty.mask() == ty.mask() { u64::MAX } else { *f })
                    }
                    x.into_iter().reduce(|a, b| self.bin(Op::And, a, b))?
                }
                How::Xor => x.into_iter().reduce(|a, b| self.bin(Op::Xor, a, b))?,
                How::Table(t) => self.by_table(t, &x)?,
            };
            if parts.len() == 1 {
                // bits outside of the mask that are what they should be need no mask
                let (b, gone) = (self.bits(v), !p.mask & ty.mask());
                if (b.zero | b.one) & gone == gone {
                    return Some(self.turned(v, out | (b.one ^ ones) & gone));
                }
                if gone & !ones == 0 && out == 0 {
                    return Some(self.with(Op::Or, v, ones));
                }
            }
            v = self.masked_by(v, p.mask);
            v = self.turned(v, out);
            r = Some(r.map_or(v, |r| self.bin(Op::Or, r, v)))
        }
        let r = r?;
        Some(if ones == 0 { r } else { self.with(Op::Or, r, ones) })
    }

    fn by_table(&mut self, table: u8, x: &[Val]) -> Option<Val> {
        // the table of two values as one of three that ignores the last
        let table = match x.len() {
            3 => table,
            2 => (0..8).fold(0, |t, row| t | (table >> (row >> 1) & 1) << row),
            _ => return None,
        };
        let ty = self.ty(x[0]);
        Some(match ternary(table) {
            Step::Zero => self.con(ty, 0),
            Step::Ones => self.con(ty, u64::MAX),
            Step::Operand(n) => *x.get(n as usize)?,
            Step::Not(t) => {
                let v = self.of_three(t, x)?;
                self.not(v)
            }
            Step::Join(how, a, b) => {
                let (a, b) = (self.of_three(a, x)?, self.of_three(b, x)?);
                let op = match how {
                    Logic::And => Op::And,
                    Logic::Or => Op::Or,
                    Logic::Xor => Op::Xor,
                    Logic::Andn => return None,
                };
                self.bin(op, a, b)
            }
        })
    }

    fn of_three(&mut self, table: u8, x: &[Val]) -> Option<Val> {
        let mut all = x.to_vec();
        all.resize(3, x[0]);
        self.by_table(table, &all)
    }

    fn sum(&mut self, terms: &[Term], more: u64, bits: u32, above: u64, ty: Ty) -> Option<Val> {
        let (mut more, mut all) = (more, vec![]);
        for t in terms {
            let source = self.tables.sources[t.of as usize];
            let s = 64 - bits;
            let times = (t.times << s) as i64 >> s;
            // a value that a pointer or a rounded number is a multiple of stays in its place
            let up = t.from.min(times.trailing_zeros());
            let (from, times) = (t.from - up, times >> up);
            let known = self.bits(source);
            let gone = self.ty(source).mask() & !t.mask & !low(from);
            let mut x = self.turned(source, t.flip);
            if gone & !(known.zero | known.one) == 0 {
                more = more.wrapping_sub((times as u64).wrapping_mul((known.one & gone) >> from))
            } else {
                x = self.with(Op::And, x, t.mask)
            }
            all.push((self.moved(x, from as i32, ty), times))
        }
        all.sort_by_key(|x| x.1 < 0);
        let mut r: Option<Val> = None;
        for (x, times) in all {
            let minus = times < 0;
            let x = match times.unsigned_abs() {
                1 => x,
                k => self.with(Op::Mul, x, k),
            };
            r = Some(match r {
                Some(r) => self.bin(if minus { Op::Sub } else { Op::Add }, r, x),
                None if !minus => x,
                None if more & low(bits) == low(bits) => {
                    more = 0;
                    self.not(x)
                }
                None => {
                    let k = self.con(ty, more & low(bits));
                    more = 0;
                    self.bin(Op::Sub, k, x)
                }
            })
        }
        let r = self.offset(r?, more & low(bits));
        let r = self.masked_by(r, low(bits));
        Some(if above == 0 { r } else { self.with(Op::Or, r, above) })
    }

    /// A field as a number in the smallest type that it fits in.
    fn field(&mut self, f: &Field, ty: Ty) -> Val {
        let source = self.tables.sources[f.of as usize];
        let v = self.piece(source, f.from, ty);
        self.masked_by(v, low(f.n))
    }

    fn test(&mut self, t: &Test) -> Option<Val> {
        let fitting = |n: u32| [Ty::I8, Ty::I16, Ty::I32, Ty::I64].into_iter().find(|t| t.bits() >= n);
        let (v, not) = match t {
            Test::Bits(all, not) => {
                let mut r = None;
                for (of, mask, want) in all {
                    let x = self.tables.sources[*of as usize];
                    let c = if mask.count_ones() == 1 {
                        let c = self.bit(x, mask.trailing_zeros(), DEEP);
                        if *want == 0 {
                            self.not(c)
                        } else {
                            c
                        }
                    } else {
                        let known = self.bits(x);
                        let more = (known.zero | known.one) & self.ty(x).mask();
                        let (x, want) = match fitting(64 - (mask | more).leading_zeros()) {
                            Some(ty) if mask | more & ty.mask() == ty.mask() => {
                                // what the condition asks for counts more than what was learned since
                                (self.piece(x, 0, ty), want | known.one & !mask & ty.mask())
                            }
                            _ => (self.with(Op::And, x, *mask), *want),
                        };
                        self.with(Op::Eq, x, want)
                    };
                    r = Some(r.map_or(c, |r| self.bin(Op::And, r, c)))
                }
                (r?, not)
            }
            Test::Between(f, lo, hi, not) => {
                let ty = fitting(f.n)?;
                let x = self.field(f, ty);
                let (max, half) = (low(f.n), 1u64 << (f.n - 1));
                let signed = f.n == ty.bits();
                let v = if *lo == 0 {
                    self.with(Op::Ule, x, *hi)
                } else if *hi == max {
                    let lo = self.con(ty, *lo);
                    self.bin(Op::Ule, lo, x)
                } else if signed && *lo == half {
                    self.with(Op::Sle, x, *hi)
                } else if signed && *hi == half - 1 {
                    let lo = self.con(ty, *lo);
                    self.bin(Op::Sle, lo, x)
                } else {
                    let x = self.offset(x, lo.wrapping_neg());
                    let x = self.masked_by(x, max);
                    self.with(Op::Ule, x, hi - lo)
                };
                (v, not)
            }
            Test::Odd(all, not) => {
                let mut r = None;
                for (of, mask) in all {
                    let x = self.with(Op::And, self.tables.sources[*of as usize], *mask);
                    let n = self.op(Op::Popcnt, self.ty(x), &[x]);
                    let c = self.bit(n, 0, DEEP);
                    r = Some(r.map_or(c, |r| self.bin(Op::Xor, r, c)))
                }
                (r?, not)
            }
            Test::Relation(how, a, b, not) => {
                let n = a.n.max(b.n);
                // a sum needs room for its highest bit
                let ty = fitting(n)?;
                let (x, y) = (self.field(a, ty), self.field(b, ty));
                let exact = n == ty.bits();
                let v = match how {
                    Relation::Xor(k) => {
                        let y = self.turned(y, *k);
                        self.bin(Op::Eq, x, y)
                    }
                    Relation::Sum(k) | Relation::Difference(k) => {
                        let op = if matches!(how, Relation::Sum(_)) { Op::Add } else { Op::Sub };
                        let v = self.bin(op, x, y);
                        let v = self.masked_by(v, low(n));
                        self.with(Op::Eq, v, *k)
                    }
                    Relation::Below => self.bin(Op::Ult, x, y),
                    Relation::BelowSigned if exact => self.bin(Op::Slt, x, y),
                    Relation::Carry if exact => {
                        let x = self.not(x);
                        self.bin(Op::Ult, x, y)
                    }
                    Relation::SignOfSum | Relation::SignOfDifference => {
                        let v = self.bin(if *how == Relation::SignOfSum { Op::Add } else { Op::Sub }, x, y);
                        self.bit(v, n - 1, DEEP)
                    }
                    Relation::BelowSigned | Relation::Carry => {
                        let max = low(n);
                        let x = self.with(Op::Xor, x, if *how == Relation::Carry { max } else { 1 << (n - 1) });
                        let y = if *how == Relation::Carry { y } else { self.with(Op::Xor, y, 1 << (n - 1)) };
                        self.bin(Op::Ult, x, y)
                    }
                };
                (v, not)
            }
        };
        Some(if *not { self.not(v) } else { v })
    }
}

#[cfg(test)]
mod tests {
    use super::super::value::{Leaf, Slot};
    use super::*;
    use crate::world::Plain as Nothing;
    use pretend_ssa::{Build, Func, ENTRY};

    fn start(g: &mut Values, r: u8, ty: Ty) -> Val {
        g.leaf(Leaf::Start(if ty == Ty::I1 { Slot::Flag(r) } else { Slot::Reg(r) }), ty)
    }

    /// Something from a table that only a flag uses is learned after the operations on it exist, and their bits
    /// may have been asked for by then.
    #[test]
    fn a_bit_that_is_learned_late_can_decide_alone() {
        let w = Nothing { bits: 64, windows: false, parts: vec![] };
        let mut f = Func::new(0x1000, 64);
        let mut g = Values::new(&w, Build::new(&mut f, ENTRY), Ty::V256);
        let c = start(&mut g, 0, Ty::I1);
        let [x, a, b] = [0, 1, 2].map(|r| start(&mut g, r, Ty::I8));
        let ops = [Op::And, Op::Or, Op::Xor].into_iter().flat_map(|op| [(op, vec![a, x]), (op, vec![x, b])]);
        let pairs = [(Op::And, vec![a, b]), (Op::Or, vec![a, b]), (Op::Xor, vec![a, b]), (Op::Select, vec![c, a, b])];
        let all: Vec<(Op, Vec<Val>, Val)> =
            ops.chain(pairs).map(|(op, args)| (op, args.clone(), g.op(op, Ty::I8, &args))).collect();
        all.iter().for_each(|o| assert_eq!(g.bits(o.2).one, 0));
        // every pair of bits is there
        let (is_a, is_b) = (0x35, 0x59);
        for (v, is) in [(a, is_a), (b, is_b)] {
            g.learn_bits(v, fold::Bits::of(is))
        }
        for (op, args, v) in &all {
            for (is_c, is_x) in [(0, 0), (1, 0), (0, 0xff), (1, 0xff)] {
                let is = |v: Val| [(c, is_c), (x, is_x), (a, is_a), (b, is_b)].iter().find(|k| k.0 == v).unwrap().1;
                let third = args.get(2).map_or(0, |v| is(*v));
                let want = fold::number(*op, Ty::I8, g.ty(args[0]), is(args[0]), is(args[1]), third).unwrap();
                for at in 0..8 {
                    let n = g.wire(*v, at, &Reach::default(), DEEP).unwrap();
                    let t = &g.tables;
                    let bit = t.d.at(n, &|of, k| is(t.sources[of as usize]) >> k & 1 == 1);
                    assert_eq!(bit, want >> at & 1, "bit {at} of {op:?} with {is_c} and {is_x:#x}")
                }
            }
        }
    }

    #[test]
    fn a_condition_that_became_impossible_never_holds() {
        let w = Nothing { bits: 64, windows: false, parts: vec![] };
        let mut f = Func::new(0x1000, 64);
        let mut g = Values::new(&w, Build::new(&mut f, ENTRY), Ty::V256);
        let x = start(&mut g, 0, Ty::I8);
        let of = g.tables.source(x);
        g.learn_bits(x, fold::Bits { zero: !0xff, one: 1 });
        let v = g.test(&Test::Bits(vec![(of, 0xff, 2)], false)).unwrap();
        let i = *g.inst(v);
        assert!(g.number(v) == Some(0) || i.op == Op::Eq && g.number(i.a[1]) == Some(2), "{i:?}")
    }
}
