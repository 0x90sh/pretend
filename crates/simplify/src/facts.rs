//! What a branch says about the values behind it: a value that was compared with a constant, and
//! comparisons that follow from earlier ones.

use crate::edit::Tree;
use crate::ranges::{self, checked, Ranges};
use crate::sums::{self, Sum};
use crate::{orders, Settings};
use pretend_core::code::FxMap;
use pretend_ssa::fold::{bits, signed};
use pretend_ssa::shape::uses;
use pretend_ssa::{Bb, Build, End, Func, Op, Ty, Val};

#[derive(Clone, Copy, PartialEq, Debug)]
struct Range {
    low: u64,
    high: u64,
    least: i64,
    most: i64,
}

/// Choices between choices.
const DEEP: usize = 8;

const LESS: u8 = 1;
const EQUAL: u8 = 2;
const MORE: u8 = 4;

enum Undo {
    Known(Val, Option<u64>),
    Range(Val, Option<Range>),
    Pair((Val, Val, bool), Option<u8>),
    Order((Val, Val), Option<u8>),
}

#[derive(Default)]
struct Facts {
    known: FxMap<Val, u64>,
    ranges: FxMap<Val, Range>,
    /// How two values can relate, unsigned and signed.
    pairs: FxMap<(Val, Val, bool), u8>,
    /// How two floating-point numbers can compare.
    orders: FxMap<(Val, Val), u8>,
    /// Sums that are 0.
    sums: Vec<Sum>,
    undo: Vec<Undo>,
}

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let t = Tree::of(f);
    let mut ways = vec![0u32; f.blocks.len()];
    t.s.order.iter().flat_map(|b| f.edges(*b)).for_each(|e| ways[e.to.0 as usize] += 1);
    let mut facts = Facts::default();
    let (ranges, uses) = (Ranges::of(f, &t.s, None), uses(f, &t.s));
    for (v, (least, most)) in ranges.counters() {
        let r = Range::of(f, v);
        facts.ranges.insert(v, Range { least: r.least.max(least), most: r.most.min(most), ..r }.tight(f.ty(v)));
    }
    let mut scopes: Vec<(Bb, usize, usize)> = vec![];
    let mut n = 0;
    for b in &t.walk {
        while let Some((_, from, sums)) = scopes.pop_if(|s| !t.over(s.0, *b)) {
            facts.back(from);
            facts.sums.truncate(sums)
        }
        scopes.push((*b, facts.undo.len(), facts.sums.len()));
        if let ([p], 1) = (&t.s.before[b.0 as usize][..], ways[b.0 as usize]) {
            match &f.block(*p).end {
                End::If(c, x, _) => facts.learn(f, *c, x.to == *b, 8),
                End::Switch(v, all, _) => {
                    if let Some(x) = all.iter().find(|x| x.1.to == *b) {
                        facts.equal(f, *v, x.0)
                    }
                }
                _ => {}
            }
        }
        if !facts.undo.is_empty() || !facts.ranges.is_empty() {
            let checked = checked(f, &t.s, *b, None);
            n += facts.block(f, *b, &uses, (&ranges, &checked))
        }
        n += edges(f, *b)
    }
    n
}

fn relation(op: Op) -> u8 {
    match op {
        Op::Eq => EQUAL,
        Op::Ne => LESS | MORE,
        Op::Ult | Op::Slt => LESS,
        _ => LESS | EQUAL,
    }
}

fn turned(r: u8) -> u8 {
    r & EQUAL | (r & LESS) << 2 | (r & MORE) >> 2
}

impl Range {
    fn of(f: &Func, v: Val) -> Range {
        let (ty, b) = (f.ty(v), bits(f, v));
        let top = 1i64 << (ty.bits() - 1).min(62);
        let (least, most) = if ty.bits() == 64 { (i64::MIN, i64::MAX) } else { (-top, top - 1) };
        Range { low: b.one, high: b.may() & ty.mask(), least, most }.tight(ty)
    }

    /// Bounds of one order follow from the other one within half of the numbers.
    fn tight(mut self, ty: Ty) -> Range {
        let top = 1u64 << (ty.bits() - 1);
        if self.high < top || self.low >= top {
            self.least = self.least.max(signed(self.low, ty));
            self.most = self.most.min(signed(self.high, ty))
        }
        if self.least >= 0 || self.most < 0 {
            self.low = self.low.max(self.least as u64 & ty.mask());
            self.high = self.high.min(self.most as u64 & ty.mask())
        }
        self
    }
}

impl Facts {
    fn back(&mut self, to: usize) {
        fn put<K: std::hash::Hash + Eq, V>(m: &mut FxMap<K, V>, k: K, v: Option<V>) {
            match v {
                Some(v) => m.insert(k, v),
                None => m.remove(&k),
            };
        }
        while self.undo.len() > to {
            match self.undo.pop() {
                Some(Undo::Known(k, v)) => put(&mut self.known, k, v),
                Some(Undo::Range(k, v)) => put(&mut self.ranges, k, v),
                Some(Undo::Pair(k, v)) => put(&mut self.pairs, k, v),
                Some(Undo::Order(k, v)) => put(&mut self.orders, k, v),
                None => {}
            }
        }
    }

    fn equal(&mut self, f: &Func, v: Val, k: u64) {
        if f.con(v).is_none() {
            let old = self.known.insert(v, k);
            self.undo.push(Undo::Known(v, old))
        }
    }

    fn range(&self, f: &Func, v: Val) -> Range {
        self.ranges.get(&v).copied().unwrap_or_else(|| Range::of(f, v))
    }

    fn learn(&mut self, f: &Func, c: Val, holds: bool, deep: u32) {
        self.equal(f, c, holds as u64);
        if let Some(s) = orders::set(f, c) {
            let old = self.orders.get(&(s.x, s.y)).copied();
            let now = if holds { s.of } else { orders::ANY & !s.of };
            self.orders.insert((s.x, s.y), old.unwrap_or(orders::ANY) & now);
            self.undo.push(Undo::Order((s.x, s.y), old))
        }
        let i = *f.inst(c);
        let (x, y) = (i.a[0], i.a[1]);
        if deep == 0 {
            return;
        }
        match i.op {
            Op::Not => self.learn(f, x, !holds, deep - 1),
            Op::And | Op::Or if holds == (i.op == Op::And) => {
                self.learn(f, x, holds, deep - 1);
                self.learn(f, y, holds, deep - 1)
            }
            op if op.is_compare() && f.ty(x) != Ty::I1 => {
                let mut r = relation(op);
                if !holds {
                    r ^= LESS | EQUAL | MORE
                }
                if r == EQUAL {
                    self.sums.extend(Sum::zero(f, x, y))
                }
                let sides: &[bool] = match op {
                    Op::Eq | Op::Ne => &[false, true],
                    Op::Ult | Op::Ule => &[false],
                    _ => &[true],
                };
                for s in sides {
                    match (f.con(x), f.con(y)) {
                        (None, Some(k)) => self.bound(f, x, k, r, *s),
                        (Some(k), None) => self.bound(f, y, k, turned(r), *s),
                        _ => {
                            let (key, r) = if x < y { ((x, y, *s), r) } else { ((y, x, *s), turned(r)) };
                            let old = self.pairs.get(&key).copied();
                            self.pairs.insert(key, old.unwrap_or(7) & r);
                            self.undo.push(Undo::Pair(key, old))
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// `v` relates to a constant in one of these ways.
    fn bound(&mut self, f: &Func, v: Val, k: u64, r: u8, is_signed: bool) {
        let ty = f.ty(v);
        let old = self.range(f, v);
        let mut new = old;
        let s = signed(k, ty);
        if r == EQUAL {
            return self.equal(f, v, k);
        }
        // a bound that is excluded moves by one
        let out = (r & EQUAL == 0) as u64;
        if is_signed {
            if r & MORE == 0 {
                new.most = new.most.min(s.saturating_sub(out as i64))
            }
            if r & LESS == 0 {
                new.least = new.least.max(s.saturating_add(out as i64))
            }
            if r == LESS | MORE {
                new.least += (new.least == s && s != i64::MAX) as i64;
                new.most -= (new.most == s && s != i64::MIN) as i64
            }
        } else {
            if r & MORE == 0 {
                new.high = new.high.min(k.saturating_sub(out))
            }
            if r & LESS == 0 {
                new.low = new.low.max(k.saturating_add(out))
            }
            if r == LESS | MORE {
                new.low += (new.low == k && k != u64::MAX) as u64;
                new.high -= (new.high == k && k != 0) as u64
            }
        }
        let new = new.tight(ty);
        if new != old {
            let last = self.ranges.insert(v, new);
            self.undo.push(Undo::Range(v, last));
            if new.low == new.high {
                self.equal(f, v, new.low)
            }
        }
    }

    fn decide(&self, f: &Func, op: Op, x: Val, y: Val) -> Option<bool> {
        let is_signed = matches!(op, Op::Slt | Op::Sle);
        let r = relation(op);
        if let (None, Some(k)) = (f.con(x), f.con(y)) {
            if let Some((x, k)) = self.moved(f, x, k, is_signed).filter(|_| !matches!(op, Op::Eq | Op::Ne)) {
                return self.decided(f, r, x, k, is_signed);
            }
        }
        let can = |v: Val, k: u64| {
            let (s, w) = (signed(k, f.ty(v)), self.ranges.get(&v)?);
            let (less, more) = if is_signed { (w.least < s, w.most > s) } else { (w.low < k, w.high > k) };
            let equal = w.low <= k && k <= w.high && w.least <= s && s <= w.most;
            Some(less as u8 * LESS | equal as u8 * EQUAL | more as u8 * MORE)
        };
        let set = match (f.con(x), f.con(y)) {
            (None, Some(k)) => can(x, k)?,
            (Some(k), None) => turned(can(y, k)?),
            (None, None) if x < y => *self.pairs.get(&(x, y, is_signed))?,
            (None, None) => turned(*self.pairs.get(&(y, x, is_signed))?),
            _ => return None,
        };
        match () {
            _ if set & !r == 0 => Some(true),
            _ if set & r == 0 => Some(false),
            _ => None,
        }
    }

    fn decided(&self, f: &Func, r: u8, v: Val, k: u64, is_signed: bool) -> Option<bool> {
        let (s, w) = (signed(k, f.ty(v)), self.ranges.get(&v)?);
        let (low, high) = if is_signed { (w.least.cmp(&s), w.most.cmp(&s)) } else { (w.low.cmp(&k), w.high.cmp(&k)) };
        let way = |o: std::cmp::Ordering| match o {
            std::cmp::Ordering::Less => LESS,
            std::cmp::Ordering::Equal => EQUAL,
            std::cmp::Ordering::Greater => MORE,
        };
        let set = match (way(low), way(high)) {
            (LESS, MORE) => LESS | EQUAL | MORE,
            (a, b) => a | b,
        };
        match () {
            _ if set & !r == 0 => Some(true),
            _ if set & r == 0 => Some(false),
            _ => None,
        }
    }

    /// `x + c < k` as `x < k - c`, if neither side can overflow.
    fn moved(&self, f: &Func, v: Val, k: u64, is_signed: bool) -> Option<(Val, u64)> {
        let i = f.inst(v);
        if i.op != Op::Add {
            return None;
        }
        let c = signed(f.con(i.a[1])?, i.ty);
        let w = self.ranges.get(&i.a[0])?;
        let sum = |x: i128| x + c as i128;
        let ((low, high), from) = if is_signed {
            let top = 1i128 << (i.ty.bits() - 1);
            ((-top, top - 1), (w.least as i128, w.most as i128))
        } else {
            ((0, i.ty.mask() as i128), (w.low as i128, w.high as i128))
        };
        let k = if is_signed { signed(k, i.ty) as i128 } else { k as i128 } - c as i128;
        let fits = |x: i128| low <= x && x <= high;
        (fits(sum(from.0)) && fits(sum(from.1)) && fits(k)).then_some((i.a[0], k as u64 & i.ty.mask()))
    }

    /// A shorter condition on floating-point numbers for the ways that are left.
    fn shorter(&self, f: &mut Func, v: Val, first: &mut Vec<Val>, scratch: Bb) -> Option<Val> {
        if self.orders.is_empty() || f.ty(v) != Ty::I1 {
            return None;
        }
        let s = orders::set(f, v)?;
        let new = s.within(*self.orders.get(&(s.x, s.y))?);
        if orders::cost(new.of) >= orders::cost(s.of) {
            return None;
        }
        let new = new.write(&mut Build::new(f, scratch));
        first.append(&mut f.block_mut(scratch).insts);
        Some(new)
    }

    /// What is left of a choice whose condition is known here.
    fn chosen(&self, f: &Func, v: Val) -> Option<Val> {
        let mut now = v;
        for _ in 0..DEEP {
            let i = f.inst(now);
            match self.known.get(&i.a[0]) {
                Some(c) if i.op == Op::Select => now = i.a[if c & 1 == 1 { 1 } else { 2 }],
                _ => break,
            }
        }
        (now != v).then_some(now)
    }

    fn block(&self, f: &mut Func, b: Bb, uses: &[u32], ranges: (&Ranges, &[ranges::Fact])) -> usize {
        let mut n = 0;
        let mut first: Vec<Val> = vec![];
        let mut now: Vec<Val> = vec![];
        let scratch = f.new_block(0);
        let mut end = std::mem::take(&mut f.block_mut(b).end);
        let list = f.block(b).insts.clone();
        for v in list {
            for k in 0..f.args(v).len() {
                let a = f.args(v)[k];
                if let Some(c) = self.known.get(&a) {
                    if !matches!(f.op(v), Op::Get(_) | Op::Release) {
                        f.args_mut(v)[k] = constant(f, &mut first, f.ty(a), *c);
                        n += 1
                    }
                } else if let Some(new) = self.chosen(f, a).or_else(|| self.shorter(f, a, &mut first, scratch)) {
                    f.args_mut(v)[k] = new;
                    n += 1
                }
            }
            let i = *f.inst(v);
            if i.op.is_compare() && f.ty(i.a[0]).is_int() {
                let r = self.decide(f, i.op, i.a[0], i.a[1]);
                let r = r.or_else(|| ranges.0.decide(f, ranges.1, i.op, i.a[0], i.a[1]));
                if let Some(r) = r.filter(|_| f.ty(i.a[0]) != Ty::I1) {
                    f.insts[v.0 as usize].op = Op::Con(r as u64);
                    n += 1
                }
            }
            if !self.sums.is_empty() && sums::shorter(f, &self.sums, uses, v, scratch) {
                now.append(&mut f.block_mut(scratch).insts);
                n += 1
            }
            now.push(v)
        }
        let mut see = |v: &mut Val| {
            if let Some(c) = self.known.get(v) {
                *v = constant(f, &mut first, f.ty(*v), *c);
                n += 1
            } else if let Some(new) = self.chosen(f, *v).or_else(|| self.shorter(f, *v, &mut first, scratch)) {
                *v = new;
                n += 1
            }
        };
        end.each_mut(&mut see);
        if let End::Tail(c) = end {
            let mut args = std::mem::take(&mut f.calls[c as usize].args);
            for v in &mut args {
                if let Some(c) = self.known.get(v) {
                    *v = constant(f, &mut first, f.ty(*v), *c);
                    n += 1
                }
            }
            f.calls[c as usize].args = args
        }
        f.blocks.pop();
        let x = f.block_mut(b);
        x.end = end;
        x.insts = first;
        x.insts.append(&mut now);
        n
    }
}

fn constant(f: &mut Func, first: &mut Vec<Val>, ty: Ty, k: u64) -> Val {
    let op = Op::Con(k & ty.mask());
    if let Some(v) = first.iter().find(|v| f.op(**v) == op && f.ty(**v) == ty) {
        return *v;
    }
    let v = f.new_inst(op, ty, &[], 0);
    first.push(v);
    v
}

/// The condition and the compared value are constants on the edges of their own branch, and a choice
/// with the same condition is decided.
fn edges(f: &mut Func, b: Bb) -> usize {
    let mut n = 0;
    if let End::If(c, ..) = f.block(b).end {
        for (i, on) in [(0, 1), (1, 0)] {
            let known = Facts { known: [(c, on)].into_iter().collect(), ..Facts::default() };
            let mut end = std::mem::take(&mut f.block_mut(b).end);
            for a in end.edges_mut().into_iter().nth(i).into_iter().flat_map(|e| &mut e.args) {
                if let Some(new) = known.chosen(f, *a) {
                    *a = new;
                    n += 1
                }
            }
            f.block_mut(b).end = end
        }
    }
    let end = &f.block(b).end;
    let mut list: Vec<(usize, Val, u64)> = vec![];
    match end {
        End::If(c, ..) => {
            list.extend([(0, *c, 1), (1, *c, 0)]);
            let i = f.inst(*c);
            if matches!(i.op, Op::Eq | Op::Ne) {
                list.extend(f.con(i.a[1]).map(|k| ((i.op == Op::Ne) as usize, i.a[0], k)))
            }
        }
        End::Switch(v, all, _) => list.extend(all.iter().enumerate().map(|(i, x)| (i, *v, x.0))),
        _ => return n,
    }
    let all = end.edges();
    list.retain(|x| f.con(x.1).is_none() && all[x.0].args.contains(&x.1));
    for (e, old, k) in &list {
        let v = f.new_inst(Op::Con(*k), f.ty(*old), &[], 0);
        let x = f.block_mut(b);
        x.insts.push(v);
        x.end.edges_mut()[*e].args.iter_mut().filter(|a| **a == *old).for_each(|a| *a = v)
    }
    n + list.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::{check::check, text};

    /// Memory is released by the value that took it, also where its address is known.
    #[test]
    fn a_release_keeps_its_memory() {
        let mut f = text::parse(
            "func 0x401000 64 f
abi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64)
  v1: i64 = con 0x20
  v2: i64 = alloc v1
  v3: i64 = con 0x10000
  v4: i1 = eq v2 v3
  if v4 b1() b2()
b1()
  v5: i64 = add v2 v0
  v6: i64 = release v2
  ret v5
b2()
  v7: i64 = release v2
  ret v0
",
        )
        .unwrap();
        assert_eq!(check(&f), Vec::<String>::new());
        assert!(run(&mut f, &Settings::default()) > 0);
        assert_eq!(check(&f), Vec::<String>::new());
        assert_eq!((f.con(f.args(Val(5))[0]), f.args(Val(6))[0]), (Some(0x10000), Val(2)))
    }
}
