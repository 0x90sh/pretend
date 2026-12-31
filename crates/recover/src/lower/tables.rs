//! Jumps whose target comes from an index: which values the index can have where the jump is, and where each
//! of them leads. The target is calculated for all of them, whatever form the table has.

use crate::{Area, World};
use pretend_form::brake::Brake;
use pretend_ssa::fold::{bits, number};
use pretend_ssa::shape::Shape;
use pretend_ssa::{Bb, End, Func, Mem, Op, Val};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

/// More places than any `switch` of a compiler has in one table.
const MOST_ROWS: u64 = 4096;
/// Values that one target may be calculated from.
const MOST_PARTS: usize = 64;
/// Branches above a jump that are looked at for a limit of the index.
const MOST_ABOVE: usize = 256;
const DEEP: u32 = 8;
/// Values that are looked at for one jump, which is enough for the largest table.
const MOST_STEPS: usize = 1 << 20;
/// Operations between a target and what it is calculated from.
const MOST_NESTED: u32 = 512;

pub struct Table {
    /// The address of the jump, and its block.
    pub from: u64,
    at: Bb,
    /// The index, which is not larger than the length of the list.
    by: Val,
    to: Vec<u64>,
}

impl Table {
    /// Each target once, sorted.
    pub fn targets(&self) -> Vec<u64> {
        let all: BTreeSet<u64> = self.to.iter().copied().collect();
        all.into_iter().collect()
    }
}

/// The tables of those jumps whose index has a limit and whose targets are constant for every index.
pub fn find(w: &dyn World, f: &Func, jumps: &[(u64, Bb)], brake: &Brake) -> Result<BTreeMap<u64, Table>, String> {
    let mut all = BTreeMap::new();
    if jumps.is_empty() {
        return Ok(all);
    }
    let shape = Shape::of(f);
    for (from, at) in jumps {
        brake.check()?;
        let (End::Lost(to, _) | End::Switch(to, ..)) = &f.block(*at).end else { continue };
        let search = Search { w, f, s: &shape, left: Cell::new(MOST_STEPS) };
        if let Some((by, to)) = shape.reached(*at).then(|| search.table(*at, *to)).flatten() {
            all.insert(*from, Table { from: *from, at: *at, by, to });
        }
    }
    Ok(all)
}

/// Lets the jumps choose by their index and no longer by the address that it leads to. Where there is only one
/// target nothing is left to choose.
pub fn apply(f: &mut Func, all: impl Iterator<Item = Table>) {
    let mut changed = false;
    for t in all {
        // the cases are in the order of their addresses
        let End::Switch(_, cases, None) = &f.block(t.at).end else { continue };
        let edge = |to: &u64| cases.binary_search_by_key(to, |c| c.0).ok().map(|n| cases[n].1.clone());
        let new = t.to.iter().enumerate().map(|(i, to)| Some((i as u64, edge(to)?)));
        let Some(new) = new.collect::<Option<Vec<_>>>() else { continue };
        f.block_mut(t.at).end = End::Switch(t.by, new, None);
        changed = true
    }
    for b in &mut f.blocks {
        let End::Switch(_, cases, None) = &b.end else { continue };
        let first = cases.first().map(|c| &c.1).filter(|e| cases.iter().all(|c| c.1 == **e)).cloned();
        if let Some(only) = first {
            b.end = End::Jump(only);
            changed = true
        }
    }
    if changed {
        super::write::sweep(f);
    }
}

/// Whether an address can only be that of another function: it comes from outside, or from a variable. Those of
/// places in the function itself are calculated from a constant address.
pub fn is_pointer(w: &dyn World, f: &Func, v: Val) -> bool {
    let is_variable = matches!(f.op(v), Op::Load(_)) && matches!(f.op(f.args(v)[0]), Op::Image(_) | Op::Con(_));
    is_variable || !is_rooted(w, f, v)
}

/// Whether an address is calculated from a constant one, as those in tables are.
fn is_rooted(w: &dyn World, f: &Func, v: Val) -> bool {
    parts(f, v).iter().any(|v| match f.op(*v) {
        Op::Image(_) => true,
        Op::Con(at) => w.area(at) != Area::None || w.fixed(at, &mut [0]),
        _ => false,
    })
}

/// A value and all that it is calculated from, itself first.
fn parts(f: &Func, v: Val) -> Vec<Val> {
    let mut all = vec![v];
    let mut i = 0;
    while let Some(v) = all.get(i).copied() {
        i += 1;
        // a call or an instruction has many arguments that say nothing about its results
        if !matches!(f.op(v), Op::Call(_) | Op::Native(_) | Op::Get(_)) {
            for a in f.args(v) {
                if all.len() < MOST_PARTS && !all.contains(a) {
                    all.push(*a)
                }
            }
        }
    }
    all
}

/// The search for the table of one jump.
struct Search<'a> {
    w: &'a dyn World,
    f: &'a Func,
    s: &'a Shape,
    /// Values that may still be looked at. Without them nothing more is found out.
    left: Cell<usize>,
}

impl Search<'_> {
    fn goes_on(&self) -> bool {
        let n = self.left.get();
        self.left.set(n.saturating_sub(1));
        n > 0
    }

    /// The index and the target for each of its values. A constant target needs none.
    fn table(&self, at: Bb, to: Val) -> Option<(Val, Vec<u64>)> {
        let (w, f) = (self.w, self.f);
        let good = |to: &u64| to.is_multiple_of(4) && matches!(w.area(*to), Area::Program | Area::Hidden);
        if let Op::Image(one) | Op::Con(one) = f.op(to) {
            return good(&one).then(|| (to, vec![one]));
        }
        let all = parts(f, to);
        // what a table holds has a limit as well, but it is not the index. A variable always is at the same address
        let is_row = |v: Val| {
            let varies = |at: Val| parts(f, at).iter().any(|x| !f.op(*x).is_pure());
            let is = |x: &Val| matches!(f.op(*x), Op::Load(_)) && is_rooted(w, f, *x) && varies(f.args(*x)[0]);
            parts(f, v).iter().any(is)
        };
        all.iter().rev().filter(|v| f.ty(**v).is_int() && f.con(**v).is_none() && !is_row(**v)).find_map(|by| {
            let most = self.most(at, *by).filter(|n| *n < MOST_ROWS)?;
            let row = |i: u64| self.value(to, *by, i, MOST_NESTED).filter(good);
            let rows: Vec<u64> = (0..=most).map(row).collect::<Option<_>>()?;
            Some((*by, rows))
        })
    }

    /// What a value is if another one that it is calculated from has this number.
    fn value(&self, v: Val, by: Val, i: u64, deep: u32) -> Option<u64> {
        if v == by {
            return Some(i);
        }
        let deep = deep.checked_sub(1).filter(|_| self.goes_on())?;
        let f = self.f;
        let (op, ty) = (f.op(v), f.ty(v));
        if !ty.is_int() {
            return None;
        }
        match op {
            Op::Con(n) | Op::Image(n) => Some(n),
            Op::Load(Mem::FLAT) => {
                let at = self.value(f.args(v)[0], by, i, deep)?;
                let (mut b, n) = ([0; 8], ty.bytes() as usize);
                self.w.fixed(at, &mut b[..n]).then(|| u64::from_le_bytes(b) & ty.mask())
            }
            _ if op.is_pure() && op.count() > 0 => {
                let mut all = [0; 3];
                for (to, a) in all.iter_mut().zip(f.args(v)) {
                    *to = self.value(*a, by, i, deep)?
                }
                number(op, ty, f.ty(f.args(v)[0]), all[0], all[1], all[2])
            }
            _ => None,
        }
    }

    /// The largest number that a value can be in a block, by its bits and by the branches that lead there.
    fn most(&self, at: Bb, v: Val) -> Option<u64> {
        let (f, s) = (self.f, self.s);
        let own = bits(f, v).may() & f.ty(v).mask();
        let mut most = (own < f.ty(v).mask() || f.ty(v).bits() <= 8).then_some(own);
        let mut b = at;
        for _ in 0..MOST_ABOVE {
            if let [from] = s.before[b.0 as usize][..] {
                if let End::If(c, yes, no) = &f.block(from).end {
                    if yes.to != no.to {
                        let new = self.limit(*c, yes.to == b, v, DEEP);
                        most = most.into_iter().chain(new).min()
                    }
                }
            }
            let over = s.over[b.0 as usize];
            if over == b {
                break;
            }
            b = over
        }
        most
    }

    /// The largest number that a value can be if a condition holds, or if it does not.
    fn limit(&self, c: Val, holds: bool, v: Val, deep: u32) -> Option<u64> {
        let deep = deep.checked_sub(1).filter(|_| self.goes_on())?;
        let f = self.f;
        let a = f.args(c);
        let of = |x: Val, holds: bool| self.limit(x, holds, v, deep);
        let below = |x: Val, k: Val, less: u64| {
            let k = f.con(k)?.checked_sub(less)?;
            self.is_above(x, v, DEEP).then_some(k)
        };
        match (f.op(c), holds) {
            (Op::Not, _) => of(a[0], !holds),
            (Op::And, true) | (Op::Or, false) => {
                let (x, y) = (of(a[0], holds), of(a[1], holds));
                x.into_iter().chain(y).min()
            }
            (Op::And, false) | (Op::Or, true) => Some(of(a[0], holds)?.max(of(a[1], holds)?)),
            (Op::Eq, true) | (Op::Ne, false) => below(a[0], a[1], 0).or_else(|| below(a[1], a[0], 0)),
            (Op::Ult, true) => below(a[0], a[1], 1),
            (Op::Ule, true) => below(a[0], a[1], 0),
            (Op::Ult, false) => below(a[1], a[0], 0),
            (Op::Ule, false) => below(a[1], a[0], 1),
            _ => None,
        }
    }

    /// Whether the number of the first value is never smaller than that of the second.
    fn is_above(&self, x: Val, v: Val, deep: u32) -> bool {
        if self.is_same(x, v, deep) {
            return true;
        }
        let f = self.f;
        let Some(deep) = deep.checked_sub(1) else { return false };
        matches!(f.op(v), Op::Zext | Op::Trunc) && self.is_above(x, f.args(v)[0], deep)
            || f.op(x) == Op::Zext && self.is_above(f.args(x)[0], v, deep)
    }

    /// Whether two values are calculated in the same way from the same ones.
    fn is_same(&self, x: Val, y: Val, deep: u32) -> bool {
        let f = self.f;
        let (i, j) = (f.inst(x), f.inst(y));
        x == y
            || deep > 0
                && self.goes_on()
                && (i.op, i.ty) == (j.op, j.ty)
                && i.op.is_pure()
                && !matches!(i.op, Op::Undef)
                && f.args(x).iter().zip(f.args(y)).all(|(a, b)| self.is_same(*a, *b, deep - 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::world::Plain;
    use pretend_ssa::text::parse;
    use pretend_ssa::{Build, Ty, ENTRY};

    fn most_of(body: &str, v: u32) -> Option<u64> {
        let f = parse(&format!("func 0x1000 64 f\nabi (rax: i64) -> () keeps 0 0\n{body}")).unwrap();
        let (w, s) = (Plain { bits: 64, windows: false, parts: vec![] }, Shape::of(&f));
        let search = Search { w: &w, f: &f, s: &s, left: Cell::new(MOST_STEPS) };
        search.most(Bb(2), Val(v))
    }

    #[test]
    fn branches_limit_an_index() {
        let body = |c: &str| {
            format!(
                "b0(v0: i64) @0x1000
  v1: i32 = trunc v0
  v2: i32 = con 0x7
  v3: i1 = ult v2 v1
  v4: i1 = eq v1 v2
  v5: i1 = ule v2 v1
  v6: i1 = not v4
  v7: i1 = and v5 v6
  {c}
b1()
  ret
b2()
  v8: i32 = trunc v0
  v9: i64 = zext v8
  ret
"
            )
        };
        assert_eq!(most_of(&body("if v3 b1() b2()"), 9), Some(7));
        assert_eq!(most_of(&body("if v7 b1() b2()"), 9), Some(7));
        assert_eq!(most_of(&body("if v4 b1() b2()"), 9), Some(u32::MAX as u64));
        assert_eq!(most_of(&body("if v4 b2() b1()"), 8), Some(7));
        // the whole register can be larger than the part that was compared
        assert_eq!(most_of(&body("if v3 b1() b2()"), 0), None)
    }

    #[test]
    fn the_index_is_found_and_not_what_the_table_holds() {
        // a byte for each index says how many instructions the target is away from 0x1000
        let body = "b0(v0: i64) @0x1000
  v1: i64 = con 0x3
  v2: i64 = and v0 v1
  v3: i64 = image 0x2000
  v4: i64 = add v3 v2
  v5: i8 = load v4
  v6: i64 = zext v5
  v7: i64 = con 0x2
  v8: i64 = shl v6 v7
  v9: i64 = image 0x1000
  v10: i64 = add v9 v8
  lost v10 (rax: v0)
";
        let f = parse(&format!("func 0x1000 64 f\nabi (rax: i64) -> () keeps 0 0\n{body}")).unwrap();
        let world = |rows: Vec<u8>| Plain {
            bits: 64,
            windows: false,
            parts: vec![(0x1000, vec![0; 64], Area::Program, true), (0x2000, rows, Area::None, true)],
        };
        let all = |rows: Vec<u8>| {
            let found = find(&world(rows), &f, &[(0x1030, Bb(0))], &Brake::default()).unwrap();
            found.into_values().map(|t| (t.by, t.to)).next()
        };
        assert_eq!(all(vec![1, 5, 5, 2]), Some((Val(2), vec![0x1004, 0x1014, 0x1014, 0x1008])));
        // a row that leads out of the code, and one that is missing
        assert_eq!(all(vec![1, 5, 200, 2]), None);
        assert_eq!(all(vec![1, 5]), None)
    }

    #[test]
    fn a_long_chain_of_operations_ends_the_search() {
        let mut f = Func::new(0x1000, 64);
        let [mut to, x, y] = [(); 3].map(|()| f.new_param(ENTRY, Ty::I64));
        let mut b = Build::new(&mut f, ENTRY);
        for _ in 0..200_000 {
            to = b.add(Op::Add, Ty::I64, &[to, x])
        }
        let by = b.with(Op::And, y, 7);
        let to = b.bin(Op::Add, to, by);
        f.block_mut(ENTRY).end = End::Lost(to, vec![]);
        let w = Plain { bits: 64, windows: false, parts: vec![] };
        assert!(find(&w, &f, &[(0x1000, ENTRY)], &Brake::default()).unwrap().is_empty())
    }
}
