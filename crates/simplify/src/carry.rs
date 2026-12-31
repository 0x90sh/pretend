//! A variable of which only the complement, the negative or the sum with a constant is used carries
//! that instead.

use crate::edit::is_free;
use crate::{dead, plain, same, Settings};
use pretend_core::code::FxMap;
use pretend_ssa::shape::{homes, uses, Shape};
use pretend_ssa::{End, Func, Inst, Op, Ty, Val, ENTRY};
use std::collections::BTreeMap;

/// Changes that are tried on a copy of the function.
const MOST_TRIES: usize = 8;
/// Instructions of a function that is copied for it.
const MOST_SIZE: usize = 4_000;

/// What is carried instead of `x`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Side {
    /// `k - x`, which is the complement for -1.
    From(u64),
    /// `x + k`.
    Plus(u64),
}

impl Side {
    /// The new value from the old one, or the old one from the new one.
    fn made(self, f: &mut Func, v: Val, back: bool) -> [Val; 2] {
        let ty = f.ty(v);
        let (op, k) = match self {
            Side::From(k) => (Op::Sub, k),
            Side::Plus(k) => (Op::Add, if back { k.wrapping_neg() } else { k }),
        };
        let k = f.new_inst(Op::Con(k & ty.mask()), ty, &[], 0);
        let args = if op == Op::Sub { [k, v] } else { [v, k] };
        [k, f.new_inst(op, ty, &args, 0)]
    }
}

struct Job {
    /// The variables that take their values from each other.
    group: Vec<Val>,
    side: Side,
    gain: i32,
}

pub fn run(f: &mut Func, set: &Settings) -> usize {
    if f.blocks.iter().map(|b| b.insts.len()).sum::<usize>() > MOST_SIZE {
        return 0;
    }
    let mut jobs = jobs(f);
    jobs.sort_by_key(|j| (-j.gain, j.group[0], j.side));
    let mut had: FxMap<Val, ()> = FxMap::default();
    let mut size = None;
    let mut n = 0;
    for j in jobs.iter().take(MOST_TRIES) {
        if had.contains_key(&j.group[0]) {
            continue;
        }
        let old = *size.get_or_insert_with(|| settled(f.clone(), set));
        let mut new = f.clone();
        turn(&mut new, j);
        let now = settled(new.clone(), set);
        if now < old {
            *f = new;
            size = Some(now);
            had.insert(j.group[0], ());
            n += 1
        }
    }
    n
}

/// The instructions that are left when the plain passes are done with a function.
fn settled(mut f: Func, set: &Settings) -> usize {
    for _ in 0..2 {
        plain::run(&mut f, set);
        same::run(&mut f, set);
        dead::run(&mut f, set);
    }
    f.blocks.iter().flat_map(|b| &b.insts).filter(|v| !is_free(f.op(**v))).count()
}

fn jobs(f: &Func) -> Vec<Job> {
    let s = Shape::of(f);
    let home = homes(f);
    // a comparison with a constant takes any side
    let mut used = uses(f, &s);
    for v in s.order.iter().flat_map(|b| &f.block(*b).insts) {
        if let (Op::Eq | Op::Ne, [a, k]) = (f.op(*v), f.args(*v)) {
            used[a.0 as usize] -= f.con(*k).is_some() as u32
        }
    }
    let is_var = |v: Val| {
        let int = f.ty(v).is_int() && f.ty(v) != Ty::I1;
        int && f.op(v) == Op::Param && home[v.0 as usize].is_some_and(|b| b != ENTRY)
    };
    // variables that get the value of another one change together with it
    let mut to: FxMap<Val, Val> = FxMap::default();
    fn root(to: &FxMap<Val, Val>, mut v: Val) -> Val {
        while let Some(t) = to.get(&v) {
            v = *t
        }
        v
    }
    let edges = || s.order.iter().flat_map(|b| f.edges(*b));
    for e in edges() {
        for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
            if is_var(*p) && is_var(*a) {
                let (x, y) = (root(&to, *p), root(&to, *a));
                if x != y {
                    to.insert(x.max(y), x.min(y));
                }
            }
        }
    }
    let of = |v: Val| is_var(v).then(|| root(&to, v));
    let pair = |v: Val| {
        let i = f.inst(v);
        (i.op.count() == 2).then(|| (f.con(i.a[0]), f.con(i.a[1])))
    };
    // the side of `x` that an instruction calculates
    let image = |v: Val| {
        let (i, ones) = (f.inst(v), f.ty(v).mask());
        match (i.op, pair(v)) {
            (Op::Not, _) => Some((i.a[0], Side::From(ones))),
            (Op::Neg, _) => Some((i.a[0], Side::From(0))),
            (Op::Sub, Some((Some(k), None))) => Some((i.a[1], Side::From(k))),
            (Op::Add, Some((None, Some(k)))) => Some((i.a[0], Side::Plus(k))),
            _ => None,
        }
    };
    let mut wishes: BTreeMap<(Val, Side), i32> = BTreeMap::new();
    let mut seen: FxMap<Val, Vec<Val>> = FxMap::default();
    for v in s.order.iter().flat_map(|b| &f.block(*b).insts) {
        if let Some((x, side)) = image(*v) {
            if let Some(g) = of(x) {
                *wishes.entry((g, side)).or_default() += 1
            }
        }
        let given = match f.op(*v) {
            Op::Call(c) => &f.calls[c as usize].args,
            Op::Native(c) => &f.natives[c as usize].args,
            _ => f.args(*v),
        };
        for a in given {
            if let Some(g) = of(*a) {
                seen.entry(g).or_default().push(*v)
            }
        }
    }
    let mut given: FxMap<Val, Vec<Val>> = FxMap::default();
    for e in edges() {
        for (p, a) in f.block(e.to).params.iter().zip(&e.args) {
            if let Some(g) = of(*p).filter(|_| !is_var(*a) && f.con(*a).is_none()) {
                given.entry(g).or_default().push(*a);
                if let Some((_, side)) = image(*a).filter(|_| used[a.0 as usize] == 1) {
                    let side = match side {
                        Side::Plus(k) => Side::Plus(k.wrapping_neg() & f.ty(*a).mask()),
                        side => side,
                    };
                    wishes.entry((g, side)).or_default();
                }
            }
        }
    }
    let mut last: FxMap<Val, ()> = FxMap::default();
    for b in &s.order {
        let mut add = |v: Val| _ = of(v).map(|g| last.insert(g, ()));
        match &f.block(*b).end {
            End::Tail(c) => f.calls[*c as usize].args.iter().for_each(|v| add(*v)),
            End::Switch(v, ..) => add(*v),
            End::Ret(all) => all.iter().for_each(|v| add(*v)),
            _ => {}
        }
    }
    let mut groups: FxMap<Val, Vec<Val>> = FxMap::default();
    for p in s.order.iter().flat_map(|b| &f.block(*b).params) {
        if let Some(g) = of(*p) {
            groups.entry(g).or_default().push(*p)
        }
    }
    let mut all = vec![];
    for ((g, side), images) in wishes {
        let ones = f.ty(g).mask();
        // instructions that take the new value without another step
        let fits = |v: &Val| {
            let i = f.inst(*v);
            let with = pair(*v).is_some_and(|p| p.0.is_some() || p.1.is_some());
            let not = side == Side::From(ones);
            match i.op {
                Op::Not => not,
                Op::Neg => side == Side::From(0),
                Op::Add | Op::Sub | Op::Eq | Op::Ne => with,
                Op::Xor | Op::Slt | Op::Sle | Op::Ult | Op::Ule => with && not,
                _ => false,
            }
        };
        let list = seen.get(&g).map_or(&[][..], |l| l);
        let mut gain = images;
        if list.iter().any(|v| !fits(v)) || last.contains_key(&g) {
            gain -= 1
        }
        for a in given.get(&g).into_iter().flatten() {
            let once = used[a.0 as usize] == 1;
            gain += match (image(*a), side) {
                (Some((x, Side::Plus(c))), _) if of(x) == Some(g) => {
                    if once && side != Side::Plus(c) {
                        0
                    } else {
                        -1
                    }
                }
                (Some((_, Side::From(c))), Side::From(k)) if c == k => once as i32,
                (Some((_, Side::Plus(c))), Side::Plus(k)) if c.wrapping_add(k) & ones == 0 => once as i32,
                // the constants of two sums become one
                (Some(_), _) if once => 0,
                _ => -1,
            }
        }
        if gain > 0 {
            all.push(Job { group: groups[&g].clone(), side, gain })
        }
    }
    all
}

fn turn(f: &mut Func, j: &Job) {
    let place = homes(f);
    let mut new: FxMap<Val, Val> = FxMap::default();
    for p in &j.group {
        let q = f.new_inst(Op::Param, f.ty(*p), &[], f.inst(*p).from);
        if let Some(name) = f.names.remove(p) {
            f.names.insert(q, name);
        }
        new.insert(*p, q);
    }
    for b in f.ids() {
        let mut end = std::mem::take(&mut f.block_mut(b).end);
        for e in end.edges_mut() {
            for (i, p) in f.block(e.to).params.clone().into_iter().enumerate() {
                if new.contains_key(&p) {
                    e.args[i] = match new.get(&e.args[i]) {
                        Some(q) => *q,
                        None => {
                            let [k, v] = j.side.made(f, e.args[i], false);
                            f.block_mut(b).insts.extend([k, v]);
                            v
                        }
                    }
                }
            }
        }
        f.block_mut(b).end = end
    }
    for p in &j.group {
        let Some(b) = place[p.0 as usize] else { continue };
        let q = new[p];
        let [k, v] = j.side.made(f, q, true);
        f.insts[p.0 as usize] = Inst { from: f.inst(*p).from, ..*f.inst(v) };
        let x = f.block_mut(b);
        x.params.iter_mut().filter(|x| *x == p).for_each(|x| *x = q);
        x.insts.splice(0..0, [k, *p]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplify;
    use pretend_ssa::random::same as alike;
    use pretend_ssa::{check::check, text};

    fn result(body: &str) -> String {
        let abi = "abi (rcx: i32, rdx: i32) -> (rax: i32) keeps f0e8 ffc0";
        let f = text::parse(&format!("func 0x401000 64 f\n{abi}\n{body}")).unwrap();
        let mut g = f.clone();
        assert!(run(&mut g, &Settings::default()) > 0, "{body}");
        assert_eq!(check(&g), Vec::<String>::new(), "{}", text::print(&g));
        assert!((0..20).all(|i| alike(&f, &g, i).is_ok()));
        simplify(&mut g, &Settings::default()).unwrap();
        assert!((0..20).all(|i| alike(&f, &g, i).is_ok()));
        let mut quiet = g.clone();
        assert_eq!(run(&mut quiet, &Settings::default()), 0);
        text::print(&g)
    }

    #[test]
    fn complement() {
        let t = result(
            "b0(v0: i32, v1: i32)
  v2: i32 = con 0x0
  v3: i32 = not v0
  jump b1(v3, v2)
b1(v4: i32, v5: i32)
  v6: i32 = not v4
  v7: i32 = con 0x9e3779b1
  v8: i32 = mul v6 v7
  v9: i32 = xor v8 v5
  v10: i32 = not v9
  v11: i32 = con 0x1
  v12: i32 = add v5 v11
  v13: i32 = con 0x14
  v14: i1 = ne v12 v13
  if v14 b1(v10, v12) b2()
b2()
  ret v9
",
        );
        assert!(!t.contains(" not "), "{t}")
    }

    /// Two variables that take their values from each other change together.
    #[test]
    fn negative() {
        let t = result(
            "b0(v0: i32, v1: i32)
  v2: i32 = neg v0
  v3: i32 = con 0x14
  jump b1(v2, v3)
b1(v4: i32, v5: i32)
  v6: i32 = con 0x1
  v7: i32 = and v5 v6
  v8: i32 = con 0x0
  v9: i1 = ne v7 v8
  if v9 b2(v4) b3(v4)
b2(v10: i32)
  v11: i32 = neg v10
  v12: i32 = mul v11 v1
  v13: i32 = neg v12
  jump b3(v13)
b3(v14: i32)
  v15: i32 = con 0xffffffff
  v16: i32 = add v5 v15
  v17: i1 = ne v16 v8
  if v17 b1(v14, v16) b4()
b4()
  v18: i32 = neg v14
  ret v18
",
        );
        assert!(!t.contains(" neg "), "{t}")
    }

    #[test]
    fn distance() {
        let t = result(
            "b0(v0: i32, v1: i32)
  v2: i32 = con 0x0
  jump b1(v2, v0)
b1(v3: i32, v4: i32)
  v5: i32 = con 0x5
  v6: i32 = add v3 v5
  v7: i32 = mul v4 v6
  v8: i32 = xor v7 v1
  v9: i32 = con 0x4
  v10: i32 = add v3 v9
  v11: i32 = con 0x64
  v12: i1 = ne v10 v11
  if v12 b1(v10, v8) b2()
b2()
  ret v8
",
        );
        assert_eq!(t.matches(" = add ").count(), 1, "{t}")
    }
}
