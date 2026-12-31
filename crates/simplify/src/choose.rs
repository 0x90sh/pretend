//! Decisions: comparisons of one value with constants become one switch, and small branches that
//! only pick a value become a choice.

use crate::edit::{is_free, sweep};
use crate::flow::{alike, insert};
use crate::Settings;
use pretend_core::code::FxMap;
use pretend_ssa::shape::Shape;
use pretend_ssa::{Bb, Edge, End, Func, Op, Ty, Val};

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let n = sweep(f);
    let s = Shape::of(f);
    let mut ways = vec![0u32; f.blocks.len()];
    f.blocks.iter().flat_map(|b| b.end.edges()).for_each(|e| ways[e.to.0 as usize] += 1);
    let mut gone = vec![false; f.blocks.len()];
    let mut steps = STEPS;
    let mut found = 0;
    for b in &s.order {
        if !gone[b.0 as usize] {
            found += switch(f, *b, &ways, &mut gone, &mut steps) as usize + pick(f, *b, &ways, &mut gone) as usize
        }
    }
    n + found + if found > 0 { sweep(f) } else { 0 }
}

const STEPS: usize = 1 << 22;
const MOST_NODES: usize = 4096;

/// Numbers as separate intervals in order, both ends included.
pub type Set = Vec<(u64, u64)>;

fn both(a: &Set, b: &Set) -> Set {
    let (mut i, mut j, mut all) = (0, 0, vec![]);
    while let (Some(x), Some(y)) = (a.get(i), b.get(j)) {
        let (low, high) = (x.0.max(y.0), x.1.min(y.1));
        if low <= high {
            all.push((low, high))
        }
        if x.1 < y.1 {
            i += 1
        } else {
            j += 1
        }
    }
    all
}

pub fn others(a: &Set, most: u64) -> Set {
    let mut all = vec![];
    let mut next = Some(0);
    for (low, high) in a {
        if let Some(n) = next.filter(|n| n < low) {
            all.push((n, low - 1))
        }
        next = high.checked_add(1).filter(|n| *n <= most)
    }
    all.extend(next.map(|n| (n, most)));
    all
}

/// The numbers from one to another, which may wrap around.
fn range(low: u64, high: u64, most: u64) -> Set {
    if low <= high {
        vec![(low, high)]
    } else {
        vec![(0, high), (low, most)]
    }
}

fn count(s: &Set) -> u64 {
    s.iter().fold(0u64, |n, x| n.saturating_add((x.1 - x.0).saturating_add(1)))
}

/// A value without a constant that is added to it.
fn base(f: &Func, v: Val) -> (Val, u64) {
    let i = f.inst(v);
    match f.con(if i.op == Op::Add { i.a[1] } else { v }) {
        Some(k) if i.op == Op::Add => (i.a[0], k),
        _ => (v, 0),
    }
}

/// The value that a condition compares with a constant, and the numbers for which it holds.
pub fn compared(f: &Func, c: Val) -> Option<(Val, Set)> {
    let i = f.inst(c);
    if !i.op.is_compare() {
        return None;
    }
    let ty = f.ty(i.a[0]);
    if ty == Ty::I1 || !ty.is_int() {
        return None;
    }
    let most = ty.mask();
    let sign = 1u64 << (ty.bits() - 1);
    let (v, k, left) = match (f.con(i.a[0]), f.con(i.a[1])) {
        (None, Some(k)) => (i.a[0], k, true),
        (Some(k), None) => (i.a[1], k, false),
        _ => return None,
    };
    // for a signed order the lowest number is the one with only the sign
    let low = if matches!(i.op, Op::Slt | Op::Sle) { sign } else { 0 };
    let high = low.wrapping_sub(1) & most;
    let none = |k: u64, end: u64| k == end;
    let set = match (i.op, left) {
        (Op::Eq, _) => vec![(k, k)],
        (Op::Ne, _) => others(&vec![(k, k)], most),
        (Op::Ult | Op::Slt, true) if none(k, low) => vec![],
        (Op::Ult | Op::Slt, true) => range(low, k.wrapping_sub(1) & most, most),
        (Op::Ult | Op::Slt, false) if none(k, high) => vec![],
        (Op::Ult | Op::Slt, false) => range(k.wrapping_add(1) & most, high, most),
        (_, true) => range(low, k, most),
        (_, false) => range(k, high, most),
    };
    let (v, off) = base(f, v);
    Some((v, shift(&set, off, most)))
}

/// The numbers that are in the set after `off` is added.
fn shift(s: &Set, off: u64, most: u64) -> Set {
    if off == 0 {
        return s.clone();
    }
    let mut all = vec![];
    for (low, high) in s {
        if (*low, *high) == (0, most) {
            return s.clone();
        }
        all.extend(range(low.wrapping_sub(off) & most, high.wrapping_sub(off) & most, most))
    }
    all.sort_unstable();
    let mut joined: Set = vec![];
    for (low, high) in all {
        match joined.last_mut() {
            Some(l) if l.1.checked_add(1).is_some_and(|n| n >= low) => l.1 = l.1.max(high),
            _ => joined.push((low, high)),
        }
    }
    joined
}

/// Whether the block does nothing that costs or matters if it runs without need.
fn is_light(f: &Func, b: Bb, most: usize) -> bool {
    let mut real = 0;
    for v in &f.block(b).insts {
        let i = f.inst(*v);
        let divides = matches!(i.op, Op::DivU | Op::DivS | Op::RemU | Op::RemS);
        if !i.op.is_pure() || divides {
            return false;
        }
        real += (!is_free(i.op) && !i.op.is_compare()) as usize
    }
    real <= most
}

/// A target with its arguments, constants by their content.
type Key = (Bb, Vec<(Val, Option<(Op, Ty)>)>);

fn key(f: &Func, e: &Edge) -> Key {
    let arg = |v: &Val| match f.op(*v) {
        op if is_free(op) && op != Op::Undef => (Val::NONE, Some((op, f.ty(*v)))),
        _ => (*v, None),
    };
    (e.to, e.args.iter().map(arg).collect())
}

fn decides(f: &Func, b: Bb) -> Option<Val> {
    match &f.block(b).end {
        End::If(c, ..) => compared(f, *c).map(|x| x.0),
        End::Switch(v, ..) if f.ty(*v) != Ty::I1 => Some(base(f, *v).0),
        _ => None,
    }
}

fn switch(f: &mut Func, root: Bb, ways: &[u32], gone: &mut [bool], steps: &mut usize) -> bool {
    let Some(v) = decides(f, root) else { return false };
    let most = f.ty(v).mask();
    let mut nodes = vec![];
    let mut leaves: Vec<(Edge, Set)> = vec![];
    let mut work = vec![(root, vec![(0, most)])];
    while let Some((b, set)) = work.pop() {
        nodes.push(b);
        let mut next: Vec<(&Edge, Set)> = vec![];
        match &f.block(b).end {
            End::If(c, x, y) => {
                let Some((_, holds)) = compared(f, *c) else { return false };
                next.push((x, both(&set, &holds)));
                next.push((y, both(&set, &others(&holds, most))))
            }
            End::Switch(c, all, other) => {
                let off = base(f, *c).1;
                let mut points: Set = vec![];
                for (k, e) in all {
                    let one = vec![(k.wrapping_sub(off) & most, k.wrapping_sub(off) & most)];
                    next.push((e, both(&set, &one)));
                    points.extend(one)
                }
                points.sort_unstable();
                points.dedup();
                next.extend(other.iter().map(|e| (e, both(&set, &others(&points, most)))))
            }
            _ => return false,
        }
        for (e, set) in next {
            *steps = steps.saturating_sub(1 + set.len());
            if *steps == 0 {
                return false;
            }
            if set.is_empty() {
                continue;
            }
            let inner = e.to != root
                && ways[e.to.0 as usize] == 1
                && e.args.is_empty()
                && nodes.len() + work.len() < MOST_NODES
                && decides(f, e.to) == Some(v)
                && is_light(f, e.to, 1);
            if inner {
                work.push((e.to, set))
            } else {
                leaves.push((e.clone(), set))
            }
        }
    }
    if nodes.len() < 2 {
        return false;
    }
    let mut number: FxMap<Key, usize> = FxMap::default();
    let mut groups: Vec<(Edge, Vec<Set>, u64)> = vec![];
    for (e, set) in leaves {
        let n = groups.len();
        let i = *number.entry(key(f, &e)).or_insert(n);
        if i == n {
            groups.push((e, vec![], 0))
        }
        groups[i].2 = groups[i].2.saturating_add(count(&set));
        groups[i].1.push(set)
    }
    let all: u64 = groups.iter().fold(0, |n, g| n.saturating_add(g.2));
    // numbers that no way leads to do not exist, so there may be no other case
    let other = (0..groups.len()).max_by_key(|i| (groups[*i].2, usize::MAX - i)).filter(|_| all > most.min(1 << 16));
    let cases = groups.iter().enumerate().filter(|(i, _)| Some(*i) != other).map(|(_, g)| g.2);
    let (kinds, labels) = (groups.len() - other.is_some() as usize, cases.fold(0, u64::saturating_add));
    let listed = |b: &Bb| if let End::Switch(_, all, _) = &f.block(*b).end { all.len() } else { 0 };
    let had: usize = nodes.iter().map(listed).sum();
    // a comparison can stand for more numbers than a list should have
    if kinds < 2 || labels < 3 || labels > (8 + 8 * nodes.len() + had) as u64 || had == 0 && nodes.len() < 3 {
        return false;
    }
    for b in &nodes[1..] {
        let list = std::mem::take(&mut f.block_mut(*b).insts);
        f.block_mut(root).insts.extend(list);
        f.block_mut(*b).end = End::Stop;
        gone[b.0 as usize] = true
    }
    let mut list = vec![];
    for (i, (e, sets, _)) in groups.iter().enumerate() {
        if Some(i) != other {
            let numbers = sets.iter().flatten().flat_map(|x| x.0..=x.1);
            list.extend(numbers.map(|k| (k, e.clone())))
        }
    }
    list.sort_by_key(|x| x.0);
    f.block_mut(root).end = End::Switch(v, list, other.map(|i| groups[i].0.clone()));
    true
}

/// A branch around at most one plain instruction that only decides a single value.
fn pick(f: &mut Func, b: Bb, ways: &[u32], gone: &mut [bool]) -> bool {
    let End::If(c, x, y) = f.block(b).end.clone() else { return false };
    let through = |e: &Edge| match &f.block(e.to).end {
        End::Jump(on) if ways[e.to.0 as usize] == 1 && e.args.is_empty() && e.to != b && is_light(f, e.to, 1) => {
            Some(on.clone())
        }
        _ => None,
    };
    let (p, q) = (through(&x), through(&y));
    let (to, from) = match (&p, &q) {
        (Some(p), _) if p.to == y.to => ((p.clone(), y.clone()), vec![x.to]),
        (_, Some(q)) if q.to == x.to => ((x.clone(), q.clone()), vec![y.to]),
        (Some(p), Some(q)) if p.to == q.to => ((p.clone(), q.clone()), vec![x.to, y.to]),
        _ => return false,
    };
    let differ: Vec<usize> = (0..to.0.args.len()).filter(|i| !alike(f, to.0.args[*i], to.1.args[*i])).collect();
    let [i] = differ[..] else { return false };
    let (one, two) = (to.0.args[i], to.1.args[i]);
    if [one, two].iter().any(|v| f.op(*v) == Op::Select) {
        return false;
    }
    for x in from {
        let list = std::mem::take(&mut f.block_mut(x).insts);
        f.block_mut(b).insts.extend(list);
        f.block_mut(x).end = End::Stop;
        gone[x.0 as usize] = true
    }
    let mut e = to.0;
    e.args[i] = insert(f, b, Op::Select, f.ty(one), &[c, one, two]);
    f.block_mut(b).end = End::Jump(e);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::fold::number;

    /// Every condition holds for exactly the numbers of its set.
    /// A comparison in front of a list stands for more numbers than the list should get.
    #[test]
    fn ranges_are_not_listed() {
        let mut f = pretend_ssa::text::parse(
            "func 0x1000 64 ?
abi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32)
  v1: i32 = con 0xb5d5
  v2: i1 = ult v0 v1
  if v2 b1() b2()
b1()
  v3: i32 = con 0x1
  ret v3
b2()
  switch v0 0xb5d5: b1() 0xb5e0: b3() 0xb6e0: b4() else b5()
b3()
  v4: i32 = con 0x4
  ret v4
b4()
  v5: i32 = con 0x5
  ret v5
b5()
  v6: i32 = con 0x6
  ret v6
",
        )
        .unwrap();
        run(&mut f, &Settings::default());
        let most = f.blocks.iter().map(|b| b.end.edges().len()).max();
        assert!(most < Some(8), "{most:?}")
    }

    #[test]
    fn sets_are_exact() {
        for op in [Op::Eq, Op::Ne, Op::Ult, Op::Ule, Op::Slt, Op::Sle] {
            for k in [0u64, 1, 5, 127, 128, 129, 254, 255] {
                for off in [0u64, 1, 200, 255] {
                    for left in [true, false] {
                        let mut f = Func::new(0, 64);
                        let x = f.new_param(Bb(0), Ty::I8);
                        let o = insert(&mut f, Bb(0), Op::Con(off), Ty::I8, &[]);
                        let y = insert(&mut f, Bb(0), Op::Add, Ty::I8, &[x, o]);
                        let c = insert(&mut f, Bb(0), Op::Con(k), Ty::I8, &[]);
                        let args = if left { [y, c] } else { [c, y] };
                        let c = insert(&mut f, Bb(0), op, Ty::I1, &args);
                        let (v, set) = compared(&f, c).unwrap();
                        assert_eq!(v, x);
                        for n in 0..=255u64 {
                            let m = n.wrapping_add(off) & 255;
                            let (a, b) = if left { (m, k) } else { (k, m) };
                            let holds = number(op, Ty::I1, Ty::I8, a, b, 0) == Some(1);
                            assert_eq!(set.iter().any(|s| s.0 <= n && n <= s.1), holds, "{op:?} {k} {off} {left} {n}");
                            assert_ne!(others(&set, 255).iter().any(|s| s.0 <= n && n <= s.1), holds)
                        }
                    }
                }
            }
        }
    }
}
