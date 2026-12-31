//! Sums, products and bit operations of three values that can take a result that is already there:
//! with `i + 1` known, `i + p + 1` is one addition. A difference takes the place of the one with both
//! sides swapped.

use crate::edit::Tree;
use pretend_core::code::FxMap;
use pretend_ssa::shape::{homes, replace, uses};
use pretend_ssa::{Bb, Func, Op, Ty, Val};

/// Earlier results of the same two values that are looked at.
const MOST: usize = 4;

/// A constant by its number, because every block can have its own, and any other value by itself.
fn name(f: &Func, v: Val) -> (bool, u64) {
    f.con(v).map_or((false, v.0 as u64), |k| (true, k))
}

pub fn run(f: &mut Func, t: &Tree) -> usize {
    let swapped = differences(f, t);
    let mut uses = uses(f, &t.s);
    let home = homes(f);
    type Key = (Op, Ty, (bool, u64), (bool, u64));
    let mut known: FxMap<Key, Vec<(Val, Bb)>> = FxMap::default();
    let key = |f: &Func, op: Op, ty: Ty, a: Val, b: Val| {
        let (a, b) = (name(f, a), name(f, b));
        (op, ty, a.min(b), a.max(b))
    };
    let mut n = 0;
    for b in &t.walk {
        for v in f.block(*b).insts.clone() {
            let i = *f.inst(v);
            if !matches!(i.op, Op::Add | Op::Mul | Op::And | Op::Or | Op::Xor) || i.ty == Ty::I1 {
                continue;
            }
            let mut found = None;
            for (x, y) in [(i.a[0], i.a[1]), (i.a[1], i.a[0])] {
                let j = *f.inst(x);
                // the inner result goes away, and what replaces it is used by others as well
                if j.op != i.op || uses[x.0 as usize] != 1 || home[x.0 as usize].is_none() {
                    continue;
                }
                for (p, q) in [(j.a[0], j.a[1]), (j.a[1], j.a[0])] {
                    let list = known.get(&key(f, i.op, i.ty, p, y)).map_or(&[][..], |l| l);
                    // a result without a use is about to go away
                    let mut near = list.iter().rev().filter(|(r, _)| *r != x && uses[r.0 as usize] > 0).take(MOST);
                    let there = near.find(|(_, at)| t.over(*at, *b));
                    if let Some((r, _)) = there {
                        found = found.or(Some((x, *r, q)))
                    }
                }
            }
            if let Some((x, r, q)) = found {
                uses[x.0 as usize] = 0;
                uses[r.0 as usize] += 1;
                f.insts[v.0 as usize].a = [r, q, Val::NONE];
                n += 1
            }
            let a = f.inst(v).a;
            known.entry(key(f, i.op, i.ty, a[0], a[1])).or_default().push((v, *b))
        }
    }
    n + swapped
}

/// Where `a - b` and `b - a` are both there, one of them is enough if everything that uses the other one
/// can take the negative as well.
fn differences(f: &mut Func, t: &Tree) -> usize {
    let mut known: FxMap<(Ty, Val, Val), (Val, Bb)> = FxMap::default();
    let mut pairs = vec![];
    for b in &t.walk {
        for v in &f.block(*b).insts {
            let i = f.inst(*v);
            if i.op != Op::Sub || f.con(i.a[0]).is_some() || f.con(i.a[1]).is_some() {
                continue;
            }
            if let Some((r, at)) = known.get(&(i.ty, i.a[1], i.a[0])) {
                if t.over(*at, *b) {
                    pairs.push((*r, *v))
                }
            }
            known.entry((i.ty, i.a[0], i.a[1])).or_insert((*v, *b));
        }
    }
    if pairs.is_empty() {
        return 0;
    }
    let (count, home) = (uses(f, &t.s), homes(f));
    let mut users: FxMap<Val, Vec<Val>> = pairs.iter().flat_map(|p| [(p.0, vec![]), (p.1, vec![])]).collect();
    for v in t.walk.iter().flat_map(|b| &f.block(*b).insts) {
        for a in f.args(*v) {
            if let Some(l) = users.get_mut(a) {
                l.push(*v)
            }
        }
    }
    let mut n = 0;
    let mut had: Vec<Val> = vec![];
    for (r, v) in pairs {
        if had.contains(&r) || had.contains(&v) {
            continue;
        }
        let turns = |f: &Func, v: Val| {
            let all = &users[&v];
            all.len() == count[v.0 as usize] as usize && all.iter().all(|u| negative(f, *u, v).is_some())
        };
        let gone = match () {
            _ if turns(f, v) => v,
            _ if turns(f, r) => r,
            _ => continue,
        };
        for u in &users[&gone] {
            let Some((op, [a, b], k)) = negative(f, *u, gone) else { continue };
            let ty = f.ty(*u);
            let b = match k {
                Some(k) => {
                    let c = f.new_inst(Op::Con(k), ty, &[], f.inst(*u).from);
                    let list = &mut f.block_mut(home[u.0 as usize].unwrap_or(pretend_ssa::ENTRY)).insts;
                    let at = list.iter().position(|x| x == u).unwrap_or(0);
                    list.insert(at, c);
                    c
                }
                None => b,
            };
            let to = |x: Val| if x == gone { r } else { x };
            let i = &mut f.insts[u.0 as usize];
            (i.op, i.a) = (op, [to(a), if op == Op::Not { Val::NONE } else { to(b) }, Val::NONE])
        }
        if gone == r {
            // the first one is in front of everything, so it becomes the difference that stays
            let [a, b, _] = f.inst(r).a;
            f.insts[r.0 as usize].a = [b, a, Val::NONE];
            replace(f, &FxMap::from_iter([(v, r)]))
        }
        // what these use has changed
        had.extend([r, v]);
        had.extend(&users[&r]);
        had.extend(&users[&v]);
        n += 1
    }
    n
}

/// The operation, its arguments and a new number for the second one, if `v` is replaced by its negative.
fn negative(f: &Func, user: Val, v: Val) -> Option<(Op, [Val; 2], Option<u64>)> {
    let i = f.inst(user);
    if i.op.count() != 2 || i.a[0] == i.a[1] {
        return None;
    }
    let ([a, b, _], ones) = (i.a, i.ty.mask());
    let other = if a == v { b } else { a };
    match (i.op, f.con(other)) {
        (Op::Mul, Some(k)) => Some((Op::Mul, [v, other], Some(k.wrapping_neg() & ones))),
        (Op::Add, Some(k)) if k == ones => Some((Op::Not, [v, v], None)),
        (Op::Add, None) => Some((Op::Sub, [other, v], None)),
        (Op::Sub, None) if b == v => Some((Op::Add, [a, v], None)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::{same, Settings};
    use pretend_ssa::random::same as alike;
    use pretend_ssa::{check::check, text};

    #[test]
    fn one_of_two_differences() {
        // the second one, the first one, and none because one is returned and the other one shifted
        for (last, left) in [
            ("v6: i64 = con 0x25\n  v7: i64 = mul v3 v6\n  v8: i64 = xor v2 v7\n  ret v8", 1),
            ("v6: i64 = con 0xffffffffffffffff\n  v7: i64 = add v2 v6\n  v8: i64 = xor v3 v7\n  ret v8", 1),
            ("v6: i64 = shr v2 v0\n  v8: i64 = xor v3 v6\n  ret v8", 2),
        ] {
            let f = text::parse(&format!(
                "func 0x1000 64 f\nabi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64)\n  v2: i64 = sub v0 v1\n  v3: i64 = sub v1 v0\n  {last}\n"
            ))
            .unwrap();
            let mut g = f.clone();
            assert_eq!(same::run(&mut g, &Settings::default()) > 0, left == 1);
            assert_eq!(check(&g), Vec::<String>::new());
            assert!((0..20).all(|i| alike(&f, &g, i) == Ok(true)));
            crate::dead::run(&mut g, &Settings::default());
            assert_eq!(text::print(&g).matches(" = sub ").count(), left, "{}", text::print(&g))
        }
    }
}
