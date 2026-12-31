//! Finds values that are always equal, through loops as well, and keeps the first one. This covers
//! block parameters that always get the same value and parameters that are copies of each other.

use crate::edit::{drop_params, into, is_free, New, Tree};
use crate::{reuse, Settings};
use pretend_core::code::FxMap;
use pretend_ssa::{Func, Op, Ty, Val, ENTRY};

/// Not numbered yet, which means equal to anything.
const OPEN: u32 = u32::MAX;

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let t = Tree::of(f);
    let class = classes(f, &t);
    replace(f, &t, &class) + reuse::run(f, &t)
}

/// Gives equal values the same number. Everything counts as equal until a difference is found.
fn classes(f: &Func, t: &Tree) -> Vec<u32> {
    let mut class = vec![OPEN; f.insts.len()];
    let into = into(f, &t.s);
    let mut same: FxMap<(Op, Ty, [u32; 3]), u32> = FxMap::default();
    let mut joins: FxMap<Vec<u32>, u32> = FxMap::default();
    // the number of a class is that of its first member, so that numbers settle
    loop {
        same.clear();
        let mut changed = false;
        for b in &t.s.order {
            joins.clear();
            let x = f.block(*b);
            for (i, p) in x.params.iter().enumerate() {
                let new = if *b == ENTRY {
                    p.0
                } else {
                    let list: Vec<u32> = into[b.0 as usize].iter().map(|e| class[e.2[i].0 as usize]).collect();
                    let mut known = list.iter().copied().filter(|c| *c != OPEN);
                    let first = known.next().unwrap_or(OPEN);
                    if known.all(|c| c == first) {
                        first
                    } else {
                        *joins.entry(list).or_insert(p.0)
                    }
                };
                changed |= std::mem::replace(&mut class[p.0 as usize], new) != new
            }
            for v in &x.insts {
                let i = f.inst(*v);
                let new = if f.is_pure(*v) {
                    let mut a = [OPEN; 3];
                    (0..i.op.count()).for_each(|k| a[k] = class[i.a[k].0 as usize]);
                    if i.op.commutes() && a[0] > a[1] {
                        a.swap(0, 1)
                    }
                    *same.entry((i.op, i.ty, a)).or_insert(v.0)
                } else if let Op::Get(_) = i.op {
                    let a = [class[i.a[0].0 as usize], OPEN, OPEN];
                    *same.entry((i.op, i.ty, a)).or_insert(v.0)
                } else {
                    v.0
                };
                changed |= std::mem::replace(&mut class[v.0 as usize], new) != new
            }
        }
        if !changed {
            return class;
        }
    }
}

fn replace(f: &mut Func, t: &Tree, class: &[u32]) -> usize {
    let mut first: Vec<Option<(Val, pretend_ssa::Bb)>> = vec![None; f.insts.len()];
    let mut new = New::of(f);
    let mut gone = vec![false; f.insts.len()];
    let mut n = 0;
    for b in &t.walk {
        let mut list = std::mem::take(&mut f.block_mut(*b).insts);
        let mut see = |v: Val| {
            let slot = &mut first[class[v.0 as usize] as usize];
            match slot {
                // a constant is worth more than a variable that always has its value
                Some((x, home)) if t.over(*home, *b) && (is_free(f.op(*x)) || !is_free(f.op(v))) => {
                    new.set(v, *x);
                    n += !is_free(f.op(v)) as usize;
                    false
                }
                _ => {
                    *slot = Some((v, *b));
                    true
                }
            }
        };
        for p in &f.block(*b).params {
            gone[p.0 as usize] = !see(*p)
        }
        list.retain(|v| see(*v));
        f.block_mut(*b).insts = list;
    }
    drop_params(f, &gone);
    new.apply(f);
    n
}
