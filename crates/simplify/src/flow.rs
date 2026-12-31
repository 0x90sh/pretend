//! Tidies the blocks: unreachable ones go, straight ones are joined, empty ones are skipped, and
//! branches that make no difference become jumps.

use crate::edit::{is_free, sweep, New};
use crate::Settings;
use pretend_ssa::shape::{uses, Shape};
use pretend_ssa::{Bb, Edge, End, Func, Op, Ty, Val, ENTRY};

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let mut n = sweep(f);
    for _ in 0..8 {
        let more = f.ids().map(|b| branch(f, b) as usize).sum::<usize>() + skip(f) + merge(f);
        if more == 0 {
            break;
        }
        n += more + sweep(f)
    }
    n
}

pub fn insert(f: &mut Func, b: Bb, op: Op, ty: Ty, a: &[Val]) -> Val {
    let v = f.new_inst(op, ty, a, 0);
    f.block_mut(b).insts.push(v);
    v
}

pub fn alike(f: &Func, a: Val, b: Val) -> bool {
    a == b || is_free(f.op(a)) && f.op(a) == f.op(b) && f.op(a) != Op::Undef && f.ty(a) == f.ty(b)
}

fn alike_edges(f: &Func, a: &Edge, b: &Edge) -> bool {
    a.to == b.to && a.args.iter().zip(&b.args).all(|(x, y)| alike(f, *x, *y))
}

fn branch(f: &mut Func, b: Bb) -> bool {
    match &f.block(b).end {
        End::If(c, x, y) => {
            let c = *c;
            if alike_edges(f, x, y) {
                let e = x.clone();
                f.block_mut(b).end = End::Jump(e);
                return true;
            }
            if f.op(c) == Op::Not {
                let c = f.inst(c).a[0];
                let (x, y) = (x.clone(), y.clone());
                f.block_mut(b).end = End::If(c, y, x);
                return true;
            }
            let differ = |i: &usize| !alike(f, x.args[*i], y.args[*i]);
            if x.to != y.to || (0..x.args.len()).filter(differ).count() != 1 {
                return false;
            }
            let i = (0..x.args.len()).find(differ).unwrap_or(0);
            let (mut e, p, q) = (x.clone(), x.args[i], y.args[i]);
            // branches are easier to read than a chain of choices
            if f.op(p) == Op::Select || f.op(q) == Op::Select {
                return false;
            }
            e.args[i] = insert(f, b, Op::Select, f.ty(p), &[c, p, q]);
            f.block_mut(b).end = End::Jump(e);
            true
        }
        End::Switch(..) => switch(f, b),
        _ => false,
    }
}

fn switch(f: &mut Func, b: Bb) -> bool {
    let End::Switch(v, mut all, other) = std::mem::take(&mut f.block_mut(b).end) else { return false };
    let before = all.len();
    if let Some(e) = &other {
        all.retain(|x| !alike_edges(f, &x.1, e))
    }
    let i = *f.inst(v);
    let ty = i.ty;
    let mut value = v;
    let k = if i.op.count() == 2 { f.con(i.a[1]) } else { None };
    match (i.op, k) {
        (Op::Add, Some(k)) => {
            all.iter_mut().for_each(|x| x.0 = x.0.wrapping_sub(k) & ty.mask());
            value = i.a[0]
        }
        (Op::Xor, Some(k)) => {
            all.iter_mut().for_each(|x| x.0 ^= k);
            value = i.a[0]
        }
        (Op::Zext, _) if all.iter().all(|x| x.0 & !f.ty(i.a[0]).mask() == 0) => value = i.a[0],
        _ => {}
    }
    let first = other.clone().or(all.first().map(|x| x.1.clone()));
    let same = first.as_ref().is_some_and(|e| all.iter().all(|x| alike_edges(f, &x.1, e)));
    let mut changed = value != v || all.len() != before;
    let test = |f: &mut Func, k: u64, x: Edge, y: Edge| {
        let k = insert(f, b, Op::Con(k), ty, &[]);
        let c = insert(f, b, Op::Eq, Ty::I1, &[value, k]);
        End::If(c, x, y)
    };
    let end = match (first, &other, &all[..]) {
        (Some(e), ..) if same => {
            changed = true;
            End::Jump(e)
        }
        (_, Some(e), [x]) if f.ty(value) == ty => {
            changed = true;
            test(f, x.0, x.1.clone(), e.clone())
        }
        (_, None, [x, y]) if f.ty(value) == ty => {
            changed = true;
            test(f, x.0, x.1.clone(), y.1.clone())
        }
        _ => {
            all.sort_by_key(|x| x.0);
            End::Switch(value, all, other)
        }
    };
    f.block_mut(b).end = end;
    changed
}

/// Jumps to a block that only jumps on go to its target.
fn skip(f: &mut Func) -> usize {
    // the parameters of an empty block may only be used by its own jump
    let count = uses(f, &Shape::of(f));
    let empty: Vec<bool> = f
        .ids()
        .map(|b| {
            let x = f.block(b);
            let End::Jump(on) = &x.end else { return false };
            let own = |v: &Val| on.args.iter().filter(|a| *a == v).count() as u32;
            let free = |v: &Val| is_free(f.op(*v)) && (f.op(*v) != Op::Undef || count[v.0 as usize] == 0);
            b != ENTRY
                && x.insts.iter().all(free)
                && x.params.iter().chain(&x.insts).all(|p| count[p.0 as usize] == own(p))
        })
        .collect();
    let mut n = 0;
    for b in f.ids().filter(|b| !empty[b.0 as usize]) {
        let mut end = std::mem::take(&mut f.block_mut(b).end);
        for e in end.edges_mut() {
            let mut now = e.clone();
            let mut hops = 0;
            while empty[now.to.0 as usize] && hops <= empty.len() {
                let x = &f.blocks[now.to.0 as usize];
                let End::Jump(on) = &x.end else { break };
                let args = on.args.iter().map(|a| x.params.iter().position(|p| p == a).map_or(*a, |i| now.args[i]));
                now = Edge { to: on.to, args: args.collect() };
                hops += 1
            }
            // empty blocks in a circle are a loop without an end
            if hops == 0 || hops > empty.len() {
                continue;
            }
            for a in &mut now.args {
                // constants of a skipped block have to be here now
                if is_free(f.op(*a)) && !f.block(b).insts.contains(a) {
                    *a = insert(f, b, f.op(*a), f.ty(*a), &[])
                }
            }
            *e = now;
            n += 1
        }
        f.block_mut(b).end = end
    }
    n
}

/// A block with one way in continues the block before it.
fn merge(f: &mut Func) -> usize {
    let mut ways = vec![0u32; f.blocks.len()];
    ways[0] = 2;
    f.blocks.iter().flat_map(|b| b.end.edges()).for_each(|e| ways[e.to.0 as usize] += 1);
    let mut new = New::of(f);
    let mut n = 0;
    for b in 0..f.blocks.len() {
        while let End::Jump(e) = &f.blocks[b].end {
            let to = e.to.0 as usize;
            if ways[to] != 1 || to == b {
                break;
            }
            let args = e.args.clone();
            let next = std::mem::take(&mut f.blocks[to]);
            next.params.iter().zip(args).for_each(|(p, a)| new.set(*p, a));
            f.blocks[b].insts.extend(next.insts);
            f.blocks[b].end = next.end;
            ways[to] = 0;
            n += 1
        }
    }
    new.apply(f);
    n
}
