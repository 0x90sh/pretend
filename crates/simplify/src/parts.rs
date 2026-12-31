//! Lanes that are never read. What only fills the rest of a register vanishes, and a variable that
//! holds a single number in a vector becomes that number.

use crate::edit::{edge, edge_mut, into, is, Edit, To};
use pretend_ssa::shape::Shape;
use pretend_ssa::wide::constant;
use pretend_ssa::{eval, Bb, Func, Inst, Op, Ty, Val, ENTRY};

/// One bit for every byte of a type.
pub fn every(ty: Ty) -> u64 {
    u64::MAX >> (64 - ty.bytes().min(64))
}

/// The lanes that have one of these bytes.
fn lanes(l: Ty, bytes: u64) -> u64 {
    let n = l.bytes();
    (0..64 / n).fold(0, |m, i| m | ((bytes >> (i * n) & every(l) != 0) as u64) << i)
}

/// All bytes of these lanes.
fn whole(l: Ty, lanes: u64) -> u64 {
    let n = l.bytes();
    (0..64 / n).filter(|i| lanes >> i & 1 != 0).fold(0, |m, i| m | every(l) << (i * n))
}

/// What these bytes are of a value: bits of an integer, bytes of a vector, all of a number.
fn of_bytes(ty: Ty, bytes: u64) -> u64 {
    if ty.is_vector() {
        bytes
    } else if ty.is_int() {
        (0..8).filter(|i| bytes >> i & 1 != 0).fold(0, |m, i| m | 0xff << (8 * i))
    } else if bytes & every(ty) != 0 {
        u64::MAX
    } else {
        0
    }
}

fn to_bytes(ty: Ty, need: u64) -> u64 {
    if ty.is_vector() {
        need
    } else if ty.is_int() {
        (0..8).fold(0, |m, i| m | ((need >> (8 * i) & 0xff != 0) as u64) << i)
    } else {
        every(ty)
    }
}

/// Tells what an operation on vectors needs of its arguments if these parts of its result are read.
/// `false` for all other operations.
pub fn pass(f: &Func, v: Val, need: u64, mut ask: impl FnMut(Val, u64)) -> bool {
    let i = f.inst(v);
    let [a, b, c] = i.a;
    match i.op {
        Op::And | Op::Or if i.ty.is_vector() => {
            // bytes that the constant decides alone
            let k = constant(f, b).map(|k| eval::bytes(&k));
            let fixed = if i.op == Op::And { 0 } else { 0xff };
            let open = |k: [u8; 64]| (0..64).fold(0u64, |m, i| m | ((k[i] != fixed) as u64) << i);
            ask(a, need & k.map_or(u64::MAX, open));
            ask(b, need)
        }
        Op::Xor if i.ty.is_vector() => {
            ask(a, need);
            ask(b, need)
        }
        Op::Not if i.ty.is_vector() => ask(a, need),
        Op::Each(l, _) => {
            let need = whole(l, lanes(l, need));
            f.args(v).iter().for_each(|a| ask(*a, need))
        }
        Op::EachCmp(l, _) => {
            ask(a, whole(l, need));
            ask(b, whole(l, need))
        }
        Op::EachTurn(from, to, _) => ask(a, whole(from, lanes(to, need))),
        Op::Signs(l) => {
            let n = l.bytes();
            ask(a, (0..64 / n).filter(|i| need >> i & 1 != 0).fold(0, |m, i| m | 1 << (i * n + n - 1)))
        }
        Op::Spread(l) => ask(a, lanes(l, need)),
        Op::Blend(l) => {
            ask(a, lanes(l, need));
            let k = f.con(a).map(|k| whole(l, k));
            ask(b, need & k.unwrap_or(u64::MAX));
            ask(c, need & !k.unwrap_or(0))
        }
        Op::Splat => {
            let ty = f.ty(a);
            let n = ty.bytes();
            let bytes = (0..64 / n).fold(0, |m, i| m | need >> (i * n) & every(ty));
            ask(a, of_bytes(ty, bytes))
        }
        Op::Shuffle(n) => {
            let half = f.ty(a).bytes() as u8;
            let (mut x, mut y) = (0u64, 0u64);
            for (_, p) in f.shuffles[n as usize].iter().enumerate().filter(|p| need >> p.0 & 1 != 0) {
                match *p {
                    p if p < half => x |= 1 << p,
                    p if p < 2 * half => y |= 1 << (p - half),
                    _ => {}
                }
            }
            ask(a, x);
            ask(b, y)
        }
        Op::Lane(n) => ask(a, to_bytes(i.ty, need) << n),
        Op::Put(n) => {
            let ty = f.ty(b);
            ask(a, need & !(every(ty) << n));
            ask(b, of_bytes(ty, need >> n & every(ty)))
        }
        _ => return false,
    }
    true
}

/// A simpler vector that has the same bytes where they are read.
pub fn rule(e: &mut Edit, v: Val, need: u64) -> Option<To> {
    let i = *e.f.inst(v);
    let [a, b, c] = i.a;
    let need = need & every(i.ty);
    if !i.op.is_pure() || i.op.count() == 0 || need == every(i.ty) {
        return None;
    }
    if need == 0 {
        return is(e.f.constant(i.ty, &[0; 8]), &[]);
    }
    let known = |e: &Edit, v: Val, k: u8| {
        let own = constant(e.f, v).map(|k| eval::bytes(&k));
        own.is_some_and(|own| (0..64).all(|i| need >> i & 1 == 0 || own[i] == k))
    };
    match i.op {
        Op::And if known(e, b, 0xff) => Some(To::Same(a)),
        Op::Or | Op::Xor if known(e, b, 0) => Some(To::Same(a)),
        Op::Put(n) => {
            let own = every(e.ty(b)) << n;
            if need & own == 0 {
                return Some(To::Same(a));
            }
            if need & !own != 0 || matches!(e.op(a), Op::Undef | Op::Wide(_)) {
                return None;
            }
            let none = e.make(Op::Undef, i.ty, &[]);
            is(i.op, &[none, b])
        }
        Op::Blend(l) => {
            let k = e.con(a)?;
            let first = need & whole(l, k);
            if first == 0 {
                Some(To::Same(c))
            } else {
                (first == need).then_some(To::Same(b))
            }
        }
        Op::Shuffle(n) if e.ty(a) == i.ty => {
            let list = &e.f.shuffles[n as usize];
            let from = |at: usize| (0..list.len()).all(|k| need >> k & 1 == 0 || list[k] as usize == at + k);
            if from(0) {
                Some(To::Same(a))
            } else {
                from(list.len()).then_some(To::Same(b))
            }
        }
        _ => None,
    }
}

/// Block parameters of which only a single number is read, as `need` has it for each value.
pub fn variables(f: &mut Func, need: &[u64]) -> usize {
    let s = Shape::of(f);
    let mut all: Vec<(Bb, usize, Val, u8, Ty)> = vec![];
    {
        let into = into(f, &s);
        for b in s.order.iter().filter(|b| **b != ENTRY) {
            for (i, p) in f.block(*b).params.iter().enumerate().filter(|p| f.ty(*p.1).is_vector()) {
                let read = need.get(p.0 as usize).copied().unwrap_or(u64::MAX);
                let part = |v: Val| match f.op(v) {
                    Op::Put(n) => {
                        let ty = f.ty(f.args(v)[1]);
                        let fits = !ty.is_vector() && ty != Ty::I1 && read & !(every(ty) << n) == 0;
                        fits.then_some((n, ty))
                    }
                    _ => None,
                };
                if let Some((n, ty)) = into[b.0 as usize].iter().find_map(|e| part(e.2[i])).filter(|_| read != 0) {
                    all.push((*b, i, *p, n, ty))
                }
            }
        }
    }
    if all.is_empty() {
        return 0;
    }
    let into: Vec<Vec<(Bb, u32)>> =
        into(f, &s).into_iter().map(|l| l.into_iter().map(|e| (e.0, e.1)).collect()).collect();
    let n = all.len();
    for (b, i, p, at, ty) in all {
        let (wide, from) = (f.ty(p), f.block(b).from);
        let v = f.new_inst(Op::Param, ty, &[], from);
        let none = f.new_inst(Op::Undef, wide, &[], from);
        f.insts[p.0 as usize] = Inst { op: Op::Put(at), ty: wide, a: [none, v, Val::NONE], from };
        if let Some(name) = f.names.remove(&p) {
            f.names.insert(v, name);
        }
        let x = f.block_mut(b);
        x.params[i] = v;
        x.insts.splice(0..0, [none, p]);
        for (q, e) in &into[b.0 as usize] {
            let Some(a) = edge(&f.block(*q).end, *e as usize).map(|x| x.args[i]) else { continue };
            let part = f.new_inst(Op::Lane(at), ty, &[a], 0);
            let x = f.block_mut(*q);
            x.insts.push(part);
            if let Some(e) = edge_mut(&mut x.end, *e as usize) {
                e.args[i] = part
            }
        }
    }
    n
}
