//! Values that are put together from parts: rotations, reversed bytes, and bytes loaded one by one.

use crate::edit::{address, is, Edit, To};
use pretend_ssa::{Op, Ty, Val};

/// Where each byte of a value comes from: a value and the number of its byte, or zero.
type Parts = [Option<(Val, u8)>; 8];

struct Look {
    left: u32,
    /// Everything on the way is only used here.
    own: bool,
}

/// `a | b` and `a + b`, whichever computes them.
pub fn rule(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    if ty == Ty::I1 || ty == Ty::I8 && e.op(a) != Op::Shl && e.op(b) != Op::Shl {
        return None;
    }
    rotation(e, a, b, ty).or_else(|| assembled(e, a, b, ty))
}

fn rotation(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    let w = ty.bits() as u64;
    let (l, r) = if e.op(a) == Op::Shl { (a, b) } else { (b, a) };
    let ((x, left), (y, right)) = (e.two(l, Op::Shl)?, e.two(r, Op::Shr)?);
    if x != y {
        return None;
    }
    if let (Some(p), Some(q)) = (e.con(left), e.con(right)) {
        return (p + q == w).then(|| is(Op::Rol, &[x, left]))?;
    }
    // with a count of zero one side is the value and the other one nothing
    let rest = |e: &Edit, p: Val, q: Val| {
        e.two(q, Op::Sub).is_some_and(|s| e.con(s.0) == Some(w) && s.1 == p) && e.may(p) <= w
    };
    if rest(e, left, right) {
        return is(Op::Rol, &[x, left]);
    }
    if rest(e, right, left) {
        return is(Op::Ror, &[x, right]);
    }
    None
}

/// The same with counts that are cut to the width, where a count of zero gives the value twice.
pub fn turned(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    let w = ty.bits() as u64;
    let (l, r) = if e.op(a) == Op::Shl { (a, b) } else { (b, a) };
    let ((x, left), (y, right)) = (e.two(l, Op::Shl)?, e.two(r, Op::Shr)?);
    let ((p, m), (q, n)) = (e.with(left, Op::And)?, e.with(right, Op::And)?);
    if x != y || m != w - 1 || n != w - 1 {
        return None;
    }
    let minus = |e: &Edit, p: Val, q: Val| {
        e.one(q, Op::Neg) == Some(p)
            || e.two(q, Op::Sub).is_some_and(|s| s.1 == p && e.con(s.0).is_some_and(|k| k % w == 0))
    };
    if minus(e, p, q) {
        return is(Op::Rol, &[x, p]);
    }
    minus(e, q, p).then(|| is(Op::Ror, &[x, q]))?
}

fn joined(p: Parts, q: Parts) -> Option<Parts> {
    let mut r = [None; 8];
    for i in 0..8 {
        r[i] = match (p[i], q[i]) {
            (x, None) | (None, x) => x,
            _ => return None,
        }
    }
    Some(r)
}

fn parts(e: &Edit, v: Val, l: &mut Look) -> Option<Parts> {
    l.left = l.left.checked_sub(1)?;
    let i = e.f.inst(v);
    let n = i.ty.bytes() as usize;
    if !i.ty.is_int() || i.ty == Ty::I1 {
        return None;
    }
    let k = if i.op.count() == 2 { e.con(i.a[1]) } else { None };
    let bytes = k.filter(|k| k % 8 == 0 && *k < i.ty.bits() as u64).map(|k| k as usize / 8);
    let mut r: Parts = [None; 8];
    match (i.op, bytes) {
        (Op::Con(0), _) => return Some(r),
        (Op::Or | Op::Add | Op::Xor, _) if k.is_none() => {
            let (p, q) = (parts(e, i.a[0], l)?, parts(e, i.a[1], l)?);
            r = joined(p, q)?
        }
        (Op::And, _) if k.is_some_and(|k| k.to_le_bytes().iter().all(|b| matches!(b, 0 | 0xff))) => {
            let (p, k) = (parts(e, i.a[0], l)?, k?.to_le_bytes());
            (0..n).filter(|i| k[*i] != 0).for_each(|i| r[i] = p[i])
        }
        (Op::Shl, Some(k)) => {
            let p = parts(e, i.a[0], l)?;
            r[k..n].copy_from_slice(&p[..n - k])
        }
        (Op::Shr, Some(k)) => {
            let p = parts(e, i.a[0], l)?;
            r[..n - k].copy_from_slice(&p[k..n])
        }
        (Op::Rol | Op::Ror, Some(k)) => {
            let p = parts(e, i.a[0], l)?;
            let k = if i.op == Op::Rol { k } else { n - k };
            (0..n).for_each(|i| r[(i + k) % n] = p[i])
        }
        (Op::Bswap, _) => {
            let p = parts(e, i.a[0], l)?;
            (0..n).for_each(|i| r[i] = p[n - 1 - i])
        }
        (Op::Zext, _) => r = parts(e, i.a[0], l)?,
        (Op::Trunc, _) => {
            let p = parts(e, i.a[0], l)?;
            r[..n].copy_from_slice(&p[..n])
        }
        _ => (0..n).for_each(|i| r[i] = Some((v, i as u8))),
    }
    l.own &= e.once(v);
    Some(r)
}

fn assembled(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    let mut l = Look { left: 48, own: true };
    let p = joined(parts(e, a, &mut l)?, parts(e, b, &mut l)?)?;
    let n = ty.bytes() as usize;
    let (x, first) = p[0]?;
    let filled = p[..n].iter().take_while(|p| p.is_some()).count();
    if p[filled..].iter().any(|p| p.is_some()) || !filled.is_power_of_two() || filled < 2 {
        return None;
    }
    if p[..filled].iter().all(|p| p.is_some_and(|p| p.0 == x)) {
        let t = e.ty(x);
        let at = |i: usize| p[i].map_or(0, |p| p.1 as usize);
        let size = t.bytes() as usize;
        if first == 0 && (0..filled).all(|i| at(i) == i) {
            return match () {
                _ if size == n && filled == n => Some(To::Same(x)),
                _ if size == filled => is(Op::Zext, &[x]),
                _ if size > n && filled == n => is(Op::Trunc, &[x]),
                _ => None,
            };
        }
        if size != filled {
            return None;
        }
        let whole = |op: Op, k: Option<Val>| {
            if n == size {
                is(op, &[Some(x), k].into_iter().flatten().collect::<Vec<_>>())
            } else {
                None
            }
        };
        if (0..n).all(|i| at(i % size) == size - 1 - i % size) && size > 2 {
            return whole(Op::Bswap, None);
        }
        let turn = (size - first as usize) % size;
        if (0..size).all(|i| at((i + turn) % size) == i) {
            let k = e.k(t, 8 * turn as u64);
            return whole(Op::Rol, Some(k));
        }
        return None;
    }
    if l.own {
        return loads(e, &p[..filled], ty);
    }
    None
}

fn loads(e: &mut Edit, p: &[Option<(Val, u8)>], ty: Ty) -> Option<To> {
    let mut all: Vec<Val> = vec![];
    let mut places = vec![];
    let Op::Load(mem) = e.op(p[0]?.0) else { return None };
    for (v, i) in p.iter().flatten() {
        if e.op(*v) != Op::Load(mem) || mem.hard || !e.once(*v) {
            return None;
        }
        let mut at = address(e.f, e.f.inst(*v).a[0]);
        at.off = at.off.wrapping_add(*i as i64);
        places.push((at, *v, *i));
        if !all.contains(v) {
            all.push(*v)
        }
    }
    let up =
        places.windows(2).all(|w| (w[0].0.root, w[0].0.var, w[0].0.off + 1) == (w[1].0.root, w[1].0.var, w[1].0.off));
    let down =
        places.windows(2).all(|w| (w[0].0.root, w[0].0.var, w[0].0.off - 1) == (w[1].0.root, w[1].0.var, w[1].0.off));
    if !up && !down {
        return None;
    }
    // the load comes at the end, so nothing may write between the first part and this point
    let mut found = 0;
    for v in e.out.iter().rev().take(200) {
        let f = e.f.effects(*v);
        if f.writes || f.state || f.stops {
            return None;
        }
        found += all.contains(v) as usize;
        if found == all.len() {
            break;
        }
    }
    let low = if up { places[0] } else { places[places.len() - 1] };
    if found != all.len() || low.2 != 0 {
        return None;
    }
    let t = Ty::int(8 * p.len() as u32)?;
    let mut r = e.add(Op::Load(mem), t, &[e.f.inst(low.1).a[0]]);
    if down {
        r = if t == Ty::I16 { e.bin_k(Op::Rol, r, 8) } else { e.un(Op::Bswap, r) }
    }
    if t == ty {
        Some(To::Same(r))
    } else {
        is(Op::Zext, &[r])
    }
}
