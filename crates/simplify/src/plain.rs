//! Rules of plain algebra. The preferred forms: constants on the right and outside, `x + -5` for
//! `x - 5`, `<` with a constant for `<=`, narrow operations before extensions, conditions as
//! comparisons.

use crate::edit::{is, rewrite, Edit, To};
use crate::{bytes, divide, mixes, numbers, Settings};
use pretend_ssa::fold::{bits, number, signed};
use pretend_ssa::{Func, Op, Ty, Val};

pub fn run(f: &mut Func, _: &Settings) -> usize {
    rewrite(f, rule)
}

pub fn rule(e: &mut Edit, v: Val) -> Option<To> {
    if let Some(t) = numbers::rule(e, v) {
        return Some(t);
    }
    let i = *e.f.inst(v);
    let (ty, [a, b, c]) = (i.ty, i.a);
    match i.op {
        Op::Lane(n) => return lane(e, a, n as u32, ty),
        Op::Put(n) => return put(e, a, b, n, ty),
        _ if !ty.is_int() => return None,
        op if ty == Ty::I1 && op.is_pure() && matches!(op.count(), 1 | 2) && e.ty(a) == Ty::I1 => {
            if let Some(t) = one_bit(e, op, a, b) {
                return Some(t);
            }
        }
        _ => {}
    }
    match i.op {
        Op::Add => add(e, a, b, ty),
        Op::Sub => sub(e, a, b, ty),
        Op::Neg => neg(e, a, ty),
        Op::Not => not(e, a, ty),
        Op::Mul => mul(e, a, b, ty),
        Op::And => and(e, a, b, ty),
        Op::Or => or(e, a, b, ty),
        Op::Xor => xor(e, a, b, ty),
        Op::Shl | Op::Shr | Op::Sar => shift(e, i.op, a, b, ty),
        Op::Rol | Op::Ror => turn(e, i.op, a, b, ty),
        Op::Bswap if ty == Ty::I8 => Some(To::Same(a)),
        Op::Bswap if ty == Ty::I16 => e.is_k(Op::Rol, a, 8),
        Op::HighU => divide::whole(e, a, b, ty),
        Op::DivU | Op::DivS | Op::RemU | Op::RemS => divide::rule(e, i.op, a, b, ty),
        Op::Select => select(e, a, b, c, ty),
        Op::Trunc => trunc(e, a, ty),
        Op::Zext => zext(e, a, ty),
        Op::Sext => sext(e, a, ty),
        op if op.is_compare() => compare(e, op, a, b),
        _ => None,
    }
}

/// Arithmetic and comparisons of single bits are logic.
fn one_bit(e: &mut Edit, op: Op, a: Val, b: Val) -> Option<To> {
    let not = |e: &mut Edit, op: Op, x: Val, y: Val| {
        let x = e.un(Op::Not, x);
        is(op, &[x, y])
    };
    match op {
        Op::Add | Op::Sub | Op::Ne => is(Op::Xor, &[a, b]),
        Op::Mul => is(Op::And, &[a, b]),
        Op::Neg | Op::Rol | Op::Ror | Op::Sar => Some(To::Same(a)),
        Op::Eq => {
            let x = e.bin(Op::Xor, a, b);
            is(Op::Not, &[x])
        }
        // as a signed number a set bit is -1
        Op::Ult => not(e, Op::And, a, b),
        Op::Ule => not(e, Op::Or, a, b),
        Op::Slt | Op::Shl | Op::Shr => not(e, Op::And, b, a),
        Op::Sle => not(e, Op::Or, b, a),
        _ => None,
    }
}

const ONES: u64 = u64::MAX;

fn factor(e: &Edit, v: Val) -> (Val, u64) {
    if let Some((x, k)) = e.with(v, Op::Mul) {
        return (x, k);
    }
    if let Some((x, k)) = e.with(v, Op::Shl).filter(|x| x.1 < e.ty(v).bits() as u64) {
        return (x, 1 << k);
    }
    e.one(v, Op::Neg).map_or((v, 1), |x| (x, ONES))
}

pub fn times(e: &mut Edit, x: Val, k: u64) -> Val {
    let m = e.ty(x).mask();
    match k & m {
        0 => e.k(e.ty(x), 0),
        1 => x,
        k if k == m => e.un(Op::Neg, x),
        k if k.is_power_of_two() => e.bin_k(Op::Shl, x, k.trailing_zeros() as u64),
        k => e.bin_k(Op::Mul, x, k),
    }
}

/// Collects a sum and writes it again if terms cancel or meet.
fn sum(e: &mut Edit, op: Op, a: Val, b: Val, ty: Ty) -> Option<To> {
    let m = ty.mask();
    let mut work = vec![(b, if op == Op::Sub { ONES } else { 1 }, true), (a, 1, true)];
    let (mut terms, mut k): (Vec<(Val, u64)>, u64) = (vec![], 0);
    // operations that the new form replaces, and the parts of the old one
    let (mut old, mut leaves) = (1, 0);
    while let Some((v, c, first)) = work.pop() {
        if leaves + work.len() > 24 {
            return None;
        }
        let i = *e.f.inst(v);
        let once = e.once(v);
        if (once || first) && matches!(i.op, Op::Add | Op::Sub | Op::Neg | Op::Not) {
            old += once as usize;
            match i.op {
                Op::Add => work.extend([(i.a[1], c, false), (i.a[0], c, false)]),
                Op::Sub => work.extend([(i.a[1], c.wrapping_neg(), false), (i.a[0], c, false)]),
                op => {
                    k = k.wrapping_sub(if op == Op::Not { c } else { 0 });
                    work.push((i.a[0], c.wrapping_neg(), false))
                }
            }
            continue;
        }
        leaves += 1;
        if let Op::Con(n) = i.op {
            k = k.wrapping_add(n.wrapping_mul(c));
            continue;
        }
        let (x, n) = factor(e, v);
        old += (once && x != v) as usize;
        let c = c.wrapping_mul(n);
        match terms.iter_mut().find(|t| t.0 == x) {
            Some(t) => t.1 = t.1.wrapping_add(c),
            None => terms.push((x, c)),
        }
    }
    terms.retain(|t| t.1 & m != 0);
    k &= m;
    let parts = terms.len() + (k != 0) as usize;
    let scaled = terms.iter().filter(|t| t.1 & m != 1 && t.1 & m != m).count();
    if parts >= leaves || parts.saturating_sub(1) + scaled > old {
        return None;
    }
    let minus = |c: u64| signed(c & m, ty) < 0 && c & m != 1 << (ty.bits() - 1);
    let mut sum: Option<Val> = None;
    for (x, c) in terms.iter().filter(|t| !minus(t.1)) {
        let t = times(e, *x, *c);
        sum = Some(sum.map_or(t, |s| e.bin(Op::Add, s, t)))
    }
    for (x, c) in terms.iter().filter(|t| minus(t.1)) {
        let t = times(e, *x, c.wrapping_neg());
        let s = sum.unwrap_or_else(|| e.k(ty, std::mem::take(&mut k)));
        sum = Some(e.bin(Op::Sub, s, t))
    }
    match sum {
        None => e.is_con(k),
        Some(s) if k == 0 => Some(To::Same(s)),
        Some(s) => e.is_k(Op::Add, s, k),
    }
}

/// The same for operations on bits: equal parts vanish or cancel.
fn chain(e: &mut Edit, op: Op, a: Val, b: Val, ty: Ty) -> Option<To> {
    if e.op(a) != op && e.op(b) != op {
        return None;
    }
    let m = ty.mask();
    let none = if op == Op::And { m } else { 0 };
    let (mut work, mut parts, mut leaves, mut k) = (vec![(b, true), (a, true)], Vec::<Val>::new(), 0, none);
    while let Some((v, first)) = work.pop() {
        if leaves + work.len() > 24 {
            return None;
        }
        let i = *e.f.inst(v);
        if i.op == op && (first || e.once(v)) {
            work.extend([(i.a[1], false), (i.a[0], false)]);
            continue;
        }
        leaves += 1;
        let x = match (i.op, op) {
            (Op::Con(n), Op::And) => {
                k &= n;
                continue;
            }
            (Op::Con(n), Op::Or) => {
                k |= n;
                continue;
            }
            (Op::Con(n), _) => {
                k ^= n;
                continue;
            }
            (Op::Not, Op::Xor) => {
                k ^= m;
                i.a[0]
            }
            _ => v,
        };
        match parts.iter().position(|p| *p == x) {
            Some(p) if op == Op::Xor => drop(parts.remove(p)),
            Some(_) => {}
            None => parts.push(x),
        }
    }
    if op != Op::Xor && parts.iter().any(|p| e.one(*p, Op::Not).is_some_and(|x| parts.contains(&x))) {
        return e.is_con(m ^ none);
    }
    if parts.len() + (k != none) as usize >= leaves {
        return None;
    }
    let mut r = None;
    for p in parts {
        r = Some(r.map_or(p, |r| e.bin(op, r, p)))
    }
    match r {
        None => e.is_con(k),
        Some(r) if k == none => Some(To::Same(r)),
        Some(r) => e.is_k(op, r, k),
    }
}

/// `x - (~v | c) + k` as `x + (v & ~c) + (k + 1)`, and the same with a sum or with `&`.
fn less_not(e: &mut Edit, a: Val, k: u64) -> Option<To> {
    let i = *e.f.inst(a);
    if !matches!(i.op, Op::Add | Op::Sub) || !e.once(a) {
        return None;
    }
    let sides = [(i.a[0], i.a[1]), (i.a[1], i.a[0])];
    sides.into_iter().take(if i.op == Op::Add { 2 } else { 1 }).find_map(|(x, y)| {
        let j = *e.f.inst(y);
        if !matches!(j.op, Op::And | Op::Or) || !e.once(y) || e.op(j.a[0]) != Op::Not || !e.once(j.a[0]) {
            return None;
        }
        let c = e.con(j.a[1])?;
        let v = e.f.inst(j.a[0]).a[0];
        let v = e.bin_k(if j.op == Op::Or { Op::And } else { Op::Or }, v, !c);
        let (op, one) = if i.op == Op::Sub { (Op::Add, 1) } else { (Op::Sub, ONES) };
        let r = e.bin(op, x, v);
        e.is_k(Op::Add, r, k.wrapping_add(one))
    })
}

fn add(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    if let Some(k) = e.con(b) {
        if let Some(t) = less_not(e, a, k) {
            return Some(t);
        }
        let i = *e.f.inst(a);
        match i.op {
            Op::Add => {
                if let Some(n) = e.con(i.a[1]) {
                    return e.is_k(Op::Add, i.a[0], n.wrapping_add(k));
                }
                for (x, y) in [(i.a[0], i.a[1]), (i.a[1], i.a[0])] {
                    if matches!(e.op(y), Op::Stack(_) | Op::Image(_)) {
                        let y = e.bin(Op::Add, y, b);
                        return is(Op::Add, &[x, y]);
                    }
                }
            }
            Op::Sub => {
                if let Some(n) = e.con(i.a[0]) {
                    let n = e.k(ty, n.wrapping_add(k));
                    return is(Op::Sub, &[n, i.a[1]]);
                }
            }
            Op::Not => {
                let n = e.k(ty, k.wrapping_sub(1));
                return is(Op::Sub, &[n, i.a[0]]);
            }
            _ => {}
        }
        return choice(e, Op::Add, a, k, ty);
    }
    for (x, y) in [(a, b), (b, a)] {
        let (i, once) = (*e.f.inst(y), e.once(y));
        let k = if i.op.count() == 2 { e.con(i.a[1]) } else { None };
        match (i.op, k) {
            (Op::Neg, _) => return is(Op::Sub, &[x, i.a[0]]),
            (Op::Not, _) if once => {
                let d = e.bin(Op::Sub, x, i.a[0]);
                return e.is_k(Op::Add, d, ONES);
            }
            (Op::Add, Some(k)) if once => {
                let s = e.bin(Op::Add, x, i.a[0]);
                return e.is_k(Op::Add, s, k);
            }
            (Op::Sub, _) if once => {
                if let Some(k) = e.con(i.a[0]) {
                    let d = e.bin(Op::Sub, x, i.a[1]);
                    return e.is_k(Op::Add, d, k);
                }
            }
            (Op::Mul, Some(k)) if once && signed(k, ty) < 0 && signed(k, ty) != i64::MIN => {
                let p = times(e, i.a[0], k.wrapping_neg());
                return is(Op::Sub, &[x, p]);
            }
            _ => {}
        }
        if let Some(t) = masked(e, Op::Add, x, y, ty) {
            return Some(t);
        }
    }
    halves(e, a, b)
        .or_else(|| sum(e, Op::Add, a, b, ty))
        .or_else(|| bytes::rule(e, a, b, ty))
        .or_else(|| divide::sum(e, a, b))
}

fn sub(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    if let Some(k) = e.con(b) {
        return e.is_k(Op::Add, a, k.wrapping_neg());
    }
    let (i, j) = (*e.f.inst(a), *e.f.inst(b));
    if let Op::Con(k) = i.op {
        if let Some((x, n)) = e.with(b, Op::Add) {
            let k = e.k(ty, k.wrapping_sub(n));
            return is(Op::Sub, &[k, x]);
        }
        if let (Op::Sub, Some(n)) = (j.op, if j.op == Op::Sub { e.con(j.a[0]) } else { None }) {
            return e.is_k(Op::Add, j.a[1], k.wrapping_sub(n));
        }
        if j.op == Op::Not {
            return e.is_k(Op::Add, j.a[0], k.wrapping_add(1));
        }
    }
    if j.op == Op::Neg {
        return is(Op::Add, &[a, j.a[0]]);
    }
    if i.op == Op::Not && j.op == Op::Not {
        return is(Op::Sub, &[j.a[0], i.a[0]]);
    }
    if i.op == Op::Neg && e.once(a) {
        let s = e.bin(Op::Add, i.a[0], b);
        return is(Op::Neg, &[s]);
    }
    if let Some((x, k)) = e.with(a, Op::Add).filter(|_| e.once(a)) {
        let d = e.bin(Op::Sub, x, b);
        return e.is_k(Op::Add, d, k);
    }
    if let Some((y, k)) = e.with(b, Op::Add).filter(|_| e.once(b)) {
        let d = e.bin(Op::Sub, a, y);
        return e.is_k(Op::Add, d, k.wrapping_neg());
    }
    if let Some((x, k)) = e.with(b, Op::And).filter(|x| x.0 == a) {
        return e.is_k(Op::And, x, !k);
    }
    // the absolute value and the negation under a condition, computed with a mask of the sign
    if i.op == Op::Xor {
        for (x, s) in [(i.a[0], i.a[1]), (i.a[1], i.a[0])] {
            if s == b {
                if let Some(c) = mask_of(e, s) {
                    let n = e.un(Op::Neg, x);
                    return is(Op::Select, &[c, n, x]);
                }
            }
        }
    }
    masked(e, Op::Sub, a, b, ty).or_else(|| sum(e, Op::Sub, a, b, ty)).or_else(|| divide::rest(e, a, b, ty))
}

/// The condition of a value that is all ones if it holds and 0 if not.
fn mask_of(e: &mut Edit, v: Val) -> Option<Val> {
    if let Some(c) = e.one(v, Op::Sext).filter(|c| e.ty(*c) == Ty::I1) {
        return Some(c);
    }
    let ty = e.ty(v);
    let (x, _) = e.with(v, Op::Sar).filter(|x| x.1 >= ty.bits() as u64 - 1)?;
    Some(e.bin_k(Op::Slt, x, 0))
}

/// `y + (c ? x - y : 0)` and the same with xor select one of both.
fn masked(e: &mut Edit, op: Op, y: Val, s: Val, ty: Ty) -> Option<To> {
    let i = *e.f.inst(s);
    if i.op != Op::Select || !e.once(s) {
        return None;
    }
    for (d, zero, first) in [(i.a[1], i.a[2], true), (i.a[2], i.a[1], false)] {
        if e.con(zero) != Some(0) {
            continue;
        }
        let other = match op {
            Op::Add => e.two(d, Op::Sub).filter(|x| x.1 == y).map(|x| x.0),
            Op::Sub => e.two(d, Op::Sub).filter(|x| x.0 == y).map(|x| x.1),
            _ => match e.two(d, Op::Xor) {
                Some(x) if x.0 == y => Some(x.1),
                Some(x) if x.1 == y => Some(x.0),
                _ => match (e.con(y), e.con(d)) {
                    (Some(p), Some(q)) => Some(e.k(ty, p ^ q)),
                    _ => None,
                },
            },
        };
        if let Some(x) = other {
            return is(Op::Select, &if first { [i.a[0], x, y] } else { [i.a[0], y, x] });
        }
    }
    None
}

fn choice(e: &mut Edit, op: Op, s: Val, k: u64, ty: Ty) -> Option<To> {
    let i = *e.f.inst(s);
    if i.op != Op::Select || !e.once(s) {
        return None;
    }
    let (p, q) = (e.con(i.a[1])?, e.con(i.a[2])?);
    let (p, q) = (number(op, ty, i.ty, p, k, 0)?, number(op, ty, i.ty, q, k, 0)?);
    let (p, q) = (e.k(ty, p), e.k(ty, q));
    is(Op::Select, &[i.a[0], p, q])
}

fn neg(e: &mut Edit, a: Val, ty: Ty) -> Option<To> {
    let i = *e.f.inst(a);
    match i.op {
        Op::Not => return e.is_k(Op::Add, i.a[0], 1),
        Op::Zext if e.ty(i.a[0]) == Ty::I1 => return is(Op::Sext, &[i.a[0]]),
        Op::Sext if e.ty(i.a[0]) == Ty::I1 => return is(Op::Zext, &[i.a[0]]),
        Op::Sub if e.once(a) => return is(Op::Sub, &[i.a[1], i.a[0]]),
        _ => {}
    }
    if let Some((x, k)) = e.with(a, Op::Add) {
        let k = e.k(ty, k.wrapping_neg());
        return is(Op::Sub, &[k, x]);
    }
    let (x, k) = e.with(a, Op::Mul).filter(|_| e.once(a))?;
    e.is_k(Op::Mul, x, k.wrapping_neg())
}

pub fn opposite(op: Op, a: Val, b: Val) -> Option<(Op, Val, Val)> {
    Some(match op {
        Op::Eq => (Op::Ne, a, b),
        Op::Ne => (Op::Eq, a, b),
        Op::Ult => (Op::Ule, b, a),
        Op::Ule => (Op::Ult, b, a),
        Op::Slt => (Op::Sle, b, a),
        Op::Sle => (Op::Slt, b, a),
        _ => return None,
    })
}

fn not(e: &mut Edit, a: Val, ty: Ty) -> Option<To> {
    let i = *e.f.inst(a);
    if let Some((op, x, y)) = opposite(i.op, i.a[0], i.a[1]) {
        return is(op, &[x, y]);
    }
    match i.op {
        Op::Neg => return e.is_k(Op::Add, i.a[0], ONES),
        Op::Sext if e.ty(i.a[0]) == Ty::I1 => {
            let c = e.un(Op::Not, i.a[0]);
            return is(Op::Sext, &[c]);
        }
        Op::Sub => {
            if let Some(k) = e.con(i.a[0]) {
                return e.is_k(Op::Add, i.a[1], !k);
            }
        }
        _ => {}
    }
    if let Some((x, k)) = e.with(a, Op::Add) {
        let k = e.k(ty, !k);
        return is(Op::Sub, &[k, x]);
    }
    if let Some((x, k)) = e.with(a, Op::Xor) {
        return e.is_k(Op::Xor, x, !k);
    }
    choice(e, Op::Xor, a, ty.mask(), ty)
}

fn mul(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    let Some(k) = e.con(b) else {
        for (x, y) in [(a, b), (b, a)] {
            if let Some(c) = e.one(x, Op::Zext).filter(|c| e.ty(*c) == Ty::I1) {
                let zero = e.k(ty, 0);
                return is(Op::Select, &[c, y, zero]);
            }
        }
        return None;
    };
    if k == ty.mask() {
        return is(Op::Neg, &[a]);
    }
    if k.is_power_of_two() {
        return e.is_k(Op::Shl, a, k.trailing_zeros() as u64);
    }
    let (x, n) = factor(e, a);
    if x != a {
        return e.is_k(Op::Mul, x, k.wrapping_mul(n));
    }
    if let Some((x, n)) = e.with(a, Op::Add).filter(|_| e.once(a)) {
        let p = e.bin_k(Op::Mul, x, k);
        return e.is_k(Op::Add, p, n.wrapping_mul(k));
    }
    choice(e, Op::Mul, a, k, ty)
}

/// An operation on two extended values is done before the extension.
fn narrow(e: &mut Edit, op: Op, a: Val, b: Val) -> Option<To> {
    let x = e.one(a, Op::Zext)?;
    let y = match (e.one(b, Op::Zext), e.con(b)) {
        (Some(y), _) if e.ty(y) == e.ty(x) && (e.once(a) || e.once(b)) => y,
        (_, Some(k)) if op == Op::And || k & !e.ty(x).mask() == 0 && e.once(a) => e.k(e.ty(x), k),
        _ => return None,
    };
    let r = e.bin(op, x, y);
    is(Op::Zext, &[r])
}

fn and(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    if let Some(k) = e.con(b) {
        let i = *e.f.inst(a);
        match (i.op, if i.op.count() == 2 { e.con(i.a[1]) } else { None }) {
            (Op::And, Some(n)) => return e.is_k(Op::And, i.a[0], n & k),
            (Op::Or, Some(n)) if n & k == k => return e.is_con(k),
            (Op::Or | Op::Xor, Some(n)) if n & k == 0 => return e.is_k(Op::And, i.a[0], k),
            (Op::Sext, _) if k & !e.ty(i.a[0]).mask() == 0 => {
                let x = e.make(Op::Zext, ty, &[i.a[0]]);
                return e.is_k(Op::And, x, k);
            }
            _ => {}
        }
        if k > 1 && k.count_ones() == k.trailing_ones() {
            if let Some(t) = Ty::int(k.count_ones()) {
                let x = e.make(Op::Trunc, t, &[a]);
                return is(Op::Zext, &[x]);
            }
        }
        if let Some(t) = choice(e, Op::And, a, k, ty) {
            return Some(t);
        }
    }
    for (x, y) in [(a, b), (b, a)] {
        if e.two(y, Op::Or).is_some_and(|p| p.0 == x || p.1 == x) {
            return Some(To::Same(x));
        }
        if let Some(c) = e.one(x, Op::Sext).filter(|c| e.ty(*c) == Ty::I1) {
            let zero = e.k(ty, 0);
            return is(Op::Select, &[c, y, zero]);
        }
    }
    both_not(e, Op::Or, a, b).or_else(|| narrow(e, Op::And, a, b)).or_else(|| chain(e, Op::And, a, b, ty))
}

fn both_not(e: &mut Edit, op: Op, a: Val, b: Val) -> Option<To> {
    let (x, y) = (e.one(a, Op::Not)?, e.one(b, Op::Not)?);
    if !e.once(a) && !e.once(b) {
        return None;
    }
    let r = e.bin(op, x, y);
    is(Op::Not, &[r])
}

/// Two selections by the same condition of which one is always 0 are one.
fn halves(e: &Edit, a: Val, b: Val) -> Option<To> {
    let (i, j) = (*e.f.inst(a), *e.f.inst(b));
    if i.op != Op::Select || j.op != Op::Select || i.a[0] != j.a[0] {
        return None;
    }
    let zero = |v: Val| e.con(v) == Some(0);
    if zero(i.a[2]) && zero(j.a[1]) {
        return is(Op::Select, &[i.a[0], i.a[1], j.a[2]]);
    }
    if zero(i.a[1]) && zero(j.a[2]) {
        return is(Op::Select, &[i.a[0], j.a[1], i.a[2]]);
    }
    None
}

fn or(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    if let Some(k) = e.con(b) {
        if let Some((x, n)) = e.with(a, Op::Or) {
            return e.is_k(Op::Or, x, n | k);
        }
        if let Some((x, _)) = e.with(a, Op::And).filter(|x| x.1 | k == ty.mask()) {
            return e.is_k(Op::Or, x, k);
        }
        if let Some(t) = choice(e, Op::Or, a, k, ty) {
            return Some(t);
        }
    }
    for (x, y) in [(a, b), (b, a)] {
        if e.two(y, Op::And).is_some_and(|p| p.0 == x || p.1 == x) {
            return Some(To::Same(x));
        }
    }
    if let (Some((x, k)), Some((y, n))) = (e.with(a, Op::And), e.with(b, Op::And)) {
        if x == y {
            return e.is_k(Op::And, x, k | n);
        }
    }
    halves(e, a, b)
        .or_else(|| both_not(e, Op::And, a, b))
        .or_else(|| narrow(e, Op::Or, a, b))
        .or_else(|| chain(e, Op::Or, a, b, ty))
        .or_else(|| bytes::rule(e, a, b, ty))
        .or_else(|| bytes::turned(e, a, b, ty))
}

fn xor(e: &mut Edit, a: Val, b: Val, ty: Ty) -> Option<To> {
    if let Some(k) = e.con(b) {
        let i = *e.f.inst(a);
        match (i.op, if i.op.count() == 2 { e.con(i.a[1]) } else { None }) {
            (Op::Xor, Some(n)) => return e.is_k(Op::Xor, i.a[0], n ^ k),
            (Op::Not, _) => return e.is_k(Op::Xor, i.a[0], !k),
            (Op::Or, Some(n)) if n == k => return e.is_k(Op::And, i.a[0], !k),
            (Op::And, Some(n)) if n == k => {
                let x = e.un(Op::Not, i.a[0]);
                return e.is_k(Op::And, x, k);
            }
            _ => {}
        }
        if e.may(a) & k == 0 {
            return is(Op::Or, &[a, b]);
        }
        if let Some(t) = choice(e, Op::Xor, a, k, ty) {
            return Some(t);
        }
    }
    for (x, y) in [(a, b), (b, a)] {
        if let Some(p) = e.one(x, Op::Not).filter(|_| e.once(x)) {
            let r = e.bin(Op::Xor, p, y);
            return is(Op::Not, &[r]);
        }
        // the other order of the absolute value adds the mask first
        if let Some((p, q)) = e.two(x, Op::Add).filter(|p| p.0 == y || p.1 == y) {
            let other = if p == y { q } else { p };
            if let Some(c) = mask_of(e, y) {
                let n = e.un(Op::Neg, other);
                return is(Op::Select, &[c, n, other]);
            }
        }
        if let Some(t) = masked(e, Op::Xor, x, y, ty) {
            return Some(t);
        }
    }
    if let Some(t) = halves(e, a, b).or_else(|| narrow(e, Op::Xor, a, b)).or_else(|| chain(e, Op::Xor, a, b, ty)) {
        return Some(t);
    }
    if e.con(b).is_none() && ty != Ty::I1 && e.may(a) & e.may(b) == 0 {
        return is(Op::Or, &[a, b]);
    }
    None
}

fn shift(e: &mut Edit, op: Op, a: Val, b: Val, ty: Ty) -> Option<To> {
    let (w, m) = (ty.bits() as u64, ty.mask());
    if op == Op::Sar && e.positive(a) {
        return is(Op::Shr, &[a, b]);
    }
    let k = e.con(b)?;
    if op == Op::Sar && k >= w {
        return e.is_k(op, a, w - 1);
    }
    let i = *e.f.inst(a);
    let x = i.a[0];
    let by_shift = matches!(i.op, Op::Shl | Op::Shr | Op::Sar);
    let n = if i.op.count() == 2 { e.con(i.a[1]).filter(|n| !by_shift || *n < w) } else { None };
    match (op, i.op, n) {
        (Op::Shl, Op::Shl, Some(n)) | (Op::Shr, Op::Shr, Some(n)) => {
            return if n + k < w { e.is_k(op, x, n + k) } else { e.is_con(0) }
        }
        (Op::Sar, Op::Sar, Some(n)) => return e.is_k(op, x, (n + k).min(w - 1)),
        (Op::Shr, Op::Sar, Some(_)) if k == w - 1 => return e.is_k(op, x, k),
        (Op::Shl, Op::Mul, Some(n)) => return e.is_k(Op::Mul, x, n << k),
        (Op::Shl, Op::Add, Some(n)) if e.once(a) => {
            let s = e.bin_k(Op::Shl, x, k);
            return e.is_k(Op::Add, s, n << k);
        }
        (Op::Shl, Op::Shr | Op::Sar, Some(n)) if n == k => return e.is_k(Op::And, x, m << k),
        (Op::Shl, Op::Shr, Some(n)) if e.once(a) => {
            let s = if n < k { e.bin_k(Op::Shl, x, k - n) } else { e.bin_k(Op::Shr, x, n - k) };
            return e.is_k(Op::And, s, m >> n << k);
        }
        (Op::Shr, Op::Shl, Some(n)) if n == k || e.once(a) => {
            let s = if n < k { e.bin_k(Op::Shr, x, k - n) } else { e.bin_k(Op::Shl, x, n - k) };
            return e.is_k(Op::And, s, (m << n & m) >> k);
        }
        (Op::Shr, Op::And, Some(n)) if n >> k == m >> k => return e.is_k(op, x, k),
        (Op::Sar, Op::Shl, Some(n)) if k >= n => {
            if let Some(t) = Ty::int((w - n) as u32).filter(|t| *t != Ty::I1) {
                let x = e.make(Op::Trunc, t, &[x]);
                let x = e.make(Op::Sext, ty, &[x]);
                return e.is_k(Op::Sar, x, k - n);
            }
        }
        (Op::Shr, Op::Zext, _) => {
            if k >= e.ty(x).bits() as u64 {
                return e.is_con(0);
            }
            let r = e.bin_k(Op::Shr, x, k);
            return is(Op::Zext, &[r]);
        }
        (Op::Sar, Op::Sext, _) => {
            let n = k.min(e.ty(x).bits() as u64 - 1);
            let r = e.bin_k(Op::Sar, x, n);
            return is(Op::Sext, &[r]);
        }
        _ => {}
    }
    choice(e, op, a, k, ty).or_else(|| if op == Op::Shl { None } else { divide::high(e, op, a, k, ty) })
}

fn turn(e: &mut Edit, op: Op, a: Val, b: Val, ty: Ty) -> Option<To> {
    let w = ty.bits() as u64;
    let other = if op == Op::Rol { Op::Ror } else { Op::Rol };
    let Some(k) = e.con(b) else {
        if let Some((c, _)) = e.with(b, Op::And).filter(|x| x.1 & (w - 1) == w - 1) {
            return is(op, &[a, c]);
        }
        if let Some(c) = e.one(b, Op::Neg) {
            return is(other, &[a, c]);
        }
        let (n, c) = e.two(b, Op::Sub)?;
        return (e.con(n)? % w == 0).then(|| is(other, &[a, c]))?;
    };
    if k >= w {
        return e.is_k(op, a, k % w);
    }
    if k > w / 2 || op == Op::Ror && k == w / 2 {
        return e.is_k(other, a, w - k);
    }
    for o in [Op::Rol, Op::Ror] {
        if let Some((x, n)) = e.with(a, o) {
            let n = if o == op { n % w + k } else { w + k - n % w };
            return e.is_k(op, x, n % w);
        }
    }
    None
}

fn select(e: &mut Edit, c: Val, a: Val, b: Val, ty: Ty) -> Option<To> {
    let (p, q) = (e.con(a), e.con(b));
    if p.is_some() && p == q {
        return Some(To::Same(a));
    }
    if ty == Ty::I1 {
        match (p, q) {
            (_, Some(0)) => return is(Op::And, &[c, a]),
            (Some(1), _) => return is(Op::Or, &[c, b]),
            (Some(_), _) => {
                let c = e.un(Op::Not, c);
                return is(Op::And, &[c, b]);
            }
            (_, Some(_)) => {
                let c = e.un(Op::Not, c);
                return is(Op::Or, &[c, a]);
            }
            _ => {}
        }
    }
    let m = ty.mask();
    let (op, flip) = match (p, q) {
        (Some(1), Some(0)) => (Op::Zext, false),
        (Some(0), Some(1)) => (Op::Zext, true),
        (Some(p), Some(0)) if p == m => (Op::Sext, false),
        (Some(0), Some(q)) if q == m => (Op::Sext, true),
        _ => (Op::Undef, false),
    };
    if op != Op::Undef {
        let c = if flip { e.un(Op::Not, c) } else { c };
        return is(op, &[c]);
    }
    let i = *e.f.inst(c);
    let (x, y) = (i.a[0], i.a[1]);
    if matches!(i.op, Op::Eq | Op::Ne) {
        let (same, other) = if i.op == Op::Eq { (a, b) } else { (b, a) };
        let equal = |p: Val, q: Val| p == q || e.con(p).is_some() && e.con(p) == e.con(q) && e.ty(p) == e.ty(q);
        if equal(same, x) && equal(other, y) || equal(same, y) && equal(other, x) {
            return Some(To::Same(other));
        }
        if i.op == Op::Ne && e.once(c) {
            let c = e.bin(Op::Eq, x, y);
            return is(Op::Select, &[c, b, a]);
        }
    }
    let (s, t) = (*e.f.inst(a), *e.f.inst(b));
    if s.op == Op::Select && s.a[0] == c {
        return is(Op::Select, &[c, s.a[1], b]);
    }
    if t.op == Op::Select && t.a[0] == c {
        return is(Op::Select, &[c, a, t.a[2]]);
    }
    for op in [Op::Zext, Op::Sext] {
        let Some(from) = e.one(a, op).or(e.one(b, op)).map(|x| e.ty(x)) else { continue };
        let mut part = |v: Val| match (e.one(v, op), e.con(v)) {
            (Some(x), _) => (e.ty(x) == from && e.once(v)).then_some(x),
            (_, Some(k)) => {
                let n = k & from.mask();
                let back = if op == Op::Zext { n } else { signed(n, from) as u64 & m };
                (back == k && from != Ty::I1).then(|| e.k(from, n))
            }
            _ => None,
        };
        if let (Some(p), Some(q)) = (part(a), part(b)) {
            let r = e.make(Op::Select, from, &[c, p, q]);
            return is(op, &[r]);
        }
    }
    None
}

fn trunc(e: &mut Edit, a: Val, ty: Ty) -> Option<To> {
    let (i, m) = (*e.f.inst(a), ty.mask());
    if let Some((x, _)) = e.with(a, Op::And).filter(|x| x.1 & m == m) {
        return is(Op::Trunc, &[x]);
    }
    if ty == Ty::I1 {
        // a single bit reads best as a test of a mask or of the sign
        let shifted = e.with(a, Op::Shr).or(e.with(a, Op::Sar));
        if let Some((x, k)) = shifted.filter(|x| x.1 > 0 && x.1 < i.ty.bits() as u64) {
            if k == i.ty.bits() as u64 - 1 {
                return e.is_k(Op::Slt, x, 0);
            }
            let bit = e.bin_k(Op::And, x, 1 << k);
            return e.is_k(Op::Ne, bit, 0);
        }
    }
    if !e.once(a) {
        return None;
    }
    let free = |e: &Edit, v: Val| matches!(e.op(v), Op::Con(_) | Op::Zext | Op::Sext | Op::Trunc);
    let [x, y, z] = i.a;
    match i.op {
        Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor if free(e, x) || free(e, y) => {
            let (x, y) = (e.make(Op::Trunc, ty, &[x]), e.make(Op::Trunc, ty, &[y]));
            is(i.op, &[x, y])
        }
        Op::Not | Op::Neg => {
            let x = e.make(Op::Trunc, ty, &[x]);
            is(i.op, &[x])
        }
        Op::Shl => {
            let k = e.con(y)?;
            if k >= ty.bits() as u64 {
                return e.is_con(0);
            }
            let x = e.make(Op::Trunc, ty, &[x]);
            e.is_k(Op::Shl, x, k)
        }
        Op::Select if free(e, y) || free(e, z) => {
            let (y, z) = (e.make(Op::Trunc, ty, &[y]), e.make(Op::Trunc, ty, &[z]));
            is(Op::Select, &[x, y, z])
        }
        _ => None,
    }
}

fn zext(e: &mut Edit, a: Val, ty: Ty) -> Option<To> {
    let i = *e.f.inst(a);
    if i.op == Op::Trunc && e.may(i.a[0]) & !i.ty.mask() == 0 {
        let x = i.a[0];
        return if e.ty(x) == ty {
            Some(To::Same(x))
        } else {
            is(if e.ty(x).bits() < ty.bits() { Op::Zext } else { Op::Trunc }, &[x])
        };
    }
    if !e.once(a) {
        return None;
    }
    if let Some((x, k)) = e.with(a, Op::And) {
        if let Some(x) = e.one(x, Op::Trunc).filter(|x| e.ty(*x) == ty) {
            return e.is_k(Op::And, x, k);
        }
    }
    if i.op == Op::Select {
        let (p, q) = (e.con(i.a[1])?, e.con(i.a[2])?);
        let (p, q) = (e.k(ty, p), e.k(ty, q));
        return is(Op::Select, &[i.a[0], p, q]);
    }
    None
}

fn signs(e: &Edit, v: Val, deep: u32) -> u32 {
    let (i, w) = (e.f.inst(v), e.ty(v).bits());
    if deep == 0 {
        return 1;
    }
    let of = |n: usize| signs(e, i.a[n], deep - 1);
    let b = bits(e.f, v);
    let known = (b.zero << (64 - w)).leading_ones().max((b.one << (64 - w)).leading_ones()).min(w);
    let n = match i.op {
        Op::Sext => w - e.ty(i.a[0]).bits() + of(0),
        Op::Sar => e.con(i.a[1]).map_or(1, |k| (of(0) as u64).saturating_add(k).min(w as u64) as u32),
        Op::And | Op::Or | Op::Xor => of(0).min(of(1)),
        Op::Not => of(0),
        Op::Select => of(1).min(of(2)),
        Op::Trunc => of(0).saturating_sub(e.ty(i.a[0]).bits() - w),
        Op::Add | Op::Sub => of(0).min(of(1)).saturating_sub(1),
        _ => 1,
    };
    n.max(known).max(1)
}

fn sext(e: &mut Edit, a: Val, ty: Ty) -> Option<To> {
    let i = *e.f.inst(a);
    if e.positive(a) {
        return is(Op::Zext, &[a]);
    }
    if i.op == Op::Trunc {
        let x = i.a[0];
        let w = e.ty(x).bits();
        if signs(e, x, 5) > w - i.ty.bits() {
            return match w.cmp(&ty.bits()) {
                std::cmp::Ordering::Equal => Some(To::Same(x)),
                std::cmp::Ordering::Less => is(Op::Sext, &[x]),
                std::cmp::Ordering::Greater => is(Op::Trunc, &[x]),
            };
        }
    }
    if i.op == Op::Select && e.once(a) {
        let (p, q) = (e.con(i.a[1])?, e.con(i.a[2])?);
        let (p, q) = (e.k(ty, signed(p, i.ty) as u64), e.k(ty, signed(q, i.ty) as u64));
        return is(Op::Select, &[i.a[0], p, q]);
    }
    None
}

/// The number that gives 1 when multiplied with this odd one.
pub fn inverse(k: u64) -> u64 {
    (0..6).fold(k, |x, _| x.wrapping_mul(2u64.wrapping_sub(k.wrapping_mul(x))))
}

/// `x + 0x80000001 < 0x80000014` without a sign is `x + 1 < 0x14` with one, and the other way around.
/// The one with the smaller number is what was written.
fn other_order(e: &mut Edit, op: Op, a: Val, b: Val) -> Option<To> {
    let ty = e.ty(a);
    let top = 1u64 << (ty.bits() - 1);
    let turned = match op {
        Op::Ult => Op::Slt,
        Op::Ule => Op::Sle,
        Op::Slt => Op::Ult,
        Op::Sle => Op::Ule,
        _ => return None,
    };
    let (sum, k, left) = match (e.con(a), e.con(b)) {
        (None, Some(k)) => (a, k, true),
        (Some(k), None) => (b, k, false),
        _ => return None,
    };
    let (x, c) = e.with(sum, Op::Add)?;
    // the sign of a sum is one of the flags
    let sign = matches!(op, Op::Slt | Op::Sle) && (k == 0 || k == ty.mask());
    if sign || signed(c ^ top, ty).unsigned_abs() >= signed(c, ty).unsigned_abs() {
        return None;
    }
    let x = e.bin_k(Op::Add, x, c ^ top);
    let k = e.k(ty, k ^ top);
    is(turned, &if left { [x, k] } else { [k, x] })
}

fn compare(e: &mut Edit, op: Op, a: Val, b: Val) -> Option<To> {
    let from = e.ty(a);
    if from == Ty::I1 {
        return None;
    }
    let (m, top) = (from.mask(), 1u64 << (from.bits() - 1));
    let (ka, kb) = (e.con(a), e.con(b));
    if matches!(op, Op::Eq | Op::Ne) {
        return match kb {
            Some(k) => equal_k(e, op, a, k, from),
            None => equal(e, op, a, b),
        };
    }
    let unsigned = match op {
        Op::Slt => Op::Ult,
        Op::Sle => Op::Ule,
        op => op,
    };
    // extended values compare like the narrow ones
    for ext in [Op::Zext, Op::Sext] {
        let Some(t) = e.one(a, ext).or(e.one(b, ext)).map(|x| e.ty(x)) else { continue };
        let mut part = |v: Val| match (e.one(v, ext), e.con(v)) {
            (Some(x), _) => (e.ty(x) == t).then_some(x),
            (_, Some(k)) => {
                let n = k & t.mask();
                let back = if ext == Op::Zext { n } else { signed(n, t) as u64 & m };
                (back == k).then(|| e.k(t, n))
            }
            _ => None,
        };
        if let (Some(x), Some(y)) = (part(a), part(b)) {
            return is(if ext == Op::Zext { unsigned } else { op }, &[x, y]);
        }
        if let (Op::Sext, Op::Slt, Some(k)) = (ext, op, ka.or(kb)) {
            // the constant is outside of the narrow type
            return e.is_con((signed(k, from) < 0) as u64 ^ kb.is_some() as u64);
        }
    }
    if let Some(x) = other_order(e, op, a, b) {
        return Some(x);
    }
    match (op, ka, kb) {
        (Op::Ule, _, Some(k)) if k < m => return e.is_k(Op::Ult, a, k + 1),
        (Op::Sle, _, Some(k)) => return if k == top - 1 { e.is_con(1) } else { e.is_k(Op::Slt, a, k.wrapping_add(1)) },
        (Op::Ule, Some(0), _) => return e.is_con(1),
        (Op::Sle, Some(k), _) if k == top => return e.is_con(1),
        (Op::Ule | Op::Sle, Some(k), _) => {
            let k = e.k(from, k.wrapping_sub(1));
            return is(if op == Op::Ule { Op::Ult } else { Op::Slt }, &[k, b]);
        }
        (Op::Ult, _, Some(k)) => {
            let known = bits(e.f, a);
            match k {
                _ if known.may() < k => return e.is_con(1),
                _ if known.one >= k => return e.is_con(0),
                1 => return e.is_k(Op::Eq, a, 0),
                _ if k == m => return e.is_k(Op::Ne, a, m),
                _ if k == top => {
                    let k = e.k(from, ONES);
                    return is(Op::Slt, &[k, a]);
                }
                _ => {}
            }
        }
        (Op::Ult, Some(k), _) => {
            let known = bits(e.f, b);
            match k {
                _ if known.may() <= k => return e.is_con(0),
                _ if known.one > k => return e.is_con(1),
                0 => return e.is_k(Op::Ne, b, 0),
                _ if k == m - 1 => return e.is_k(Op::Eq, b, m),
                _ if k == top - 1 => return e.is_k(Op::Slt, b, 0),
                _ => {}
            }
        }
        (Op::Slt, _, Some(k)) => {
            if k == top {
                return e.is_con(0);
            }
            if k == top + 1 {
                return e.is_k(Op::Eq, a, top);
            }
            if k == top - 1 {
                return e.is_k(Op::Ne, a, k);
            }
            if e.positive(a) {
                return if k < top { e.is_k(Op::Ult, a, k) } else { e.is_con(0) };
            }
            if let Some(x) = e.one(a, Op::Not).filter(|_| k == 0) {
                let k = e.k(from, ONES);
                return is(Op::Slt, &[k, x]);
            }
        }
        (Op::Slt, Some(k), _) => {
            if k == top - 1 {
                return e.is_con(0);
            }
            if k == top - 2 {
                return e.is_k(Op::Eq, b, top - 1);
            }
            if e.positive(b) {
                return if k < top { is(Op::Ult, &[a, b]) } else { e.is_con(1) };
            }
            if let Some(x) = e.one(b, Op::Not).filter(|_| k == m) {
                return e.is_k(Op::Slt, x, 0);
            }
        }
        (Op::Slt | Op::Sle, None, None) if e.positive(a) && e.positive(b) => return is(unsigned, &[a, b]),
        _ => {}
    }
    None
}

fn equal_k(e: &mut Edit, op: Op, a: Val, k: u64, from: Ty) -> Option<To> {
    let i = *e.f.inst(a);
    let (w, m, no) = (from.bits() as u64, from.mask(), (op == Op::Ne) as u64);
    let [x, y, z] = i.a;
    // the values up to n hold if equal, all others if not
    let below = |e: &mut Edit, x: Val, n: u64| {
        if op == Op::Eq {
            return e.is_k(Op::Ult, x, n);
        }
        let last = e.k(e.ty(x), n - 1);
        is(Op::Ult, &[last, x])
    };
    if let Some(t) = lanes(e, op, a, k, from) {
        return Some(t);
    }
    let turned = |k: u64, n: u64| if n % w == 0 { k } else { k >> (n % w) | k << (w - n % w) };
    let n = if i.op.count() == 2 { e.con(y) } else { None };
    match (i.op, n) {
        (Op::Add, Some(n)) => e.is_k(op, x, k.wrapping_sub(n)),
        (Op::Xor, Some(n)) => e.is_k(op, x, k ^ n),
        (Op::Sub | Op::Xor, None) if k == 0 => is(op, &[x, y]),
        (Op::Xor | Op::Or, None) => {
            let k = e.k(from, k);
            mixes::bitwise(e, op, a, k)
        }
        (Op::Sub, None) => {
            if let Some(n) = e.con(x) {
                return e.is_k(op, y, n.wrapping_sub(k));
            }
            // the distance of a pointer from a fixed place tells where it is
            let (p, at) = match (e.op(x), e.op(y)) {
                (Op::Stack(n), _) => (y, Op::Stack(n.wrapping_sub(signed(k, from)))),
                (_, Op::Stack(n)) => (x, Op::Stack(n.wrapping_add(signed(k, from)))),
                _ => return None,
            };
            let at = e.make(at, from, &[]);
            is(op, &[p, at])
        }
        (Op::Mul, Some(n)) if n & 1 != 0 => e.is_k(op, x, k.wrapping_mul(inverse(n))),
        (Op::Rol, Some(n)) => e.is_k(op, x, turned(k, n)),
        (Op::Ror, Some(n)) => e.is_k(op, x, turned(k, w - n % w)),
        (Op::And, Some(n)) if n.is_power_of_two() => {
            if k == n {
                return e.is_k(if op == Op::Eq { Op::Ne } else { Op::Eq }, a, 0);
            }
            if k == 0 && n == 1 << (w - 1) {
                let minus = e.k(from, ONES);
                return if op == Op::Ne { e.is_k(Op::Slt, x, 0) } else { is(Op::Slt, &[minus, x]) };
            }
            if k == 0 && n == 1 {
                let bit = e.make(Op::Trunc, Ty::I1, &[x]);
                return if op == Op::Ne { Some(To::Same(bit)) } else { is(Op::Not, &[bit]) };
            }
            None
        }
        (Op::Shr, Some(n)) if k == 0 && n > 0 && n < w => below(e, x, 1 << n),
        (Op::DivU, Some(n)) if k == 0 && n > 1 => below(e, x, n),
        (Op::Shl, Some(n)) if k == 0 && n < w => {
            let x = e.bin_k(Op::And, x, m >> n);
            e.is_k(op, x, 0)
        }
        (Op::Not, _) => e.is_k(op, x, !k),
        (Op::Neg, _) => e.is_k(op, x, k.wrapping_neg()),
        (Op::Bswap, _) if w > 8 => e.is_k(op, x, k.swap_bytes() >> (64 - w)),
        (Op::Zext | Op::Sext, _) => {
            let t = e.ty(x);
            let n = k & t.mask();
            let back = if i.op == Op::Zext { n } else { signed(n, t) as u64 & m };
            if back == k {
                e.is_k(op, x, n)
            } else {
                e.is_con(no)
            }
        }
        (Op::Select, _) => {
            let (p, q) = (e.con(y)? == k, e.con(z)? == k);
            match (p, q) {
                (true, true) => e.is_con(1 - no),
                (false, false) => e.is_con(no),
                _ if p == (op == Op::Eq) => Some(To::Same(x)),
                _ => is(Op::Not, &[x]),
            }
        }
        _ => None,
    }
}

fn equal(e: &mut Edit, op: Op, a: Val, b: Val) -> Option<To> {
    for (x, y) in [(a, b), (b, a)] {
        let i = *e.f.inst(x);
        let rest = match i.op {
            Op::Add | Op::Xor if i.a[0] == y => i.a[1],
            Op::Add | Op::Xor if i.a[1] == y => i.a[0],
            Op::Sub if i.a[0] == y => i.a[1],
            _ => continue,
        };
        return e.is_k(op, rest, 0);
    }
    let (i, j) = (*e.f.inst(a), *e.f.inst(b));
    let ([p, q, _], [r, s, _]) = (i.a, j.a);
    match i.op {
        _ if i.op != j.op => mixes::equal(e, op, a, b),
        Op::Zext | Op::Sext if e.ty(p) == e.ty(r) => is(op, &[p, r]),
        Op::Not | Op::Neg | Op::Bswap => is(op, &[p, r]),
        Op::Add | Op::Xor | Op::Sub | Op::Rol | Op::Ror if q == s => is(op, &[p, r]),
        Op::Add | Op::Xor | Op::Sub if p == r => is(op, &[q, s]),
        Op::Add | Op::Xor if p == s => is(op, &[q, r]),
        Op::Add | Op::Xor if q == r => is(op, &[p, s]),
        _ => mixes::equal(e, op, a, b),
    }
}

fn lane(e: &mut Edit, a: Val, n: u32, ty: Ty) -> Option<To> {
    let i = *e.f.inst(a);
    let size = ty.bytes();
    match i.op {
        Op::Undef => is(Op::Undef, &[]),
        Op::Lane(m) => is(Op::Lane(m + n as u8), &[i.a[0]]),
        Op::Put(m) => {
            let (m, x) = (m as u32, i.a[1]);
            let t = e.ty(x);
            if n + size <= m || m + t.bytes() <= n {
                return is(Op::Lane(n as u8), &[i.a[0]]);
            }
            if n < m || n + size > m + t.bytes() || !t.is_vector() {
                return None;
            }
            if t == ty {
                Some(To::Same(x))
            } else {
                is(Op::Lane((n - m) as u8), &[x])
            }
        }
        _ => None,
    }
}

/// The signs of small lanes, all of which come from one bit for a larger lane, against a constant.
fn lanes(e: &mut Edit, op: Op, a: Val, k: u64, from: Ty) -> Option<To> {
    let (v, tested) = e.with(a, Op::And).unwrap_or((a, from.mask()));
    let Op::Signs(small) = e.op(v) else { return None };
    let v = e.f.args(v)[0];
    let Op::Spread(large) = e.op(v) else { return None };
    let m = e.f.args(v)[0];
    let n = large.bits().checked_div(small.bits()).filter(|n| *n > 1)?;
    let group = (1u64 << n) - 1;
    let (mut used, mut set) = (0, 0);
    for i in 0..e.ty(v).bits() / large.bits() {
        let (t, k) = (tested >> (i * n) & group, k >> (i * n) & group);
        if k != 0 && k != t {
            return e.is_con((op == Op::Ne) as u64);
        }
        used |= ((t != 0) as u64) << i;
        set |= ((k != 0) as u64) << i
    }
    let m = e.bin_k(Op::And, m, used);
    e.is_k(op, m, set)
}

fn put(e: &mut Edit, v: Val, x: Val, n: u8, ty: Ty) -> Option<To> {
    if e.ty(x) == ty {
        return Some(To::Same(x));
    }
    // a part that goes back to where it came from
    if e.one(x, Op::Lane(n)) == Some(v) {
        return Some(To::Same(v));
    }
    let i = *e.f.inst(v);
    match i.op {
        Op::Put(m) if m >= n && m as u32 + e.ty(i.a[1]).bytes() <= n as u32 + e.ty(x).bytes() => {
            is(Op::Put(n), &[i.a[0], x])
        }
        _ => None,
    }
}
