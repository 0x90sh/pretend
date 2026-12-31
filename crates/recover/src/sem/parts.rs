//! Bits of integers and bytes of vectors. What was written into a register in pieces is read back as
//! the piece, not as shifts and masks of the whole.

use pretend_ssa::eval::{bytes, from_bytes, word};
use pretend_ssa::fold::signed;
use pretend_ssa::{Build, Func, Op, Ty, Val};

const DEEP: usize = 24;

/// The bits outside of this range are zero, as far as the operation alone tells.
fn span(f: &Func, v: Val) -> (u32, u32) {
    let ends = |k: u64| if k == 0 { (0, 0) } else { (k.trailing_zeros(), 64 - k.leading_zeros()) };
    let i = f.inst(v);
    match i.op {
        Op::Con(k) => ends(k),
        Op::Zext => (0, f.ty(i.a[0]).bits()),
        Op::And => f.con(i.a[1]).map_or((0, i.ty.bits()), ends),
        Op::Shl => match f.con(i.a[1]) {
            Some(n) if n < i.ty.bits() as u64 => {
                let from = f.inst(i.a[0]);
                let wide = if from.op == Op::Zext { f.ty(from.a[0]).bits() } else { 64 };
                (n as u32, (n as u32 + wide).min(i.ty.bits()))
            }
            _ => (0, i.ty.bits()),
        },
        _ => (0, i.ty.bits()),
    }
}

enum Found {
    Is(Val),
    Con(u64),
    /// The bits of this value from a place on.
    In(Val, u32),
}

fn find(f: &Func, mut v: Val, mut at: u32, ty: Ty) -> Found {
    let n = ty.bits();
    for _ in 0..DEEP {
        let i = f.inst(v);
        let w = i.ty.bits();
        if at >= w {
            return Found::Con(0);
        }
        if at == 0 && i.ty == ty {
            return Found::Is(v);
        }
        let (x, y) = (i.a[0], i.a[1]);
        let apart = |s: (u32, u32)| s.1 <= at || s.0 >= at + n;
        let count = |v: Val| f.con(v).filter(|k| *k < w as u64).map(|k| k as u32);
        match i.op {
            Op::Con(k) => return Found::Con(k >> at),
            Op::Zext => v = x,
            Op::Trunc if at + n <= w => v = x,
            Op::Sext if at + n <= f.ty(x).bits() => v = x,
            Op::Or | Op::Xor if apart(span(f, y)) => v = x,
            Op::Or | Op::Xor if apart(span(f, x)) => v = y,
            Op::And => {
                let Some(k) = f.con(y) else { break };
                let want = ty.mask() << at;
                if k & want == want {
                    v = x
                } else if k & want == 0 {
                    return Found::Con(0);
                } else {
                    break;
                }
            }
            Op::Shl => match count(y) {
                Some(k) if at + n <= k => return Found::Con(0),
                Some(k) if at >= k && at + n <= w => (v, at) = (x, at - k),
                _ => break,
            },
            Op::Shr => match count(y) {
                Some(k) if at + k >= w => return Found::Con(0),
                Some(k) if at + k + n <= w => (v, at) = (x, at + k),
                _ => break,
            },
            _ => break,
        }
    }
    Found::In(v, at)
}

/// The bits of an integer from `at` on, zeros above its width.
pub fn part(b: &mut Build, v: Val, at: u32, ty: Ty) -> Val {
    match find(b.f, v, at, ty) {
        Found::Is(v) => v,
        Found::Con(k) => b.con(ty, k),
        Found::In(v, at) => {
            let v = if at > 0 { b.with(Op::Shr, v, at as u64) } else { v };
            b.fit(v, ty)
        }
    }
}

/// The bits of a value that can be set, if there are only a few and each one is a value of its own.
pub fn flags_in(f: &Func, v: Val) -> Option<Vec<(u32, Val)>> {
    let may = pretend_ssa::fold::bits(f, v).may() & f.ty(v).mask();
    if may.count_ones() > 4 {
        return None;
    }
    let one = |at: u32| match find(f, v, at, Ty::I1) {
        Found::Is(v) => Some((at, v)),
        _ => None,
    };
    (0..64).filter(|at| may >> at & 1 == 1).map(one).collect()
}

pub fn bit(b: &mut Build, v: Val, at: u32) -> Val {
    part(b, v, at, Ty::I1)
}

/// `old` with the bits from `at` on replaced.
pub fn merge(b: &mut Build, old: Val, v: Val, at: u32) -> Val {
    let ty = b.f.ty(old);
    let n = b.f.ty(v).bits();
    let mask = b.f.ty(v).mask() << at;
    let mut rest = old;
    for _ in 0..DEEP {
        let i = *b.f.inst(rest);
        let inside = |v: Val| {
            let s = span(b.f, v);
            s.0 >= at && s.1 <= at + n
        };
        match i.op {
            Op::Or if inside(i.a[1]) => rest = i.a[0],
            Op::Or if inside(i.a[0]) => rest = i.a[1],
            _ => break,
        }
    }
    let i = *b.f.inst(rest);
    let mut keep = !mask & ty.mask();
    if i.op == Op::And {
        if let Some(k) = b.f.con(i.a[1]) {
            rest = i.a[0];
            keep &= k
        }
    }
    let rest = b.with(Op::And, rest, keep);
    let v = b.zext(v, ty);
    let v = b.with(Op::Shl, v, at as u64);
    b.bin(Op::Or, rest, v)
}

/// Adds a constant. A chain of such steps becomes a single one, so that equal addresses are equal
/// values.
pub fn offset(b: &mut Build, v: Val, k: u64) -> Val {
    let ty = b.f.ty(v);
    let i = *b.f.inst(v);
    let (x, had) = match i.op {
        Op::Add | Op::Sub => match b.f.con(i.a[1]) {
            Some(c) => (i.a[0], if i.op == Op::Add { c } else { c.wrapping_neg() }),
            None => (v, 0),
        },
        _ => (v, 0),
    };
    let all = had.wrapping_add(k) & ty.mask();
    let s = signed(all, ty);
    if all == 0 {
        x
    } else if s < 0 && s.wrapping_neg() as u64 & ty.mask() != all {
        b.with(Op::Sub, x, s.wrapping_neg() as u64)
    } else {
        b.with(Op::Add, x, all)
    }
}

pub fn add(b: &mut Build, x: Val, y: Val) -> Val {
    match (b.f.con(x), b.f.con(y)) {
        (_, Some(k)) => offset(b, x, k),
        (Some(k), _) => offset(b, y, k),
        _ => b.bin(Op::Add, x, y),
    }
}

pub fn sub(b: &mut Build, x: Val, y: Val) -> Val {
    match b.f.con(y) {
        Some(k) => offset(b, x, k.wrapping_neg()),
        _ => b.bin(Op::Sub, x, y),
    }
}

/// The integer type with the size of a number.
fn plain(ty: Ty) -> Ty {
    match ty {
        Ty::F32 => Ty::I32,
        Ty::F64 => Ty::I64,
        ty => ty,
    }
}

/// The content of a constant.
pub fn known(f: &Func, v: Val) -> Option<[u8; 64]> {
    match f.op(v) {
        Op::Con(k) | Op::Real(k) => Some(bytes(&word(k))),
        Op::Wide(n) => {
            let mut all = [0; 64];
            let n = &f.wide[n as usize][..];
            let size = (f.ty(v).bytes() as usize).min(n.len());
            all[..size].copy_from_slice(&n[..size]);
            Some(all)
        }
        _ => None,
    }
}

pub fn constant(b: &mut Build, ty: Ty, v: [u8; 64]) -> Val {
    if ty.is_int() {
        return b.con(ty, from_bytes(&v)[0]);
    }
    let mut all = [0; 64];
    let n = ty.bytes() as usize;
    all[..n].copy_from_slice(&v[..n]);
    b.wide(ty, all)
}

/// The bytes of a vector from `at` on.
pub fn lane(b: &mut Build, mut v: Val, mut at: u32, ty: Ty) -> Val {
    let n = ty.bytes();
    for _ in 0..DEEP {
        let i = *b.f.inst(v);
        if at == 0 && i.ty == ty {
            return v;
        }
        if !i.ty.is_vector() {
            // a part of a number, or an integer that is read as one
            let v = if i.ty.is_int() { v } else { b.pure(Op::Raw, plain(i.ty), &[v]) };
            let v = part(b, v, at * 8, plain(ty));
            return if ty.is_int() { v } else { b.pure(Op::Raw, ty, &[v]) };
        }
        match i.op {
            Op::Wide(_) => {
                let all = known(b.f, v).unwrap_or([0; 64]);
                let mut some = [0; 64];
                some[..n as usize].copy_from_slice(&all[at as usize..(at + n) as usize]);
                return constant(b, ty, some);
            }
            Op::Undef => return b.undef(ty),
            Op::Lane(k) => (v, at) = (i.a[0], at + k as u32),
            Op::Splat if at % b.f.ty(i.a[0]).bytes() + n <= b.f.ty(i.a[0]).bytes() => {
                (v, at) = (i.a[0], at % b.f.ty(i.a[0]).bytes())
            }
            Op::Shuffle(k) => {
                let list = &b.f.shuffles[k as usize][at as usize..(at + n) as usize];
                let from = list[0] as u32;
                if list.iter().all(|p| *p == 255) {
                    return constant(b, ty, [0; 64]);
                }
                let half = b.f.ty(i.a[0]).bytes();
                let runs = list.iter().enumerate().all(|(i, p)| *p as u32 == from + i as u32);
                if !runs || from / half != (from + n - 1) / half {
                    break;
                }
                (v, at) = (i.a[(from / half) as usize], from % half)
            }
            Op::Put(k) => {
                let (k, m) = (k as u32, b.f.ty(i.a[1]).bytes());
                if at >= k && at + n <= k + m {
                    (v, at) = (i.a[1], at - k)
                } else if at + n <= k || at >= k + m {
                    v = i.a[0]
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    b.pure(Op::Lane(at as u8), ty, &[v])
}

/// `old` with the bytes from `at` on replaced.
pub fn put(b: &mut Build, mut old: Val, at: u32, v: Val) -> Val {
    let (ty, n) = (b.f.ty(old), b.f.ty(v).bytes());
    if n == ty.bytes() {
        return v;
    }
    while let Op::Put(k) = b.f.op(old) {
        let (k, a) = (k as u32, b.f.inst(old).a);
        if k < at || k + b.f.ty(a[1]).bytes() > at + n {
            break;
        }
        old = a[0]
    }
    if let (Some(mut all), Some(new)) = (known(b.f, old), known(b.f, v)) {
        all[at as usize..(at + n) as usize].copy_from_slice(&new[..n as usize]);
        return constant(b, ty, all);
    }
    if b.f.op(v) == Op::Lane(at as u8) && b.f.inst(v).a[0] == old {
        return old;
    }
    b.pure(Op::Put(at as u8), ty, &[old, v])
}

pub fn zeros(b: &mut Build, ty: Ty) -> Val {
    constant(b, ty, [0; 64])
}
