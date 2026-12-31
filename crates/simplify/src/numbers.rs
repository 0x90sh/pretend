//! Rules for floating-point numbers and for the parts of vectors. They hold for every input: nothing
//! here ignores rounding, the sign of a zero or what a NaN looks like.

use crate::edit::{is, Edit, To};
use pretend_ssa::eval::{self, word};
use pretend_ssa::wide::{constant, lanes_of, Alu};
use pretend_ssa::{Float, Op, Turn, Ty, Val};

/// Parts of vectors followed for one rule.
const MOST: usize = 8;

pub fn rule(e: &mut Edit, v: Val) -> Option<To> {
    let i = *e.f.inst(v);
    let (ty, [a, b, _]) = (i.ty, i.a);
    match i.op {
        Op::Raw => raw(e, a, ty),
        Op::Lane(n) => lane(e, a, n, ty),
        // the bits are what counts for a part of a vector
        Op::Put(n) if e.op(b) == Op::Raw => is(Op::Put(n), &[a, e.f.args(b)[0]]),
        Op::Splat if e.op(a) == Op::Raw => is(Op::Splat, &[e.f.args(a)[0]]),
        Op::Shuffle(n) => shuffle(e, n, a, b, ty),
        Op::Fcmp(o) if e.ty(a) == Ty::F64 && !e.f.modes => {
            if e.one(a, Op::Turn(Turn::Real)).or(e.one(b, Op::Turn(Turn::Real))).is_none() {
                return None;
            }
            let (x, y) = (narrow(e, a)?, narrow(e, b)?);
            is(Op::Fcmp(o), &[x, y])
        }
        Op::Signs(l) => {
            let m = e.one(a, Op::Spread(l))?;
            e.is_k(Op::And, m, lanes_of(e.ty(a), l))
        }
        _ => None,
    }
}

/// The number before it was made wider, which loses nothing.
fn narrow(e: &mut Edit, v: Val) -> Option<Val> {
    if let Some(x) = e.one(v, Op::Turn(Turn::Real)) {
        return (e.ty(x) == Ty::F32).then_some(x);
    }
    let Op::Real(k) = e.op(v) else { return None };
    let x = f64::from_bits(k);
    // what is not normal can count as zero, depending on the type
    let ok = (x as f32) as f64 == x && (x == 0.0 || (x as f32).is_normal() || x.is_infinite());
    ok.then(|| e.make(Op::Real((x as f32).to_bits() as u64), Ty::F32, &[]))
}

/// The sign of a number that is changed as a bit.
fn sign(e: &mut Edit, op: Op, x: Val, k: u64, ty: Ty) -> Option<To> {
    let top = 1 << (ty.bits() - 1);
    match op {
        Op::Xor if k == top => is(Op::Float(Float::Neg), &[x]),
        Op::And if k == top - 1 => is(Op::Float(Float::Abs), &[x]),
        Op::Or if k == top => {
            let x = e.make(Op::Float(Float::Abs), ty, &[x]);
            is(Op::Float(Float::Neg), &[x])
        }
        _ => None,
    }
}

fn raw(e: &mut Edit, a: Val, ty: Ty) -> Option<To> {
    let i = *e.f.inst(a);
    match i.op {
        Op::Lane(n) if e.once(a) && ty.bytes() == i.ty.bytes() => is(Op::Lane(n), &[i.a[0]]),
        Op::And | Op::Or | Op::Xor if matches!(ty, Ty::F32 | Ty::F64) => {
            let k = e.con(i.a[1])?;
            let top = 1u64 << (ty.bits() - 1);
            let is_sign = if i.op == Op::And { k == top - 1 } else { k == top };
            if !is_sign {
                return None;
            }
            let x = e.make(Op::Raw, ty, &[i.a[0]]);
            sign(e, i.op, x, k, ty)
        }
        _ => None,
    }
}

/// Whether a part of a vector is known without a new operation on vectors.
fn is_near(e: &Edit, v: Val, n: u8, size: u32) -> bool {
    match e.op(v) {
        Op::Wide(_) => true,
        Op::Splat => {
            let own = e.ty(e.f.args(v)[0]).bytes();
            n as u32 % own + size <= own
        }
        Op::Put(m) => {
            let own = e.ty(e.f.args(v)[1]).bytes();
            m <= n && n as u32 + size <= m as u32 + own
        }
        _ => false,
    }
}

/// A part of a scalar from this byte on.
fn part(e: &mut Edit, x: Val, at: u32, ty: Ty) -> Option<To> {
    let from = e.ty(x);
    if from == ty {
        return Some(To::Same(x));
    }
    let x = if from.is_int() { x } else { e.make(Op::Raw, Ty::int(from.bits())?, &[x]) };
    let x = e.bin_k(Op::Shr, x, 8 * at as u64);
    if ty.is_int() {
        return is(Op::Trunc, &[x]);
    }
    let x = e.make(Op::Trunc, Ty::int(ty.bits())?, &[x]);
    is(Op::Raw, &[x])
}

fn lane(e: &mut Edit, a: Val, n: u8, ty: Ty) -> Option<To> {
    let i = *e.f.inst(a);
    let size = ty.bytes();
    if ty.is_vector() || ty == Ty::I1 {
        return None;
    }
    if let Op::Wide(w) = i.op {
        let mut b = [0; 8];
        b[..size as usize].copy_from_slice(&e.f.wide[w as usize][n as usize..(n as u32 + size) as usize]);
        return is(e.f.constant(ty, &word(u64::from_le_bytes(b))), &[]);
    }
    match i.op {
        Op::Put(m) if is_near(e, a, n, size) && !e.ty(i.a[1]).is_vector() && e.ty(i.a[1]) != Ty::I1 => {
            part(e, i.a[1], (n - m) as u32, ty)
        }
        Op::Splat if is_near(e, a, n, size) => part(e, i.a[0], n as u32 % e.ty(i.a[0]).bytes(), ty),
        Op::Shuffle(s) => {
            let list = &e.f.shuffles[s as usize][n as usize..(n as u32 + size) as usize];
            let half = e.ty(i.a[0]).bytes() as u8;
            let first = list[0];
            if list.iter().all(|p| *p >= 2 * half) {
                return is(e.f.constant(ty, &[0; 8]), &[]);
            }
            if !list.iter().enumerate().all(|(k, p)| *p as u32 == first as u32 + k as u32) {
                return None;
            }
            let last = list[size as usize - 1];
            if last < half {
                is(Op::Lane(first), &[i.a[0]])
            } else {
                (first >= half && last < 2 * half).then(|| is(Op::Lane(first - half), &[i.a[1]]))?
            }
        }
        Op::Blend(l) => {
            let k = e.con(i.a[0])?;
            let (first, last) = (n as u32 / l.bytes(), (n as u32 + size - 1) / l.bytes());
            let side = k >> first & 1;
            // a part that starts inside of a lane can end in the next one
            if (first..=last).any(|at| k >> at & 1 != side) {
                return None;
            }
            is(Op::Lane(n), &[if side != 0 { i.a[1] } else { i.a[2] }])
        }
        Op::And | Op::Or | Op::Xor => logic(e, i.op, i.a[0], i.a[1], n, ty, e.once(a)),
        Op::Not if ty.is_int() => {
            let x = e.make(Op::Lane(n), ty, &[i.a[0]]);
            is(Op::Not, &[x])
        }
        Op::Each(l, alu) if l == ty && n as u32 % size == 0 && e.once(a) => {
            let args = &i.a[..alu.count()];
            if !args.iter().all(|x| is_near(e, *x, n, size)) {
                return None;
            }
            let op = scalar(alu).filter(|_| !e.f.modes)?;
            let mut x = [Val::NONE; 3];
            for (x, a) in x.iter_mut().zip(args) {
                *x = e.make(Op::Lane(n), ty, &[*a])
            }
            is(op, &x[..alu.count()])
        }
        _ => None,
    }
}

/// The operation on a single number that means the same.
fn scalar(alu: Alu) -> Option<Op> {
    Some(match alu {
        Alu::Add => Op::Add,
        Alu::Sub => Op::Sub,
        Alu::Mul => Op::Mul,
        Alu::Shl => Op::Shl,
        Alu::Shr => Op::Shr,
        Alu::Sar => Op::Sar,
        Alu::Rol => Op::Rol,
        Alu::Ror => Op::Ror,
        Alu::Popcnt => Op::Popcnt,
        Alu::Clz => Op::Clz,
        Alu::Float(f) => Op::Float(f),
        _ => return None,
    })
}

/// A part of a bitwise operation with a constant.
fn logic(e: &mut Edit, op: Op, x: Val, y: Val, n: u8, ty: Ty, once: bool) -> Option<To> {
    let k = eval::bytes(&constant(e.f, y)?);
    let mut b = [0; 8];
    let size = ty.bytes() as usize;
    b[..size].copy_from_slice(&k[n as usize..n as usize + size]);
    let (k, ones) = (u64::from_le_bytes(b), ty.mask());
    match op {
        Op::And if k == 0 => return is(e.f.constant(ty, &[0; 8]), &[]),
        Op::And if k == ones => return is(Op::Lane(n), &[x]),
        Op::Or | Op::Xor if k == 0 => return is(Op::Lane(n), &[x]),
        _ => {}
    }
    if ty.is_int() {
        if !once {
            return None;
        }
        let x = e.make(Op::Lane(n), ty, &[x]);
        return e.is_k(op, x, k);
    }
    let top = 1u64 << (ty.bits() - 1);
    if k != if op == Op::And { top - 1 } else { top } {
        return None;
    }
    let x = e.make(Op::Lane(n), ty, &[x]);
    sign(e, op, x, k, ty)
}

/// Where a byte of a vector comes from, through other shuffles. Nothing is a zero.
fn source(e: &Edit, mut v: Val, mut at: u8) -> Option<(Val, u8)> {
    for _ in 0..MOST {
        match e.op(v) {
            Op::Shuffle(n) => {
                let [a, b, _] = e.f.inst(v).a;
                let half = e.ty(a).bytes() as u8;
                match e.f.shuffles[n as usize][at as usize] {
                    p if p < half => (v, at) = (a, p),
                    p if p < 2 * half => (v, at) = (b, p - half),
                    _ => return None,
                }
            }
            Op::Wide(w) if e.f.wide[w as usize][at as usize] == 0 => return None,
            _ => break,
        }
    }
    Some((v, at))
}

fn shuffle(e: &mut Edit, n: u32, a: Val, b: Val, ty: Ty) -> Option<To> {
    let (half, own) = (e.ty(a).bytes() as u8, e.ty(a));
    let old = e.f.shuffles[n as usize].clone();
    // one number that goes to every place
    if let Some(s) = splat(e, &old, a, b, half) {
        return (e.ty(s).bytes() < ty.bytes()).then(|| is(Op::Splat, &[s]))?;
    }
    let mut from: Vec<Val> = vec![];
    let mut list = vec![];
    for p in &old {
        let s = match *p {
            p if p < half => source(e, a, p),
            p if p < 2 * half => source(e, b, p - half),
            _ => None,
        };
        list.push(match s {
            None => 255,
            Some((v, at)) => {
                let k = from.iter().position(|x| *x == v).unwrap_or_else(|| {
                    from.push(v);
                    from.len() - 1
                });
                if k > 1 || e.ty(v) != own {
                    return None;
                }
                at + k as u8 * half
            }
        })
    }
    let x = *from.first()?;
    let y = from.get(1).copied().unwrap_or(x);
    if (x, y) == (a, b) && list == old {
        return None;
    }
    let n = e.f.shuffles.iter().position(|s| *s == list).unwrap_or_else(|| {
        e.f.shuffles.push(list);
        e.f.shuffles.len() - 1
    });
    is(Op::Shuffle(n as u32), &[x, y])
}

/// The number that a list puts into every place.
fn splat(e: &Edit, list: &[u8], a: Val, b: Val, half: u8) -> Option<Val> {
    let first = list[0];
    let v = if first < half { a } else { b };
    let at = first.checked_sub(if first < half { 0 } else { half }).filter(|p| *p < half)?;
    let i = e.f.inst(v);
    let (s, start) = match i.op {
        Op::Put(m) => (i.a[1], m),
        Op::Splat => (i.a[0], at - at % e.ty(i.a[0]).bytes() as u8),
        _ => return None,
    };
    let size = e.ty(s).bytes() as usize;
    if at != start || e.ty(s) == Ty::I1 || e.ty(s).is_vector() {
        return None;
    }
    let same = |(k, p): (usize, &u8)| {
        let want = first as usize + k % size;
        // the same number in another place of a vector that has it everywhere
        *p as usize == want || i.op == Op::Splat && *p < half && first < half && *p as usize % size == k % size
    };
    list.iter().enumerate().all(same).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{plain, Settings};
    use pretend_ssa::abi::Conv;
    use pretend_ssa::eval::run;
    use pretend_ssa::random::Around;
    use pretend_ssa::wide::mask_of;
    use pretend_ssa::{text, Build, End, Func, ENTRY};

    /// Parts at every byte, also those that take from several lanes. All bytes of both sides differ.
    #[test]
    fn parts_of_a_blend() {
        let parts = [Ty::I8, Ty::I16, Ty::I32, Ty::I64];
        for (l, ty) in parts.into_iter().flat_map(|l| parts.map(|ty| (l, ty))) {
            let places = 0..=16 - ty.bytes();
            for (k, n) in places.flat_map(|n| [0x5555u64, 0x6666, 0x0ff0, 0x1b2d].map(|k| (k, n))) {
                let mut f = Func::new(0x1000, 64);
                f.abi = Conv::Win64.abi(&[Ty::I64, Ty::I64], Some(ty));
                let (x, y) = (f.new_param(ENTRY, Ty::I64), f.new_param(ENTRY, Ty::I64));
                let mut b = Build::new(&mut f, ENTRY);
                let low = b.pure(Op::Splat, Ty::V128, &[x]);
                let first = b.pure(Op::Put(8), Ty::V128, &[low, y]);
                let second = b.un(Op::Not, first);
                let k = k & lanes_of(Ty::V128, l);
                let m = b.con(mask_of(Ty::V128, l), k);
                let v = b.pure(Op::Blend(l), Ty::V128, &[m, first, second]);
                let v = b.pure(Op::Lane(n as u8), ty, &[v]);
                f.block_mut(ENTRY).end = End::Ret(vec![v]);
                let old = f.clone();
                plain::run(&mut f, &Settings::default());
                let args = [word(0x0706_0504_0302_0100), word(0x0f0e_0d0c_0b0a_0908)];
                let run = |f: &Func| run(f, &args, &mut Around::new(0, 64), 100);
                assert_eq!(run(&old), run(&f), "{l:?} {k:#x} {ty:?} {n}\n{}", text::print(&f));
                let End::Ret(all) = &f.block(ENTRY).end else { panic!("no result") };
                let left = f.args(all[0]).first().is_some_and(|a| f.op(*a) == Op::Blend(l));
                let side = |at: u32| k >> (at / l.bytes()) & 1;
                assert_eq!(left, (n..n + ty.bytes()).any(|at| side(at) != side(n)), "{l:?} {k:#x} {ty:?} {n}")
            }
        }
    }
}
