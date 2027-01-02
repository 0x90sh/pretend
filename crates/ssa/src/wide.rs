//! Operations on the lanes of vectors. A mask has one bit for each lane, the lowest lane first, and
//! is an integer with as many bits as there are lanes, but at least 8.

use crate::eval::{bytes, from_bytes, word, W};
use crate::fold::{number, signed};
use crate::real::{self, Control, Float, Order, Turn};
use crate::{Func, Op, Ty, Val};
use pretend_keep::Keep;

/// What is done with every lane.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub enum Alu {
    Add,
    Sub,
    Mul,
    HighU,
    HighS,
    /// The upper half of the signed product with one more bit, rounded.
    HighR,
    /// Limited to what fits.
    AddSatU,
    AddSatS,
    SubSatU,
    SubSatS,
    MinU,
    MinS,
    MaxU,
    MaxS,
    /// Half of the sum, rounded up.
    AvgU,
    Abs,
    /// Every lane has its own count, with the meaning of [`Op::Shl`] and its neighbors.
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    Popcnt,
    Clz,
    Float(Float),
}

impl Alu {
    pub const fn count(self) -> usize {
        match self {
            Alu::Abs | Alu::Popcnt | Alu::Clz => 1,
            Alu::Float(f) => f.count(),
            _ => 2,
        }
    }

    pub const fn commutes(self) -> bool {
        matches!(
            self,
            Alu::Add | Alu::Mul | Alu::HighU | Alu::HighS | Alu::HighR | Alu::AddSatU | Alu::AddSatS | Alu::AvgU
        ) || matches!(self, Alu::MinU | Alu::MinS | Alu::MaxU | Alu::MaxS)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub enum Cmp {
    Eq,
    Ne,
    Ult,
    Ule,
    Slt,
    Sle,
    Float(Order),
}

/// The type of a mask for a vector with lanes of this type.
pub const fn mask_of(vector: Ty, lane: Ty) -> Ty {
    match vector.bits() / lane.bits() {
        16 => Ty::I16,
        32 => Ty::I32,
        64 => Ty::I64,
        _ => Ty::I8,
    }
}

/// The bits of a mask that stand for a lane.
pub const fn lanes_of(vector: Ty, lane: Ty) -> u64 {
    match vector.bits() / lane.bits() {
        64 => u64::MAX,
        n => (1 << n) - 1,
    }
}

pub fn get(b: &[u8], lane: Ty, i: usize) -> u64 {
    let n = lane.bytes() as usize;
    let mut v = [0; 8];
    v[..n].copy_from_slice(&b[i * n..(i + 1) * n]);
    u64::from_le_bytes(v)
}

pub fn set(b: &mut [u8], lane: Ty, i: usize, v: u64) {
    let n = lane.bytes() as usize;
    b[i * n..(i + 1) * n].copy_from_slice(&v.to_le_bytes()[..n])
}

fn one(alu: Alu, ty: Ty, a: &[u64], k: Control) -> u64 {
    let (x, y) = (a[0], a.get(1).copied().unwrap_or(0));
    let (sx, sy) = if ty.is_int() { (signed(x, ty) as i128, signed(y, ty) as i128) } else { (0, 0) };
    let most = (ty.mask() >> 1) as i128;
    let limited = |v: i128| v.clamp(-most - 1, most) as u64;
    let op = match alu {
        Alu::Add => Op::Add,
        Alu::Sub => Op::Sub,
        Alu::Mul => Op::Mul,
        Alu::HighU => Op::HighU,
        Alu::HighS => Op::HighS,
        Alu::Shl => Op::Shl,
        Alu::Shr => Op::Shr,
        Alu::Sar => Op::Sar,
        Alu::Rol => Op::Rol,
        Alu::Ror => Op::Ror,
        Alu::Popcnt => Op::Popcnt,
        Alu::Clz => Op::Clz,
        _ => {
            let r = match alu {
                Alu::HighR => (((sx * sy) >> (ty.bits() - 2)) + 1 >> 1) as u64,
                Alu::AddSatU => (x as u128 + y as u128).min(ty.mask() as u128) as u64,
                Alu::AddSatS => limited(sx + sy),
                Alu::SubSatU => x.saturating_sub(y),
                Alu::SubSatS => limited(sx - sy),
                Alu::MinU => x.min(y),
                Alu::MaxU => x.max(y),
                Alu::MinS => sx.min(sy) as u64,
                Alu::MaxS => sx.max(sy) as u64,
                Alu::AvgU => (x as u128 + y as u128 + 1 >> 1) as u64,
                Alu::Abs => sx.unsigned_abs() as u64,
                Alu::Float(f) => {
                    let list: Vec<W> = a.iter().map(|v| word(*v)).collect();
                    real::float(f, ty, &list, k)[0]
                }
                _ => 0,
            };
            return r & ty.mask();
        }
    };
    number(op, ty, ty, x, y, 0).unwrap_or(0)
}

fn compare(c: Cmp, ty: Ty, x: u64, y: u64, k: Control) -> bool {
    let op = match c {
        Cmp::Eq => Op::Eq,
        Cmp::Ne => Op::Ne,
        Cmp::Ult => Op::Ult,
        Cmp::Ule => Op::Ule,
        Cmp::Slt => Op::Slt,
        Cmp::Sle => Op::Sle,
        Cmp::Float(o) => return real::order(o, ty, &word(x), &word(y), k),
    };
    number(op, Ty::I1, ty, x, y, 0) == Some(1)
}

/// The result of a floating-point or vector operation without effects. `of` are the types of the
/// arguments. Nothing for all other operations.
pub fn value(f: &Func, op: Op, ty: Ty, of: &[Ty], a: &[W], k: Control) -> Option<W> {
    let all: Vec<[u8; 64]> = a.iter().map(bytes).collect();
    let size = ty.bytes() as usize;
    let mut out = [0u8; 64];
    let count = |t: Ty, lane: Ty| (t.bytes() / lane.bytes()) as usize;
    match op {
        Op::Real(n) => return Some(word(n)),
        Op::Raw => return Some(a[0]),
        Op::Float(o) => return Some(real::float(o, ty, a, k)),
        Op::Fcmp(o) => return Some(word(real::order(o, of[0], &a[0], &a[1], k) as u64)),
        Op::Turn(t) => return Some(real::turn(t, of[0], ty, &a[0], k)),
        Op::And | Op::Or | Op::Xor | Op::Not if ty.is_vector() => {
            for i in 0..size {
                let (x, y) = (all[0][i], all.get(1).map_or(0, |b| b[i]));
                out[i] = match op {
                    Op::And => x & y,
                    Op::Or => x | y,
                    Op::Xor => x ^ y,
                    _ => !x,
                }
            }
        }
        Op::Each(l, alu) => {
            for i in 0..count(ty, l) {
                let list: Vec<u64> = all.iter().map(|b| get(b, l, i)).collect();
                set(&mut out, l, i, one(alu, l, &list, k))
            }
        }
        Op::EachCmp(l, c) => {
            let hit = |i: &usize| compare(c, l, get(&all[0], l, *i), get(&all[1], l, *i), k);
            return Some(word((0..count(of[0], l)).filter(hit).fold(0, |m, i| m | 1 << i)));
        }
        Op::EachTurn(from, to, t) => {
            for i in 0..count(of[0], from).min(count(ty, to)) {
                let r = real::turn(t, from, to, &word(get(&all[0], from, i)), k);
                set(&mut out, to, i, r[0])
            }
        }
        Op::Spread(l) => {
            (0..count(ty, l)).for_each(|i| set(&mut out, l, i, if a[0][0] >> i & 1 != 0 { l.mask() } else { 0 }))
        }
        Op::Signs(l) => {
            let top = |i: &usize| get(&all[0], l, *i) >> (l.bits() - 1) & 1 != 0;
            return Some(word((0..count(of[0], l)).filter(top).fold(0, |m, i| m | 1 << i)));
        }
        Op::Blend(l) => {
            for i in 0..count(ty, l) {
                let from = if a[0][0] >> i & 1 != 0 { 1 } else { 2 };
                set(&mut out, l, i, get(&all[from], l, i))
            }
        }
        Op::Splat => {
            let n = of[0].bytes() as usize;
            out[..size].chunks_mut(n).for_each(|c| c.copy_from_slice(&all[0][..n]))
        }
        Op::Shuffle(n) => {
            let half = of[0].bytes() as usize;
            for (to, from) in out.iter_mut().zip(&f.shuffles[n as usize]) {
                *to = match *from as usize {
                    p if p < half => all[0][p],
                    p if p < 2 * half => all[1][p - half],
                    _ => 0,
                }
            }
        }
        Op::Pick(l) | Op::Pick2(l) => {
            let n = count(ty, l);
            let sources = if matches!(op, Op::Pick(_)) { 1 } else { 2 };
            for i in 0..n {
                let p = get(&all[0], l, i) as usize % (n * sources);
                set(&mut out, l, i, get(&all[1 + p / n], l, p % n))
            }
        }
        Op::PickBytes => {
            for i in 0..size {
                let p = all[0][i];
                out[i] = if p & 0x80 != 0 { 0 } else { all[1][i & !15 | p as usize & 15] }
            }
        }
        Op::Compress(l) | Op::Expand(l) => {
            out = all[2];
            let mut n = 0;
            for i in (0..count(ty, l)).filter(|i| a[0][0] >> i & 1 != 0) {
                let (to, from) = if matches!(op, Op::Compress(_)) { (n, i) } else { (i, n) };
                set(&mut out, l, to, get(&all[1], l, from));
                n += 1
            }
        }
        _ => return None,
    }
    Some(from_bytes(&out[..size]))
}

/// Whether the result of an operation depends on the control registers.
pub fn uses_mode(op: Op) -> bool {
    match op {
        Op::Float(f) | Op::Each(_, Alu::Float(f)) => f.uses_mode(),
        Op::Turn(t) | Op::EachTurn(_, _, t) => t.uses_mode(),
        Op::Fcmp(_) | Op::EachCmp(_, Cmp::Float(_)) => true,
        _ => false,
    }
}

/// The content of a constant of any type.
pub fn constant(f: &Func, v: Val) -> Option<W> {
    match f.op(v) {
        Op::Con(n) | Op::Real(n) => Some(word(n)),
        Op::Wide(n) => Some(from_bytes(&f.wide[n as usize][..f.ty(v).bytes() as usize])),
        _ => None,
    }
}

pub(crate) enum Known {
    Same(Val),
    Is(W),
    Inst(Op, [Val; 3]),
}

/// The simplest form of an operation on floating-point numbers or vectors.
pub(crate) fn simple(f: &Func, op: Op, ty: Ty, a: &[Val]) -> Option<Known> {
    use Known::*;
    let none = Val::NONE;
    let of: Vec<Ty> = a.iter().map(|v| f.ty(*v)).collect();
    let con: Vec<Option<W>> = a.iter().map(|v| constant(f, *v)).collect();
    if let Some(all) = con.iter().copied().collect::<Option<Vec<W>>>() {
        let real = matches!(op, Op::Float(_) | Op::Each(_, Alu::Float(_)) | Op::Turn(_) | Op::EachTurn(..));
        if !real && !uses_mode(op) {
            return value(f, op, ty, &of, &all, Control::default()).map(Is);
        }
        return real::settled(|k| value(f, op, ty, &of, &all, k).unwrap_or_default()).map(Is);
    }
    let ones = from_bytes(&[0xff; 64][..ty.bytes() as usize]);
    let zero = |i: usize| con[i] == Some([0; 8]);
    let full = |i: usize| con[i] == Some(ones);
    let (x, y) = (a[0], a.get(1).copied().unwrap_or(none));
    match op {
        Op::Raw if of[0] == ty => Some(Same(x)),
        Op::Raw if f.op(x) == Op::Raw => Some(Inst(op, [f.args(x)[0], none, none])),
        Op::Turn(Turn::Real) if of[0] == ty => Some(Same(x)),
        Op::Float(Float::Neg) if f.op(x) == op => Some(Same(f.args(x)[0])),
        Op::Float(Float::Abs) if matches!(f.op(x), Op::Float(Float::Neg | Float::Abs)) => {
            Some(Inst(op, [f.args(x)[0], none, none]))
        }
        Op::Not if f.op(x) == Op::Not => Some(Same(f.args(x)[0])),
        Op::And | Op::Or if x == y => Some(Same(x)),
        Op::Xor if x == y => Some(Is([0; 8])),
        Op::And if zero(0) || zero(1) => Some(Is([0; 8])),
        Op::And if full(1) => Some(Same(x)),
        Op::Or | Op::Xor if zero(1) => Some(Same(x)),
        Op::Or if full(0) || full(1) => Some(Is(ones)),
        Op::Xor if full(1) => Some(Inst(Op::Not, [x, none, none])),
        Op::And | Op::Or | Op::Xor if con[0].is_some() => Some(Inst(op, [y, x, none])),
        Op::Each(_, alu) => match alu {
            Alu::Sub | Alu::SubSatU | Alu::SubSatS if x == y => Some(Is([0; 8])),
            Alu::MinU | Alu::MinS | Alu::MaxU | Alu::MaxS | Alu::AvgU if x == y => Some(Same(x)),
            Alu::Add | Alu::Sub | Alu::AddSatU | Alu::AddSatS | Alu::SubSatU | Alu::SubSatS if zero(1) => Some(Same(x)),
            Alu::Shl | Alu::Shr | Alu::Sar | Alu::Rol | Alu::Ror if zero(1) => Some(Same(x)),
            Alu::Mul | Alu::HighU | Alu::HighS if zero(0) || zero(1) => Some(Is([0; 8])),
            alu if alu.commutes() && con[0].is_some() => Some(Inst(op, [y, x, none])),
            _ => None,
        },
        Op::EachCmp(l, c) if x == y => match c {
            Cmp::Eq | Cmp::Ule | Cmp::Sle => Some(Is(word(lanes_of(of[0], l)))),
            Cmp::Ne | Cmp::Ult | Cmp::Slt | Cmp::Float(Order::Lt) => Some(Is([0; 8])),
            _ => None,
        },
        Op::Signs(l) if f.op(x) == Op::Spread(l) && lanes_of(of[0], l) == ty.mask() => Some(Same(f.args(x)[0])),
        Op::Blend(_) if a[1] == a[2] => Some(Same(a[1])),
        Op::Blend(l) | Op::Compress(l) | Op::Expand(l) => {
            let m = con[0]?[0] & lanes_of(ty, l);
            if m == 0 {
                return Some(Same(a[2]));
            }
            (m == lanes_of(ty, l)).then_some(Same(a[1]))
        }
        Op::Shuffle(n) => {
            let (list, half) = (&f.shuffles[n as usize], of[0].bytes() as usize);
            let runs = |from: usize| list.iter().enumerate().all(|(i, p)| *p as usize == from + i);
            if list.iter().all(|p| *p as usize >= 2 * half) {
                Some(Is([0; 8]))
            } else if ty == of[0] && runs(0) {
                Some(Same(x))
            } else {
                (ty == of[0] && runs(half)).then_some(Same(y))
            }
        }
        _ => None,
    }
}
