//! What is known about a value without running anything: constants, bits, and equal values.

use crate::eval::{word, W};
use crate::{wide, Func, Op, Ty, Val};

/// Sign-extended from the width of the type.
pub const fn signed(v: u64, ty: Ty) -> i64 {
    let s = 64 - ty.bits();
    (v << s) as i64 >> s
}

/// The result of an integer operation on constants. `from` is the type of the first argument, which
/// differs from the result for comparisons and conversions. Nothing if the result is undefined.
pub fn number(op: Op, ty: Ty, from: Ty, a: u64, b: u64, c: u64) -> Option<u64> {
    let w = from.bits() as u64;
    let (x, y) = (signed(a, from), signed(b, from));
    let r = match op {
        Op::Add => a.wrapping_add(b),
        Op::Sub => a.wrapping_sub(b),
        Op::Mul => a.wrapping_mul(b),
        Op::HighU => (a as u128 * b as u128 >> w) as u64,
        Op::HighS => (x as i128 * y as i128 >> w) as u64,
        Op::DivU => a.checked_div(b)?,
        Op::RemU => a.checked_rem(b)?,
        Op::DivS | Op::RemS if b == 0 || y == -1 && x == signed(1 << (w - 1), from) => return None,
        Op::DivS => (x / y) as u64,
        Op::RemS => (x % y) as u64,
        Op::And => a & b,
        Op::Or => a | b,
        Op::Xor => a ^ b,
        Op::Not => !a,
        Op::Neg => a.wrapping_neg(),
        Op::Shl if b >= w => 0,
        Op::Shr if b >= w => 0,
        Op::Shl => a << b,
        Op::Shr => a >> b,
        Op::Sar => (x >> b.min(63)) as u64,
        Op::Rol | Op::Ror => {
            let n = if matches!(op, Op::Rol) { b % w } else { (w - b % w) % w };
            if n == 0 {
                a
            } else {
                a << n | a >> (w - n)
            }
        }
        Op::Bswap if w < 8 => return None,
        Op::Bswap => a.swap_bytes() >> (64 - w),
        Op::Popcnt => a.count_ones() as u64,
        Op::Clz => a.leading_zeros() as u64 - (64 - w),
        Op::Ctz => (a.trailing_zeros() as u64).min(w),
        Op::Eq => (a == b) as u64,
        Op::Ne => (a != b) as u64,
        Op::Ult => (a < b) as u64,
        Op::Ule => (a <= b) as u64,
        Op::Slt => (x < y) as u64,
        Op::Sle => (x <= y) as u64,
        Op::Select => return Some(if a != 0 { b } else { c }),
        Op::Zext | Op::Trunc => a,
        Op::Sext => x as u64,
        _ => return None,
    };
    Some(r & ty.mask())
}

/// Bits that are known to be 0 and to be 1.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Bits {
    pub zero: u64,
    pub one: u64,
}

impl Bits {
    pub const fn of(v: u64) -> Bits {
        Bits { zero: !v, one: v }
    }

    /// The bits that can be 1.
    pub const fn may(self) -> u64 {
        !self.zero
    }
}

const DEEP: u32 = 6;

/// Follows the definition of a value for a few steps.
pub fn bits(f: &Func, v: Val) -> Bits {
    known(f, v, DEEP)
}

fn known(f: &Func, v: Val, deep: u32) -> Bits {
    if deep == 0 {
        return match f.op(v) {
            Op::Con(n) => Bits::of(n),
            _ if f.ty(v).is_int() => Bits { zero: !f.ty(v).mask(), one: 0 },
            _ => Bits::default(),
        };
    }
    through(f, v, &mut |a| known(f, a, deep - 1))
}

/// The bits of a sum of two values and `one`, which is 0 or 1. Larger values never make fewer carries,
/// so a carry that the largest ones do not make is never there, and one that the smallest ones make
/// always is.
fn sum(a: Bits, b: Bits, one: u64) -> Bits {
    let least = a.one.wrapping_add(b.one).wrapping_add(one);
    let most = a.may().wrapping_add(b.may()).wrapping_add(one);
    let (always, maybe) = (least ^ a.one ^ b.one, most ^ a.may() ^ b.may());
    let known = (a.zero | a.one) & (b.zero | b.one) & (always | !maybe);
    Bits { zero: known & !least, one: known & least }
}

/// What follows for the bits of a value from those of its arguments.
pub fn through(f: &Func, v: Val, bits: &mut dyn FnMut(Val) -> Bits) -> Bits {
    let i = f.inst(v);
    let m = i.ty.mask();
    if let Op::Con(n) = i.op {
        return Bits::of(n);
    }
    let none = Bits { zero: !m, one: 0 };
    if !i.ty.is_int() {
        return Bits::default();
    }
    if let Op::Signs(l) | Op::EachCmp(l, _) = i.op {
        return Bits { zero: !wide::lanes_of(f.ty(i.a[0]), l), one: 0 };
    }
    let mut of = |n: usize| bits(i.a[n]);
    let count = || f.con(i.a[1]).filter(|n| *n < i.ty.bits() as u64);
    let low = |known: u64| (known.trailing_ones(), ());
    let mut r = match i.op {
        Op::And => {
            let (a, b) = (of(0), of(1));
            Bits { zero: a.zero | b.zero, one: a.one & b.one }
        }
        Op::Or => {
            let (a, b) = (of(0), of(1));
            Bits { zero: a.zero & b.zero, one: a.one | b.one }
        }
        Op::Xor => {
            let (a, b) = (of(0), of(1));
            Bits { zero: a.zero & b.zero | a.one & b.one, one: a.zero & b.one | a.one & b.zero }
        }
        Op::Not => {
            let a = of(0);
            Bits { zero: a.one, one: a.zero }
        }
        Op::Zext => of(0),
        Op::Trunc => of(0),
        Op::Sext => {
            let (a, from) = (of(0), f.ty(i.a[0]));
            let top = 1u64 << (from.bits() - 1);
            let high = !from.mask();
            Bits {
                zero: a.zero & !high | if a.zero & top != 0 { high } else { 0 },
                one: a.one | if a.one & top != 0 { high } else { 0 },
            }
        }
        Op::Shl => match count() {
            Some(n) => {
                let a = of(0);
                Bits { zero: a.zero << n | ((1u64 << n) - 1), one: a.one << n }
            }
            None => none,
        },
        Op::Shr => match count() {
            Some(n) => {
                let a = of(0);
                Bits { zero: (a.zero | !m) >> n | !(m >> n), one: a.one >> n }
            }
            None => {
                let most = of(0).may() & m;
                Bits { zero: if most == 0 { u64::MAX } else { !(u64::MAX >> most.leading_zeros()) }, one: 0 }
            }
        },
        Op::Add | Op::Sub | Op::Mul => {
            let (a, b) = (of(0), of(1));
            let mut r = match i.op {
                Op::Add => sum(a, b, 0),
                // a - b is a + !b + 1
                Op::Sub => sum(a, Bits { zero: b.one, one: b.zero }, 1),
                _ => {
                    // the lowest bits follow from those of both sides
                    let n = low(a.zero | a.one).0.min(low(b.zero | b.one).0);
                    let part = if n >= 64 { u64::MAX } else { (1 << n) - 1 };
                    let v = a.one.wrapping_mul(b.one);
                    Bits { zero: !v & part, one: v & part }
                }
            };
            if i.op == Op::Mul {
                let n = a.zero.trailing_ones().min(63) + b.zero.trailing_ones().min(63);
                r.zero |= if n >= 64 { u64::MAX } else { (1 << n) - 1 };
                r.one &= !r.zero
            }
            r
        }
        Op::Select => {
            let (a, b) = (of(1), of(2));
            Bits { zero: a.zero & b.zero, one: a.one & b.one }
        }
        Op::Sar => match count() {
            Some(n) => {
                let (a, top) = (of(0), 1u64 << (i.ty.bits() - 1));
                let high = !(m >> n) & m;
                Bits {
                    zero: (a.zero & m) >> n | if a.zero & top != 0 { high } else { 0 },
                    one: a.one >> n | if a.one & top != 0 { high } else { 0 },
                }
            }
            None => none,
        },
        Op::Rol | Op::Ror => match count() {
            Some(n) => {
                let (a, w) = (of(0), i.ty);
                let turn = |v: u64| number(i.op, w, w, v & m, n, 0).unwrap_or(0);
                Bits { zero: turn(a.zero), one: turn(a.one) }
            }
            None => none,
        },
        Op::Bswap => {
            let (a, w) = (of(0), 64 - i.ty.bits());
            Bits { zero: a.zero.swap_bytes() >> w, one: a.one.swap_bytes() >> w }
        }
        // the quotient and the remainder are not larger than the dividend, the remainder is below the divisor
        Op::DivU | Op::RemU => {
            let mut most = of(0).may() & m;
            if let (Op::RemU, Some(k)) = (i.op, f.con(i.a[1])) {
                most = most.min(k.saturating_sub(1))
            }
            if let (Op::DivU, Some(k)) = (i.op, f.con(i.a[1]).filter(|k| *k != 0)) {
                most /= k
            }
            Bits { zero: if most == 0 { u64::MAX } else { !(u64::MAX >> most.leading_zeros()) }, one: 0 }
        }
        Op::Popcnt | Op::Clz | Op::Ctz => Bits { zero: !127, one: 0 },
        Op::Alloc => Bits { zero: if f.bits == 64 { 15 } else { 3 }, one: 0 },
        // the stack is aligned at the entry, and the return address is on it
        Op::Stack(n) if f.bits == 64 => {
            let v = n.wrapping_add(8) as u64 & 15;
            Bits { zero: !v & 15, one: v }
        }
        Op::Stack(n) => {
            let v = n as u64 & 3;
            Bits { zero: !v & 3, one: v }
        }
        _ => none,
    };
    r.zero |= !m;
    r.one &= m;
    r
}

/// Distance between parts of the stack that are apart by an unknown number of bytes.
pub const SPACE: i64 = 1 << 44;

/// A distance on the stack that was calculated. Addresses of 32 bits wrap around, and parts of the
/// stack that are [`SPACE`] apart stay apart.
pub fn distance(n: i64, ty: Ty) -> i64 {
    if ty != Ty::I32 {
        return n;
    }
    (n.wrapping_add(SPACE / 2).div_euclid(SPACE)).wrapping_mul(SPACE).wrapping_add(n as i32 as i64)
}

pub enum Simple {
    Same(Val),
    /// The bits of a constant with any type.
    Con(W),
    /// The same value by another instruction.
    Inst(Op, [Val; 3]),
}

/// The simplest form that follows from the arguments and their definitions alone.
pub fn simple(f: &Func, op: Op, ty: Ty, a: &[Val]) -> Option<Simple> {
    use Simple::*;
    if !op.is_pure() || a.is_empty() {
        return None;
    }
    if !ty.is_int() || !f.ty(a[0]).is_int() || matches!(op, Op::Raw) {
        if matches!(op, Op::Select | Op::Lane(_) | Op::Put(_)) {
            return None;
        }
        return Some(match wide::simple(f, op, ty, a)? {
            wide::Known::Same(v) => Same(v),
            wide::Known::Is(w) => Simple::Con(w),
            wide::Known::Inst(op, a) => Inst(op, a),
        });
    }
    let int = |v: u64| Simple::Con(word(v));
    let from = f.ty(a[0]);
    let n = [0, 1, 2].map(|i| a.get(i).and_then(|v| f.con(*v)));
    let all = a.iter().enumerate().all(|(i, _)| n[i].is_some());
    if all {
        if let Some(r) = number(op, ty, from, n[0]?, n[1].unwrap_or(0), n[2].unwrap_or(0)) {
            return Some(int(r));
        }
        return None;
    }
    let m = ty.mask();
    let none = Val::NONE;
    if a.len() == 1 {
        let i = f.inst(a[0]);
        return match (op, i.op) {
            (Op::Zext | Op::Sext | Op::Trunc, _) if from == ty => Some(Same(a[0])),
            (Op::Not, Op::Not) | (Op::Neg, Op::Neg) | (Op::Bswap, Op::Bswap) => Some(Same(i.a[0])),
            (Op::Zext, Op::Zext) | (Op::Sext, Op::Sext | Op::Zext) | (Op::Trunc, Op::Trunc) => {
                // an extension to the same type leaves the sign where it is
                Some(Inst(if f.ty(i.a[0]) == from { op } else { i.op }, [i.a[0], none, none]))
            }
            (Op::Trunc, Op::Zext | Op::Sext) => {
                let w = f.ty(i.a[0]).bits();
                Some(match w.cmp(&ty.bits()) {
                    std::cmp::Ordering::Equal => Same(i.a[0]),
                    std::cmp::Ordering::Less => Inst(i.op, [i.a[0], none, none]),
                    std::cmp::Ordering::Greater => Inst(Op::Trunc, [i.a[0], none, none]),
                })
            }
            _ => None,
        };
    }
    let (x, y) = (a[0], a[1]);
    if op == Op::Select {
        return match n[0] {
            Some(c) => Some(Same(if c != 0 { a[1] } else { a[2] })),
            None if a[1] == a[2] => Some(Same(a[1])),
            None if ty == Ty::I1 && n[1] == Some(1) && n[2] == Some(0) => Some(Same(x)),
            None if ty == Ty::I1 && n[1] == Some(0) && n[2] == Some(1) => Some(Inst(Op::Not, [x, none, none])),
            None => match f.op(x) {
                Op::Not => Some(Inst(op, [f.inst(x).a[0], a[2], a[1]])),
                _ => None,
            },
        };
    }
    if x == y {
        match op {
            Op::Sub | Op::Xor | Op::Ne | Op::Ult | Op::Slt => return Some(int(0)),
            Op::And | Op::Or => return Some(Same(x)),
            Op::Eq | Op::Ule | Op::Sle => return Some(int(1)),
            _ => {}
        }
    }
    let k = match n[1] {
        Some(k) => k,
        None if n[0].is_some() && op.commutes() => return Some(Inst(op, [y, x, none])),
        None => {
            return match (op, n[0]) {
                (Op::Sub, Some(0)) => Some(Inst(Op::Neg, [y, none, none])),
                (Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror, Some(0)) => Some(int(0)),
                _ => {
                    let known = |v: Val| matches!(f.op(v), Op::Not).then(|| f.inst(v).a[0]);
                    let not = known(x) == Some(y) || known(y) == Some(x);
                    match (op, f.op(x), f.op(y)) {
                        (Op::And, ..) if not => Some(int(0)),
                        (Op::Or | Op::Xor, ..) if not => Some(int(m)),
                        // larger distances are between parts of the stack that are not next to each other
                        (Op::Sub, Op::Stack(p), Op::Stack(q)) if p.abs_diff(q) < 1 << 40 => {
                            Some(int(p.wrapping_sub(q) as u64 & m))
                        }
                        (Op::Sub, Op::Image(p), Op::Image(q)) => Some(int(p.wrapping_sub(q) & m)),
                        _ => None,
                    }
                }
            };
        }
    };
    let wide = ty.bits();
    match op {
        Op::Add | Op::Sub | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Sar if k == 0 => return Some(Same(x)),
        Op::Rol | Op::Ror if k % wide as u64 == 0 => return Some(Same(x)),
        Op::And if k == 0 => return Some(int(0)),
        Op::And if k == m => return Some(Same(x)),
        Op::Or if k == m => return Some(int(m)),
        Op::Xor if k == m => return Some(Inst(Op::Not, [x, none, none])),
        Op::Mul | Op::HighU if k == 0 => return Some(int(0)),
        Op::Mul | Op::DivU | Op::DivS if k == 1 => return Some(Same(x)),
        Op::RemU if k == 1 => return Some(int(0)),
        Op::Shl | Op::Shr if k >= wide as u64 => return Some(int(0)),
        Op::Ult if k == 0 => return Some(int(0)),
        Op::Ule if k == from.mask() => return Some(int(1)),
        Op::Eq if from == Ty::I1 => return Some(if k == 1 { Same(x) } else { Inst(Op::Not, [x, none, none]) }),
        Op::Ne if from == Ty::I1 => return Some(if k == 0 { Same(x) } else { Inst(Op::Not, [x, none, none]) }),
        _ => {}
    }
    match (op, f.op(x)) {
        (Op::Add, Op::Stack(p)) => {
            return Some(Inst(Op::Stack(distance(p.wrapping_add(signed(k, ty)), ty)), [none; 3]))
        }
        (Op::Sub, Op::Stack(p)) => {
            return Some(Inst(Op::Stack(distance(p.wrapping_sub(signed(k, ty)), ty)), [none; 3]))
        }
        (Op::Add, Op::Image(p)) => return Some(Inst(Op::Image(p.wrapping_add(k) & m), [none; 3])),
        (Op::Sub, Op::Image(p)) => return Some(Inst(Op::Image(p.wrapping_sub(k) & m), [none; 3])),
        _ => {}
    }
    if matches!(op, Op::And | Op::Eq | Op::Ne) {
        let b = bits(f, x);
        match op {
            Op::And if b.may() & k == 0 => return Some(int(0)),
            Op::And if b.may() & !k == 0 => return Some(Same(x)),
            Op::And if b.may() & k == b.one & k => return Some(int(b.one & k)),
            Op::Eq | Op::Ne if b.zero & k != 0 || b.one & !k != 0 => return Some(int((op == Op::Ne) as u64)),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::{self, run, Left};
    use crate::random::Around;
    use crate::{Build, End, ENTRY};

    /// The bits that all sums, or all differences, of values with these bits have.
    fn shared(a: (u64, u64), b: (u64, u64), minus: bool, m: u64) -> (u64, u64) {
        let part = |of: u64| {
            let mut last = Some(of);
            std::iter::from_fn(move || {
                let v = last?;
                last = (v != 0).then(|| (v - 1) & of);
                Some(v)
            })
        };
        let (mut ones, mut zeros) = (u64::MAX, u64::MAX);
        for v in part(a.1) {
            for w in part(b.1) {
                let (v, w) = (a.0 | v, b.0 | w);
                let r = if minus { v.wrapping_sub(w) } else { v.wrapping_add(w) } & m;
                (ones, zeros) = (ones & r, zeros & !r)
            }
        }
        (ones, zeros)
    }

    /// All values with 5 bits, for everything that can be known of both sides: nothing wrong is known
    /// of a sum or a difference, and nothing is missing.
    #[test]
    fn bits_of_all_small_sums() {
        // the bits that are 1, and those that are open
        let all: Vec<(u64, u64)> = (0..32u64)
            .flat_map(|one| (0..32).filter(move |open| one & open == 0).map(move |open| (one, open)))
            .collect();
        assert_eq!(all.len(), 243);
        let bits = |x: (u64, u64)| Bits { zero: !(x.0 | x.1), one: x.0 };
        for a in &all {
            for b in &all {
                let (x, y) = (bits(*a), bits(*b));
                let (plus, minus) = (sum(x, y, 0), sum(x, Bits { zero: y.one, one: y.zero }, 1));
                assert_eq!((plus.one, plus.zero), shared(*a, *b, false, u64::MAX), "{a:x?} + {b:x?}");
                assert_eq!((minus.one, minus.zero), shared(*a, *b, true, u64::MAX), "{a:x?} - {b:x?}")
            }
        }
    }

    /// The same for operations of every width, with 8 bits at the lower and at the upper end.
    #[test]
    fn bits_of_sums_of_every_width() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed = seed.wrapping_mul(0xd134_2543_de82_ef95).wrapping_add(1);
            seed >> 40 & 0xff
        };
        for n in 0..600 {
            let ty = [Ty::I8, Ty::I16, Ty::I32, Ty::I64][n % 4];
            let at = if n & 4 == 0 { 0 } else { ty.bits() - 8 };
            let mut side = || {
                let open = next() & next();
                ((next() & !open) << at, open << at)
            };
            let (x, y) = (side(), side());
            for op in [Op::Add, Op::Sub] {
                let mut f = Func::new(0x1000, 64);
                let mut b = Build::new(&mut f, ENTRY);
                let mut value = |s: (u64, u64)| {
                    let p = b.f.new_inst(Op::Param, ty, &[], b.from);
                    let p = b.with(Op::And, p, s.1);
                    b.with(Op::Or, p, s.0)
                };
                let (v, w) = (value(x), value(y));
                let r = b.f.new_inst(op, ty, &[v, w], b.from);
                let r = bits(&f, r);
                assert_eq!((r.one, r.zero), shared(x, y, op == Op::Sub, ty.mask()), "{op:?} {ty:?} {x:x?} {y:x?}")
            }
        }
    }

    /// The flags of an addition, put into a word whose other flags are not known.
    #[test]
    fn flags_in_a_word_make_no_carry() {
        let r = sum(Bits { zero: 0x8d5, one: 0 }, Bits::of(0x44), 0);
        assert_eq!((r.one & 0x8d5, r.zero & 0x8d5), (0x44, 0x891))
    }

    /// The value after an extension to the type that it has already.
    #[test]
    fn an_extension_that_changes_nothing_keeps_the_sign() {
        for (first, then, is) in [
            (Op::Zext, Op::Sext, 0xffff_ffff_8000_0000),
            (Op::Sext, Op::Sext, 0xffff_ffff_8000_0000),
            (Op::Sext, Op::Zext, 0x8000_0000),
            (Op::Zext, Op::Zext, 0x8000_0000),
        ] {
            let mut f = Func::new(0x1000, 64);
            let x = f.new_param(ENTRY, Ty::I32);
            let mut b = Build::new(&mut f, ENTRY);
            let same = b.add(first, Ty::I32, &[x]);
            let all = vec![b.pure(then, Ty::I64, &[same]), b.add(then, Ty::I64, &[same])];
            f.block_mut(ENTRY).end = End::Ret(all);
            let r = run(&f, &[word(0x8000_0000)], &mut Around::new(0, 64), 100);
            assert_eq!(r, Ok(Left::Ret(vec![word(is); 2])), "{first:?} {then:?}")
        }
    }

    /// Recovery gives memory of unknown size a place that is a multiple of [`SPACE`] away from the entry, and the
    /// output takes it with [`Op::Alloc`]. Both have the same alignment, and nothing better is assumed.
    #[test]
    fn new_memory_is_aligned_like_its_place() {
        for (bits, own) in [(64, 16u64), (32, 4)] {
            let mut f = Func::new(0x1000, bits);
            let word = f.word();
            let size = f.new_param(ENTRY, word);
            let mut b = Build::new(&mut f, ENTRY);
            let at = b.alloc(size);
            for v in [at, b.stack(8 - SPACE), b.stack(8 - 5 * SPACE)] {
                let mut even = |n: u64| b.with(Op::And, v, n.wrapping_neg());
                assert!(even(own) == v && even(2 * own) != v, "{bits}")
            }
            let low = b.with(Op::And, at, 2 * own - 1);
            f.block_mut(ENTRY).end = End::Ret(vec![low]);
            for size in [1, 5, 8, 24, 0x31] {
                let r = run(&f, &[eval::word(size)], &mut Around::new(0, bits), 100);
                assert_eq!(r, Ok(Left::Ret(vec![eval::word(own)])), "{bits} {size}")
            }
        }
    }

    #[test]
    fn a_bit_has_no_bytes_to_swap() {
        assert_eq!(number(Op::Bswap, Ty::I1, Ty::I1, 1, 0, 0), None);
        assert_eq!(number(Op::Bswap, Ty::I8, Ty::I8, 0x12, 0, 0), Some(0x12));
        assert_eq!(number(Op::Bswap, Ty::I16, Ty::I16, 0x1234, 0, 0), Some(0x3412))
    }

    #[test]
    fn distances_of_32_bits_wrap_around() {
        for (bits, ty, first, last) in
            [(32, Ty::I32, -0x24, -0x24), (32, Ty::I32, -SPACE - 4, -SPACE - 4), (64, Ty::I64, -8, 0x2_0000_0000 - 8)]
        {
            let mut f = Func::new(0x1000, bits);
            let mut b = Build::new(&mut f, ENTRY);
            let mut v = b.stack(first);
            for _ in 0..4 {
                v = b.with(Op::Add, v, 0x8000_0000)
            }
            assert_eq!((b.f.op(v), b.f.ty(v)), (Op::Stack(last), ty))
        }
    }
}
