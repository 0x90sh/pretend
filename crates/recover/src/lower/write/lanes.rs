//! Vectors and floating-point numbers.

use super::super::arm64::{slot, VECTORS};
use super::super::float::Calc;
use super::{int, State, Writer};
use pretend_core::arch::gpr;
use pretend_core::cpu::reg::{FC, FN, FV, FZ};
use pretend_core::ir::Op as Core;
use pretend_core::vec::VOp;
use pretend_ssa::wide::{mask_of, set};
use pretend_ssa::{Alu, Cmp, Float, Op, Order, Spot, Turn, Ty, Val};

const V128: Ty = Ty::V128;
/// The number of a byte that is 0 in the list of a shuffle.
const NONE: u8 = 255;

/// Whether [`Writer::vector`] has the operation.
pub fn is_known(op: VOp) -> bool {
    use VOp::*;
    lane(op).is_some()
        || compared(op).is_some()
        || shifted(op).is_some()
        || taken(op, 0).is_some()
        || matches!(op, Mov | Movq | Fromq | And | Andn | Or | Xor | Shufb | Muludq | Muldq | Haddw | Haddd)
        || matches!(op, Pextrb | Pextrw | Pextrd | Pextrq | Pinsrb | Pinsrw | Pinsrd | Pinsrq)
}

/// An operation on every lane of two vectors.
fn lane(op: VOp) -> Option<(Ty, Alu)> {
    use VOp::*;
    Some(match op {
        Addb => (Ty::I8, Alu::Add),
        Addw => (Ty::I16, Alu::Add),
        Addd => (Ty::I32, Alu::Add),
        Addq => (Ty::I64, Alu::Add),
        Subb => (Ty::I8, Alu::Sub),
        Subw => (Ty::I16, Alu::Sub),
        Subd => (Ty::I32, Alu::Sub),
        Subq => (Ty::I64, Alu::Sub),
        Mullw => (Ty::I16, Alu::Mul),
        Mulld => (Ty::I32, Alu::Mul),
        Addusb => (Ty::I8, Alu::AddSatU),
        Avgb => (Ty::I8, Alu::AvgU),
        Avgw => (Ty::I16, Alu::AvgU),
        Minu8 => (Ty::I8, Alu::MinU),
        Minu16 => (Ty::I16, Alu::MinU),
        Minu32 => (Ty::I32, Alu::MinU),
        Mini8 => (Ty::I8, Alu::MinS),
        Mini16 => (Ty::I16, Alu::MinS),
        Mini32 => (Ty::I32, Alu::MinS),
        Maxu8 => (Ty::I8, Alu::MaxU),
        Maxu16 => (Ty::I16, Alu::MaxU),
        Maxu32 => (Ty::I32, Alu::MaxU),
        Maxi8 => (Ty::I8, Alu::MaxS),
        Maxi16 => (Ty::I16, Alu::MaxS),
        Maxi32 => (Ty::I32, Alu::MaxS),
        _ => return None,
    })
}

/// A comparison of every lane, and whether it is one for more and not for equal.
fn compared(op: VOp) -> Option<(Ty, bool)> {
    use VOp::*;
    Some(match op {
        Eqb => (Ty::I8, false),
        Eqw => (Ty::I16, false),
        Eqd => (Ty::I32, false),
        Eqq => (Ty::I64, false),
        Gtb => (Ty::I8, true),
        Gtw => (Ty::I16, true),
        Gtd => (Ty::I32, true),
        Gtq => (Ty::I64, true),
        _ => return None,
    })
}

/// A shift of every lane by the same constant.
fn shifted(op: VOp) -> Option<(Ty, Alu)> {
    use VOp::*;
    Some(match op {
        Sllwi => (Ty::I16, Alu::Shl),
        Slldi => (Ty::I32, Alu::Shl),
        Sllqi => (Ty::I64, Alu::Shl),
        Srlwi => (Ty::I16, Alu::Shr),
        Srldi => (Ty::I32, Alu::Shr),
        Srlqi => (Ty::I64, Alu::Shr),
        Srawi => (Ty::I16, Alu::Sar),
        Sradi => (Ty::I32, Alu::Sar),
        _ => return None,
    })
}

/// The bytes that an operation takes from two vectors one after the other.
fn taken(op: VOp, imm: i64) -> Option<Vec<u8>> {
    use VOp::*;
    let mix = |size: u8, high: bool| {
        let from = if high { 8 } else { 0 };
        let one = move |i: u8| {
            let (pair, at) = (i / (2 * size), i % (2 * size));
            from + pair * size + at % size + if at < size { 0 } else { 16 }
        };
        (0..16).map(one).collect()
    };
    let n = imm.clamp(0, 16) as u8;
    Some(match op {
        Unpcklbw => mix(1, false),
        Unpcklwd => mix(2, false),
        Unpckldq => mix(4, false),
        Unpcklqdq => mix(8, false),
        Unpckhbw => mix(1, true),
        Unpckhwd => mix(2, true),
        Unpckhdq => mix(4, true),
        Unpckhqdq => mix(8, true),
        Dupb => vec![0; 16],
        Dupw => (0..16).map(|i| i % 2).collect(),
        Dupd => (0..16).map(|i| i % 4).collect(),
        Dupq => (0..16).map(|i| i % 8).collect(),
        Srldq => (0..16).map(|i| if i + n < 16 { i + n } else { NONE }).collect(),
        Slldq => (0..16).map(|i| if i >= n { i - n } else { NONE }).collect(),
        Shufps => {
            let from = |i: u8| (imm >> (2 * (i / 4)) & 3) as u8 * 4 + i % 4 + if i < 8 { 0 } else { 16 };
            (0..16).map(from).collect()
        }
        _ => return None,
    })
}

fn vec(n: u8) -> u8 {
    slot(Spot::Vec(n)).unwrap_or(VECTORS)
}

impl Writer<'_, '_, '_> {
    /// A vector with the same number in every lane.
    fn every(&mut self, lane: Ty, n: u64) -> Val {
        let mut all = [0; 64];
        (0..(V128.bytes() / lane.bytes()) as usize).for_each(|i| set(&mut all, lane, i, n));
        self.b.wide(V128, all)
    }

    pub(super) fn vector(&mut self, s: &State, o: &Core) -> Option<(u8, Val)> {
        let size = match o.vop() {
            VOp::Pextrb | VOp::Pinsrb => 1u8,
            VOp::Pextrw | VOp::Pinsrw => 2,
            VOp::Pextrd | VOp::Pinsrd => 4,
            _ => 8,
        };
        let from = (o.imm as u8).wrapping_mul(size) & 15;
        // the operations with a general register have it in the place of the second one
        let two = |x: &mut Self| (x.read(s, VECTORS + o.a), x.read(s, VECTORS + o.b));
        let to = |v: Val| Some((VECTORS + o.d, v));
        if let Some((l, alu)) = lane(o.vop()) {
            let (a, b) = two(self);
            return to(self.b.pure(Op::Each(l, alu), V128, &[a, b]));
        }
        if let Some((l, more)) = compared(o.vop()) {
            if o.a == o.b {
                return to(self.every(l, if more { 0 } else { l.mask() }));
            }
            let (a, b) = two(self);
            let (cmp, list) = if more { (Cmp::Slt, [b, a]) } else { (Cmp::Eq, [a, b]) };
            let mask = self.b.pure(Op::EachCmp(l, cmp), mask_of(V128, l), &list);
            return to(self.b.pure(Op::Spread(l), V128, &[mask]));
        }
        if let Some((l, alu)) = shifted(o.vop()) {
            let a = self.read(s, VECTORS + o.a);
            let n = self.every(l, o.imm.clamp(0, 0xff) as u64);
            return to(self.b.pure(Op::Each(l, alu), V128, &[a, n]));
        }
        if let Some(list) = taken(o.vop(), o.imm) {
            let (a, b) = two(self);
            return to(self.b.shuffle(V128, a, b, list));
        }
        let v = match o.vop() {
            VOp::Mov => self.read(s, VECTORS + o.a),
            VOp::Movq => {
                let v = self.read(s, VECTORS + o.a);
                self.b.pure(Op::Lane(0), Ty::I64, &[v])
            }
            VOp::Fromq => self.get(s, o.b, Ty::I64),
            VOp::Pextrb | VOp::Pextrw | VOp::Pextrd | VOp::Pextrq => {
                let v = self.read(s, VECTORS + o.a);
                return Some((o.d, self.b.pure(Op::Lane(from), int(size), &[v])));
            }
            VOp::Pinsrb | VOp::Pinsrw | VOp::Pinsrd | VOp::Pinsrq => {
                let (v, new) = (self.read(s, VECTORS + o.a), self.get(s, o.b, int(size)));
                self.b.pure(Op::Put(from), V128, &[v, new])
            }
            VOp::And | VOp::Or | VOp::Xor | VOp::Andn => {
                let (mut a, b) = two(self);
                let op = match o.vop() {
                    VOp::Or => Op::Or,
                    VOp::Xor => Op::Xor,
                    _ => Op::And,
                };
                if o.vop() == VOp::Andn {
                    a = self.b.pure(Op::Not, V128, &[a])
                }
                self.b.pure(op, V128, &[a, b])
            }
            VOp::Shufb => {
                let (a, by) = two(self);
                match self.b.f.op(by) {
                    Op::Wide(n) => {
                        let list = self.b.f.wide[n as usize][..16].to_vec();
                        let list = list.into_iter().map(|i| if i & 0x80 != 0 { NONE } else { i & 15 }).collect();
                        self.b.shuffle(V128, a, a, list)
                    }
                    _ => self.b.pure(Op::PickBytes, V128, &[by, a]),
                }
            }
            VOp::Muludq | VOp::Muldq => {
                let (a, b) = two(self);
                let [a, b] = [a, b].map(|v| self.lower_half(v, o.vop() == VOp::Muldq));
                self.b.pure(Op::Each(Ty::I64, Alu::Mul), V128, &[a, b])
            }
            VOp::Haddw | VOp::Haddd => {
                let (a, b) = two(self);
                let (l, n) = if o.vop() == VOp::Haddw { (Ty::I16, 2) } else { (Ty::I32, 4) };
                let [a, b] = [0, n].map(|odd| {
                    let list = (0..16).map(|i| i / n * 2 * n + i % n + odd).collect();
                    self.b.shuffle(V128, a, b, list)
                });
                self.b.pure(Op::Each(l, Alu::Add), V128, &[a, b])
            }
            _ => {
                debug_assert!(false, "{o:?}");
                return None;
            }
        };
        to(v)
    }

    /// The lower half of every lane of 64 bits in the whole lane.
    fn lower_half(&mut self, v: Val, sign: bool) -> Val {
        if !sign {
            let mask = self.every(Ty::I64, u32::MAX as u64);
            return self.b.pure(Op::And, V128, &[v, mask]);
        }
        let n = self.every(Ty::I64, 32);
        let v = self.b.pure(Op::Each(Ty::I64, Alu::Shl), V128, &[v, n]);
        self.b.pure(Op::Each(Ty::I64, Alu::Sar), V128, &[v, n])
    }

    /// Carries out an instruction of [`super::super::float`].
    pub(super) fn calculate(&mut self, s: &mut State, ty: Ty, calc: Calc) {
        let number = |x: &mut Self, n: u8, ty: Ty| {
            let v = x.read(s, vec(n));
            x.b.pure(Op::Lane(0), ty, &[v])
        };
        let (d, v) = match calc {
            Calc::Copy([d, a]) => (d, number(self, a, ty)),
            Calc::One(op, [d, a]) => {
                let a = number(self, a, ty);
                (d, self.b.pure(Op::Float(op), ty, &[a]))
            }
            Calc::Two(op, minus, [d, a, b]) => {
                let (a, b) = (number(self, a, ty), number(self, b, ty));
                let v = self.b.pure(Op::Float(op), ty, &[a, b]);
                (d, if minus { self.b.pure(Op::Float(Float::Neg), ty, &[v]) } else { v })
            }
            Calc::Three(op, [d, a, b, c]) => {
                let (a, b, c) = (number(self, a, ty), number(self, b, ty), number(self, c, ty));
                (d, self.b.pure(Op::Float(op), ty, &[a, b, c]))
            }
            Calc::Pick(cond, [d, a, b]) => {
                let (a, b) = (number(self, a, ty), number(self, b, ty));
                let c = self.holds(s, cond);
                (d, self.b.select(c, a, b))
            }
            Calc::Convert(from, [d, a]) => {
                let a = number(self, a, from);
                (d, self.b.pure(Op::Turn(Turn::Real), ty, &[a]))
            }
            Calc::Whole(from, sign, [d, a]) => {
                let a = if a == 31 { self.b.con(from, 0) } else { self.get(s, gpr(a), from) };
                (d, self.b.pure(Op::Turn(if sign { Turn::FromS } else { Turn::FromU }), ty, &[a]))
            }
            Calc::Lanes(op, more, [d, a, b]) => {
                let mut all = vec![self.read(s, vec(a)), self.read(s, vec(b))];
                if more {
                    all.push(self.read(s, vec(d)))
                }
                (d, self.b.pure(Op::Each(ty, Alu::Float(op)), V128, &all))
            }
            Calc::Compare(a, b) => {
                let a = number(self, a, ty);
                let b = match b {
                    Some(b) => number(self, b, ty),
                    None => self.b.wide(ty, [0; 64]),
                };
                let [less, equal, none] =
                    [Order::Lt, Order::Eq, Order::Un].map(|o| self.b.pure(Op::Fcmp(o), Ty::I1, &[a, b]));
                let more = self.b.un(Op::Not, less);
                for (r, v) in [(FN, less), (FZ, equal), (FC, more), (FV, none)] {
                    s.vals[r as usize] = v
                }
                return;
            }
        };
        s.vals[vec(d) as usize] = self.widen(v, vec(d))
    }

    /// Whether a condition of the instruction set holds, by its number.
    fn holds(&mut self, s: &State, cond: u32) -> Val {
        let mut differ = || {
            let (n, v) = (self.read(s, FN), self.read(s, FV));
            self.bits(Op::Xor, n, v)
        };
        let (is, not) = match cond >> 1 {
            0 => (self.read(s, FZ), false),
            1 => (self.read(s, FC), false),
            2 => (self.read(s, FN), false),
            3 => (self.read(s, FV), false),
            4 => {
                let (z, c) = (self.read(s, FZ), self.read(s, FC));
                let z = self.b.un(Op::Not, z);
                (self.bits(Op::And, z, c), false)
            }
            5 => (differ(), true),
            6 => {
                let less = differ();
                let z = self.read(s, FZ);
                (self.bits(Op::Or, less, z), true)
            }
            _ => return self.b.con(Ty::I1, 1),
        };
        if not != (cond & 1 == 1) {
            self.b.un(Op::Not, is)
        } else {
            is
        }
    }

    /// An operation on two flags. Those of the same comparison of numbers together are another comparison.
    pub(super) fn bits(&mut self, op: Op, a: Val, b: Val) -> Val {
        let (x, y) = (self.order(a), self.order(b));
        if let (Some((o, p, not)), Some((q, r, no))) = (x, y) {
            let swapped = [p[1], p[0]];
            // a relation and its opposite as the ways that two numbers can be to each other
            let new = match (op, (o, not), (q, no)) {
                (Op::Or, (Order::Lt, false), (Order::Eq, false)) if p == r => Some((Order::Le, p, false)),
                (Op::Or, (Order::Eq, false), (Order::Lt, false)) if p == r => Some((Order::Le, p, false)),
                (Op::And, (Order::Lt, true), (Order::Eq, true)) if p == r => Some((Order::Le, p, true)),
                (Op::And, (Order::Eq, true), (Order::Lt, true)) if p == r => Some((Order::Le, p, true)),
                // both are never set at the same time
                (Op::Or | Op::Xor, (Order::Lt, false), (Order::Un, false)) if p == r => {
                    Some((Order::Le, swapped, true))
                }
                (Op::Or, (Order::Le, true), (Order::Eq, false)) if swapped == r => Some((Order::Lt, p, true)),
                (Op::Or, (Order::Eq, false), (Order::Le, true)) if swapped == r => Some((Order::Lt, r, true)),
                _ => None,
            };
            if let Some((o, args, not)) = new {
                let v = self.b.pure(Op::Fcmp(o), Ty::I1, &args);
                return if not { self.b.un(Op::Not, v) } else { v };
            }
        }
        if op == Op::Xor {
            self.differ(a, b)
        } else {
            self.b.bin(op, a, b)
        }
    }

    /// The comparison of numbers behind a flag, and whether the flag is set if it does not hold.
    fn order(&self, v: Val) -> Option<(Order, [Val; 2], bool)> {
        let f = &self.b.f;
        let (v, not) = match (f.op(v), f.args(v)) {
            (Op::Not, [a]) => (*a, true),
            (Op::Xor, [a, k]) if f.con(*k) == Some(1) => (*a, true),
            _ => (v, false),
        };
        match (f.op(v), f.args(v)) {
            (Op::Fcmp(o), [a, b]) => Some((o, [*a, *b], not)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_taken_from_two_vectors() {
        let words = |op, imm| -> Vec<u8> { taken(op, imm).unwrap().chunks(4).map(|c| c[0]).collect() };
        assert_eq!(words(VOp::Unpckldq, 0), [0, 16, 4, 20]);
        assert_eq!(words(VOp::Unpckhqdq, 0), [8, 12, 24, 28]);
        assert_eq!(words(VOp::Shufps, 0x88), [0, 8, 16, 24]);
        assert_eq!(words(VOp::Srldq, 12), [12, NONE, NONE, NONE]);
        assert_eq!(words(VOp::Slldq, 8), [NONE, NONE, 0, 4]);
        let list = taken(VOp::Unpckhbw, 0).unwrap();
        assert_eq!(list[..4], [8, 24, 9, 25]);
        assert!(list.iter().all(|b| *b < 32))
    }
}
