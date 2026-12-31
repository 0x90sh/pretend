//! Vector instructions as operations on their lanes.

use super::flags::{A, C, O, P, S, Z};
use super::parts::{known, put, zeros};
use super::table::{whole, Dup, Logic, What};
use super::Cx;
use iced_x86::{EncodingKind, OpKind, Register};
use pretend_ssa::fold::bits;
use pretend_ssa::wide::{lanes_of, mask_of};
use pretend_ssa::{Alu, Cmp, Float, Func, Mem, Op, Order, Round, Turn, Ty, Val};

/// The rounding in a control register, if its two bits from `at` on are known.
pub fn round_of(f: &Func, v: Val, at: u32) -> Option<Round> {
    let b = bits(f, v);
    ((b.zero | b.one) >> at & 3 == 3)
        .then(|| [Round::Near, Round::Down, Round::Up, Round::Zero][(b.one >> at & 3) as usize])
}

/// The bytes of a shuffle that does the same in all groups of 16 bytes. `of` gives the vector and
/// the lane within its group for lane `i` of group `g`, nothing for zeros.
fn grouped(ty: Ty, lane: Ty, of: impl Fn(usize, usize) -> Option<(usize, usize)>) -> Vec<u8> {
    let (all, n) = (ty.bytes() as usize, lane.bytes() as usize);
    let byte = |k: usize| match of(k / 16, k % 16 / n) {
        Some((v, i)) => (v * all + k / 16 * 16 + i * n + k % n) as u8,
        None => 255,
    };
    (0..all).map(byte).collect()
}

/// The same for lanes that can come from anywhere.
fn listed(ty: Ty, lane: Ty, of: impl Fn(usize) -> Option<(usize, usize)>) -> Vec<u8> {
    let (all, n) = (ty.bytes() as usize, lane.bytes() as usize);
    let byte = |k: usize| of(k / n).map_or(255, |(v, i)| (v * all + i * n + k % n) as u8);
    (0..all).map(byte).collect()
}

impl Cx<'_, '_, '_> {
    /// How numbers are rounded at this moment.
    pub fn rounding(&mut self) -> Round {
        if let Some(how) = self.embedded() {
            return how;
        }
        let v = self.p.mxcsr(self.b);
        v.and_then(|v| round_of(self.b.f, v, 13)).unwrap_or(Round::Now)
    }

    fn settled(&mut self, t: Turn) -> Turn {
        match t {
            Turn::ToS(Round::Now) => Turn::ToS(self.rounding()),
            Turn::ToU(Round::Now) => Turn::ToU(self.rounding()),
            t => t,
        }
    }

    pub fn each(&mut self, l: Ty, op: Alu, a: &[Val]) -> Val {
        let ty = self.b.f.ty(a[0]);
        self.b.pure(Op::Each(l, op), ty, a)
    }

    pub fn each_by(&mut self, l: Ty, op: Alu, v: Val, n: u64) -> Val {
        let n = self.in_lanes(self.b.f.ty(v), l, n);
        self.each(l, op, &[v, n])
    }

    pub fn each_cmp(&mut self, l: Ty, c: Cmp, x: Val, y: Val) -> Val {
        let to = mask_of(self.b.f.ty(x), l);
        self.b.pure(Op::EachCmp(l, c), to, &[x, y])
    }

    pub fn logic(&mut self, l: Logic, x: Val, y: Val) -> Val {
        match l {
            Logic::And => self.b.bin(Op::And, x, y),
            Logic::Andn => {
                let x = self.b.un(Op::Not, x);
                self.b.bin(Op::And, x, y)
            }
            Logic::Or => self.b.bin(Op::Or, x, y),
            Logic::Xor => self.b.bin(Op::Xor, x, y),
        }
    }

    /// The first two sources with the size of the vectors.
    fn two(&mut self) -> (Val, Val) {
        let to_mask = self.i.op0_register().is_k();
        let (n, ty) = (self.first(), self.size_of(to_mask as u32));
        let x = self.low(n, ty);
        (x, self.low(n + 1, ty))
    }

    /// One of the comparisons that an immediate selects, by `one` for a plain one. `ones` is the
    /// result where all of them hold.
    fn by_predicate(
        &mut self,
        how: u8,
        (x, y): (Val, Val),
        ones: u64,
        one: &mut dyn FnMut(&mut Self, Order, Val, Val) -> Val,
    ) -> Val {
        let how = how & if self.is_vex() { 15 } else { 7 };
        let v = match how {
            0 | 4 | 8 | 12 => one(self, Order::Eq, x, y),
            1 | 5 => one(self, Order::Lt, x, y),
            2 | 6 => one(self, Order::Le, x, y),
            9 | 13 => one(self, Order::Le, y, x),
            10 | 14 => one(self, Order::Lt, y, x),
            _ => one(self, Order::Un, x, y),
        };
        let v = match how {
            8 | 12 => {
                let un = one(self, Order::Un, x, y);
                self.b.bin(Op::Or, un, v)
            }
            11 | 15 => return self.b.con(self.b.f.ty(v), if how == 15 { ones } else { 0 }),
            _ => v,
        };
        if matches!(how, 4..=7 | 9 | 10 | 12) {
            self.b.with(Op::Xor, v, ones)
        } else {
            v
        }
    }

    fn fused(&mut self, order: u8, ty: Ty) -> [Val; 3] {
        let x = self.low(0, ty);
        let y = self.low(1, ty);
        let z = self.low(2, ty);
        match order {
            0 => [z, x, y],
            1 => [x, y, z],
            _ => [z, y, x],
        }
    }

    /// Lanes by constant or calculated numbers.
    fn pick(&mut self, l: Ty, by: Val, v: Val) -> Val {
        let ty = self.b.f.ty(v);
        let Some(k) = known(self.b.f, by) else { return self.b.pure(Op::Pick(l), ty, &[by, v]) };
        let count = (ty.bytes() / l.bytes()) as usize;
        let list = listed(ty, l, |i| Some((0, pretend_ssa::wide::get(&k, l, i) as usize % count)));
        self.mix(v, v, list)
    }

    /// Lanes of two vectors by constant or calculated numbers.
    fn pick_two(&mut self, l: Ty, by: Val, x: Val, y: Val) -> Val {
        let ty = self.b.f.ty(x);
        let Some(k) = known(self.b.f, by) else { return self.b.pure(Op::Pick2(l), ty, &[by, x, y]) };
        let count = (ty.bytes() / l.bytes()) as usize;
        let list = listed(ty, l, |i| {
            let n = pretend_ssa::wide::get(&k, l, i) as usize % (2 * count);
            Some((n / count, n % count))
        });
        self.mix(x, y, list)
    }

    /// Whether a vector has no bit, from a mask of its lanes.
    fn none(&mut self, l: Ty, v: Val) -> Val {
        let zero = zeros(self.b, self.b.f.ty(v));
        let m = self.each_cmp(l, Cmp::Ne, v, zero);
        self.is_zero(m)
    }

    fn signs(&mut self, l: Ty, v: Val) -> Val {
        let l = whole(l);
        let to = mask_of(self.b.f.ty(v), l);
        self.b.pure(Op::Signs(l), to, &[v])
    }

    pub fn blend(&mut self, l: Ty, mask: Val, yes: Val, no: Val) -> Val {
        let ty = self.b.f.ty(yes);
        self.b.pure(Op::Blend(whole(l)), ty, &[mask, yes, no])
    }

    /// A conversion of the lanes in a vector, which can be shorter or longer than the result.
    fn turned(&mut self, from: Ty, to: Ty, t: Turn, v: Val, ty: Ty) -> Val {
        let t = self.settled(t);
        self.b.pure(Op::EachTurn(from, to, t), ty, &[v])
    }

    fn shift_lanes(&mut self, l: Ty, op: Alu) {
        let (n, ty) = (self.first(), self.size_of(0));
        let x = self.low(n, ty);
        let most = l.bits() as u64;
        let turns = matches!(op, Alu::Rol | Alu::Ror);
        let v = if self.i.op_kind(n + 1) == OpKind::Immediate8 {
            let k = self.i.immediate8() as u64;
            self.each_by(l, op, x, if turns { k % most } else { k.min(most) })
        } else {
            let k = self.low(n + 1, Ty::I64);
            let fits = self.b.with(Op::Ult, k, most);
            let limit = self.b.con(Ty::I64, most);
            let k = self.b.select(fits, k, limit);
            let k = self.b.fit(k, l);
            let k = self.b.pure(Op::Splat, ty, &[k]);
            self.each(l, op, &[x, k])
        };
        self.out(l, v)
    }

    fn order(&mut self, ty: Ty) {
        let (x, y) = (self.low(0, ty), self.low(1, ty));
        self.by_order(x, y)
    }

    /// The flags after a comparison of floating-point numbers.
    pub fn by_order(&mut self, x: Val, y: Val) {
        let or = |s: &mut Self, o: Order| {
            let un = s.b.pure(Op::Fcmp(Order::Un), Ty::I1, &[x, y]);
            let v = s.b.pure(Op::Fcmp(o), Ty::I1, &[x, y]);
            s.b.bin(Op::Or, un, v)
        };
        self.flag(C, |s| or(s, Order::Lt));
        self.flag(Z, |s| or(s, Order::Eq));
        self.flag(P, |s| s.b.pure(Op::Fcmp(Order::Un), Ty::I1, &[x, y]));
        [S, O, A].into_iter().for_each(|f| self.flag_is(f, false))
    }

    /// Where `maskmovdqu` writes.
    fn bytes_at(&mut self) -> Option<(Mem, Val)> {
        let r = match self.i.op0_kind() {
            OpKind::MemorySegRDI => Register::RDI,
            OpKind::MemorySegEDI => Register::EDI,
            _ => return None,
        };
        let v = self.read(r);
        Some((self.space(), self.b.zext(v, self.word)))
    }

    /// Returns false if the instruction has to be kept.
    pub fn lanes(&mut self, w: What) -> bool {
        let i = self.i;
        let first = self.first();
        let imm =
            if i.op_count() > 0 && i.op_kind(i.op_count() - 1) == OpKind::Immediate8 { i.immediate8() } else { 0 };
        let by = imm as usize;
        match w {
            What::Each(l, op) => {
                let (x, y) = self.two();
                let v = self.each(l, op, &[x, y]);
                self.out(l, v)
            }
            What::Map(l, op) => {
                let x = self.low(1, self.size_of(0));
                let v = self.each(l, op, &[x]);
                self.out(l, v)
            }
            What::Logic(op, l) => {
                let (x, y) = self.two();
                let v = self.logic(op, x, y);
                self.out(l, v)
            }
            What::Shift(l, op) => self.shift_lanes(l, op),
            What::ShiftBytes { left } => {
                let x = self.low(first, self.size_of(0));
                let ty = self.b.f.ty(x);
                let list = grouped(ty, Ty::I8, |_, k| {
                    let from = if left { k.checked_sub(by) } else { Some(k + by) };
                    from.filter(|k| *k < 16).map(|k| (0, k))
                });
                let v = self.mix(x, x, list);
                self.out(Ty::I8, v)
            }
            What::Scalar(ty, op) => {
                let y = self.low(first + 1, ty);
                let v = if op.count() == 1 {
                    self.b.pure(Op::Float(op), ty, &[y])
                } else {
                    let x = self.low(first, ty);
                    self.b.pure(Op::Float(op), ty, &[x, y])
                };
                self.scalar(v)
            }
            // the upper half keeps this many places after the point
            What::Round(_) | What::RoundOne(_) if imm >> 4 != 0 && i.code().encoding() == EncodingKind::EVEX => {
                return false
            }
            What::Round(l) => {
                let how = self.by_immediate(imm);
                let x = self.low(1, self.size_of(0));
                let v = self.each(l, Alu::Float(Float::Round(how)), &[x]);
                self.out(l, v)
            }
            What::RoundOne(ty) => {
                let how = self.by_immediate(imm);
                let y = self.low(first + 1, ty);
                let v = self.b.pure(Op::Float(Float::Round(how)), ty, &[y]);
                self.scalar(v)
            }
            What::Equal(l) | What::Greater(l) => {
                let (x, y) = self.two();
                let m = if matches!(w, What::Equal(_)) {
                    self.each_cmp(l, Cmp::Eq, x, y)
                } else {
                    self.each_cmp(l, Cmp::Slt, y, x)
                };
                self.out_compared(l, m, self.b.f.ty(x))
            }
            What::Compare(l) => {
                let (x, y) = self.two();
                let ty = self.b.f.ty(x);
                let one = &mut |s: &mut Self, o, x, y| s.each_cmp(l, Cmp::Float(o), x, y);
                let m = self.by_predicate(imm, (x, y), lanes_of(ty, l), one);
                self.out_compared(l, m, ty)
            }
            What::CompareOne(ty) => {
                let a = (self.low(first, ty), self.low(first + 1, ty));
                let m = self.by_predicate(imm, a, 1, &mut |s, o, x, y| s.b.pure(Op::Fcmp(o), Ty::I1, &[x, y]));
                if i.op0_register().is_k() {
                    self.out_mask(m);
                    return true;
                }
                let v = self.b.sext(m, whole(ty));
                self.scalar(v)
            }
            What::Order(ty) => self.order(ty),
            What::Fma(l, op, order) => {
                let a = self.fused(order, self.size_of(0));
                let v = self.each(l, Alu::Float(op), &a);
                self.out(l, v)
            }
            What::FmaOne(ty, op, order) => {
                let a = self.fused(order, ty);
                let v = self.b.pure(Op::Float(op), ty, &a);
                let v = self.masked_one(v);
                let old = self.low(0, Ty::V128);
                let v = put(self.b, old, 0, v);
                self.set_xmm(i.op0_register(), v, true)
            }
            What::FmaMix(l, [even, odd], order) => {
                let a = self.fused(order, self.size_of(0));
                let x = self.each(l, Alu::Float(even), &a);
                let y = self.each(l, Alu::Float(odd), &a);
                let v = self.mix(x, y, listed(self.b.f.ty(x), l, |i| Some((i & 1, i))));
                self.out(l, v)
            }
            What::AddSub(l) => {
                let (x, y) = self.two();
                let less = self.each(l, Alu::Float(Float::Sub), &[x, y]);
                let more = self.each(l, Alu::Float(Float::Add), &[x, y]);
                let v = self.mix(less, more, listed(self.b.f.ty(x), l, |i| Some((i & 1, i))));
                self.out(l, v)
            }
            What::Pairs(l, op) => {
                let (x, y) = self.two();
                let half = 8 / l.bytes() as usize;
                let list = |odd: usize| grouped(self.b.f.ty(x), l, |_, i| Some((i / half, i % half * 2 + odd)));
                let (even, odd) = (list(0), list(1));
                let (even, odd) = (self.mix(x, y, even), self.mix(x, y, odd));
                let v = self.each(l, op, &[even, odd]);
                self.out(l, v)
            }
            What::Unpack(l, high) => {
                let (x, y) = self.two();
                let from = if high { 8 / l.bytes() as usize } else { 0 };
                let v = self.mix(x, y, grouped(self.b.f.ty(x), l, |_, i| Some((i & 1, from + i / 2))));
                self.out(l, v)
            }
            What::Pack(from, to, t) => {
                let (x, y) = self.two();
                let ty = self.b.f.ty(x);
                let (x, y) = (self.turned(from, to, t, x, ty), self.turned(from, to, t, y, ty));
                // the results are at the start of each vector, eight bytes for each group
                let half = ty.bytes() as usize;
                let list = (0..half).map(|k| (k / 16 * 8 + k % 8 + if k % 16 < 8 { 0 } else { half }) as u8).collect();
                let v = self.mix(x, y, list);
                self.out(to, v)
            }
            What::Extend(from, to, t) => {
                let ty = self.size_of(0);
                let x = self.some(1, ty.bytes() / to.bytes() * from.bytes());
                let v = self.turned(from, to, t, x, ty);
                self.out(to, v)
            }
            What::Convert(from, to, t) => {
                let ty = self.size_of(0);
                let x = if from.bytes() > to.bytes() {
                    self.some(1, self.size_of(1).bytes())
                } else {
                    self.some(1, ty.bytes() / to.bytes() * from.bytes())
                };
                let v = self.turned(from, to, t, x, ty);
                let count = self.length().bytes() / from.bytes().max(to.bytes());
                self.out_some(to, v, count)
            }
            What::ConvertOne(from, to) => {
                let y = self.low(first + 1, from);
                let v = self.b.pure(Op::Turn(Turn::Real), to, &[y]);
                self.scalar(v)
            }
            What::ToInt(from, t) => {
                let y = self.low(1, from);
                let t = self.settled(t);
                let v = self.b.pure(Op::Turn(t), self.size(0), &[y]);
                self.write(i.op0_register(), v)
            }
            What::FromInt(to, t) => {
                let n = i.op_count() - 1;
                let y = self.get(n, self.size(n));
                let v = self.b.pure(Op::Turn(t), to, &[y]);
                self.scalar(v)
            }
            What::Shuffle1(l) if i.op_kind(i.op_count() - 1) != OpKind::Immediate8 => {
                let (x, n) = self.two();
                let ty = self.b.f.ty(x);
                let l = whole(l);
                // each number counts within its group of 16 bytes
                let n = if l == Ty::I64 { self.each_by(l, Alu::Shr, n, 1) } else { n };
                let few = 16 / l.bytes();
                let mask = self.in_lanes(ty, l, few as u64 - 1);
                let n = self.b.bin(Op::And, n, mask);
                let mut from = [0; 64];
                (0..ty.bytes() / l.bytes()).for_each(|i| from[(i * l.bytes()) as usize] = (i / few * few) as u8);
                let from = super::parts::constant(self.b, ty, from);
                let n = self.b.bin(Op::Or, n, from);
                let v = self.pick(l, n, x);
                self.out(l, v)
            }
            What::Shuffle1(l) => {
                let x = self.low(1, self.size_of(0));
                let list = if l.bytes() == 4 {
                    grouped(self.b.f.ty(x), l, |_, i| Some((0, by >> (2 * i) & 3)))
                } else {
                    grouped(self.b.f.ty(x), l, |g, i| Some((0, by >> (2 * g + i) & 1)))
                };
                let v = self.mix(x, x, list);
                self.out(l, v)
            }
            What::Shuffle2(l) => {
                let (x, y) = self.two();
                let list = if l.bytes() == 4 {
                    grouped(self.b.f.ty(x), l, |_, i| Some((i / 2, by >> (2 * i) & 3)))
                } else {
                    grouped(self.b.f.ty(x), l, |g, i| Some((i, by >> (2 * g + i) & 1)))
                };
                let v = self.mix(x, y, list);
                self.out(l, v)
            }
            What::ShuffleHalf(high) => {
                let x = self.low(1, self.size_of(0));
                let from = if high { 4 } else { 0 };
                let list = grouped(self.b.f.ty(x), Ty::I16, |_, i| {
                    Some((0, if i & 4 == from { from + (by >> (2 * (i & 3)) & 3) } else { i }))
                });
                let v = self.mix(x, x, list);
                self.out(Ty::I16, v)
            }
            What::Align => {
                let (x, y) = self.two();
                let list = grouped(self.b.f.ty(x), Ty::I8, |_, i| match i + by {
                    k if k < 16 => Some((1, k)),
                    k if k < 32 => Some((0, k - 16)),
                    _ => None,
                });
                let v = self.mix(x, y, list);
                self.out(Ty::I8, v)
            }
            What::Dup(d) => {
                let ty = self.size_of(0);
                let l = if d == Dup::Low { Ty::I64 } else { Ty::I32 };
                let x = self.some(1, if d == Dup::Low && ty == Ty::V128 { 8 } else { ty.bytes() });
                let list = grouped(ty, l, |_, i| Some((0, if d == Dup::Odd { i | 1 } else { i & !1 })));
                let v = self.mix(x, x, list);
                self.out(l, v)
            }
            What::Insert => {
                let y = if self.from_memory(first + 1) {
                    self.low(first + 1, Ty::F32)
                } else {
                    self.slice(i.op_register(first + 1), imm as u32 >> 6 << 2, Ty::F32)
                };
                let x = self.low(first, Ty::V128);
                let to = by >> 4 & 3;
                let v = if matches!(self.b.f.op(y), Op::Lane(_)) {
                    let y = self.low(first + 1, Ty::V128);
                    let list = |i: usize| if i == to { (1, by >> 6) } else { (0, i) };
                    self.mix(x, y, listed(Ty::V128, Ty::I32, |i| (by >> i & 1 == 0).then_some(list(i))))
                } else {
                    let v = put(self.b, x, to as u32 * 4, y);
                    let zero = self.b.con(Ty::I32, 0);
                    (0..4).filter(|n| by >> n & 1 == 1).fold(v, |v, n| put(self.b, v, n * 4, zero))
                };
                self.out(Ty::F32, v)
            }
            What::Permute(l) if i.op_kind(i.op_count() - 1) == OpKind::Immediate8 => {
                let x = self.low(1, self.size_of(0));
                let list = listed(self.b.f.ty(x), l, |i| Some((0, i / 4 * 4 + (by >> (2 * (i & 3)) & 3))));
                let v = self.mix(x, x, list);
                self.out(l, v)
            }
            What::Permute(l) => {
                let (n, x) = self.two();
                let v = self.pick(whole(l), n, x);
                self.out(l, v)
            }
            What::PermuteHalves => {
                let (x, y) = self.two();
                let list = listed(Ty::V256, Ty::V128, |i| {
                    let n = by >> (4 * i);
                    (n & 8 == 0).then_some((n >> 1 & 1, n & 1))
                });
                let v = self.mix(x, y, list);
                self.out(Ty::I64, v)
            }
            What::PickBytes => {
                let (x, n) = self.two();
                let ty = self.b.f.ty(x);
                let v = match known(self.b.f, n) {
                    Some(k) => {
                        let list = (0..ty.bytes() as usize)
                            .map(|i| if k[i] & 0x80 != 0 { 255 } else { (i & !15) as u8 | k[i] & 15 })
                            .collect();
                        self.mix(x, x, list)
                    }
                    None => self.b.pure(Op::PickBytes, ty, &[n, x]),
                };
                self.out(Ty::I8, v)
            }
            What::BlendBy(l) => {
                let (x, y) = self.two();
                let v = self.mix(x, y, listed(self.b.f.ty(x), l, |i| Some((by >> (i & 7) & 1, i))));
                self.out(l, v)
            }
            What::BlendSigns(l) => {
                let (x, y) = self.two();
                let ty = self.b.f.ty(x);
                let r = if self.is_vex() { i.op3_register() } else { Register::XMM0 };
                let m = self.slice(r, 0, ty);
                let m = self.signs(l, m);
                let v = self.blend(l, m, y, x);
                self.out(l, v)
            }
            What::Splat(of, l) => {
                let x = if self.from_memory(1) { self.splat_from(of, l, self.size_of(0)) } else { self.low(1, of) };
                let v = self.b.pure(Op::Splat, self.size_of(0), &[x]);
                self.out(l, v)
            }
            What::MulEven(signed) => {
                let (x, y) = self.two();
                let mut low = |v: Val| {
                    if signed {
                        let v = self.each_by(Ty::I64, Alu::Shl, v, 32);
                        self.each_by(Ty::I64, Alu::Sar, v, 32)
                    } else {
                        let m = self.in_lanes(self.b.f.ty(v), Ty::I64, 0xffff_ffff);
                        self.b.bin(Op::And, v, m)
                    }
                };
                let (x, y) = (low(x), low(y));
                let v = self.each(Ty::I64, Alu::Mul, &[x, y]);
                self.out(Ty::I64, v)
            }
            What::MulPairs => {
                let (x, y) = self.two();
                let l = Ty::I32;
                let mut low = |v: Val| {
                    let v = self.each_by(l, Alu::Shl, v, 16);
                    self.each_by(l, Alu::Sar, v, 16)
                };
                let (x0, y0) = (low(x), low(y));
                let (x1, y1) = (self.each_by(l, Alu::Sar, x, 16), self.each_by(l, Alu::Sar, y, 16));
                let (p, q) = (self.each(l, Alu::Mul, &[x0, y0]), self.each(l, Alu::Mul, &[x1, y1]));
                let v = self.each(l, Alu::Add, &[p, q]);
                self.out(l, v)
            }
            What::MulBytes => {
                let (x, y) = self.two();
                let l = Ty::I16;
                let bytes = self.in_lanes(self.b.f.ty(x), l, 0xff);
                let x0 = self.b.bin(Op::And, x, bytes);
                let y0 = self.each_by(l, Alu::Shl, y, 8);
                let y0 = self.each_by(l, Alu::Sar, y0, 8);
                let (x1, y1) = (self.each_by(l, Alu::Shr, x, 8), self.each_by(l, Alu::Sar, y, 8));
                let (p, q) = (self.each(l, Alu::Mul, &[x0, y0]), self.each(l, Alu::Mul, &[x1, y1]));
                let v = self.each(l, Alu::AddSatS, &[p, q]);
                self.out(l, v)
            }
            What::Sign(l) => {
                let (x, y) = self.two();
                let ty = self.b.f.ty(x);
                let zero = zeros(self.b, ty);
                let less = self.each(l, Alu::Sub, &[zero, x]);
                let negative = self.each_cmp(l, Cmp::Slt, y, zero);
                let v = self.blend(l, negative, less, x);
                let same = self.each_cmp(l, Cmp::Eq, y, zero);
                let v = self.blend(l, same, zero, v);
                self.out(l, v)
            }
            What::Signs(l) => {
                let x = self.low(1, self.size_of(1));
                let m = self.signs(l, x);
                let v = self.b.zext(m, self.size(0));
                self.write(i.op0_register(), v)
            }
            What::Test | What::TestSigns(_) => {
                let ty = self.size_of(0);
                let (x, y) = (self.low(0, ty), self.low(1, ty));
                let test = |s: &mut Self, l: Logic| {
                    let v = s.logic(l, x, y);
                    match w {
                        What::TestSigns(l) => {
                            let m = s.signs(l, v);
                            s.is_zero(m)
                        }
                        _ => s.none(Ty::I64, v),
                    }
                };
                self.flag(Z, |s| test(s, Logic::And));
                self.flag(C, |s| test(s, Logic::Andn));
                [S, O, A, P].into_iter().for_each(|f| self.flag_is(f, false))
            }
            What::MaskMove(l) => {
                let l = whole(l);
                let r = i.op1_register();
                let ty = super::native::ty_of(r);
                let m = self.slice(r, 0, ty);
                let m = self.signs(l, m);
                let (space, at) = self.ea();
                if self.from_memory(0) {
                    let v = self.slice(i.op2_register(), 0, ty);
                    self.store_some(space, l, at, m, v)
                } else {
                    let zero = zeros(self.b, ty);
                    let v = self.load_some(space, l, at, m, zero);
                    self.out(l, v)
                }
            }
            What::MaskBytes => {
                let Some((space, at)) = self.bytes_at() else { return false };
                let m = self.slice(i.op2_register(), 0, Ty::V128);
                let m = self.signs(Ty::I8, m);
                let v = self.slice(i.op1_register(), 0, Ty::V128);
                self.store_some(space, Ty::I8, at, m, v)
            }
            What::Move(l) => {
                let l = whole(l);
                if self.from_memory(0) {
                    let ty = self.size_of(1);
                    let v = self.low(1, ty);
                    self.store_lanes(l, v, ty.bytes() / l.bytes())
                } else {
                    self.by = Some(l);
                    let v = self.low(1, self.size_of(0));
                    self.out(l, v)
                }
            }
            What::Extract(part, l) => {
                let n = self.size_of(1).bytes() / part.bytes();
                let v = self.slice(i.op1_register(), (imm as u32 & (n - 1)) * part.bytes(), part);
                if self.from_memory(0) {
                    self.store_lanes(l, v, part.bytes() / l.bytes())
                } else {
                    self.out(l, v)
                }
            }
            What::InsertPart(part, l) => {
                let ty = self.size_of(0);
                let (old, v) = (self.low(1, ty), self.low(2, part));
                let v = put(self.b, old, (imm as u32 & (ty.bytes() / part.bytes() - 1)) * part.bytes(), v);
                self.out(l, v)
            }
            What::CompareBy(l, signed) => {
                let a = self.two();
                let m = self.compare_by(l, signed, imm, a);
                self.out_mask(m)
            }
            What::TestBits(l, any) => {
                let ty = self.size_of(1);
                let (x, y) = (self.low(1, ty), self.low(2, ty));
                let v = self.b.bin(Op::And, x, y);
                let zero = zeros(self.b, ty);
                let m = self.each_cmp(l, if any { Cmp::Ne } else { Cmp::Eq }, v, zero);
                self.out_mask(m)
            }
            What::Ternary(l) => {
                let ty = self.size_of(0);
                let of = [self.low(0, ty), self.low(1, ty), self.low(2, ty)];
                let v = self.by_table(imm, of);
                self.out(l, v)
            }
            What::Permute2(l, by_first) => {
                let ty = self.size_of(0);
                let [x, y, z] = [self.low(0, ty), self.low(1, ty), self.low(2, ty)];
                let (by, x) = if by_first { (x, y) } else { (y, x) };
                let v = self.pick_two(whole(l), by, x, z);
                self.out(l, v)
            }
            What::AlignLanes(l) => {
                let (x, y) = self.two();
                let ty = self.b.f.ty(x);
                let count = (ty.bytes() / l.bytes()) as usize;
                let by = by % count;
                let list = listed(ty, l, |i| Some(if i + by < count { (1, i + by) } else { (0, i + by - count) }));
                let v = self.mix(x, y, list);
                self.out(l, v)
            }
            What::Quarters(l) => {
                let (x, y) = self.two();
                let ty = self.b.f.ty(x);
                let count = ty.bytes() as usize / 16;
                let list = listed(ty, Ty::V128, |i| Some((i * 2 / count, by >> (i * count / 2) & (count - 1))));
                let v = self.mix(x, y, list);
                self.out(l, v)
            }
            What::Compress(l) => self.compress(l),
            What::Expand(l) => self.expand(l),
            What::BlendMask(l) => {
                let l = whole(l);
                let (x, y) = self.two();
                let ty = self.b.f.ty(x);
                let v = match self.write_mask() {
                    Some(m) => {
                        let m = super::parts::part(self.b, m, 0, mask_of(ty, l));
                        let x = if i.zeroing_masking() { zeros(self.b, ty) } else { x };
                        self.blend(l, m, y, x)
                    }
                    None => y,
                };
                self.set_xmm(i.op0_register(), v, true)
            }
            What::MaskToLanes(l) => {
                let ty = self.size_of(0);
                let m = self.low_mask(1, mask_of(ty, l));
                let v = self.spread(ty, l, m);
                self.out(l, v)
            }
            What::LanesToMask(l) => {
                let v = self.low(1, self.size_of(1));
                let m = self.signs(l, v);
                self.out_mask(m)
            }
            What::SplatMask(from, l) => {
                let m = self.low_mask(1, from);
                let v = self.b.zext(m, l);
                let v = self.b.pure(Op::Splat, self.size_of(0), &[v]);
                self.out(l, v)
            }
            What::Narrow(from, to, t) => {
                let v = self.low(1, self.size_of(1));
                let count = self.b.f.ty(v).bytes() / from.bytes();
                let ty = Ty::of_bytes((count * to.bytes()).max(16)).unwrap_or(Ty::V128);
                let v = self.turned(from, to, t, v, ty);
                if self.from_memory(0) {
                    self.store_lanes(to, v, count)
                } else {
                    self.out_some(to, v, count)
                }
            }
            What::Funnel { lane: l, left } => {
                let ty = self.size_of(0);
                let most = l.bits() as u64;
                let fixed = i.op_kind(i.op_count() - 1) == OpKind::Immediate8;
                let first = fixed as u32;
                let (x, y) = (self.low(first, ty), self.low(first + 1, ty));
                let (one, two) = if left { (Alu::Shl, Alu::Shr) } else { (Alu::Shr, Alu::Shl) };
                let v = if fixed {
                    let n = imm as u64 % most;
                    let high = self.each_by(l, one, x, n);
                    let low = self.each_by(l, two, y, most - n);
                    if n == 0 {
                        x
                    } else {
                        self.b.bin(Op::Or, high, low)
                    }
                } else {
                    let n = self.low(2, ty);
                    let (mask, all) = (self.in_lanes(ty, l, most - 1), self.in_lanes(ty, l, most));
                    let n = self.b.bin(Op::And, n, mask);
                    let rest = self.each(l, Alu::Sub, &[all, n]);
                    let (high, low) = (self.each(l, one, &[x, n]), self.each(l, two, &[y, rest]));
                    self.b.bin(Op::Or, high, low)
                };
                self.out(l, v)
            }
        }
        true
    }

    fn by_immediate(&mut self, imm: u8) -> Round {
        match imm & 7 {
            0 => Round::Near,
            1 => Round::Down,
            2 => Round::Up,
            3 => Round::Zero,
            _ => self.rounding(),
        }
    }

    /// Lanes of memory that the mask selects, the others from `old`.
    pub fn load_some(&mut self, space: Mem, l: Ty, at: Val, mask: Val, old: Val) -> Val {
        let ty = self.b.f.ty(old);
        match self.b.f.con(mask).map(|m| m & lanes_of(ty, l)) {
            Some(0) => old,
            Some(m) if m == lanes_of(ty, l) => self.p.load(self.b, space, ty, at),
            _ => self.p.load_mask(self.b, space, l, at, mask, old),
        }
    }

    pub fn store_some(&mut self, space: Mem, l: Ty, at: Val, mask: Val, v: Val) {
        match self.b.f.con(mask).map(|m| m & lanes_of(self.b.f.ty(v), l)) {
            Some(0) => {}
            Some(m) if m == lanes_of(self.b.f.ty(v), l) => self.p.store(self.b, space, at, v),
            _ => self.p.store_mask(self.b, space, l, at, mask, v),
        }
    }
}
