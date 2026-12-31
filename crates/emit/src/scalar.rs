//! Single floating-point numbers: arithmetic with vector instructions, and conversions.

use crate::wide::Wide;
use iced_x86::Code;
use pretend_ssa::real::{Float, Round, Turn};
use pretend_ssa::{Level, Op, Ty, Val};

/// The exponent of a number between 2 to the power of 63 and 64 in the 80-bit format.
pub const BIG: u64 = 0x403e;

const I32: Ty = Ty::I32;
const I64: Ty = Ty::I64;

pub fn sign_of(lane: Ty) -> u64 {
    1 << (lane.bits() - 1)
}

/// The bits of a power of two.
pub fn power(lane: Ty, n: i64) -> u64 {
    if lane == Ty::F32 {
        ((127 + n) as u64) << 23
    } else {
        ((1023 + n) as u64) << 52
    }
}

impl Wide<'_, '_> {
    /// The name of an instruction for a single number or for every lane.
    fn name(&self, stem: &str, lane: Ty, ty: Ty) -> String {
        let last = if lane == Ty::F32 { "s" } else { "d" };
        format!("{stem}{}{last}", if ty.is_vector() { "p" } else { "s" })
    }

    /// The first half of a vector as a value of another type in the same register.
    pub fn view(&mut self, v: Val, ty: Ty) -> Val {
        if self.ty(v) == ty {
            return v;
        }
        if let Some(b) = self.known(v) {
            return self.b.wide(ty, b);
        }
        if ty.bytes() < self.ty(v).bytes() {
            return crate::legal::lane(&mut self.b, v, 0, ty);
        }
        self.special(Code::INVALID, None, &[v], ty)
    }

    /// The same bits with another type.
    pub fn raw(&mut self, v: Val, ty: Ty) -> Val {
        let from = self.ty(v);
        if from == ty || from.is_int() == ty.is_int() {
            return self.b.pure(Op::Raw, ty, &[v]);
        }
        if let Some(v) = self.simple(Op::Raw, ty, &[v]) {
            return v;
        }
        match (from.bits(), self.narrow) {
            (32, _) => self.m("movd", &[v], ty),
            (_, false) => self.m("movq", &[v], ty),
            _ if ty.is_int() => {
                let x = self.view(v, Ty::V128);
                self.b.pure(Op::Lane(0), I64, &[x])
            }
            _ => {
                let zero = self.zero(Ty::V128);
                let x = self.b.pure(Op::Put(0), Ty::V128, &[zero, v]);
                self.view(x, ty)
            }
        }
    }

    pub fn real(&mut self, ty: Ty, bits: u64) -> Val {
        self.b.pure(Op::Real(bits), ty, &[])
    }

    /// The operation on numbers of the type `lane`, `ty` is the same type or a vector.
    pub fn float(&mut self, op: Float, lane: Ty, ty: Ty, a: &[Val]) -> Val {
        let whole = if ty.is_vector() { Op::Each(lane, pretend_ssa::wide::Alu::Float(op)) } else { Op::Float(op) };
        if let Some(v) = self.simple(whole, ty, a) {
            return v;
        }
        let old = self.state;
        self.state |= self.f.modes && op.uses_mode();
        let v = self.arithmetic(op, lane, ty, a);
        self.state = old;
        v
    }

    fn arithmetic(&mut self, op: Float, lane: Ty, ty: Ty, a: &[Val]) -> Val {
        let vector = if ty.is_vector() { ty } else { Ty::V128 };
        let stem = match op {
            Float::Add => "add",
            Float::Sub => "sub",
            Float::Mul => "mul",
            Float::Div => "div",
            Float::Min => "min",
            Float::Max => "max",
            Float::Sqrt => "sqrt",
            Float::Fma => "fmadd213",
            Float::Fms => "fmsub213",
            Float::Fnma => "fnmadd213",
            Float::Fnms => "fnmsub213",
            Float::Neg | Float::Abs => {
                let n = if op == Float::Neg { sign_of(lane) } else { sign_of(lane) - 1 };
                let k = self.all(vector, lane, n);
                return self.logic(if op == Float::Neg { Op::Xor } else { Op::And }, a[0], k);
            }
            Float::Round(r) => {
                let how = match r {
                    Round::Now => 4,
                    Round::Near => 8,
                    Round::Down => 9,
                    Round::Up => 10,
                    Round::Zero => 11,
                };
                if ty == Ty::V512 {
                    let name = self.name("rndscale", lane, ty);
                    return self.e(&name, a, Some(how), ty);
                }
                if self.level >= Level::Sse4 {
                    let name = self.name("round", lane, ty);
                    return self.mi(&name, a, how, ty);
                }
                return self.whole(r, lane, ty, a[0]);
            }
            _ => return self.fail(format!("{op:?} exists only for x87"), ty),
        };
        let name = self.name(stem, lane, ty);
        self.m(&name, a, ty)
    }

    /// Rounds to a whole number by adding a number that has no bits left for a fraction.
    fn whole(&mut self, r: Round, lane: Ty, ty: Ty, x: Val) -> Val {
        let vector = if ty.is_vector() { ty } else { Ty::V128 };
        let sign = self.all(vector, lane, sign_of(lane));
        let big = self.all(vector, lane, power(lane, if lane == Ty::F32 { 23 } else { 52 }));
        let (own, size) = (self.logic(Op::And, x, sign), self.and_not(sign, x));
        let name = self.name("cmp", lane, ty);
        let big = self.view(big, ty);
        let small = self.mi(&name, &[size, big], 1, ty);
        let big = self.logic(Op::And, small, big);
        let big = self.logic(Op::Or, big, own);
        let v = self.rounded(r, |w| {
            let (add, sub) = (w.name("add", lane, ty), w.name("sub", lane, ty));
            let v = w.m(&add, &[x, big], ty);
            w.m(&sub, &[v, big], ty)
        });
        let v = self.and_not(sign, v);
        self.logic(Op::Or, v, own)
    }

    pub fn turn(&mut self, t: Turn, from: Ty, to: Ty, x: Val) -> Val {
        if let Some(v) = self.simple(Op::Turn(t), to, &[x]) {
            return v;
        }
        let old = self.state;
        self.state |= self.f.modes && t.uses_mode();
        let v = match t {
            Turn::FromS | Turn::FromU => self.number(t == Turn::FromS, from, to, x),
            Turn::ToS(r) => self.signed(r, from, to, x),
            Turn::ToU(r) => self.unsigned(r, from, to, x),
            Turn::Real if from == Ty::F80 || to == Ty::F80 => self.b.pure(Op::Turn(t), to, &[x]),
            Turn::Real if from == Ty::F32 => self.m("cvtss2sd", &[x], to),
            Turn::Real => self.m("cvtsd2ss", &[x], to),
            Turn::Zext => self.b.zext(x, to),
            Turn::Sext => self.b.sext(x, to),
            Turn::Trunc => self.b.trunc(x, to),
            Turn::SatS | Turn::SatSU | Turn::SatU => self.limited(t, from, to, x),
        };
        self.state = old;
        v
    }

    fn limited(&mut self, t: Turn, from: Ty, to: Ty, x: Val) -> Val {
        let most = if t == Turn::SatS { to.mask() >> 1 } else { to.mask() };
        let less = if t == Turn::SatU { Op::Ult } else { Op::Slt };
        let most = self.b.con(from, most);
        let c = self.b.bin(less, most, x);
        let mut v = self.b.select(c, most, x);
        if t != Turn::SatU {
            let least = if t == Turn::SatS { !(to.mask() >> 1) } else { 0 };
            let least = self.b.con(from, least);
            let c = self.b.bin(Op::Slt, v, least);
            v = self.b.select(c, least, v)
        }
        self.b.trunc(v, to)
    }

    /// An integer with 64 bits in a vector register, for 32-bit code.
    fn whole_int(&mut self, x: Val) -> Val {
        self.raw(x, Ty::F64)
    }

    fn number(&mut self, sign: bool, from: Ty, to: Ty, x: Val) -> Val {
        if from.bits() < 32 {
            let x = if sign { self.b.sext(x, I32) } else { self.b.zext(x, I32) };
            return self.number(true, I32, to, x);
        }
        if to == Ty::F80 {
            return self.long_number(sign, from, x);
        }
        let name = if to == Ty::F32 { "cvtsi2ss" } else { "cvtsi2sd" };
        match (from, sign, self.narrow) {
            (I32, true, _) | (_, true, false) => {
                let zero = self.real(to, 0);
                self.m(name, &[zero, x], to)
            }
            (_, false, false) if self.level == Level::Avx512 => {
                let name = if to == Ty::F32 { "cvtusi2ss" } else { "cvtusi2sd" };
                let zero = self.real(to, 0);
                self.e(name, &[zero, x], None, to)
            }
            (I32, false, false) => {
                let x = self.b.zext(x, I64);
                self.number(true, I64, to, x)
            }
            (I32, false, true) => {
                let v = self.number(true, I32, Ty::F64, x);
                let zero = self.b.con(I32, 0);
                let below = self.b.bin(Op::Slt, x, zero);
                let (big, none) = (self.real(Ty::F64, power(Ty::F64, 32)), self.real(Ty::F64, 0));
                let more = self.b.select(below, big, none);
                let v = self.m("addsd", &[v, more], Ty::F64);
                if to == Ty::F64 {
                    v
                } else {
                    self.m("cvtsd2ss", &[v], to)
                }
            }
            (_, false, false) => {
                let zero = self.b.con(I64, 0);
                let large = self.b.bin(Op::Slt, x, zero);
                let (half, low) = (self.b.with(Op::Shr, x, 1), self.b.with(Op::And, x, 1));
                let half = self.b.bin(Op::Or, half, low);
                let x = self.b.select(large, half, x);
                let v = self.number(true, I64, to, x);
                let twice = self.m(if to == Ty::F32 { "addss" } else { "addsd" }, &[v, v], to);
                self.b.select(large, twice, v)
            }
            _ => self.halves_number(sign, to, x),
        }
    }

    /// From 64 bits in 32-bit code, by way of both halves.
    fn halves_number(&mut self, sign: bool, to: Ty, x: Val) -> Val {
        let sum = |w: &mut Self, x: Val| {
            let (lo, hi) = (w.b.trunc(x, I32), w.b.with(Op::Shr, x, 32));
            let hi = w.b.trunc(hi, I32);
            let (hi, lo) = (w.number(sign, I32, Ty::F64, hi), w.number(false, I32, Ty::F64, lo));
            let k = w.real(Ty::F64, power(Ty::F64, 32));
            let hi = w.m("mulsd", &[hi, k], Ty::F64);
            w.m("addsd", &[hi, lo], Ty::F64)
        };
        if to == Ty::F64 {
            return sum(self, x);
        }
        // more than 53 bits would be rounded twice, so the lowest ones become a single mark
        let limit = 1u64 << 53;
        let small = if sign {
            let y = self.b.with(Op::Add, x, limit);
            self.b.with(Op::Ult, y, 2 * limit)
        } else {
            self.b.with(Op::Ult, x, limit)
        };
        let low = self.b.with(Op::And, x, 0x7ff);
        let low = self.b.with(Op::Ne, low, 0);
        let low = self.b.zext(low, I64);
        let high = self.b.with(if sign { Op::Sar } else { Op::Shr }, x, 11);
        let high = self.b.bin(Op::Or, high, low);
        let y = self.b.select(small, x, high);
        let v = sum(self, y);
        let v = self.m("cvtsd2ss", &[v], to);
        let (one, more) = (self.real(to, power(to, 0)), self.real(to, power(to, 11)));
        let k = self.b.select(small, one, more);
        self.m("mulss", &[v, k], to)
    }

    fn long_number(&mut self, sign: bool, from: Ty, x: Val) -> Val {
        if from == I32 && sign {
            return self.b.pure(Op::Turn(Turn::FromS), Ty::F80, &[x]);
        }
        let x = if from == I32 { self.b.zext(x, I64) } else { x };
        let bits = if self.narrow { self.whole_int(x) } else { x };
        let v = if self.narrow {
            self.special(Code::Fild_m64int, None, &[bits], Ty::F80)
        } else {
            self.b.pure(Op::Turn(Turn::FromS), Ty::F80, &[x])
        };
        if sign || from == I32 {
            return v;
        }
        let zero = self.b.con(I64, 0);
        let large = self.b.bin(Op::Slt, x, zero);
        let big = self.special(Code::Fld_m80fp, None, &[bits], Ty::F80);
        self.b.select(large, big, v)
    }

    /// To a signed integer with 64 bits.
    fn long(&mut self, r: Round, from: Ty, x: Val) -> Val {
        if !self.narrow && from != Ty::F80 {
            let (r, x) = self.cut(r, from, x);
            let name = match (r, from) {
                (Round::Now, Ty::F32) => "cvtss2si",
                (Round::Now, _) => "cvtsd2si",
                (_, Ty::F32) => "cvttss2si",
                _ => "cvttsd2si",
            };
            return self.m(name, &[x], I64);
        }
        let (r, x) = if from == Ty::F80 {
            (r, x)
        } else {
            let x = if r == Round::Zero { x } else { self.float(Float::Round(r), from, from, &[x]) };
            (Round::Zero, self.b.pure(Op::Turn(Turn::Real), Ty::F80, &[x]))
        };
        if !self.narrow {
            return self.b.pure(Op::Turn(Turn::ToS(r)), I64, &[x]);
        }
        let how = [Round::Now, Round::Near, Round::Down, Round::Up, Round::Zero].iter().position(|x| *x == r);
        let v = self.special(Code::Fistp_m64int, Some(how.unwrap_or(0) as u8), &[x], Ty::F64);
        self.raw(v, I64)
    }

    /// Rounds in advance if no conversion does it in this way.
    fn cut(&mut self, r: Round, from: Ty, x: Val) -> (Round, Val) {
        match r {
            Round::Now | Round::Zero => (r, x),
            _ => (Round::Zero, self.float(Float::Round(r), from, from, &[x])),
        }
    }

    fn signed(&mut self, r: Round, from: Ty, to: Ty, x: Val) -> Val {
        if to == I64 {
            return self.long(r, from, x);
        }
        let v = if from == Ty::F80 {
            if to == Ty::I16 {
                return self.b.pure(Op::Turn(Turn::ToS(r)), to, &[x]);
            }
            self.b.pure(Op::Turn(Turn::ToS(r)), I32, &[x])
        } else {
            let (r, x) = self.cut(r, from, x);
            let name = match (r, from) {
                (Round::Now, Ty::F32) => "cvtss2si",
                (Round::Now, _) => "cvtsd2si",
                (_, Ty::F32) => "cvttss2si",
                _ => "cvttsd2si",
            };
            self.m(name, &[x], I32)
        };
        if to == I32 {
            return v;
        }
        let low = self.b.trunc(v, to);
        let same = self.b.sext(low, I32);
        let fits = self.b.bin(Op::Eq, same, v);
        let least = self.b.con(to, sign_of(to));
        self.b.select(fits, low, least)
    }

    fn unsigned(&mut self, r: Round, from: Ty, to: Ty, x: Val) -> Val {
        let (r, x) = self.cut(r, from, x);
        if self.level == Level::Avx512 && to.bits() >= 32 && !(self.narrow && to == I64) {
            let name = match (r, from) {
                (Round::Now, Ty::F32) => "cvtss2usi",
                (Round::Now, _) => "cvtsd2usi",
                (_, Ty::F32) => "cvttss2usi",
                _ => "cvttsd2usi",
            };
            return self.e(name, &[x], None, to);
        }
        let ones = self.b.con(to, to.mask());
        if to != I64 {
            let wide = if to == I32 { I64 } else { I32 };
            let v = self.signed(r, from, wide, x);
            let fits = self.b.with(Op::Ule, v, to.mask());
            let low = self.b.trunc(v, to);
            return self.b.select(fits, low, ones);
        }
        let x = if r == Round::Now { self.float(Float::Round(r), from, from, &[x]) } else { x };
        let low = self.long(Round::Zero, from, x);
        let limit = self.real(from, power(from, 63));
        let rest = self.m(if from == Ty::F32 { "subss" } else { "subsd" }, &[x, limit], from);
        let high = self.long(Round::Zero, from, rest);
        let zero = self.b.con(I64, 0);
        let (below, over) = (self.b.bin(Op::Slt, low, zero), self.b.bin(Op::Slt, high, zero));
        let high = self.b.with(Op::Xor, high, 1 << 63);
        let high = self.b.select(over, ones, high);
        self.b.select(below, high, low)
    }
}
