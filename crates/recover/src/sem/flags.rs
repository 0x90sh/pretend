//! Flags as values of their own, and conditions made of them. The overflow of a subtraction is kept
//! as "less, but not negative", so a signed condition finds the comparison in it.

use super::parts::{bit, flags_in, part};
use super::Cx;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic as M, OpKind, RflagsBits};
use pretend_ssa::fold::signed;
use pretend_ssa::{Build, Func, Op, Order, Ty, Val};

pub const C: u8 = 0;
pub const P: u8 = 2;
pub const A: u8 = 4;
pub const Z: u8 = 6;
pub const S: u8 = 7;
pub const D: u8 = 10;
pub const O: u8 = 11;
/// The arithmetic flags in EFLAGS.
pub const ALL: u32 = 0x8d5;

const LIVE: u32 = 1 << 31;
/// Instructions that are looked at to find out whether flags are read.
const AHEAD: usize = 4;

/// What a comparison of two numbers can say, one bit each.
const LESS: u8 = 1;
const SAME: u8 = 2;
const MORE: u8 = 4;
const NONE: u8 = 8;

/// A condition as the outcomes of one comparison for which it holds.
fn outcomes(f: &Func, v: Val, deep: u32) -> Option<(Val, Val, u8)> {
    let [x, y, _] = f.inst(v).a;
    match f.op(v) {
        Op::Fcmp(o) => {
            let set = match o {
                Order::Eq => SAME,
                Order::Lt => LESS,
                Order::Le => LESS | SAME,
                Order::Un => NONE,
            };
            Some((x, y, set))
        }
        Op::Not if deep > 0 => outcomes(f, x, deep - 1).map(|(x, y, s)| (x, y, !s & 15)),
        op @ (Op::And | Op::Or | Op::Xor) if deep > 0 => {
            let (p, q) = (outcomes(f, x, deep - 1)?, outcomes(f, y, deep - 1)?);
            together(op, p, q)
        }
        _ => None,
    }
}

fn together(op: Op, p: (Val, Val, u8), q: (Val, Val, u8)) -> Option<(Val, Val, u8)> {
    let s = if (p.0, p.1) == (q.0, q.1) {
        q.2
    } else if (p.0, p.1) == (q.1, q.0) {
        q.2 & (SAME | NONE) | if q.2 & LESS != 0 { MORE } else { 0 } | if q.2 & MORE != 0 { LESS } else { 0 }
    } else {
        return None;
    };
    let s = match op {
        Op::And => p.2 & s,
        Op::Or => p.2 | s,
        _ => p.2 ^ s,
    };
    Some((p.0, p.1, s))
}

/// The shortest condition for a set of outcomes.
fn condition(b: &mut Build, (x, y, set): (Val, Val, u8)) -> Val {
    let mut one = |o: Order, x: Val, y: Val| b.pure(Op::Fcmp(o), Ty::I1, &[x, y]);
    let v = match set & 7 {
        0 if set == 0 => return b.con(Ty::I1, 0),
        0 => return one(Order::Un, x, y),
        7 if set & NONE != 0 => return b.con(Ty::I1, 1),
        7 => {
            let v = one(Order::Un, x, y);
            return b.un(Op::Not, v);
        }
        LESS => one(Order::Lt, x, y),
        SAME => one(Order::Eq, x, y),
        MORE => one(Order::Lt, y, x),
        3 => one(Order::Le, x, y),
        6 => one(Order::Le, y, x),
        _ => {
            let v = one(Order::Eq, x, y);
            let v = if set & NONE != 0 {
                v
            } else {
                let un = one(Order::Un, x, y);
                b.bin(Op::Or, un, v)
            };
            return b.un(Op::Not, v);
        }
    };
    if set & NONE == 0 {
        return v;
    }
    let un = one(Order::Un, x, y);
    b.bin(Op::Or, un, v)
}

/// Two conditions as one, if both are about the same numbers.
fn merged(b: &mut Build, op: Op, x: Val, y: Val) -> Option<Val> {
    let (p, q) = (outcomes(b.f, x, 3)?, outcomes(b.f, y, 3)?);
    let all = together(op, p, q)?;
    Some(condition(b, all))
}

pub fn not(b: &mut Build, v: Val) -> Val {
    let i = *b.f.inst(v);
    let [x, y, _] = i.a;
    match i.op {
        Op::Eq => b.bin(Op::Ne, x, y),
        Op::Ne => b.bin(Op::Eq, x, y),
        Op::Ult => b.bin(Op::Ule, y, x),
        Op::Ule => b.bin(Op::Ult, y, x),
        Op::Slt => b.bin(Op::Sle, y, x),
        Op::Sle => b.bin(Op::Slt, y, x),
        _ => match outcomes(b.f, v, 3) {
            Some((x, y, s)) => condition(b, (x, y, !s & 15)),
            None => b.un(Op::Not, v),
        },
    }
}

/// Less or equal, if one is a comparison for less and the other one for equality of the same values.
fn or(b: &mut Build, less: Val, same: Val) -> Val {
    let (l, e) = (*b.f.inst(less), *b.f.inst(same));
    let pair = |i: &pretend_ssa::Inst| (i.a[0].min(i.a[1]), i.a[0].max(i.a[1]));
    let op = match l.op {
        Op::Ult => Op::Ule,
        Op::Slt => Op::Sle,
        _ => return merged(b, Op::Or, less, same).unwrap_or_else(|| b.bin(Op::Or, less, same)),
    };
    if e.op == Op::Eq && pair(&l) == pair(&e) {
        b.bin(op, l.a[0], l.a[1])
    } else {
        b.bin(Op::Or, less, same)
    }
}

/// Exclusive or that finds itself in one of the sides.
fn differ(b: &mut Build, x: Val, y: Val) -> Val {
    let i = *b.f.inst(y);
    match i.op {
        Op::Xor if i.a[1] == x => i.a[0],
        Op::Xor if i.a[0] == x => i.a[1],
        _ => b.bin(Op::Xor, x, y),
    }
}

/// Bits as the decoder numbers them, at their places in EFLAGS.
pub fn places(v: u32) -> u32 {
    const LIST: [(u32, u8); 6] = [
        (RflagsBits::CF, C),
        (RflagsBits::PF, P),
        (RflagsBits::AF, A),
        (RflagsBits::ZF, Z),
        (RflagsBits::SF, S),
        (RflagsBits::OF, O),
    ];
    LIST.iter().filter(|x| v & x.0 != 0).map(|x| 1 << x.1).sum()
}

/// Flags that an instruction reads, and flags that it always overwrites.
fn uses(i: &Instruction) -> (u32, u32) {
    use M::*;
    let read = places(i.rflags_read());
    let count = || {
        i.op1_kind() != OpKind::Register
            && i.immediate(1) as u32 & if i.op0_register().is_gpr64() { 63 } else { 31 } != 0
    };
    let sets = match i.mnemonic() {
        Add | Sub | Cmp | And | Or | Xor | Test | Neg | Adc | Sbb | Xadd | Cmpxchg | Imul | Mul => ALL,
        Inc | Dec => ALL & !1,
        Shl | Sal | Shr | Sar if count() => ALL,
        Shl | Sal | Shr | Sar | Rol | Ror | Rcl | Rcr | Shld | Shrd => 0,
        _ if i.is_string_instruction() => 0,
        _ => places(i.rflags_written() | i.rflags_cleared() | i.rflags_set()),
    };
    (read, sets)
}

/// The flags that may be read after the instructions in `code`.
fn live(bits: u32, code: &[u8], at: u64) -> u32 {
    let mut d = Decoder::with_ip(bits, code, at, DecoderOptions::NONE);
    let (mut live, mut open) = (0, ALL);
    for _ in 0..AHEAD {
        if !d.can_decode() || open == 0 {
            break;
        }
        let i = d.decode();
        if i.is_invalid() {
            break;
        }
        let (read, sets) = uses(&i);
        live |= read & open;
        if i.flow_control() != FlowControl::Next {
            break;
        }
        open &= !(read | sets)
    }
    live | open | !ALL & !LIVE
}

impl Cx<'_, '_, '_> {
    /// Sets a flag unless the following instructions show that nothing reads it.
    pub fn flag(&mut self, at: u8, v: impl FnOnce(&mut Self) -> Val) {
        if self.live == 0 {
            self.live = LIVE | live(self.bits, &self.code[self.i.len()..], self.next)
        }
        let v = if self.live >> at & 1 == 0 {
            self.b.undef(Ty::I1)
        } else {
            let v = v(self);
            match self.kept {
                Some(c) => {
                    let old = self.p.flag(self.b, at);
                    self.b.select(c, old, v)
                }
                None => v,
            }
        };
        self.p.set_flag(self.b, at, v)
    }

    pub fn flag_is(&mut self, at: u8, v: bool) {
        self.flag(at, |x| x.b.con(Ty::I1, v as u64))
    }

    pub fn is_zero(&mut self, v: Val) -> Val {
        self.is_number(v, 0)
    }

    /// Whether a value is this number. Conditions of the x87 unit are tested like that, after they
    /// were moved through a register.
    fn is_number(&mut self, v: Val, k: u64) -> Val {
        let word = self.b.f.ty(v).bits() <= 16 && matches!(self.b.f.op(v), Op::And | Op::Or);
        let Some(all) = flags_in(self.b.f, v).filter(|all| word && !all.is_empty()) else {
            return self.b.with(Op::Eq, v, k);
        };
        if all.iter().fold(k, |k, (at, _)| k & !(1 << at)) != 0 {
            return self.b.con(Ty::I1, 0);
        }
        let mut r = None;
        for (at, v) in all {
            let v = if k >> at & 1 == 1 { v } else { not(self.b, v) };
            r = Some(match r {
                Some(r) => merged(self.b, Op::And, r, v).unwrap_or_else(|| self.b.bin(Op::And, r, v)),
                None => v,
            })
        }
        r.unwrap_or(v)
    }

    pub fn negative(&mut self, v: Val) -> Val {
        self.b.with(Op::Slt, v, 0)
    }

    pub fn parity(&mut self, r: Val) -> Val {
        let low = part(self.b, r, 0, Ty::I8);
        if matches!(self.b.f.op(low), Op::And) {
            let some = flags_in(self.b.f, low).unwrap_or_default();
            if let Some(((_, first), rest)) = some.split_first() {
                let odd = rest.iter().fold(*first, |odd, (_, v)| {
                    merged(self.b, Op::Xor, odd, *v).unwrap_or_else(|| self.b.bin(Op::Xor, odd, *v))
                });
                return not(self.b, odd);
            }
        }
        let n = self.b.un(Op::Popcnt, low);
        let odd = self.b.trunc(n, Ty::I1);
        not(self.b, odd)
    }

    pub fn by_result(&mut self, r: Val) {
        self.flag(Z, |x| x.is_zero(r));
        self.by_sign(r)
    }

    pub fn by_sign(&mut self, r: Val) {
        self.flag(S, |x| x.negative(r));
        self.flag(P, |x| x.parity(r));
    }

    pub fn by_logic(&mut self, r: Val) {
        self.by_result(r);
        [C, A, O].into_iter().for_each(|f| self.flag_is(f, false))
    }

    pub fn by_sub(&mut self, a: Val, y: Val, r: Val) {
        self.flag(C, |x| x.b.bin(Op::Ult, a, y));
        self.flag(Z, |x| match x.b.f.con(y) {
            Some(k) => x.is_number(a, k),
            None => x.b.bin(Op::Eq, a, y),
        });
        self.flag(S, |x| x.negative(r));
        self.flag(P, |x| x.parity(r));
        self.flag(O, |x| {
            let (less, s) = (x.b.bin(Op::Slt, a, y), x.negative(r));
            x.b.bin(Op::Xor, less, s)
        });
        self.flag(A, |x| x.nibble_less(a, y))
    }

    fn nibble_less(&mut self, x: Val, y: Val) -> Val {
        let (x, y) = (self.b.with(Op::And, x, 15), self.b.with(Op::And, y, 15));
        self.b.bin(Op::Ult, x, y)
    }

    pub fn by_add(&mut self, a: Val, y: Val, r: Val) {
        self.flag(C, |x| x.b.bin(Op::Ult, r, a));
        self.by_result(r);
        self.flag(O, |x| match x.b.f.con(y) {
            Some(k) if signed(k, x.b.f.ty(y)) >= 0 => x.b.bin(Op::Slt, r, a),
            Some(_) => x.b.bin(Op::Slt, a, r),
            None => x.sum_overflows(a, y, r),
        });
        self.flag(A, |x| x.nibble_less(r, a))
    }

    fn sum_overflows(&mut self, a: Val, y: Val, r: Val) -> Val {
        let (p, q) = (self.b.bin(Op::Xor, a, r), self.b.bin(Op::Xor, y, r));
        let v = self.b.bin(Op::And, p, q);
        self.negative(v)
    }

    fn nibble_carry(&mut self, a: Val, y: Val, r: Val) -> Val {
        let v = self.b.bin(Op::Xor, a, y);
        let v = self.b.bin(Op::Xor, v, r);
        bit(self.b, v, 4)
    }

    /// `x` compared with `y` by `op`, or equal while `c` is set.
    fn chained(&mut self, op: Op, x: Val, y: Val, c: Val) -> Val {
        let (less, same) = (self.b.bin(op, x, y), self.b.bin(Op::Eq, x, y));
        let same = self.b.bin(Op::And, same, c);
        or(self.b, less, same)
    }

    pub fn by_adc(&mut self, a: Val, y: Val, c: Val, r: Val) {
        self.flag(C, |x| x.chained(Op::Ult, r, a, c));
        self.by_result(r);
        self.flag(O, |x| x.sum_overflows(a, y, r));
        self.flag(A, |x| x.nibble_carry(a, y, r))
    }

    pub fn by_sbb(&mut self, a: Val, y: Val, c: Val, r: Val) {
        self.flag(C, |x| x.chained(Op::Ult, a, y, c));
        self.by_result(r);
        self.flag(O, |x| {
            let (less, s) = (x.chained(Op::Slt, a, y, c), x.negative(r));
            x.b.bin(Op::Xor, less, s)
        });
        self.flag(A, |x| x.nibble_carry(a, y, r))
    }

    pub fn by_step(&mut self, r: Val, down: bool) {
        let ty = self.b.f.ty(r);
        self.by_result(r);
        let top = 1u64 << (ty.bits() - 1);
        self.flag(O, |x| x.b.with(Op::Eq, r, if down { top - 1 } else { top }));
        self.flag(A, |x| {
            let low = x.b.with(Op::And, r, 15);
            x.b.with(Op::Eq, low, if down { 15 } else { 0 })
        })
    }

    /// The condition with this number, as in the opcodes of `jcc`.
    pub fn cond(&mut self, cc: u8) -> Val {
        let mut get = |f: u8| self.p.flag(self.b, f);
        let v = match cc >> 1 {
            0 => get(O),
            1 => get(C),
            2 => get(Z),
            3 => {
                let (c, z) = (get(C), get(Z));
                or(self.b, c, z)
            }
            4 => get(S),
            5 => get(P),
            n => {
                let (s, o) = (get(S), get(O));
                let z = if n == 7 { Some(get(Z)) } else { None };
                let less = differ(self.b, s, o);
                z.map_or(less, |z| or(self.b, less, z))
            }
        };
        if cc & 1 == 1 {
            not(self.b, v)
        } else {
            v
        }
    }

    /// Flags at their places in EFLAGS, together with constant bits.
    pub fn pack(&mut self, ty: Ty, flags: &[u8], rest: u64) -> Val {
        let rest = self.b.con(ty, rest);
        self.pack_with(rest, flags)
    }

    /// The same with other bits that are not constant.
    pub fn pack_with(&mut self, rest: Val, flags: &[u8]) -> Val {
        let (mut all, ty) = (rest, self.b.f.ty(rest));
        for f in flags {
            let v = self.p.flag(self.b, *f);
            let v = self.b.zext(v, ty);
            let v = self.b.with(Op::Shl, v, *f as u64);
            all = self.b.bin(Op::Or, all, v)
        }
        all
    }

    pub fn unpack(&mut self, v: Val, flags: &[u8]) {
        for f in flags {
            self.flag(*f, |x| bit(x.b, v, *f as u32))
        }
    }
}
