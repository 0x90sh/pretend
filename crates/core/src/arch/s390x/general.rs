//! General instructions: arithmetic, logic, branches, loads and stores.

use super::*;

/// BASSM (b = 1) and BSM: branches to the address in a with the addressing mode in its bits. The old
/// mode goes to d, for BASSM together with the return address in imm.
pub unsafe fn branch_mode(c: &mut Cpu, o: &Op) -> bool {
    let to = reg!(c, o.a);
    let old = c.regs.mode;
    let (wide, m31) = (old & (A31 | A24) == 0, old & A31 != 0);
    let next = o.imm as u64;
    if o.b == 1 {
        let d = &mut reg!(c, o.d);
        match wide {
            true => *d = next | 1,
            false => put_low(d, next as u32 | (m31 as u32) << 31),
        }
    } else if o.d != 0 {
        let d = &mut reg!(c, o.d);
        match wide {
            true => *d |= 1,
            false => *d = *d & !(1 << 31) | (m31 as u64) << 31,
        }
    }
    if o.a == 0 {
        reg!(c, NEXT) = next;
        return false;
    }
    let new = if to & 1 == 1 {
        0
    } else if to >> 31 & 1 == 1 {
        A31
    } else {
        A24
    };
    c.regs.mode = old & !(A31 | A24) | new;
    reg!(c, NEXT) = to & addresses(new) & !((new == 0) as u64);
    false
}

pub unsafe fn set_mask(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a) >> 24;
    set_cc(&mut c.regs, v >> 4);
    c.regs.mode = c.regs.mode & !(15 << MASK) | (v as u16 & 15) << MASK;
    false
}

/// EX and EXRL: runs the instruction at a with its second byte ORed with the lowest byte of b. imm
/// is the address after the EX, c the address of the EX itself.
pub unsafe fn execute(c: &mut Cpu, o: &Op) -> bool {
    let at = reg!(c, o.a);
    if at & 1 != 0 {
        return fail(c, SPEC);
    }
    let mut raw = [0; crate::lift::RAW];
    let n = match c.fetch(at, &mut raw[..6]) {
        Ok(n) => n,
        Err(f) => return fail(c, f),
    };
    let len = [2, 4, 4, 6][raw[0] as usize >> 6];
    if n < len {
        let f = c.fetch(at + n as u64, &mut [0]).err().unwrap_or(Fault::Invalid);
        return fail(c, f);
    }
    if o.b != ZERO {
        raw[1] |= reg!(c, o.b) as u8
    }
    if raw[0] == 0x44 || raw[0] == 0xc6 && raw[1] & 15 == 0 {
        return fail(c, EXECUTE);
    }
    let mode = c.regs.mode;
    let i = word(&raw[..len], at, o.imm as u64);
    reg!(c, NEXT) = o.imm as u64;
    if let Some(o) = quick(i) {
        return ss_op(c, &o);
    }
    let mut l = Lifter {
        ops: Vec::with_capacity(32),
        bits: 64,
        raw,
        avx: false,
        avx512: false,
        mode,
        feat: c.profile.feat,
        slot: false,
    };
    let next = o.imm as u64;
    let done = insn(&mut l, i);
    let mut stop = false;
    for o in &l.ops {
        stop |= crate::interp::handler(o)(c, o);
        if c.fault.is_some() {
            return true;
        }
    }
    if l.mode != mode {
        c.regs.mode = l.mode
    }
    let to = match done {
        Done::End(Term::Jump(to), _) => to,
        Done::End(Term::IfReg(r, yes, no), _) => {
            if reg!(c, r) != 0 {
                yes
            } else {
                no
            }
        }
        Done::End(Term::Reg(r), _) => reg!(c, r),
        Done::End(..) | Done::NoRule => {
            c.regs.mode |= if matches!(done, Done::NoRule) { NONE } else { CALL };
            reg!(c, o.c)
        }
        _ => next,
    };
    reg!(c, NEXT) = to;
    stop
}

pub unsafe fn sla_value(c: &mut Cpu, o: &Op) -> bool {
    let (a, n) = (reg!(c, o.a), (if o.b == ZERO { o.imm as u64 } else { reg!(c, o.b) }) & 63);
    let sign = 1u64 << (o.sz * 8 - 1);
    reg!(c, o.d) = a & sign | a << n & (sign - 1);
    false
}

pub unsafe fn sla_over(c: &mut Cpu, o: &Op) -> bool {
    let (a, n) = (reg!(c, o.a), (if o.b == ZERO { o.imm as u64 } else { reg!(c, o.b) }) & 63);
    let v = crate::cpu::sext(a, o.sz) as i128;
    let bits = o.sz as u32 * 8;
    let r = v << n;
    reg!(c, o.d) = (r < -(1i128 << (bits - 1)) || r >= 1i128 << (bits - 1)) as u64;
    false
}

pub unsafe fn div_signed(c: &mut Cpu, o: &Op) -> bool {
    match (reg!(c, o.a) as i64).checked_div(reg!(c, o.b) as i64) {
        Some(q) => reg!(c, o.d) = q as u64,
        None => return fail(c, Fault::Divide),
    }
    false
}

pub unsafe fn div_wide(c: &mut Cpu, o: &Op) -> bool {
    let (hi, lo, by) = (reg!(c, o.a), reg!(c, o.b), reg!(c, o.c));
    if hi >= by {
        return fail(c, Fault::Divide);
    }
    reg!(c, o.d) = if hi == 0 { lo / by } else { (((hi as u128) << 64 | lo as u128) / by as u128) as u64 };
    false
}

pub unsafe fn div_low(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a), reg!(c, o.b));
    let q = if o.imm == 1 {
        (a as i64).checked_div(b as i32 as i64).filter(|q| *q == *q as i32 as i64).map(|q| q as u64)
    } else {
        a.checked_div(b as u32 as u64).filter(|q| q >> 32 == 0)
    };
    match q {
        Some(q) => reg!(c, o.d) = q,
        None => return fail(c, Fault::Divide),
    }
    false
}

pub unsafe fn put_bytes(c: &mut Cpu, o: &Op) -> bool {
    let (mut v, mut b) = (reg!(c, o.a), reg!(c, o.b));
    for i in (0..8).filter(|i| o.imm >> i & 1 == 1) {
        v = v & !(255 << (8 * i)) | (b & 255) << (8 * i);
        b >>= 8
    }
    reg!(c, o.d) = v;
    false
}

pub unsafe fn get_bytes(c: &mut Cpu, o: &Op) -> bool {
    let a = reg!(c, o.a);
    reg!(c, o.d) = (0..8).rev().filter(|i| o.imm >> i & 1 == 1).fold(0, |v, i| v << 8 | a >> (8 * i) & 255);
    false
}

pub unsafe fn count_bytes(c: &mut Cpu, o: &Op) -> bool {
    let b = reg!(c, o.a).to_le_bytes().map(|b| b.count_ones() as u8);
    reg!(c, o.d) = u64::from_le_bytes(b);
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alu {
    Add,
    Sub,
    AddL,
    SubL,
    AddC,
    SubB,
    And,
    Or,
    Xor,
    Nand,
    Nor,
    Nxor,
    AndNot,
    OrNot,
}
use Alu::*;

const RRR: u8 = super::super::RRR;
const RR: u8 = super::super::RR;

impl Lifter {
    /// d = a op b with the condition code; with `sz` 4 the upper half of d is kept. If d is T0, no
    /// guest state changes before the returned position in the list, so that a store of the result
    /// can be inserted there.
    fn calc_at(&mut self, k: Alu, sz: u8, d: u8, a: u8, b: Val) -> usize {
        let r = if sz == 8 { d } else { T0 };
        let direct = |k: Alu| match k {
            Add | AddL => K::Add,
            Sub | SubL => K::Sub,
            And => K::And,
            Or => K::Or,
            _ => K::Xor,
        };
        let mark;
        match k {
            Add => {
                self.two(K::Over, sz, T1, a, b).c = ZERO;
                self.overflow(T1);
                self.two(K::Add, sz, r, a, b);
                mark = self.ops.len();
                self.cc_over(sz, r, T1)
            }
            Sub => {
                self.test(12, sz, T1, a, b);
                self.two(K::Sub, sz, T5 + 4, a, b);
                self.is_imm(12, sz, T2, T5 + 4, 0);
                self.op(K::Xor, 1, T1, T1, T2);
                self.overflow(T1);
                self.op(K::Mov, sz, r, T5 + 4, ZERO);
                mark = self.ops.len();
                self.cc_over(sz, r, T1)
            }
            AddL => {
                self.two(K::Carry, sz, T1, a, b).c = ZERO;
                self.two(K::Add, sz, r, a, b);
                mark = self.ops.len();
                self.cc_carry(sz, r, T1)
            }
            AddC | SubB => {
                let b = match (k, b) {
                    (AddC, b) => b,
                    (_, Val::I(v)) => Val::I(!v),
                    (_, Val::R(r)) => {
                        self.op(K::Not, sz, T2, r, ZERO);
                        Val::R(T2)
                    }
                };
                self.op(K::Or, 1, T3, C2, C3);
                self.two(K::Carry, sz, T1, a, b).c = T3;
                self.two(K::Add, sz, r, a, b);
                self.op(K::Add, sz, r, r, T3);
                mark = self.ops.len();
                self.cc_carry(sz, r, T1)
            }
            SubL => {
                if r == T0 {
                    self.two(K::Sub, sz, r, a, b);
                }
                mark = self.ops.len();
                self.movi(C0, 0);
                self.test(2, sz, C1, a, b);
                self.test(4, sz, C2, a, b);
                self.test(7, sz, C3, a, b);
                if r != T0 {
                    self.two(K::Sub, sz, r, a, b);
                }
            }
            _ => {
                let mut b = b;
                if matches!(k, AndNot | OrNot) {
                    b = match b {
                        Val::I(v) => Val::I(!v),
                        Val::R(r) => {
                            self.op(K::Not, sz, T2, r, ZERO);
                            Val::R(T2)
                        }
                    }
                }
                let plain = match k {
                    Nand | AndNot => And,
                    Nor | OrNot => Or,
                    k => k,
                };
                if k == Xor && b == Val::R(a) {
                    self.movi(r, 0)
                } else {
                    self.two(direct(plain), sz, r, a, b);
                }
                if matches!(k, Nand | Nor | Nxor) {
                    self.op(K::Not, sz, r, r, ZERO);
                }
                mark = self.ops.len();
                self.cc_zero(sz, r)
            }
        }
        if r != d {
            self.low(d, r)
        }
        mark
    }

    fn calc_cc(&mut self, k: Alu, sz: u8, d: u8, a: u8, b: Val) {
        self.calc_at(k, sz, d, a, b);
    }

    fn operand(&mut self, sz: u8, signed: bool, e: Ea) -> Val {
        self.load_from(sz, signed, T5, e);
        Val::R(T5)
    }

    fn alu_mem(&mut self, k: Alu, sz: u8, e: Ea, v: i64) {
        self.load_from(sz, false, T5, e);
        let from = self.calc_at(k, sz.max(4), T0, T5, Val::I(v));
        let rest = self.ops.split_off(from);
        self.store_to(sz, T0, e);
        self.ops.extend(rest)
    }

    fn sign_of(&mut self, how: u32, sz: u8, d: u8, a: u8) {
        self.op(K::Mov, sz, T5, a, ZERO);
        self.op(K::Neg, sz, T6, T5, ZERO);
        match how {
            3 => {
                self.op(K::Mov, sz, T0, T6, ZERO);
            }
            _ => {
                self.is_imm(12, sz, T1, T5, 0);
                let (minus, plus) = if how == 0 { (T6, T5) } else { (T5, T6) };
                self.pick(sz, T0, T1, minus, plus)
            }
        }
        if how == 1 {
            self.cc_sign(sz, T0)
        } else {
            self.is_imm(4, sz, T1, T0, if sz == 4 { i32::MIN as i64 } else { i64::MIN });
            self.overflow(T1);
            self.cc_over(sz, T0, T1)
        }
        self.result(sz, d, T0)
    }

    pub(super) fn result(&mut self, sz: u8, d: u8, v: u8) {
        if sz == 8 {
            self.op(K::Mov, 8, d, v, ZERO);
        } else {
            self.low(d, v)
        }
    }

    fn wide_product(&mut self, signed: bool, d: u8, a: u8, b: u8) {
        self.op(if signed { K::MulhS } else { K::MulhU }, 8, T0, a, b);
        self.op(K::Mul, 8, d + 1, a, b);
        self.op(K::Mov, 8, d, T0, ZERO);
    }

    fn long_product(&mut self, signed: bool, d: u8, b: Val) {
        self.extend(4, signed, T0, d + 1);
        if let Val::R(b) = b {
            self.extend(4, signed, T1, b)
        }
        self.op(K::Mul, 8, T0, T0, T1);
        self.low(d + 1, T0);
        self.opi(K::Shr, 8, T0, T0, 32);
        self.low(d, T0)
    }

    fn long_divide(&mut self, signed: bool, d: u8, b: u8) {
        self.pair(T1, d);
        self.extend(4, signed, T2, b);
        let o = self.call(F::div_low.number(), RRR, T0, T1, T2, signed as i64);
        o.im = true;
        self.op(K::Mul, 8, T3, T0, T2);
        self.op(K::Sub, 8, T1, T1, T3);
        self.low(d, T1);
        self.low(d + 1, T0)
    }

    pub(super) fn pair(&mut self, t: u8, r: u8) {
        self.opi(K::Shl, 8, t, r, 32);
        self.op(K::Merge32, 8, t, r + 1, ZERO);
    }

    pub(super) fn unpair(&mut self, r: u8, v: u8) {
        self.low(r + 1, v);
        self.opi(K::Shr, 8, T4, v, 32);
        self.low(r, T4)
    }

    fn wide_divide(&mut self, d: u8, b: u8) {
        self.call(F::div_signed.number(), RRR, T0, d + 1, b, 0).im = true;
        self.op(K::Mul, 8, T1, T0, b);
        self.op(K::Sub, 8, T1, d + 1, T1);
        self.op(K::Mov, 8, d, T1, ZERO);
        self.op(K::Mov, 8, d + 1, T0, ZERO);
    }

    fn widest_divide(&mut self, d: u8, b: u8) {
        let o = self.call(F::div_wide.number(), arg::of(arg::R, arg::R, arg::R, arg::R), T0, d, d + 1, 0);
        (o.c, o.im) = (b, true);
        self.op(K::Mul, 8, T1, T0, b);
        self.op(K::Sub, 8, T1, d + 1, T1);
        self.op(K::Mov, 8, d, T1, ZERO);
        self.op(K::Mov, 8, d + 1, T0, ZERO);
    }

    fn product_cc(&mut self, sz: u8, d: u8, a: u8, b: u8) {
        if sz == 4 {
            self.extend(4, true, T0, a);
            self.extend(4, true, T1, b);
            self.op(K::Mul, 8, T0, T0, T1);
            self.op(K::Sext32, 8, T5, T0, ZERO);
            self.is(5, 8, T1, T0, T5)
        } else {
            self.op(K::MulhS, 8, T1, a, b);
            self.op(K::Mul, 8, T0, a, b);
            self.opi(K::Sar, 8, T5, T0, 63);
            self.is(5, 8, T1, T1, T5)
        }
        self.overflow(T1);
        self.cc_over(sz, T0, T1);
        self.result(sz, d, T0)
    }

    fn count(&mut self, i: I, long20: bool) -> Val {
        let (b, d) = (i.b(16, 4), if long20 { long(i) } else { i.b(20, 12) as i64 });
        if b == 0 {
            return Val::I(d & 63);
        }
        if d == 0 {
            return Val::R(b as u8);
        }
        self.op(K::Lea, 8, T6, b as u8, ZERO).imm = d;
        Val::R(T6)
    }

    fn shift(&mut self, k: K, sz: u8, d: u8, a: u8, n: Val) {
        if sz == 8 {
            self.two(k, 8, d, a, n);
            return;
        }
        match k {
            K::Shr => {
                self.op(K::Mov, 4, T0, a, ZERO);
                self.two(K::Shr, 8, T0, T0, n);
            }
            K::Sar => {
                self.op(K::Sext32, 8, T0, a, ZERO);
                self.two(K::Sar, 8, T0, T0, n);
            }
            K::Rol => {
                self.two(K::Rol, 4, T0, a, n);
            }
            _ => {
                self.two(K::Shl, 8, T0, a, n);
            }
        }
        self.low(d, T0)
    }

    fn shift_right(&mut self, sz: u8, d: u8, a: u8, n: Val) {
        self.shift(K::Sar, sz, d, a, n);
        self.cc_sign(sz, d)
    }

    fn shift_left(&mut self, sz: u8, d: u8, a: u8, n: Val) {
        let (r, v) = match n {
            Val::R(r) => (r, 0),
            Val::I(v) => (ZERO, v),
        };
        self.call(F::sla_over.number(), RRR, T1, a, r, v).sz = sz;
        self.overflow(T1);
        self.call(F::sla_value.number(), RRR, T0, a, r, v).sz = sz;
        self.cc_over(sz, T0, T1);
        self.result(sz, d, T0)
    }

    fn link(&mut self, d: u8, next: u64, size: u64) {
        if !self.narrow() {
            return self.movi(d, next);
        }
        if self.mode & A31 != 0 {
            self.movi(T0, next | 1 << 31)
        } else if size == 0 {
            self.movi(T0, next)
        } else {
            self.cc_number(T0);
            self.opi(K::Shl, 8, T0, T0, 28);
            self.opi(K::Or, 8, T0, T0, (next | size << 30 | (self.mode as u64 >> MASK & 15) << 24) as i64);
        }
        self.low(d, T0)
    }

    pub(super) fn cc_number(&mut self, d: u8) {
        self.op(K::Lea, 8, d, C1, C2).c = 1;
        self.op(K::Lea, 8, T5, C3, C3).c = 1;
        self.op(K::Add, 8, d, d, T5);
    }

    fn jump_if(&mut self, (c, yes): (u8, bool), to: u8, next: u64) -> Done {
        if c == ZERO {
            return if yes { Done::Next } else { self.jump_to(to, if to == 14 { Flow::Ret } else { Flow::Jump }) };
        }
        self.opi(K::And, 8, T6, to, addresses(self.mode) as i64);
        self.movi(T7, next);
        if yes {
            self.pick(8, NEXT, c, T6, T7)
        } else {
            self.pick(8, NEXT, c, T7, T6)
        }
        Done::End(Term::Reg(NEXT), Flow::Jump)
    }

    fn relation(&mut self, m: u32, signed: bool, sz: u8, a: u8, b: Val) -> (u8, bool) {
        let cc = match (m >> 1 & 7, signed) {
            (0, _) => return (ZERO, true),
            (7, _) => return (ZERO, false),
            (4, _) => 4,
            (3, _) => 5,
            (1, true) => 15,
            (2, true) => 12,
            (5, true) => 13,
            (_, true) => 14,
            (1, _) => 7,
            (2, _) => 2,
            (5, _) => 3,
            (_, _) => 6,
        };
        self.test(cc, sz, T0, a, b);
        (T0, true)
    }

    fn trap(&mut self, m: u32, signed: bool, sz: u8, a: u8, b: Val) -> Done {
        match self.relation(m, signed, sz, a, b) {
            (ZERO, true) => {}
            (ZERO, false) => {
                self.raise(RAISE_TRAP);
                return Done::Break;
            }
            (r, _) => self.raise_if(r, RAISE_TRAP),
        }
        Done::Next
    }

    fn count_index(&mut self, sz: u8, r1: u8, r3: u8, low: bool) -> (u8, bool) {
        self.op(K::Add, sz, T0, r1, r3);
        self.is(if low { 14 } else { 15 }, sz, T5, T0, r3 | 1);
        self.result(sz, r1, T0);
        (T5, true)
    }

    fn count_down(&mut self, sz: u8, r: u8) -> (u8, bool) {
        self.op(K::Lea, sz, T0, r, ZERO).imm = -1;
        self.is_imm(5, sz, T5, T0, 0);
        self.result(sz, r, T0);
        (T5, true)
    }

    fn store_many(&mut self, sz: u8, a: u8, b: u8, e: Ea) {
        let n = (b.wrapping_sub(a) & 15) + 1;
        if n > 1 {
            self.op(K::Probe, 8, ZERO, e.a, n * sz).imm = e.imm;
        }
        for i in 0..n {
            self.write(sz, a + i & 15, e.a, e.imm + (i * sz) as i64, T0)
        }
    }

    fn load_many(&mut self, sz: u8, a: u8, b: u8, e: Ea) {
        let n = (b.wrapping_sub(a) & 15) + 1;
        for i in 0..n {
            self.op(K::Load, sz, T0 + i, e.a, ZERO).imm = e.imm + (i * sz) as i64;
        }
        for i in 0..n {
            let d = a + i & 15;
            if sz == 8 {
                self.op(K::Bswap, 8, d, T0 + i, ZERO);
            } else {
                self.op(K::Bswap, 4, T0 + i, T0 + i, ZERO);
                self.low(d, T0 + i)
            }
        }
    }

    fn insert(&mut self, d: u8, mask: u32, e: Ea) {
        let n = mask.count_ones();
        self.load_bytes(T0, n.max(1), e);
        if n == 0 {
            return self.cc_const(0);
        }
        self.opi(K::Shl, 4, T1, T0, (32 - 8 * n) as i64);
        self.cc_sign(4, T1);
        match mask {
            15 => self.low(d, T0),
            1 => self.op(K::Merge8, 8, d, T0, ZERO).d = d,
            3 => self.op(K::Merge16, 8, d, T0, ZERO).d = d,
            _ => self.call(F::put_bytes.number(), RRR, d, d, T0, mask as i64).d = d,
        }
    }

    fn load_bytes(&mut self, d: u8, n: u32, e: Ea) {
        if n != 3 {
            return self.load_from(n as u8, false, d, e);
        }
        self.load_from(2, false, d, e);
        self.load_from(1, false, T1, Ea { imm: e.imm + 2, ..e });
        self.opi(K::Shl, 8, d, d, 8);
        self.op(K::Or, 8, d, d, T1);
    }

    fn chosen(&mut self, a: u8, mask: u32) -> u8 {
        let n = mask.trailing_zeros();
        let small = mask >> n;
        match () {
            _ if n == 0 && small & (small + 1) == 0 => return a,
            _ if small & (small + 1) == 0 => self.opi(K::Shr, 8, T5, a, 8 * n as i64).d = T5,
            _ => self.call(F::get_bytes.number(), RR, T5, a, ZERO, mask as i64).d = T5,
        }
        T5
    }

    fn store_chosen(&mut self, a: u8, mask: u32, e: Ea) {
        let n = mask.count_ones();
        if n == 0 {
            return;
        }
        let v = self.chosen(a, mask);
        if n != 3 {
            return self.store_to(n as u8, v, e);
        }
        self.op(K::Probe, 8, ZERO, e.a, 3).imm = e.imm;
        self.opi(K::Shr, 8, T6, v, 8);
        self.store_to(2, T6, e);
        self.store_to(1, v, Ea { imm: e.imm + 2, ..e })
    }

    fn compare_chosen(&mut self, a: u8, mask: u32, e: Ea) {
        let n = mask.count_ones();
        self.load_bytes(T0, n.max(1), e);
        if n == 0 {
            return self.cc_const(0);
        }
        let v = self.chosen(a, mask);
        if n != 3 {
            return self.compare(false, n as u8, v, Val::R(T0));
        }
        self.opi(K::And, 8, T5, v, 0xff_ffff);
        self.compare(false, 4, T5, Val::R(T0))
    }

    fn load_address(&mut self, d: u8, e: Ea) {
        if self.narrow() {
            self.low(d, e.a)
        } else {
            self.op(K::Lea, 8, d, e.a, e.b).imm = e.imm
        }
    }

    fn swap_equal(&mut self, sz: u8, e: Ea, old: u8, new: u8) {
        let at = self.whole(e, TA);
        self.check_aligned(at, sz);
        self.read(sz, false, T0, at, 0);
        self.is(4, sz, T1, T0, old);
        // the old value is stored again on a mismatch, because the instruction always counts as a
        // store
        self.pick(sz, T2, T1, new, T0);
        self.write(sz, T2, at, 0, T3);
        self.op(K::Mov, 8, C0, T1, ZERO);
        self.opi(K::Xor, 1, C1, T1, 1);
        self.movi(C2, 0);
        self.movi(C3, 0);
    }

    fn fetch_op(&mut self, k: Alu, sz: u8, d: u8, v: u8, e: Ea) {
        let at = self.whole(e, TA);
        self.check_aligned(at, sz);
        self.read(sz, false, T5, at, 0);
        let from = self.calc_at(k, sz, T0, T5, Val::R(v));
        let rest = self.ops.split_off(from);
        self.write(sz, T0, at, 0, T4);
        self.ops.extend(rest);
        self.result(sz, d, T5)
    }

    fn execute(&mut self, i: I, at: u8, r1: u8) {
        self.movi(T5, i.at);
        let o = self.call_big(F::execute.number(), ZERO, at, zr(r1 as u32), i.next as i64);
        (o.im, o.c) = (true, T5)
    }

    /// ROTATE THEN ... SELECTED BITS. `how`: 0 insert, 1 and, 2 or, 3 exclusive or.
    fn selected(&mut self, i: I, how: u32, sets: bool) {
        let (d, a) = (i.r1(), i.r2());
        let (from, to, n) = (i.b(18, 6), i.b(26, 6), i.b(34, 6));
        let m = bits(from, to);
        let v = if n == 0 { a } else { self.opi(K::Rol, 8, T0, a, n as i64).d };
        if how == 0 {
            if i.b(24, 1) == 1 {
                self.opi(K::And, 8, d, v, m as i64);
            } else {
                self.opi(K::And, 8, T0, v, m as i64);
                self.opi(K::And, 8, d, d, !m as i64);
                self.op(K::Or, 8, d, d, T0);
            }
            if sets {
                self.cc_sign(8, d)
            }
            return;
        }
        let t = if i.b(16, 1) == 1 { T1 } else { d };
        if how == 1 {
            self.opi(K::Or, 8, T0, v, !m as i64);
            self.op(K::And, 8, t, d, T0);
        } else {
            self.opi(K::And, 8, T0, v, m as i64);
            self.op(if how == 2 { K::Or } else { K::Xor }, 8, t, d, T0);
        }
        self.opi(K::And, 8, T2, t, m as i64);
        self.cc_zero(8, T2)
    }

    fn selected_half(&mut self, i: I, high: bool) {
        let (d, a) = (i.r1(), i.r2());
        let (from, to, n) = (i.b(19, 5), i.b(27, 5), i.b(34, 6));
        let half = if high { !0u64 << 32 } else { 0xffff_ffff };
        let m = {
            let m = if from <= to { bits(32 + from, 32 + to) } else { bits(32, 32 + to) | bits(32 + from, 63) };
            if high {
                m << 32
            } else {
                m
            }
        };
        self.opi(K::Rol, 8, T0, a, n as i64);
        self.opi(K::And, 8, T0, T0, m as i64);
        let keep = if i.b(24, 1) == 1 { !half } else { !m };
        self.opi(K::And, 8, d, d, keep as i64);
        self.op(K::Or, 8, d, d, T0);
    }

    fn test_mask(&mut self, r: u8, m: u64) {
        if m == 0 {
            return self.cc_const(0);
        }
        self.opi(K::And, 8, T0, r, m as i64);
        self.is_imm(4, 8, C0, T0, 0);
        self.is_imm(4, 8, C3, T0, m as i64);
        if m.count_ones() == 1 {
            self.movi(C1, 0);
            return self.movi(C2, 0);
        }
        self.op(K::Or, 1, T1, C0, C3);
        self.opi(K::And, 8, T0, T0, 1 << (63 - m.leading_zeros()));
        self.is_imm(4, 8, T2, T0, 0);
        self.is(7, 1, C1, T2, T1);
        self.is_imm(5, 8, T2, T0, 0);
        self.is(7, 1, C2, T2, T1);
    }

    fn test_byte(&mut self, e: Ea, m: i64) {
        self.load_from(1, false, T0, e);
        if m == 0 {
            return self.cc_const(0);
        }
        self.opi(K::And, 8, T0, T0, m);
        self.is_imm(4, 1, C0, T0, 0);
        self.is_imm(4, 1, C3, T0, m);
        if (m as u64).count_ones() == 1 {
            self.movi(C1, 0)
        } else {
            self.op(K::Or, 1, T1, C0, C3);
            self.opi(K::Xor, 1, C1, T1, 1);
        }
        self.movi(C2, 0)
    }

    fn load_when(&mut self, m: u32, sz: u8, d: u8, high: bool, e: Ea) {
        let c = self.cond(m, T1);
        let at = self.whole(e, TA);
        if m == 15 {
            self.movi(T1, 1)
        }
        let c = if m == 15 { T1 } else { c };
        self.op(K::LoadIf, sz, T0, at, ZERO).c = c;
        self.swap(sz, T0, T0);
        if high {
            self.opi(K::Shr, 8, T2, d, 32);
            self.pick(4, T0, c, T0, T2);
            return self.high(d, T0);
        }
        self.pick(sz, T0, c, T0, d);
        self.result(sz, d, T0)
    }

    fn store_when(&mut self, m: u32, sz: u8, v: u8, high: bool, e: Ea) {
        let c = self.cond(m, T1);
        let at = self.whole(e, TA);
        if m == 15 {
            self.movi(T1, 1)
        }
        let c = if m == 15 { T1 } else { c };
        let v = if high { self.opi(K::Shr, 8, T2, v, 32).d } else { v };
        self.swap(sz, T0, v);
        self.op(K::StoreIf, sz, T0, at, ZERO).c = c;
    }

    fn select(&mut self, m: u32, sz: u8, d: u8, a: u8, b: u8) {
        match self.cond_or_not(m, T1) {
            (ZERO, yes) => self.op(K::Mov, sz, T0, if yes { b } else { a }, ZERO).d = T0,
            (c, true) => self.pick(sz, T0, c, a, b),
            (c, false) => self.pick(sz, T0, c, b, a),
        }
        self.result(sz, d, T0)
    }

    fn select_high(&mut self, m: u32, d: u8, a: u8, b: u8) {
        self.opi(K::Shr, 8, T5, a, 32);
        self.opi(K::Shr, 8, T6, b, 32);
        match self.cond_or_not(m, T1) {
            (ZERO, yes) => self.op(K::Mov, 4, T0, if yes { T6 } else { T5 }, ZERO).d = T0,
            (c, true) => self.pick(4, T0, c, T5, T6),
            (c, false) => self.pick(4, T0, c, T6, T5),
        }
        self.high(d, T0)
    }
}

/// Bits `from` to `to` of 64, counted from the left. The range wraps around if `from` is greater
/// than `to`.
fn bits(from: u32, to: u32) -> u64 {
    let (a, b) = (!0u64 >> from, !0u64 << (63 - to));
    if from <= to {
        a & b
    } else {
        a | b
    }
}

pub(super) fn general(l: &mut Lifter, i: I) -> Done {
    let op = i.b(0, 8);
    let (r1, r2) = (i.r1(), i.r2());
    match op {
        0x01 => return short(l, i),
        0x04 => {
            l.call_big(F::set_mask.number(), ZERO, r1, ZERO, 0).im = true;
            return Done::Break;
        }
        0x05 | 0x0d => {
            let size = (op == 5) as u64;
            if r2 == 0 {
                l.link(r1, i.next, size);
                return Done::Next;
            }
            let d = l.jump_to(r2, Flow::Call);
            l.link(r1, i.next, size);
            return d;
        }
        0x06 => {
            l.op(K::Mov, 8, T7 + 1, r2, ZERO);
            let c = l.count_down(4, r1);
            return if r2 == 0 { Done::Next } else { l.jump_if(c, T7 + 1, i.next) };
        }
        0x07 => {
            if r2 == 0 || r1 == 0 {
                return Done::Next;
            }
            let c = l.cond_or_not(r1 as u32, T5);
            return l.jump_if(c, r2, i.next);
        }
        0x0a => {
            l.movi(SVC, i.b(8, 8) as u64);
            return Done::End(Term::Out(Out::Syscall, i.next), Flow::Jump);
        }
        0x0b | 0x0c => {
            l.call_big(F::branch_mode.number(), r1, r2, op as u8 - 0x0b, i.next as i64).im = true;
            return Done::End(Term::Reg(NEXT), if op == 0x0c && r2 != 0 { Flow::Call } else { Flow::Jump });
        }
        0x0e | 0x0f => {
            if (r1 | r2) & 1 != 0 {
                return spec(l);
            }
            return big(l, if op == 0x0e { F::move_long } else { F::compare_long }, r1, r2, ZERO, 0);
        }
        0x10 | 0x11 | 0x13 => l.sign_of(op - 0x10, 4, r1, r2),
        0x12 => {
            if r1 != r2 {
                l.low(r1, r2)
            }
            l.cc_sign(4, r2)
        }
        0x14 | 0x16 | 0x17 | 0x1a | 0x1b | 0x1e | 0x1f => l.calc_cc(plain(op & 15), 4, r1, r1, Val::R(r2)),
        0x15 => l.compare(false, 4, r1, Val::R(r2)),
        0x18 => l.low(r1, r2),
        0x19 => l.compare(true, 4, r1, Val::R(r2)),
        0x1c | 0x1d => {
            if r1 & 1 != 0 {
                return spec(l);
            }
            if op == 0x1c {
                l.long_product(true, r1, Val::R(r2))
            } else {
                l.long_divide(true, r1, r2)
            }
        }
        0x40..=0x5f | 0x71 | 0xb1 => return indexed(l, i),
        0x80 | 0x82 | 0x83 | 0x99 | 0xac | 0xad | 0xae | 0xaf | 0xb6 | 0xb7 => return system(l, i),
        0x84 | 0x85 => {
            let c = l.count_index(4, r1, r2, op == 0x85);
            return l.jump_near(c, i.there(i.s(16, 16)), i.next);
        }
        0x86 | 0x87 => {
            let e = l.rs(i);
            let at = l.whole(e, TA);
            l.op(K::Mov, 8, T7 + 1, at, ZERO);
            let c = l.count_index(4, r1, r2, op == 0x87);
            return l.jump_if(c, T7 + 1, i.next);
        }
        0x88..=0x8b => {
            let n = l.count(i, false);
            match op {
                0x88 => l.shift(K::Shr, 4, r1, r1, n),
                0x89 => l.shift(K::Shl, 4, r1, r1, n),
                0x8a => l.shift_right(4, r1, r1, n),
                _ => l.shift_left(4, r1, r1, n),
            }
        }
        0x8c..=0x8f => {
            if r1 & 1 != 0 {
                return spec(l);
            }
            let n = l.count(i, false);
            l.pair(T7, r1);
            match op {
                0x8c => l.two(K::Shr, 8, T7, T7, n).d = T7,
                0x8d => l.two(K::Shl, 8, T7, T7, n).d = T7,
                0x8e => l.shift_right(8, T7, T7, n),
                _ => l.shift_left(8, T7, T7, n),
            }
            l.unpair(r1, T7)
        }
        0x90 => {
            let e = l.rs(i);
            l.store_many(4, r1, r2, e)
        }
        0x91 => {
            let e = l.rs(i);
            l.test_byte(e, i.b(8, 8) as i64)
        }
        0x92 => {
            let e = l.rs(i);
            l.movi(T0, i.b(8, 8) as u64);
            l.store_to(1, T0, e)
        }
        0x93 => {
            let e = l.rs(i);
            l.load_from(1, false, T0, e);
            l.movi(T1, 255);
            l.store_to(1, T1, e);
            l.opi(K::Shr, 1, C1, T0, 7);
            l.opi(K::Xor, 1, C0, C1, 1);
            l.movi(C2, 0);
            l.movi(C3, 0)
        }
        0x94 | 0x96 | 0x97 => {
            let e = l.rs(i);
            l.alu_mem(plain(op & 15), 1, e, i.b(8, 8) as i64)
        }
        0x95 => {
            let e = l.rs(i);
            let Val::R(m) = l.operand(1, false, e) else { unreachable!() };
            l.compare(false, 1, m, Val::I(i.b(8, 8) as i64))
        }
        0x98 => return load_multiple(l, i, 4, false),
        0x9a | 0x9b => {
            let e = l.rs(i);
            let at = l.whole(e, TA);
            return big(l, F::multiple, r1, at, r2, if op == 0x9a { 4 } else { 5 });
        }
        0xa5 => half_word(l, i),
        0xa7 => return with_number(l, i),
        0xa8 | 0xa9 => {
            if (r1 | r2) & 1 != 0 {
                return spec(l);
            }
            let e = l.rs(i);
            let at = l.whole(e, TA);
            // the padding byte comes from the address itself
            return big(l, if op == 0xa8 { F::move_long } else { F::compare_long }, r1, r2, at, 1);
        }
        0xb2 => return control_op(l, i),
        0xb9 => return register_op(l, i),
        0xba => {
            let e = l.rs(i);
            l.swap_equal(4, e, r1, r2);
            l.low(r1, T0)
        }
        0xbb => {
            let e = l.rs(i);
            return swap_two(l, i, e);
        }
        0xbd => {
            let e = l.rs(i);
            l.compare_chosen(r1, r2 as u32, e)
        }
        0xbe => {
            let e = l.rs(i);
            l.store_chosen(r1, r2 as u32, e)
        }
        0xbf => {
            let e = l.rs(i);
            l.insert(r1, r2 as u32, e)
        }
        0xc0 | 0xc2 | 0xc4 | 0xc6 | 0xcc => return relative(l, i),
        0xc5 | 0xc7 => {}
        0xc8 => return two_places(l, i),
        0xe3 => return memory(l, i),
        0xe5 => return number_to_memory(l, i),
        0xeb => return long_shift(l, i),
        0xec => return compare_jump(l, i),
        0xd0..=0xdf | 0xe1 | 0xe2 | 0xe8..=0xea | 0xee | 0xef | 0xf0..=0xfd => return storage(l, i),
        _ => return invalid(l),
    }
    Done::Next
}

fn plain(n: u32) -> Alu {
    match n {
        0x4 => And,
        0x6 => Or,
        0x7 => Xor,
        0xa => Add,
        0xb => Sub,
        0xe => AddL,
        _ => SubL,
    }
}

fn short(l: &mut Lifter, i: I) -> Done {
    match i.b(8, 8) {
        0x0b => l.cc_const(if l.mode & A24 != 0 {
            0
        } else if l.mode & A31 != 0 {
            1
        } else {
            3
        }),
        k @ 0x0c..=0x0e => {
            let new = [A24, A31, 0][k as usize - 0x0c];
            if i.next & !addresses(new) != 0 {
                return spec(l);
            }
            l.mode = l.mode & !(A24 | A31) | new;
            return Done::Break;
        }
        0x07 => return system(l, i),
        0x01 | 0x02 | 0x04 | 0x0a | 0xff => return Done::NoRule,
        _ => return invalid(l),
    }
    Done::Next
}

fn indexed(l: &mut Lifter, i: I) -> Done {
    let (op, r1) = (i.b(0, 8), i.r1());
    let e = l.rx(i);
    match op {
        0x40 => l.store_to(2, r1, e),
        0x41 => l.load_address(r1, e),
        0x42 => l.store_to(1, r1, e),
        0x43 => {
            l.load_from(1, false, T0, e);
            l.op(K::Merge8, 8, r1, T0, ZERO);
        }
        0x44 => {
            let at = l.whole(e, TA);
            l.execute(i, at, r1);
            return Done::End(Term::Reg(NEXT), Flow::Jump);
        }
        0x45 | 0x4d => {
            let at = l.whole(e, TA);
            let d = l.jump_to(at, Flow::Call);
            l.link(r1, i.next, if op == 0x45 { 2 } else { 0 });
            return d;
        }
        0x46 => {
            let at = l.whole(e, TA);
            l.op(K::Mov, 8, T7 + 1, at, ZERO);
            let c = l.count_down(4, r1);
            return l.jump_if(c, T7 + 1, i.next);
        }
        0x47 => {
            if r1 == 0 {
                return Done::Next;
            }
            let at = l.whole(e, TA);
            let c = l.cond_or_not(r1 as u32, T5);
            return l.jump_if(c, at, i.next);
        }
        0x48 => {
            l.load_from(2, true, T0, e);
            l.low(r1, T0)
        }
        0x49 => {
            let b = l.operand(2, true, e);
            l.compare(true, 4, r1, b)
        }
        0x4a | 0x4b => {
            let b = l.operand(2, true, e);
            l.calc_cc(plain(op & 15), 4, r1, r1, b);
        }
        0x4c => {
            l.load_from(2, true, T0, e);
            l.op(K::Mul, 4, T0, T0, r1);
            l.low(r1, T0)
        }
        0x4e | 0x4f => return decimal_number(l, r1, e, op == 0x4e, 4),
        0x50 => l.store_to(4, r1, e),
        0x51 => {
            l.load_address(r1, e);
            l.movi(AR + r1, 0)
        }
        0x54 | 0x56 | 0x57 | 0x5a | 0x5b | 0x5e | 0x5f => {
            let b = l.operand(4, false, e);
            l.calc_cc(plain(op & 15), 4, r1, r1, b);
        }
        0x55 | 0x59 => {
            let b = l.operand(4, false, e);
            l.compare(op == 0x59, 4, r1, b)
        }
        0x58 => {
            l.load_from(4, false, T0, e);
            l.low(r1, T0)
        }
        0x5c | 0x5d => {
            if r1 & 1 != 0 {
                return spec(l);
            }
            l.load_from(4, false, T5, e);
            if op == 0x5c {
                l.long_product(true, r1, Val::R(T5))
            } else {
                l.long_divide(true, r1, T5)
            }
        }
        0x71 => {
            l.load_from(4, false, T0, e);
            l.op(K::Mul, 4, T0, T0, r1);
            l.low(r1, T0)
        }
        0xb1 => return system(l, i),
        _ => return invalid(l),
    }
    Done::Next
}

fn half_word(l: &mut Lifter, i: I) {
    let (d, k) = (i.r1(), i.b(12, 4));
    let s = 48 - 16 * (k & 3);
    let v = (i.b(16, 16) as u64) << s;
    let m = 0xffffu64 << s;
    match k >> 2 {
        0 => {
            l.opi(K::And, 8, d, d, !m as i64);
            l.opi(K::Or, 8, d, d, v as i64);
        }
        1 | 2 => {
            if k >> 2 == 1 {
                l.opi(K::And, 8, d, d, (v | !m) as i64);
            } else {
                l.opi(K::Or, 8, d, d, v as i64);
            }
            l.opi(K::And, 8, T0, d, m as i64);
            l.cc_zero(8, T0)
        }
        _ => l.movi(d, v),
    }
}

fn with_number(l: &mut Lifter, i: I) -> Done {
    let (r, k) = (i.r1(), i.b(12, 4));
    let v = i.s(16, 16);
    match k {
        0..=3 => l.test_mask(r, (i.b(16, 16) as u64) << [16, 0, 48, 32][k as usize]),
        4 => {
            let c = l.cond_or_not(r as u32, T5);
            return l.jump_near(c, i.there(v), i.next);
        }
        5 => {
            l.link(r, i.next, 0);
            return Done::End(Term::Jump(i.there(v) & addresses(l.mode)), Flow::Call);
        }
        6 | 7 => {
            let c = l.count_down(if k == 6 { 4 } else { 8 }, r);
            return l.jump_near(c, i.there(v), i.next);
        }
        8 => {
            l.movi(T0, v as u32 as u64);
            l.low(r, T0)
        }
        9 => l.movi(r, v as u64),
        0xa | 0xb => {
            l.calc_cc(Add, if k == 0xa { 4 } else { 8 }, r, r, Val::I(v));
        }
        0xc => {
            l.opi(K::Mul, 4, T0, r, v);
            l.low(r, T0)
        }
        0xd => {
            l.opi(K::Mul, 8, r, r, v);
        }
        _ => l.compare(true, if k == 0xe { 4 } else { 8 }, r, Val::I(v)),
    }
    Done::Next
}

fn swap_two(l: &mut Lifter, i: I, e: Ea) -> Done {
    let (r1, r3) = (i.r1(), i.r2());
    if (r1 | r3) & 1 != 0 {
        return spec(l);
    }
    l.pair(T5, r1);
    l.pair(T6, r3);
    l.swap_equal(8, e, T5, T6);
    l.unpair(r1, T0);
    Done::Next
}

fn load_multiple(l: &mut Lifter, i: I, sz: u8, high: bool) -> Done {
    let (a, b) = (i.r1(), i.r2());
    let e = if i.b(0, 8) == 0xeb { l.rsy(i) } else { l.rs(i) };
    if high || l.narrow() {
        let at = l.whole(e, TA);
        return big(l, F::multiple, a, at, b, if high { 2 } else { (sz == 8) as i64 });
    }
    l.load_many(sz, a, b, e);
    Done::Next
}

fn relative(l: &mut Lifter, i: I) -> Done {
    let (op, r, k) = (i.b(0, 8), i.r1(), i.b(12, 4));
    let (v, u) = (i.s(16, 32), i.b(16, 32) as u64);
    let to = i.there(v) & addresses(l.mode);
    let e = Ea { a: ZERO, b: ZERO, imm: to as i64 };
    let sz = if k & 1 == 0 { 8 } else { 4 };
    match (op, k) {
        (0xc0, 0) => {
            if l.narrow() {
                l.movi(T0, to);
                l.low(r, T0)
            } else {
                l.movi(r, to)
            }
        }
        (0xc0, 1) => l.movi(r, v as u64),
        (0xc0, 4) => {
            let c = l.cond_or_not(r as u32, T5);
            return l.jump_near(c, to, i.next);
        }
        (0xc0, 5) => {
            l.link(r, i.next, 0);
            return Done::End(Term::Jump(to), Flow::Call);
        }
        (0xc0, 6 | 0xa | 0xc) => {
            match k {
                6 => l.opi(K::Xor, 8, r, r, (u << 32) as i64),
                0xa => l.opi(K::And, 8, r, r, (u << 32 | 0xffff_ffff) as i64),
                _ => l.opi(K::Or, 8, r, r, (u << 32) as i64),
            };
            l.opi(K::Shr, 8, T0, r, 32);
            l.cc_zero(4, T0)
        }
        (0xc0, 7 | 0xb | 0xd) => {
            let how = match k {
                7 => Xor,
                0xb => And,
                _ => Or,
            };
            l.calc_cc(how, 4, r, r, Val::I(u as i64));
        }
        (0xc0, 8) => {
            l.op(K::Mov, 4, r, r, ZERO);
            l.opi(K::Or, 8, r, r, (u << 32) as i64);
        }
        (0xc0, 9) => {
            l.movi(T0, u);
            l.low(r, T0)
        }
        (0xc0, 0xe) => l.movi(r, u << 32),
        (0xc0, 0xf) => l.movi(r, u),
        (0xc2, 0) => {
            l.opi(K::Mul, 8, r, r, v);
        }
        (0xc2, 1) => {
            l.opi(K::Mul, 4, T0, r, v);
            l.low(r, T0)
        }
        (0xc2, 4 | 5) => l.calc_cc(SubL, sz, r, r, Val::I(u as i64)),
        (0xc2, 8 | 9) => l.calc_cc(Add, sz, r, r, Val::I(v)),
        (0xc2, 0xa | 0xb) => l.calc_cc(AddL, sz, r, r, Val::I(u as i64)),
        (0xc2, 0xc | 0xd) => l.compare(true, sz, r, Val::I(v)),
        (0xc2, 0xe | 0xf) => l.compare(false, sz, r, Val::I(u as i64)),
        (0xc4 | 0xc6, 2..=0xf) => {
            let n = match k {
                _ if op == 0xc6 && k == 2 => 1,
                2..=7 => 2,
                8 | 0xa | 0xb if (op, k) != (0xc4, 0xa) => 8,
                _ => 4,
            };
            if to & (n - 1) != 0 {
                return spec(l);
            }
            return relative_data(l, op, r, k, e);
        }
        (0xc6, 0) => {
            l.movi(TA, to);
            l.execute(i, TA, r);
            return Done::End(Term::Reg(NEXT), Flow::Jump);
        }
        (0xcc, 6) => {
            l.opi(K::Shr, 8, T7, r, 32);
            let c = l.count_down(4, T7);
            l.high(r, T7);
            return l.jump_near(c, to, i.next);
        }
        (0xcc, 8 | 0xa | 0xb) => {
            l.opi(K::Shr, 8, T7, r, 32);
            if k == 0xb {
                l.opi(K::Add, 4, T7, T7, v);
            } else {
                l.calc_cc(if k == 8 { Add } else { AddL }, 4, T7, T7, Val::I(v));
            }
            l.high(r, T7)
        }
        (0xcc, 0xd | 0xf) => {
            l.opi(K::Shr, 8, T7, r, 32);
            l.compare(k == 0xd, 4, T7, Val::I(v))
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn relative_data(l: &mut Lifter, op: u32, r: u8, k: u32, e: Ea) -> Done {
    if op == 0xc4 {
        match k {
            2 => {
                l.load_from(2, false, T0, e);
                l.low(r, T0)
            }
            4 => l.load_from(2, true, r, e),
            5 => {
                l.load_from(2, true, T0, e);
                l.low(r, T0)
            }
            6 => l.load_from(2, false, r, e),
            7 => l.store_to(2, r, e),
            8 => l.load_from(8, false, r, e),
            0xb => l.store_to(8, r, e),
            0xc => l.load_from(4, true, r, e),
            0xd => {
                l.load_from(4, false, T0, e);
                l.low(r, T0)
            }
            0xe => l.load_from(4, false, r, e),
            0xf => l.store_to(4, r, e),
            _ => return invalid(l),
        }
        return Done::Next;
    }
    let (n, ext, sz, signed) = match k {
        2 => return Done::Next,
        4 => (2, true, 8, true),
        5 => (2, true, 4, true),
        6 => (2, false, 8, false),
        7 => (2, false, 4, false),
        8 => (8, false, 8, true),
        0xa => (8, false, 8, false),
        0xc => (4, true, 8, true),
        0xd => (4, false, 4, true),
        0xe => (4, false, 8, false),
        0xf => (4, false, 4, false),
        _ => return invalid(l),
    };
    let b = l.operand(n, ext, e);
    l.compare(signed, sz, r, b);
    Done::Next
}

fn register_op(l: &mut Lifter, i: I) -> Done {
    let op = i.b(8, 8);
    let (r1, r2, r3, m4) = (i.b(24, 4) as u8, i.b(28, 4) as u8, i.b(16, 4) as u8, i.b(20, 4));
    let sext = |l: &mut Lifter| l.extend(4, op & 15 != 0xa && op & 15 != 0xb && op != 0x31, T5, r2);
    match op {
        0x00 | 0x01 | 0x03 => l.sign_of(op, 8, r1, r2),
        0x10 | 0x11 | 0x13 => {
            l.op(K::Sext32, 8, T5, r2, ZERO);
            l.sign_of(op & 15, 8, r1, T5)
        }
        0x02 => {
            if r1 != r2 {
                l.op(K::Mov, 8, r1, r2, ZERO);
            }
            l.cc_sign(8, r1)
        }
        0x12 => {
            l.op(K::Sext32, 8, r1, r2, ZERO);
            l.cc_sign(8, r1)
        }
        0x04 => l.op(K::Mov, 8, r1, r2, ZERO).d = r1,
        0x06 => l.extend(1, true, r1, r2),
        0x07 => l.extend(2, true, r1, r2),
        0x14 => l.extend(4, true, r1, r2),
        0x16 => l.extend(4, false, r1, r2),
        0x84 => l.extend(1, false, r1, r2),
        0x85 => l.extend(2, false, r1, r2),
        0x17 => l.opi(K::And, 8, r1, r2, 0x7fff_ffff).d = r1,
        0x26 | 0x27 | 0x94 | 0x95 => {
            l.extend(if matches!(op, 0x26 | 0x94) { 1 } else { 2 }, op < 0x80, T0, r2);
            l.low(r1, T0)
        }
        0x08..=0x0b => l.calc_cc([Add, Sub, AddL, SubL][op as usize & 3], 8, r1, r1, Val::R(r2)),
        0x18..=0x1b => {
            sext(l);
            l.calc_cc([Add, Sub, AddL, SubL][op as usize & 3], 8, r1, r1, Val::R(T5));
        }
        0x0c => l.op(K::Mul, 8, r1, r1, r2).d = r1,
        0x1c => {
            sext(l);
            l.op(K::Mul, 8, r1, r1, T5);
        }
        0x0d | 0x1d | 0x86 | 0x87 | 0x96 | 0x97 => {
            if r1 & 1 != 0 {
                return spec(l);
            }
            match op {
                0x0d => l.wide_divide(r1, r2),
                0x1d => {
                    sext(l);
                    l.wide_divide(r1, T5)
                }
                0x86 => l.wide_product(false, r1, r1 + 1, r2),
                0x87 => l.widest_divide(r1, r2),
                0x96 => l.long_product(false, r1, Val::R(r2)),
                _ => l.long_divide(false, r1, r2),
            }
        }
        0x0f => l.swap(8, r1, r2),
        0x1f => {
            l.swap(4, T0, r2);
            l.low(r1, T0)
        }
        0x20 | 0x21 => l.compare(op == 0x20, 8, r1, Val::R(r2)),
        0x30 | 0x31 => {
            sext(l);
            l.compare(op == 0x30, 8, r1, Val::R(T5))
        }
        0x46 => {
            l.op(K::Mov, 8, T7 + 1, r2, ZERO);
            let c = l.count_down(8, r1);
            return if r2 == 0 { Done::Next } else { l.jump_if(c, T7 + 1, i.next) };
        }
        0x60 | 0x61 | 0x72 | 0x73 => {
            return l.trap(r3 as u32, op & 1 == 0, if op < 0x70 { 8 } else { 4 }, r1, Val::R(r2))
        }
        0x80 => l.calc_cc(And, 8, r1, r1, Val::R(r2)),
        0x81 => l.calc_cc(Or, 8, r1, r1, Val::R(r2)),
        0x82 => l.calc_cc(Xor, 8, r1, r1, Val::R(r2)),
        0x83 => {
            if r1 & 1 != 0 {
                return spec(l);
            }
            l.pure(Pure::Lzcnt, 8, T0, r2, ZERO).fl = 0;
            l.movi(T1, 1 << 63);
            l.op(K::Shr, 8, T1, T1, T0);
            l.op(K::Not, 8, T1, T1, ZERO);
            l.op(K::And, 8, r1 + 1, r2, T1);
            l.op(K::Mov, 8, r1, T0, ZERO);
            l.is_imm(4, 8, C0, T0, 64);
            l.is_imm(5, 8, C2, T0, 64);
            l.movi(C1, 0);
            l.movi(C3, 0)
        }
        0x88 | 0x89 | 0x98 | 0x99 => {
            l.calc_cc(if op & 1 == 0 { AddC } else { SubB }, if op < 0x90 { 8 } else { 4 }, r1, r1, Val::R(r2))
        }
        0x64..=0x67 | 0x74..=0x77 | 0xe4..=0xeb | 0xf4..=0xfb => {
            let k = match op & 15 {
                4 if op < 0x80 => Nand,
                5 if op < 0x80 => OrNot,
                6 if op < 0x80 => Nor,
                7 if op < 0x80 => Nxor,
                4 => And,
                5 => AndNot,
                6 => Or,
                7 => Xor,
                8 => Add,
                9 => Sub,
                0xa => AddL,
                _ => SubL,
            };
            let sz = if op >> 4 & 1 == 0 { 8 } else { 4 };
            let b = if sz == 8 && r1 == r3 && r1 != r2 { l.op(K::Mov, 8, T5, r3, ZERO).d } else { r3 };
            l.calc_cc(k, sz, r1, r2, Val::R(b));
        }
        0xec => {
            if r1 & 1 != 0 {
                return spec(l);
            }
            l.op(K::Mov, 8, T5, r2, ZERO);
            l.op(K::Mov, 8, T6, r3, ZERO);
            l.wide_product(true, r1, T5, T6)
        }
        0xed => l.product_cc(8, r1, r2, r3),
        0xfd => l.product_cc(4, r1, r2, r3),
        0xc8..=0xcb | 0xd8..=0xdb => {
            l.opi(K::Shr, 8, T5, r2, 32);
            let b = if op < 0xd0 { l.opi(K::Shr, 8, T6, r3, 32).d } else { r3 };
            l.calc_cc([Add, Sub, AddL, SubL][op as usize & 3], 4, T7, T5, Val::R(b));
            l.high(r1, T7)
        }
        0xcd | 0xcf | 0xdd | 0xdf => {
            l.opi(K::Shr, 8, T5, r1, 32);
            let b = if op < 0xd0 { l.opi(K::Shr, 8, T6, r2, 32).d } else { r2 };
            l.compare(op & 2 == 0, 4, T5, Val::R(b))
        }
        0xe1 => {
            if r3 & 8 != 0 {
                l.pure(Pure::Popcnt, 8, r1, r2, ZERO).fl = 0
            } else {
                l.call(F::count_bytes.number(), RR, r1, r2, ZERO, 0);
            }
            l.cc_zero(8, r1)
        }
        0xe0 => l.select_high(r3 as u32, r1, r2, r1),
        0xe2 => l.select(r3 as u32, 8, r1, r2, r1),
        0xf2 => l.select(r3 as u32, 4, r1, r2, r1),
        0xc0 => l.select_high(m4, r1, r2, r3),
        0xe3 => l.select(m4, 8, r1, r2, r3),
        0xf0 => l.select(m4, 4, r1, r2, r3),
        0x41..=0x43 | 0x49..=0x4b | 0x51..=0x53 | 0x59..=0x5b => return Done::NoRule,
        0x90..=0x93 | 0xb0..=0xb3 | 0xbd..=0xbf => return storage_registers(l, i),
        _ => return system(l, i),
    }
    Done::Next
}

fn memory(l: &mut Lifter, i: I) -> Done {
    let (op, r1) = (i.b(40, 8), i.r1());
    let e = l.rxy(i);
    match op {
        0x02 => {
            l.load_from(8, false, r1, e);
            l.cc_sign(8, r1)
        }
        0x12 => {
            l.load_from(4, false, T0, e);
            l.cc_sign(4, T0);
            l.low(r1, T0)
        }
        0x32 => {
            l.load_from(4, true, r1, e);
            l.cc_sign(8, r1)
        }
        0x04 => l.load_from(8, false, r1, e),
        0x14 => l.load_from(4, true, r1, e),
        0x15 => l.load_from(2, true, r1, e),
        0x16 => l.load_from(4, false, r1, e),
        0x77 => l.load_from(1, true, r1, e),
        0x90 => l.load_from(1, false, r1, e),
        0x91 => l.load_from(2, false, r1, e),
        0x17 | 0x9c => {
            l.load_from(4, false, T0, e);
            l.opi(K::And, 8, T0, T0, 0x7fff_ffff);
            if op == 0x9c {
                l.is_imm(4, 8, T1, T0, 0);
                l.raise_if(T1, RAISE_TRAP)
            }
            l.op(K::Mov, 8, r1, T0, ZERO);
        }
        0x85 | 0x9d | 0x9f | 0xc8 => {
            let sz = if op == 0x85 { 8 } else { 4 };
            l.load_from(sz, false, T0, e);
            l.is_imm(4, 8, T1, T0, 0);
            l.raise_if(T1, RAISE_TRAP);
            match op {
                0x9f => l.low(r1, T0),
                0xc8 => l.high(r1, T0),
                _ => l.op(K::Mov, 8, r1, T0, ZERO).d = r1,
            }
        }
        0x58 | 0x76 | 0x78 | 0x94 | 0x95 => {
            let (sz, signed) = [(4, false), (1, true), (2, true), (1, false), (2, false)][match op {
                0x58 => 0,
                0x76 => 1,
                0x78 => 2,
                _ => op as usize - 0x91,
            }];
            l.load_from(sz, signed, T0, e);
            l.low(r1, T0)
        }
        0x73 => {
            l.load_from(1, false, T0, e);
            l.op(K::Merge8, 8, r1, T0, ZERO);
        }
        0x2a => {
            l.load_from(8, false, r1, e);
            l.opi(K::And, 8, r1, r1, !255);
        }
        0x3a => {
            l.load_from(4, false, r1, e);
            l.opi(K::And, 8, r1, r1, !255);
        }
        0x3b => {
            l.load_from(4, false, T0, e);
            l.opi(K::And, 8, T0, T0, !255);
            l.low(r1, T0)
        }
        0x0f => l.op(K::Load, 8, r1, e.a, e.b).imm = e.imm,
        0x1e => {
            l.op(K::Load, 4, T0, e.a, e.b).imm = e.imm;
            l.low(r1, T0)
        }
        0x1f => {
            l.op(K::Load, 2, T0, e.a, e.b).imm = e.imm;
            l.op(K::Merge16, 8, r1, T0, ZERO);
        }
        0x2f => l.op(K::Store, 8, r1, e.a, e.b).imm = e.imm,
        0x3e => l.op(K::Store, 4, r1, e.a, e.b).imm = e.imm,
        0x3f => l.op(K::Store, 2, r1, e.a, e.b).imm = e.imm,
        0x24 | 0x25 => l.store_to(8, r1, e),
        0x50 => l.store_to(4, r1, e),
        0x70 => l.store_to(2, r1, e),
        0x72 => l.store_to(1, r1, e),
        0x08 | 0x09 | 0x0a | 0x0b | 0x80 | 0x81 | 0x82 => {
            let b = l.operand(8, false, e);
            l.calc_cc(
                [Add, Sub, AddL, SubL, And, Or, Xor][if op < 0x80 { op - 8 } else { op - 0x7c } as usize],
                8,
                r1,
                r1,
                b,
            );
        }
        0x18..=0x1b => {
            let b = l.operand(4, op < 0x1a, e);
            l.calc_cc([Add, Sub, AddL, SubL][op as usize & 3], 8, r1, r1, b);
        }
        0x38 | 0x39 => {
            let b = l.operand(2, true, e);
            l.calc_cc(if op == 0x38 { Add } else { Sub }, 8, r1, r1, b);
        }
        0x54 | 0x56 | 0x57 | 0x5a | 0x5b | 0x5e | 0x5f => {
            let b = l.operand(4, false, e);
            l.calc_cc(plain(op & 15), 4, r1, r1, b);
        }
        0x7a | 0x7b => {
            let b = l.operand(2, true, e);
            l.calc_cc(plain(op & 15), 4, r1, r1, b);
        }
        0x88 | 0x89 | 0x98 | 0x99 => {
            let sz = if op < 0x90 { 8 } else { 4 };
            let b = l.operand(sz, false, e);
            l.calc_cc(if op & 1 == 0 { AddC } else { SubB }, sz, r1, r1, b);
        }
        0x20 | 0x21 => {
            let b = l.operand(8, false, e);
            l.compare(op == 0x20, 8, r1, b)
        }
        0x30 | 0x31 => {
            let b = l.operand(4, op == 0x30, e);
            l.compare(op == 0x30, 8, r1, b)
        }
        0x34 => {
            let b = l.operand(2, true, e);
            l.compare(true, 8, r1, b)
        }
        0x55 | 0x59 => {
            let b = l.operand(4, false, e);
            l.compare(op == 0x59, 4, r1, b)
        }
        0x79 => {
            let b = l.operand(2, true, e);
            l.compare(true, 4, r1, b)
        }
        0xcd | 0xcf => {
            let b = l.operand(4, false, e);
            l.opi(K::Shr, 8, T6, r1, 32);
            l.compare(op == 0xcd, 4, T6, b)
        }
        0x0c | 0x1c | 0x3c => {
            l.load_from([8, 4, 2][op as usize >> 4 & 3 ^ (op as usize >> 5 & 1)], true, T5, e);
            l.op(K::Mul, 8, r1, r1, T5);
        }
        0x51 | 0x7c => {
            l.load_from(if op == 0x51 { 4 } else { 2 }, true, T5, e);
            l.op(K::Mul, 4, T0, r1, T5);
            l.low(r1, T0)
        }
        0x53 | 0x83 => {
            let sz = if op == 0x53 { 4 } else { 8 };
            l.load_from(sz, false, T6, e);
            l.product_cc(sz, r1, r1, T6)
        }
        0x0d | 0x1d | 0x5c | 0x84 | 0x86 | 0x87 | 0x96 | 0x97 | 0x8e | 0x8f => {
            if r1 & 1 != 0 {
                return spec(l);
            }
            if op == 0x8e || op == 0x8f {
                return quad(l, r1, e, op == 0x8f);
            }
            l.load_from(if matches!(op, 0x0d | 0x84 | 0x86 | 0x87) { 8 } else { 4 }, op == 0x1d, T5, e);
            match op {
                0x0d | 0x1d => l.wide_divide(r1, T5),
                0x5c => l.long_product(true, r1, Val::R(T5)),
                0x84 | 0x86 => l.wide_product(op == 0x84, r1, r1 + 1, T5),
                0x87 => l.widest_divide(r1, T5),
                0x96 => l.long_product(false, r1, Val::R(T5)),
                _ => l.long_divide(false, r1, T5),
            }
        }
        0x06 | 0x26 => return decimal_number(l, r1, e, op == 0x26, 4),
        0x0e | 0x2e => return decimal_number(l, r1, e, op == 0x2e, 8),
        0xc0 | 0xc2 | 0xc4 | 0xc6 | 0xca => {
            let (sz, signed) =
                [(1, true), (1, false), (2, true), (2, false), (4, false), (4, false)][(op as usize - 0xc0) / 2];
            l.load_from(sz, signed, T0, e);
            l.high(r1, T0)
        }
        0xc3 | 0xc7 | 0xcb => {
            l.opi(K::Shr, 8, T0, r1, 32);
            l.store_to([1, 2, 4][(op as usize - 0xc3) / 4], T0, e)
        }
        0x46 => {
            let at = l.whole(e, TA);
            l.op(K::Mov, 8, T7 + 1, at, ZERO);
            let c = l.count_down(8, r1);
            return l.jump_if(c, T7 + 1, i.next);
        }
        0x47 => {
            if r1 == 0 {
                return Done::Next;
            }
            l.load_from(8, false, T7 + 1, e);
            let c = l.cond_or_not(r1 as u32, T5);
            return l.jump_if(c, T7 + 1, i.next);
        }
        0x71 => l.load_address(r1, e),
        0x75 => {
            l.load_address(r1, e);
            l.movi(AR + r1, 0)
        }
        0x36 => {}
        0x48 | 0x49 | 0x4c | 0x4d => return Done::NoRule,
        0x03 | 0x13 => return system(l, i),
        _ => return invalid(l),
    }
    Done::Next
}

fn quad(l: &mut Lifter, r: u8, e: Ea, load: bool) -> Done {
    let at = l.whole(e, TA);
    l.check_aligned(at, 16);
    if load {
        l.read(8, false, T0, at, 0);
        l.read(8, false, r + 1, at, 8);
        l.op(K::Mov, 8, r, T0, ZERO);
    } else {
        l.op(K::Probe, 8, ZERO, at, 16);
        l.write(8, r, at, 0, T0);
        l.write(8, r + 1, at, 8, T0)
    }
    Done::Next
}

fn number_to_memory(l: &mut Lifter, i: I) -> Done {
    let op = i.b(8, 8);
    let (v, u) = (i.s(32, 16), i.b(32, 16) as i64);
    if !(0x44..=0x5d).contains(&op) {
        return storage(l, i);
    }
    let e = l.rs(i);
    match op {
        0x44 | 0x48 | 0x4c => {
            l.movi(T0, v as u64);
            l.store_to([2, 8, 4][(op as usize - 0x44) / 4], T0, e)
        }
        0x54 | 0x55 | 0x58 | 0x59 | 0x5c | 0x5d => {
            let (n, sz) = [(2, 4), (8, 8), (4, 4)][(op as usize - 0x54) / 4];
            let signed = op & 1 == 0;
            let Val::R(m) = l.operand(n, signed, e) else { unreachable!() };
            l.compare(signed, sz, m, Val::I(if signed { v } else { u }))
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn long_shift(l: &mut Lifter, i: I) -> Done {
    let (op, r1, r3) = (i.b(40, 8), i.r1(), i.r2());
    let m = r3 as u32;
    match op {
        0x0a..=0x0d | 0x1c | 0x1d | 0xdc..=0xdf => {
            let n = l.count(i, true);
            match op {
                0x0a => l.shift_right(8, r1, r3, n),
                0x0b => l.shift_left(8, r1, r3, n),
                0x0c => l.shift(K::Shr, 8, r1, r3, n),
                0x0d => l.shift(K::Shl, 8, r1, r3, n),
                0x1c => l.shift(K::Rol, 8, r1, r3, n),
                0x1d => l.shift(K::Rol, 4, r1, r3, n),
                0xdc => l.shift_right(4, r1, r3, n),
                0xdd => l.shift_left(4, r1, r3, n),
                0xde => l.shift(K::Shr, 4, r1, r3, n),
                _ => l.shift(K::Shl, 4, r1, r3, n),
            }
            return Done::Next;
        }
        0x04 => return load_multiple(l, i, 8, false),
        0x96 => return load_multiple(l, i, 4, true),
        0x98 => return load_multiple(l, i, 4, false),
        0xc0 => return storage(l, i),
        _ => {}
    }
    let e = l.rsy(i);
    match op {
        0x24 => l.store_many(8, r1, r3, e),
        0x90 => l.store_many(4, r1, r3, e),
        0x26 | 0x9a | 0x9b => {
            let at = l.whole(e, TA);
            return big(l, F::multiple, r1, at, r3, [3, 4, 5][if op == 0x26 { 0 } else { op as usize - 0x99 }]);
        }
        0x14 | 0x30 => {
            let sz = if op == 0x14 { 4 } else { 8 };
            l.swap_equal(sz, e, r1, r3);
            l.result(sz, r1, T0)
        }
        0x31 => return swap_two(l, i, e),
        0x3e => {
            if (r1 | r3) & 1 != 0 {
                return spec(l);
            }
            let at = l.whole(e, TA);
            l.check_aligned(at, 16);
            return big(l, F::pair_swap, r1, at, r3, 0);
        }
        0x20 => l.compare_chosen(r1, m << 4, e),
        0x21 => l.compare_chosen(r1, m, e),
        0x2c => l.store_chosen(r1, m << 4, e),
        0x2d => l.store_chosen(r1, m, e),
        0x80 => l.insert(r1, m << 4, e),
        0x81 => l.insert(r1, m, e),
        0x23 | 0x2b => {
            let sz = if op == 0x23 { 4 } else { 8 };
            let b = l.operand(sz, false, e);
            return l.trap(m, false, sz, r1, b);
        }
        0x44 | 0x45 => {
            let at = l.whole(e, TA);
            l.op(K::Mov, 8, T7 + 1, at, ZERO);
            let c = l.count_index(8, r1, r3, op == 0x45);
            return l.jump_if(c, T7 + 1, i.next);
        }
        0x51 => l.test_byte(e, i.b(8, 8) as i64),
        0x52 => {
            l.movi(T0, i.b(8, 8) as u64);
            l.store_to(1, T0, e)
        }
        0x54 | 0x56 | 0x57 => l.alu_mem(plain(op & 15), 1, e, i.b(8, 8) as i64),
        0x55 => {
            let Val::R(v) = l.operand(1, false, e) else { unreachable!() };
            l.compare(false, 1, v, Val::I(i.b(8, 8) as i64))
        }
        0x6a | 0x6e | 0x7a | 0x7e => l.alu_mem(plain(op & 15), if op < 0x70 { 4 } else { 8 }, e, i.s(8, 8)),
        0xe0 => l.load_when(m, 4, r1, true, e),
        0xe1 => l.store_when(m, 4, r1, true, e),
        0xe2 => l.load_when(m, 8, r1, false, e),
        0xe3 => l.store_when(m, 8, r1, false, e),
        0xf2 => l.load_when(m, 4, r1, false, e),
        0xf3 => l.store_when(m, 4, r1, false, e),
        0xe4 | 0xe6 | 0xe7 | 0xe8 | 0xea | 0xf4 | 0xf6 | 0xf7 | 0xf8 | 0xfa => {
            let k = match op & 15 {
                4 => And,
                6 => Or,
                7 => Xor,
                8 => Add,
                _ => AddL,
            };
            l.fetch_op(k, if op < 0xf0 { 8 } else { 4 }, r1, r3, e)
        }
        0x8e | 0x8f => {
            if (r1 | r3) & 1 != 0 {
                return spec(l);
            }
            let at = l.whole(e, TA);
            return big(l, if op == 0x8e { F::move_long } else { F::compare_long }, r1, r3, at, 2);
        }
        _ => return system(l, i),
    }
    Done::Next
}

fn compare_jump(l: &mut Lifter, i: I) -> Done {
    let (op, r1, r2) = (i.b(40, 8), i.r1(), i.r2());
    let (m3, v) = (i.b(32, 4), i.s(16, 16));
    let to = i.there(v);
    let short = |signed: bool| if signed { i.s(32, 8) } else { i.b(32, 8) as i64 };
    match op {
        0x42 | 0x46 | 0x4e => {
            l.movi(T5, if op == 0x46 { v as u64 } else { v as u32 as u64 });
            match op {
                0x42 => l.select(r2 as u32, 4, r1, T5, r1),
                0x46 => l.select(r2 as u32, 8, r1, T5, r1),
                _ => {
                    l.opi(K::Shl, 8, T7, T5, 32);
                    l.select_high(r2 as u32, r1, T7, r1)
                }
            }
        }
        0x44 | 0x45 => {
            let c = l.count_index(8, r1, r2, op == 0x45);
            return l.jump_near(c, to, i.next);
        }
        0x51 => l.selected_half(i, false),
        0x5d => l.selected_half(i, true),
        0x54 => l.selected(i, 1, true),
        0x55 => l.selected(i, 0, true),
        0x56 => l.selected(i, 2, true),
        0x57 => l.selected(i, 3, true),
        0x59 => l.selected(i, 0, false),
        0x64 | 0x65 | 0x76 | 0x77 => {
            let c = l.relation(m3, op & 1 == 0, if op < 0x70 { 8 } else { 4 }, r1, Val::R(r2));
            return l.jump_near(c, to, i.next);
        }
        0x7c..=0x7f => {
            let signed = op & 1 == 0;
            let c = l.relation(r2 as u32, signed, if op < 0x7e { 8 } else { 4 }, r1, Val::I(short(signed)));
            return l.jump_near(c, to, i.next);
        }
        0x70..=0x73 => {
            let signed = op & 1 == 0;
            return l.trap(
                m3,
                signed,
                if op < 0x72 { 8 } else { 4 },
                r1,
                Val::I(if signed { v } else { i.b(16, 16) as i64 }),
            );
        }
        0xd8 | 0xd9 | 0xda | 0xdb => {
            let k = if op < 0xda { Add } else { AddL };
            l.calc_cc(k, if op & 1 == 0 { 4 } else { 8 }, r1, r2, Val::I(v));
        }
        0xe4 | 0xe5 | 0xf6 | 0xf7 | 0xfc..=0xff => {
            let e = l.rs(i);
            let at = l.whole(e, TA);
            let signed = op & 1 == 0;
            let c = match op {
                0xe4 | 0xe5 => l.relation(m3, signed, 8, r1, Val::R(r2)),
                0xf6 | 0xf7 => l.relation(m3, signed, 4, r1, Val::R(r2)),
                _ => l.relation(r2 as u32, signed, if op < 0xfe { 8 } else { 4 }, r1, Val::I(short(signed))),
            };
            return l.jump_if(c, at, i.next);
        }
        _ => return invalid(l),
    }
    Done::Next
}
