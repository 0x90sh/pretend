//! IBM z/Architecture up to z15, after "z/Architecture Principles of Operation" (SA22-7832).
//! Hexadecimal and decimal floating point, transactions, compression and the linkage stack are not
//! implemented.
//!
//! * The condition code is stored one-hot in four registers ([`CC`]), so a branch tests a single
//!   register.
//! * A vector register is one 128-bit number with element 0 at the top. The floating point registers
//!   are the upper halves of the first 16.
//! * Program interruptions are faults before the instruction. [`Fault::Trap`] holds the interruption
//!   code, with the DXC of a data exception (7) above it: 0xff07 is a compare and trap.

mod decimal;
mod float;
mod general;
mod handler;
mod storage;
mod system;
mod unit;
mod vcalc;
mod vector;
mod vfloat;

use super::{arg, mode, Arch, Family, Slot};
use crate::cpu::{reg::*, Cpu, Fault, Regs};
use crate::ir::*;
use crate::lift::{Done, Lifter};
use crate::vec::VOp;

use decimal::*;
use float::*;
use general::*;
pub use handler::{handle, listens, ready};
use storage::*;
use system::*;
pub use unit::{noted, uneven, walk};
use vcalc::*;
use vector::*;
use vfloat::*;

pub(crate) const A31: u16 = mode::OWN;
pub(crate) const A24: u16 = mode::OWN << 1;
pub(crate) const MASK: u32 = 5;
const FIXED: u16 = 8 << MASK;
const DECIMAL: u16 = 4 << MASK;
/// EX found a supervisor call or an unsupported instruction. Only the end of a block can leave the
/// engine, so the EX is decoded again in this mode. Both bits together mean the wait state of the
/// PSW.
const CALL: u16 = mode::OWN << 6;
const NONE: u16 = mode::OWN << 7;

pub(crate) const CC: [u8; 4] = [FN, FZ, FC, FV];
const C0: u8 = FN;
const C1: u8 = FZ;
const C2: u8 = FC;
const C3: u8 = FV;
const SVC: u8 = X0;
const AR: u8 = G16;

const PSW: usize = 16;
const PREFIX: usize = 17;
const COMPARE: usize = 18;
const TIMER: usize = 19;
const TODPR: usize = 20;
const CLOCK: usize = 21;
const PARAMETER: usize = 22;

pub const HERE: Option<&'static Family> = Some(&FAMILY);
pub static FAMILY: Family = Family {
    arch: Arch::S390x,
    name64: "s390x",
    name32: "",
    regs: &REGS,
    more: &MORE,
    sp: 15,
    ret: 2,
    link: 14,
    args: &[2, 3, 4, 5, 6],
    insn: (2, 6),
    flags: cc,
    set_flags: set_cc,
    special,
    set_special,
    enter: |r, at| {
        r.mode &= !(CALL | NONE);
        unit::sync(r);
        r.pc = at & addresses(r.mode)
    },
    reset: |r| {
        r.mode |= mode::BIG;
        set_cc(r, 0);
        r.sys[0] = 0x6_0000
    },
    one,
    funs: FUNS,
};

macro_rules! names {
    ($($n:expr => $s:expr,)*) => { [$(($n, $s)),*] };
}

const fn x(i: u8) -> Slot {
    Slot::R(i, 0, 64)
}

const fn f(i: u8) -> Slot {
    Slot::V(i, 8, 8)
}

const fn v(i: u8) -> Slot {
    Slot::V(super::vr(i), 0, 16)
}

const fn high(i: u8) -> Slot {
    Slot::V(super::vr(i), 8, 8)
}

const fn low(i: u8) -> Slot {
    Slot::V(super::vr(i), 0, 8)
}

const fn acc(i: u8) -> Slot {
    Slot::R(AR + i, 0, 32)
}

const fn sys(i: usize) -> Slot {
    Slot::Sys(i as u8, 64)
}

static REGS: [(&str, Slot); 35] = names! {
    "pc" => Slot::Pc,
    "r0" => x(0), "r1" => x(1), "r2" => x(2), "r3" => x(3), "r4" => x(4), "r5" => x(5), "r6" => x(6), "r7" => x(7),
    "r8" => x(8), "r9" => x(9), "r10" => x(10), "r11" => x(11), "r12" => x(12), "r13" => x(13), "r14" => x(14), "r15" => x(15),
    "cc" => Slot::Flags,
    "f0" => f(0), "f1" => f(1), "f2" => f(2), "f3" => f(3), "f4" => f(4), "f5" => f(5), "f6" => f(6), "f7" => f(7),
    "f8" => f(8), "f9" => f(9), "f10" => f(10), "f11" => f(11), "f12" => f(12), "f13" => f(13), "f14" => f(14), "f15" => f(15),
    "fpc" => Slot::Fcr,
};

static MORE: [(&str, Slot); 122] = names! {
    "f16" => high(16), "f17" => high(17), "f18" => high(18), "f19" => high(19), "f20" => high(20), "f21" => high(21), "f22" => high(22), "f23" => high(23),
    "f24" => high(24), "f25" => high(25), "f26" => high(26), "f27" => high(27), "f28" => high(28), "f29" => high(29), "f30" => high(30), "f31" => high(31),
    "f0_hi" => low(0), "f1_hi" => low(1),
    "f2_hi" => low(2), "f3_hi" => low(3),
    "f4_hi" => low(4), "f5_hi" => low(5),
    "f6_hi" => low(6), "f7_hi" => low(7),
    "f8_hi" => low(8), "f9_hi" => low(9),
    "f10_hi" => low(10), "f11_hi" => low(11),
    "f12_hi" => low(12), "f13_hi" => low(13),
    "f14_hi" => low(14), "f15_hi" => low(15),
    "f16_hi" => low(16), "f17_hi" => low(17),
    "f18_hi" => low(18), "f19_hi" => low(19),
    "f20_hi" => low(20), "f21_hi" => low(21),
    "f22_hi" => low(22), "f23_hi" => low(23),
    "f24_hi" => low(24), "f25_hi" => low(25),
    "f26_hi" => low(26), "f27_hi" => low(27),
    "f28_hi" => low(28), "f29_hi" => low(29),
    "f30_hi" => low(30), "f31_hi" => low(31),
    "sp" => x(15), "ra" => x(14), "pswm" => Slot::Special(1), "psw" => Slot::Special(1), "pswa" => Slot::Pc,
    "svc" => Slot::R(SVC, 0, 8), "prefix" => Slot::Special(PREFIX as u16), "ckc" => sys(COMPARE), "cputm" => sys(TIMER), "todpr" => sys(TODPR),
    "v0" => v(0), "v1" => v(1), "v2" => v(2), "v3" => v(3), "v4" => v(4), "v5" => v(5), "v6" => v(6), "v7" => v(7),
    "v8" => v(8), "v9" => v(9), "v10" => v(10), "v11" => v(11), "v12" => v(12), "v13" => v(13), "v14" => v(14), "v15" => v(15),
    "v16" => v(16), "v17" => v(17), "v18" => v(18), "v19" => v(19), "v20" => v(20), "v21" => v(21), "v22" => v(22), "v23" => v(23),
    "v24" => v(24), "v25" => v(25), "v26" => v(26), "v27" => v(27), "v28" => v(28), "v29" => v(29), "v30" => v(30), "v31" => v(31),
    "a0" => acc(0), "a1" => acc(1), "a2" => acc(2), "a3" => acc(3), "a4" => acc(4), "a5" => acc(5), "a6" => acc(6), "a7" => acc(7),
    "a8" => acc(8), "a9" => acc(9), "a10" => acc(10), "a11" => acc(11), "a12" => acc(12), "a13" => acc(13), "a14" => acc(14), "a15" => acc(15),
    "cr0" => Slot::Special(0), "cr1" => sys(1), "cr2" => sys(2), "cr3" => sys(3), "cr4" => sys(4), "cr5" => sys(5), "cr6" => sys(6), "cr7" => sys(7),
    "cr8" => sys(8), "cr9" => sys(9), "cr10" => sys(10), "cr11" => sys(11), "cr12" => sys(12), "cr13" => sys(13), "cr14" => sys(14), "cr15" => sys(15),
};

fn cc(r: &Regs) -> u64 {
    (1..4).find(|i| r.r[CC[*i] as usize] != 0).unwrap_or(0) as u64
}

fn set_cc(r: &mut Regs, n: u64) {
    for (i, c) in CC.iter().enumerate() {
        r.r[*c as usize] = (n & 3 == i as u64) as u64
    }
}

const fn addresses(mode: u16) -> u64 {
    if mode & A24 != 0 {
        0xff_ffff
    } else if mode & A31 != 0 {
        0x7fff_ffff
    } else {
        !0
    }
}

fn psw(r: &Regs) -> u64 {
    let m = r.mode;
    let size: u64 = if m & A24 != 0 {
        0
    } else if m & A31 != 0 {
        1
    } else {
        3
    };
    let program = (m & mode::KERNEL == 0) as u64;
    r.sys[PSW] | program << 48 | cc(r) << 44 | (m as u64 >> MASK & 15) << 40 | size << 31
}

fn set_psw(r: &mut Regs, v: u64) {
    const WAIT: u64 = 1 << 49;
    r.sys[PSW] = v & !(1 << 48 | 0x3f << 40 | 3 << 31);
    let size = match v >> 31 & 3 {
        0 => A24,
        1 => A31,
        _ => 0,
    };
    let kernel = if v >> 48 & 1 == 0 { mode::KERNEL } else { 0 };
    let waits = if v & WAIT != 0 { CALL | NONE } else { 0 };
    r.mode = r.mode & !(A24 | A31 | mode::KERNEL | 15 << MASK | CALL | NONE)
        | size
        | kernel
        | ((v >> 40 & 15) as u16) << MASK
        | waits;
    unit::sync(r);
    set_cc(r, v >> 44)
}

fn special(r: &Regs, i: u16) -> u64 {
    if i == 1 {
        psw(r)
    } else {
        r.sys[i as usize]
    }
}

fn set_special(r: &mut Regs, i: u16, v: u64) {
    if i == 1 {
        return set_psw(r, v);
    }
    r.sys[i as usize] = if i as usize == PREFIX { v & 0x7fff_e000 } else { v };
    unit::sync(r)
}

functions!(Arch::S390x;
    branch_mode set_mask execute sla_value sla_over div_signed div_wide div_low put_bytes get_bytes count_bytes
    ss_op translate_test multiple load_apart move_long compare_long string_move string_compare search checksum translate_ext translate_two
    translate_find unicode pair_swap swap_store move_other cipher
    decimal_op zoned shift_decimal edit to_decimal to_binary test_decimal
    fp_two fp_one fp_fma fp_compare fp_class fp_to_int fp_from_int fp_convert fp_round take_cc fp_ext set_fpc get_fpc
    v_calc v_shift v_test v_get v_put v_swap v_mem v_gather vf_calc vf_compare
    clock facts load_psw control);

macro_rules! reg {
    ($c:expr, $i:expr) => {
        *$c.regs.r.get_unchecked_mut($i as usize)
    };
}
use reg;

type Res<T = ()> = Result<T, Fault>;

const EXECUTE: Fault = Fault::Trap(3);
const SPEC: Fault = Fault::Trap(6);
const SPECIAL: Fault = Fault::Trap(0x13);
const DECIMAL_OVERFLOW: Fault = Fault::Trap(10);
const DECIMAL_DIVIDE: Fault = Fault::Trap(11);
const fn data(dxc: u32) -> Fault {
    Fault::Trap(7 | dxc << 8)
}

const RAISE_SPEC: i64 = 0x1_0006;
const RAISE_TRAP: i64 = 0x1_ff07;

fn end(c: &mut Cpu, r: Res) -> bool {
    if let Err(f) = r {
        c.fault = Some(f);
        return true;
    }
    c.code_hit || c.noted
}

fn fail(c: &mut Cpu, f: Fault) -> bool {
    c.fault = Some(f);
    true
}

fn mask_of(c: &Cpu) -> u64 {
    addresses(c.regs.mode)
}

fn place(c: &Cpu, r: u8, d: i64) -> u64 {
    c.regs.r[r as usize].wrapping_add(d as u64) & mask_of(c)
}

fn address(c: &Cpu, r: u8) -> u64 {
    c.regs.r[r as usize] & mask_of(c)
}

fn put_address(c: &mut Cpu, r: u8, v: u64) {
    let m = mask_of(c);
    let d = &mut c.regs.r[r as usize];
    *d = if m == !0 { v } else { *d & !0xffff_ffff | v & m }
}

fn length(c: &Cpu, r: u8) -> u64 {
    let v = c.regs.r[r as usize];
    if mask_of(c) == !0 {
        v
    } else {
        v as u32 as u64
    }
}

fn put_length(c: &mut Cpu, r: u8, v: u64) {
    let wide = mask_of(c) == !0;
    let d = &mut c.regs.r[r as usize];
    *d = if wide { v } else { *d & !0xffff_ffff | v & 0xffff_ffff }
}

fn put_low(d: &mut u64, v: u32) {
    *d = *d & !0xffff_ffff | v as u64
}

fn number(b: &[u8]) -> u64 {
    b.iter().fold(0, |v, b| v << 8 | *b as u64)
}

fn read_num(c: &mut Cpu, at: u64, n: usize) -> Res<u64> {
    let mut b = [0; 8];
    c.read(at, &mut b[..n])?;
    Ok(number(&b[..n]))
}

fn write_num(c: &mut Cpu, at: u64, v: u64, n: usize) -> Res {
    c.write(at, &v.to_be_bytes()[8 - n..])
}

const T5: u8 = T0 + 5;
const T6: u8 = T0 + 6;
const T7: u8 = T0 + 7;
const TB: u8 = T0 + 14;

/// An instruction word. Bits are numbered from the left, as in the manual.
#[derive(Clone, Copy)]
struct I {
    w: u64,
    at: u64,
    next: u64,
}

impl I {
    fn b(&self, from: u32, n: u32) -> u32 {
        (self.w >> (48 - from - n)) as u32 & ((1u64 << n) - 1) as u32
    }

    fn s(&self, from: u32, n: u32) -> i64 {
        ((self.b(from, n) as i64) << (64 - n)) >> (64 - n)
    }

    fn r1(&self) -> u8 {
        self.b(8, 4) as u8
    }

    fn r2(&self) -> u8 {
        self.b(12, 4) as u8
    }

    fn there(&self, n: i64) -> u64 {
        self.at.wrapping_add((n * 2) as u64)
    }
}

#[derive(Clone, Copy)]
struct Ea {
    a: u8,
    b: u8,
    imm: i64,
}

#[derive(Clone, Copy, PartialEq)]
enum Val {
    R(u8),
    I(i64),
}

fn one(l: &mut Lifter, at: u64, n: usize) -> (u8, Done) {
    let len = [2u8, 4, 4, 6][l.raw[0] as usize >> 6];
    if n < len as usize {
        return (len, Done::NoRule);
    }
    let i = word(&l.raw[..len as usize], at, at.wrapping_add(len as u64) & addresses(l.mode));
    if l.mode & (CALL | NONE) != 0 {
        let (out, to) = match l.mode & (CALL | NONE) {
            CALL => (Out::Syscall, i.next),
            NONE => (Out::Unknown, i.next),
            _ => (Out::Halt, i.at),
        };
        l.mode &= !(CALL | NONE);
        return (len, Done::End(Term::Out(out, to), Flow::Jump));
    }
    (len, insn(l, i))
}

fn word(raw: &[u8], at: u64, next: u64) -> I {
    let mut b = [0; 8];
    b[2..2 + raw.len()].copy_from_slice(raw);
    I { w: u64::from_be_bytes(b), at, next }
}

pub(super) fn executed(raw: &[u8; 6]) -> Option<Op> {
    quick(word(raw, 0, 0))
}

fn insn(l: &mut Lifter, i: I) -> Done {
    match i.b(0, 8) {
        0x20..=0x3f | 0x60..=0x70 | 0x78..=0x7f | 0xb3 | 0xed => float(l, i),
        0xe6 | 0xe7 => vector(l, i),
        _ => general(l, i),
    }
}

fn invalid(l: &mut Lifter) -> Done {
    l.raise(1);
    Done::Break
}

fn spec(l: &mut Lifter) -> Done {
    l.raise(RAISE_SPEC);
    Done::Break
}

fn big(l: &mut Lifter, f: F, d: u8, a: u8, b: u8, imm: i64) -> Done {
    l.call_big(f.number(), d, a, b, imm);
    Done::Next
}

const fn zr(r: u32) -> u8 {
    if r == 0 {
        ZERO
    } else {
        r as u8
    }
}

impl Lifter {
    fn kernel(&self) -> bool {
        self.mode & mode::KERNEL != 0
    }

    fn narrow(&self) -> bool {
        self.mode & (A31 | A24) != 0
    }

    fn ea_in(&mut self, t: u8, x: u32, b: u32, d: i64) -> Ea {
        let (x, b) = (zr(x), zr(b));
        let (a, b) = if b == ZERO { (x, ZERO) } else { (b, x) };
        if !self.narrow() {
            return Ea { a, b, imm: d };
        }
        self.op(K::Lea, 8, t, a, b).imm = d;
        self.opi(K::And, 8, t, t, addresses(self.mode) as i64);
        Ea { a: t, b: ZERO, imm: 0 }
    }

    fn rx(&mut self, i: I) -> Ea {
        self.ea_in(TA, i.b(12, 4), i.b(16, 4), i.b(20, 12) as i64)
    }

    fn rxy(&mut self, i: I) -> Ea {
        self.ea_in(TA, i.b(12, 4), i.b(16, 4), long(i))
    }

    fn rs(&mut self, i: I) -> Ea {
        self.ea_in(TA, 0, i.b(16, 4), i.b(20, 12) as i64)
    }

    fn rsy(&mut self, i: I) -> Ea {
        self.ea_in(TA, 0, i.b(16, 4), long(i))
    }

    fn second(&mut self, i: I) -> Ea {
        self.ea_in(TB, 0, i.b(32, 4), i.b(36, 12) as i64)
    }

    fn whole(&mut self, e: Ea, t: u8) -> u8 {
        if e.b == ZERO && e.imm == 0 {
            return e.a;
        }
        self.op(K::Lea, 8, t, e.a, e.b).imm = e.imm;
        t
    }

    fn load_from(&mut self, sz: u8, signed: bool, d: u8, e: Ea) {
        self.read_at(sz, signed, d, e.a, e.b, 0, e.imm)
    }

    fn store_to(&mut self, sz: u8, v: u8, e: Ea) {
        self.write_at(sz, v, e.a, e.b, 0, e.imm, T4)
    }

    fn low(&mut self, d: u8, v: u8) {
        self.op(K::Merge32, 8, d, v, ZERO);
    }

    fn high(&mut self, d: u8, v: u8) {
        self.opi(K::Shl, 8, T4, v, 32);
        self.op(K::Mov, 4, d, d, ZERO);
        self.op(K::Or, 8, d, d, T4);
    }

    fn two(&mut self, k: K, sz: u8, d: u8, a: u8, b: Val) -> &mut Op {
        match b {
            Val::R(r) => self.op(k, sz, d, a, r),
            Val::I(v) => self.opi(k, sz, d, a, v),
        }
    }

    fn test(&mut self, cc: u8, sz: u8, d: u8, a: u8, b: Val) {
        self.two(K::Is, sz, d, a, b).c = cc
    }

    fn cc_from(&mut self, a: u8) {
        for (n, c) in CC.into_iter().enumerate() {
            self.is_imm(4, 1, c, a, n as i64)
        }
    }

    fn cc_const(&mut self, n: usize) {
        for (i, c) in CC.into_iter().enumerate() {
            self.movi(c, (i == n) as u64)
        }
    }

    fn cc_zero(&mut self, sz: u8, r: u8) {
        self.is_imm(4, sz, C0, r, 0);
        self.is_imm(5, sz, C1, r, 0);
        self.movi(C2, 0);
        self.movi(C3, 0);
    }

    fn cc_sign(&mut self, sz: u8, r: u8) {
        self.compare(true, sz, r, Val::I(0))
    }

    fn compare(&mut self, signed: bool, sz: u8, a: u8, b: Val) {
        self.test(4, sz, C0, a, b);
        self.test(if signed { 12 } else { 2 }, sz, C1, a, b);
        self.test(if signed { 15 } else { 7 }, sz, C2, a, b);
        self.movi(C3, 0);
    }

    fn cc_over(&mut self, sz: u8, r: u8, over: u8) {
        for (cc, c, t) in [(4, C0, T2), (12, C1, T3), (15, C2, T4)] {
            self.is_imm(cc, sz, t, r, 0);
            self.is(7, 1, c, t, over);
        }
        self.op(K::Mov, 8, C3, over, ZERO);
    }

    fn overflow(&mut self, over: u8) {
        if self.mode & FIXED != 0 {
            self.raise_if(over, 2)
        }
    }

    fn cc_carry(&mut self, sz: u8, r: u8, carry: u8) {
        self.is_imm(4, sz, T2, r, 0);
        self.is_imm(5, sz, T3, r, 0);
        self.is(7, 1, C0, T2, carry);
        self.is(7, 1, C1, T3, carry);
        self.op(K::And, 1, C2, T2, carry);
        self.op(K::And, 1, C3, T3, carry);
    }

    fn cond(&mut self, m: u32, t: u8) -> u8 {
        match self.cond_or_not(m, t) {
            (r, true) => r,
            (r, false) => {
                self.is_imm(4, 1, t, r, 0);
                t
            }
        }
    }

    fn cond_or_not(&mut self, m: u32, t: u8) -> (u8, bool) {
        let c = |bit: u32| CC[bit.leading_zeros() as usize - 28];
        // condition code 3 cannot occur after a comparison, so its mask bit is chosen for the
        // cheaper test
        let m = if m.count_ones() != 2 || !self.never_3() { m } else { m ^ 1 };
        match m.count_ones() {
            0 => (ZERO, true),
            4 => (ZERO, false),
            1 => (c(m), true),
            3 => (c(!m & 15), false),
            _ => {
                self.op(K::Or, 1, t, c(m & m.wrapping_neg()), c(m & (m - 1)));
                (t, true)
            }
        }
    }

    fn never_3(&self) -> bool {
        let last = self.ops.iter().rev().take(16).find(|o| o.d == C3 && o.is_int() || o.k == K::Big);
        last.is_some_and(|o| o.k == K::Movi && o.imm == 0)
    }

    fn jump_near(&mut self, (r, yes): (u8, bool), to: u64, next: u64) -> Done {
        let to = to & addresses(self.mode);
        let t = match (r, yes) {
            (ZERO, true) => Term::Jump(next),
            (ZERO, false) => Term::Jump(to),
            (r, true) => Term::IfReg(r, to, next),
            (r, false) => Term::IfReg(r, next, to),
        };
        Done::End(t, Flow::Jump)
    }

    fn jump_to(&mut self, r: u8, f: Flow) -> Done {
        if self.narrow() {
            self.opi(K::And, 8, NEXT, r, addresses(self.mode) as i64);
        } else if r != NEXT {
            self.op(K::Mov, 8, NEXT, r, ZERO);
        }
        Done::End(Term::Reg(NEXT), f)
    }
}

fn long(i: I) -> i64 {
    i.s(32, 8) << 12 | i.b(20, 12) as i64
}

#[cfg(test)]
mod tests;
