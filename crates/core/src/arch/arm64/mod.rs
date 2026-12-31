//! 64-bit ARM (AArch64) up to version 8.6, after the "Arm Architecture Reference Manual for
//! A-profile architecture" (DDI 0487). SVE, SME and memory tagging are not implemented.
//!
//! There are two exception levels, EL0 and EL1 (with [`mode::KERNEL`]), and the current stack
//! pointer is general register 31.

mod crypto;
mod fp;
mod handler;
mod lanes;
mod mem;
mod simd;
mod sys;
mod tables;
pub use handler::{handle, listens, ready};
pub use sys::numbered;
pub use tables::walk;

use super::tables::{as_before, forget};
use super::{gpr, mode, vr, Arch, Family, Slot, RR, RRR};
use crate::cpu::{reg::*, Regs};
use crate::ir::*;
use crate::lift::{Done, Lifter};
use crypto::*;
use fp::*;
use lanes::*;
use sys::*;

pub mod own {
    use super::mode;
    pub const SIGNED: u16 = mode::OWN;
    pub const TAG_LOW: u16 = mode::OWN << 1;
    pub const TAG_HIGH: u16 = mode::OWN << 2;
    pub const JUMP_LOW: u16 = mode::OWN << 3;
    pub const JUMP_HIGH: u16 = mode::OWN << 4;
}

/// Address of the last exclusive load and the value read. All bits set means no reservation.
const RES: u8 = X0;
const RES_V: u8 = X0 + 1;
const RES_W: u8 = X0 + 2;
const TPIDR: u8 = X0 + 3;
const TPIDRRO: u8 = X0 + 4;
const SP: u8 = gpr(31);

pub const HERE: Option<&'static Family> = Some(&FAMILY);
pub static FAMILY: Family = Family {
    arch: Arch::Arm64,
    name64: "arm64",
    name32: "",
    regs: &REGS,
    more: &MORE,
    sp: SP,
    ret: 0,
    link: gpr(30),
    args: &[0, 1, 2, 3, 4, 5, 6, 7],
    insn: (4, 4),
    flags,
    set_flags,
    special,
    set_special,
    enter: super::enter_plain,
    reset,
    one,
    funs: FUNS,
};

fn flags(r: &Regs) -> u64 {
    let f = |i: u8| r.r[i as usize] & 1;
    f(FN) << 31 | f(FZ) << 30 | f(FC) << 29 | f(FV) << 28
}

fn set_flags(r: &mut Regs, v: u64) {
    [(FN, 31), (FZ, 30), (FC, 29), (FV, 28)].into_iter().for_each(|(f, bit)| r.r[f as usize] = v >> bit & 1)
}

macro_rules! names {
    ($($n:expr => $s:expr,)*) => { [$(($n, $s)),*] };
}

const fn x(i: u8) -> Slot {
    Slot::R(gpr(i), 0, 64)
}

const fn v(i: u8) -> Slot {
    Slot::V(vr(i), 0, 16)
}

static REGS: [(&str, Slot); 68] = names! {
    "pc" => Slot::Pc,
    "x0" => x(0), "x1" => x(1), "x2" => x(2), "x3" => x(3), "x4" => x(4), "x5" => x(5), "x6" => x(6), "x7" => x(7),
    "x8" => x(8), "x9" => x(9), "x10" => x(10), "x11" => x(11), "x12" => x(12), "x13" => x(13), "x14" => x(14), "x15" => x(15),
    "x16" => x(16), "x17" => x(17), "x18" => x(18), "x19" => x(19), "x20" => x(20), "x21" => x(21), "x22" => x(22), "x23" => x(23),
    "x24" => x(24), "x25" => x(25), "x26" => x(26), "x27" => x(27), "x28" => x(28), "x29" => x(29), "x30" => x(30), "sp" => x(31),
    "nzcv" => Slot::Flags,
    "v0" => v(0), "v1" => v(1), "v2" => v(2), "v3" => v(3), "v4" => v(4), "v5" => v(5), "v6" => v(6), "v7" => v(7),
    "v8" => v(8), "v9" => v(9), "v10" => v(10), "v11" => v(11), "v12" => v(12), "v13" => v(13), "v14" => v(14), "v15" => v(15),
    "v16" => v(16), "v17" => v(17), "v18" => v(18), "v19" => v(19), "v20" => v(20), "v21" => v(21), "v22" => v(22), "v23" => v(23),
    "v24" => v(24), "v25" => v(25), "v26" => v(26), "v27" => v(27), "v28" => v(28), "v29" => v(29), "v30" => v(30), "v31" => v(31),
    "fpcr" => Slot::Special(FPCR), "fpsr" => Slot::Special(FPSR),
};

macro_rules! row {
    ($t:ident $at:ident $p:literal $slot:expr) => {{
        const N: [&str; 32] = [
            concat!($p, 0),
            concat!($p, 1),
            concat!($p, 2),
            concat!($p, 3),
            concat!($p, 4),
            concat!($p, 5),
            concat!($p, 6),
            concat!($p, 7),
            concat!($p, 8),
            concat!($p, 9),
            concat!($p, 10),
            concat!($p, 11),
            concat!($p, 12),
            concat!($p, 13),
            concat!($p, 14),
            concat!($p, 15),
            concat!($p, 16),
            concat!($p, 17),
            concat!($p, 18),
            concat!($p, 19),
            concat!($p, 20),
            concat!($p, 21),
            concat!($p, 22),
            concat!($p, 23),
            concat!($p, 24),
            concat!($p, 25),
            concat!($p, 26),
            concat!($p, 27),
            concat!($p, 28),
            concat!($p, 29),
            concat!($p, 30),
            concat!($p, 31),
        ];
        let mut i = 0;
        while i < 32 {
            $t[$at] = (
                N[i],
                match $slot {
                    0 => Slot::R(gpr(i as u8), 0, 32),
                    n => Slot::V(vr(i as u8), 0, n),
                },
            );
            $at += 1;
            i += 1;
        }
    }};
}

const PLAIN: [(&str, Slot); 14] = names! {
    "fp" => x(29), "lr" => x(30), "ip0" => x(16), "ip1" => x(17), "wsp" => Slot::R(SP, 0, 32), "xzr" => Slot::Zero, "wzr" => Slot::Zero,
    "n" => Slot::Flag(31), "z" => Slot::Flag(30), "c" => Slot::Flag(29), "v" => Slot::Flag(28),
    "pstate" => Slot::Special(PSTATE), "cpsr" => Slot::Special(PSTATE), "exclusive_addr" => Slot::R(RES, 0, 64),
};

const COUNT: usize = 6 * 32 + PLAIN.len() + ALL.len();
static MORE: [(&str, Slot); COUNT] = {
    let mut t = [("", Slot::Zero); COUNT];
    let mut at = 0;
    row!(t at "w" 0);
    row!(t at "q" 16);
    row!(t at "d" 8);
    row!(t at "s" 4);
    row!(t at "h" 2);
    row!(t at "b" 1);
    let mut i = 0;
    while i < PLAIN.len() {
        t[at] = PLAIN[i];
        at += 1;
        i += 1;
    }
    i = 0;
    while i < ALL.len() {
        t[at] = (ALL[i].name, Slot::Special(ALL[i].id));
        at += 1;
        i += 1;
    }
    t
};

functions!(Arch::Arm64;
    mrs mrs_time random msr msr_big daif eret allow as_user as_before forget sign auth strip sign_generic
    rbit crc32
    halving halving_sub rhadd qadd qsub qmixed vshl pairwise_best pairwise_add mul8 pmul8 qdmulh qrdmlah
    count qabs qneg addlp across_add across_long across_best shift_round qshl_imm qnarrow qdmull pmull8 dot mmla
    tbl tbx pick3 weave3
    f_two f_fused f_one f_compare f_flags f_to_int f_from_int f_js f_convert f_long f_narrow f_pair f_across f_estimate
    f_long_fused f_cadd f_cmla estimate_int bf_convert bf_narrow bf_dot bf_mmla bf_long
    sha1_hash sha1_h sha1_su0 sha1_su1 sha256_hash sha256_su0 sha256_su1 sha512_h sha512_h2 sha512_su0 sha512_su1 rol64
    sm3_ss1 sm3_tt sm3_partw1 sm3_partw2 sm4e sm4ekey);

fn rz(i: u32) -> u8 {
    if i == 31 {
        ZERO
    } else {
        gpr(i as u8)
    }
}

fn rs(i: u32) -> u8 {
    gpr(i as u8)
}

fn wz(i: u32) -> u8 {
    if i == 31 {
        TA
    } else {
        gpr(i as u8)
    }
}

const fn bits(w: u32, hi: u32, lo: u32) -> u32 {
    w >> lo & (((1u64 << (hi - lo + 1)) - 1) as u32)
}

const fn bit(w: u32, n: u32) -> bool {
    w >> n & 1 == 1
}

const fn signed(v: u32, n: u32) -> i64 {
    ((v << (32 - n)) as i32 >> (32 - n)) as i64
}

fn invalid(l: &mut Lifter) -> Done {
    l.raise(1);
    Done::Break
}

fn kernel(l: &Lifter) -> bool {
    l.mode & mode::KERNEL != 0
}

fn one(l: &mut Lifter, at: u64, n: usize) -> (u8, Done) {
    if n < 4 {
        return (4, Done::NoRule);
    }
    // instructions are little-endian regardless of the data byte order
    let w = u32::from_le_bytes([l.raw[0], l.raw[1], l.raw[2], l.raw[3]]);
    let done = match bits(w, 28, 25) {
        0b1000 | 0b1001 => immediate(l, w, at),
        0b1010 | 0b1011 => jump(l, w, at),
        0b0100 | 0b0110 | 0b1100 | 0b1110 => mem::memory(l, w, at),
        0b0101 | 0b1101 => register(l, w),
        0b0111 | 0b1111 => simd::simd(l, w),
        0b0010 => Done::NoRule,
        0b0000 if bit(w, 31) => Done::NoRule,
        _ => invalid(l),
    };
    (4, done)
}

fn cond(l: &mut Lifter, c: u32) -> (u8, bool) {
    let (r, not) = match c >> 1 {
        0 => (FZ, false),
        1 => (FC, false),
        2 => (FN, false),
        3 => (FV, false),
        4 => {
            l.opi(K::Xor, 8, T0, FZ, 1);
            l.op(K::And, 8, T0, T0, FC);
            (T0, false)
        }
        5 => {
            l.op(K::Xor, 8, T0, FN, FV);
            (T0, true)
        }
        6 => {
            l.op(K::Xor, 8, T0, FN, FV);
            l.op(K::Or, 8, T0, T0, FZ);
            (T0, true)
        }
        _ => {
            l.movi(T0, 1);
            return (T0, false);
        }
    };
    (r, not != (c & 1 == 1))
}

fn choose(l: &mut Lifter, sz: u8, d: u8, c: u32, yes: u8, no: u8) {
    let (r, not) = cond(l, c);
    let (yes, no) = if not { (no, yes) } else { (yes, no) };
    l.pick(sz, d, r, yes, no)
}

#[derive(Clone, Copy)]
enum By {
    R(u8),
    I(u64),
}

fn with(l: &mut Lifter, k: K, sz: u8, d: u8, a: u8, b: By, c: u8) {
    let o = match b {
        By::R(b) => l.op(k, sz, d, a, b),
        By::I(i) => l.opi(k, sz, d, a, i as i64),
    };
    o.c = c
}

#[allow(clippy::too_many_arguments)]
fn add_sub(l: &mut Lifter, sz: u8, sub: bool, f: bool, d: u8, a: u8, b: By) {
    let k = if sub { K::Sub } else { K::Add };
    if !f {
        return with(l, k, sz, d, a, b, 0);
    }
    let same = d == a || matches!(b, By::R(b) if b == d);
    let r = if same { T0 } else { d };
    with(l, k, sz, r, a, b, 0);
    if sub {
        with(l, K::Is, sz, FZ, a, b, 4);
        with(l, K::Is, sz, FC, a, b, 3);
        l.opi(K::Shr, sz, FN, r, sz as i64 * 8 - 1);
        with(l, K::Is, sz, FV, a, b, 12);
        l.op(K::Xor, 8, FV, FV, FN);
    } else {
        with(l, K::Carry, sz, FC, a, b, ZERO);
        with(l, K::Over, sz, FV, a, b, ZERO);
        l.opi(K::Shr, sz, FN, r, sz as i64 * 8 - 1);
        l.is_imm(4, sz, FZ, r, 0);
    }
    if same {
        l.op(K::Mov, 8, d, T0, ZERO);
    }
}

fn logic_flags(l: &mut Lifter, sz: u8, r: u8) {
    l.opi(K::Shr, sz, FN, r, sz as i64 * 8 - 1);
    l.is_imm(4, sz, FZ, r, 0);
    l.movi(FC, 0);
    l.movi(FV, 0);
}

fn mask_of(n: u32, s: u32, r: u32, wide: bool) -> Option<u64> {
    let kind = n << 6 | !s & 63;
    if kind < 2 {
        return None;
    }
    let size = 1u32 << kind.ilog2();
    let (s, r) = (s & (size - 1), r & (size - 1));
    if s == size - 1 {
        return None;
    }
    let run = (1u64 << (s + 1)) - 1;
    let all = if size == 64 { !0 } else { (1 << size) - 1 };
    let mut v = if r == 0 { run } else { (run >> r | run << (size - r)) & all };
    let mut n = size;
    while n < 64 {
        v |= v << n;
        n *= 2
    }
    Some(if wide { v } else { v as u32 as u64 })
}

fn immediate(l: &mut Lifter, w: u32, at: u64) -> Done {
    let wide = bit(w, 31);
    let sz = if wide { 8 } else { 4 };
    let size = sz as u32 * 8;
    let opc = bits(w, 30, 29);
    let (d, n) = (bits(w, 4, 0), bits(w, 9, 5));
    match bits(w, 25, 23) {
        0 | 1 => {
            let imm = signed(bits(w, 23, 5) << 2 | opc, 21);
            let v = if wide { (at & !4095).wrapping_add((imm << 12) as u64) } else { at.wrapping_add(imm as u64) };
            l.movi(wz(d), v)
        }
        2 => {
            let imm = (bits(w, 21, 10) as u64) << if bit(w, 22) { 12 } else { 0 };
            let (sub, f) = (opc & 2 != 0, opc & 1 != 0);
            let to = if f { wz(d) } else { rs(d) };
            if imm == 0 && !f && !sub {
                l.op(K::Mov, sz, to, rs(n), ZERO);
            } else {
                add_sub(l, sz, sub, f, to, rs(n), By::I(imm))
            }
        }
        3 if bits(w, 30, 20) == 0b00_1000_1110_0 => {
            let k = bits(w, 19, 18);
            let imm = if k & 1 == 1 { bits(w, 17, 10) as u64 } else { signed(bits(w, 17, 10), 8) as u64 };
            l.movi(T1, imm);
            best(l, sz, wz(d), rz(n), T1, k)
        }
        3 if wide && opc & 1 == 0 && !bit(w, 22) => return Done::NoRule,
        3 => return invalid(l),
        4 => {
            let big = bits(w, 22, 22);
            if !wide && big == 1 {
                return invalid(l);
            }
            let Some(m) = mask_of(big, bits(w, 15, 10), bits(w, 21, 16), wide) else { return invalid(l) };
            let to = if opc == 3 { wz(d) } else { rs(d) };
            if opc == 1 && n == 31 {
                l.movi(to, m)
            } else {
                l.opi([K::And, K::Or, K::Xor, K::And][opc as usize], sz, to, rz(n), m as i64);
            }
            if opc == 3 {
                logic_flags(l, sz, to)
            }
        }
        5 => {
            let shift = bits(w, 22, 21) * 16;
            if opc == 1 || shift >= size {
                return invalid(l);
            }
            let v = (bits(w, 20, 5) as u64) << shift;
            match opc {
                0 => l.movi(wz(d), !v & crate::cpu::mask(sz)),
                2 => l.movi(wz(d), v),
                _ => {
                    l.opi(K::And, sz, T0, rz(d), !(0xffff << shift));
                    l.opi(K::Or, sz, wz(d), T0, v as i64);
                }
            }
        }
        6 => {
            let (r, s) = (bits(w, 21, 16), bits(w, 15, 10));
            if opc == 3 || bit(w, 22) != wide || !wide && (r | s) & 32 != 0 {
                return invalid(l);
            }
            field(l, sz, opc, wz(d), rz(d), rz(n), r, s)
        }
        _ => {
            let (m, s) = (bits(w, 20, 16), bits(w, 15, 10));
            if opc != 0 || bit(w, 22) != wide || bit(w, 21) || !wide && s & 32 != 0 {
                return invalid(l);
            }
            if s == 0 {
                l.op(K::Mov, sz, wz(d), rz(m), ZERO);
            } else if n == m {
                l.opi(K::Ror, sz, wz(d), rz(n), s as i64);
            } else {
                l.opi(K::Shr, sz, T0, rz(m), s as i64);
                l.opi(K::Shl, sz, T1, rz(n), (size - s) as i64);
                l.op(K::Or, sz, wz(d), T0, T1);
            }
        }
    }
    Done::Next
}

fn best(l: &mut Lifter, sz: u8, d: u8, a: u8, b: u8, k: u32) {
    l.is([15, 7, 12, 2][k as usize], sz, T0, a, b);
    l.pick(sz, d, T0, a, b)
}

#[allow(clippy::too_many_arguments)]
fn field(l: &mut Lifter, sz: u8, k: u32, d: u8, old: u8, n: u8, r: u32, s: u32) {
    let size = sz as u32 * 8;
    let (len, from, to) = if s >= r { (s - r + 1, r, 0) } else { (s + 1, 0, size - r) };
    let mask = if len == 64 { !0 } else { (1u64 << len) - 1 };
    match k {
        0 if from == 0 && to == 0 && len < size && matches!(len, 8 | 16 | 32) => {
            l.op([K::Sext8, K::Sext16, K::Sext32][len as usize / 16], sz, d, n, ZERO);
        }
        0 if from + len == size => {
            l.opi(K::Sar, sz, d, n, from as i64);
        }
        0 => {
            l.opi(K::Shl, sz, T0, n, (size - from - len) as i64);
            l.opi(K::Sar, sz, d, T0, (size - len - to) as i64);
        }
        2 if from + len == size => {
            l.opi(K::Shr, sz, d, n, from as i64);
        }
        2 if to + len == size => {
            l.opi(K::Shl, sz, d, n, to as i64);
        }
        2 if from != 0 => {
            l.opi(K::Shr, sz, T0, n, from as i64);
            l.opi(K::And, sz, d, T0, mask as i64);
        }
        2 => {
            l.opi(K::And, sz, T0, n, mask as i64);
            l.opi(K::Shl, sz, d, T0, to as i64);
        }
        _ => {
            l.opi(if from != 0 { K::Shr } else { K::Shl }, sz, T0, n, (from + to) as i64);
            l.opi(K::And, sz, T0, T0, (mask << to) as i64);
            l.opi(K::And, sz, T1, old, !(mask << to) as i64);
            l.op(K::Or, sz, d, T0, T1);
        }
    }
}

fn jump(l: &mut Lifter, w: u32, at: u64) -> Done {
    let next = at.wrapping_add(4);
    let to = |imm: u32, n: u32| at.wrapping_add((signed(imm, n) << 2) as u64);
    match bits(w, 31, 29) {
        0 | 4 => {
            let to = to(bits(w, 25, 0), 26);
            if !bit(w, 31) {
                return Done::End(Term::Jump(to), Flow::Jump);
            }
            l.movi(gpr(30), next);
            Done::End(Term::Jump(to), Flow::Call)
        }
        1 | 5 => {
            let r = rz(bits(w, 4, 0));
            let (r, to) = if bit(w, 25) {
                l.opi(K::And, 8, T0, r, 1 << (bits(w, 31, 31) << 5 | bits(w, 23, 19)));
                (T0, to(bits(w, 18, 5), 14))
            } else if bit(w, 31) {
                (r, to(bits(w, 23, 5), 19))
            } else {
                l.op(K::Mov, 4, T0, r, ZERO);
                (T0, to(bits(w, 23, 5), 19))
            };
            let (yes, no) = if bit(w, 24) { (to, next) } else { (next, to) };
            Done::End(Term::IfReg(r, yes, no), Flow::Jump)
        }
        2 => {
            if bits(w, 25, 24) != 0 {
                return invalid(l);
            }
            let (c, to) = (bits(w, 3, 0), to(bits(w, 23, 5), 19));
            if c >= 14 {
                return Done::End(Term::Jump(to), Flow::Jump);
            }
            let (r, not) = cond(l, c);
            let (yes, no) = if not { (next, to) } else { (to, next) };
            Done::End(Term::IfReg(r, yes, no), Flow::Jump)
        }
        6 if bits(w, 25, 24) == 0 => exception(l, w, next),
        6 if bits(w, 25, 22) == 0b0100 => system(l, w, next),
        6 if bit(w, 25) => jump_reg(l, w, next),
        _ => invalid(l),
    }
}

/// The trap for SMC. EL2 and EL3 do not exist here, so the caller of the engine has to handle it.
const SMC: i64 = 13;

fn exception(l: &mut Lifter, w: u32, next: u64) -> Done {
    match (bits(w, 23, 21), bits(w, 4, 0)) {
        (0, 1) => Done::End(Term::Out(Out::Syscall, next), Flow::Jump),
        (0, 3) if kernel(l) => {
            l.movi(T0, 1);
            l.raise_if(T0, 0x1_0000 | SMC);
            Done::Break
        }
        (1, 0) => Done::End(Term::Out(Out::Int(3), next), Flow::Jump),
        _ => invalid(l),
    }
}

fn jump_reg(l: &mut Lifter, w: u32, next: u64) -> Done {
    let (opc, op2, op3, n, op4) = (bits(w, 24, 21), bits(w, 20, 16), bits(w, 15, 10), bits(w, 9, 5), bits(w, 4, 0));
    if op2 != 31 {
        return invalid(l);
    }
    let key = op3 & 1;
    match (opc, op3) {
        (0..=2, 0) if op4 == 0 => {
            l.op(K::Mov, 8, NEXT, rz(n), ZERO);
            leave(l, opc, next)
        }
        (0 | 1, 2 | 3) if op4 == 31 => signed_jump(l, rz(n), ZERO, key, opc, next),
        (2, 2 | 3) if op4 == 31 && n == 31 => signed_jump(l, gpr(30), SP, key, opc, next),
        (8 | 9, 2 | 3) => signed_jump(l, rz(n), rs(op4), key, opc & 1, next),
        (4, 0 | 2 | 3) if n == 31 && op4 == if op3 == 0 { 0 } else { 31 } && kernel(l) => {
            l.call_big(F::eret.number(), ZERO, ZERO, ZERO, if op3 == 0 { 0 } else { 1 + key as i64 }).im = true;
            Done::End(Term::Reg(NEXT), Flow::Ret)
        }
        _ => invalid(l),
    }
}

fn signed_jump(l: &mut Lifter, a: u8, by: u8, key: u32, k: u32, next: u64) -> Done {
    authenticate(l, NEXT, a, by, key);
    leave(l, k, next)
}

fn leave(l: &mut Lifter, k: u32, next: u64) -> Done {
    let (low, high) = (l.mode & own::JUMP_LOW != 0, l.mode & own::JUMP_HIGH != 0);
    if low || high {
        mem::drop_byte(l, NEXT, NEXT, low, high)
    }
    if k == 1 {
        l.movi(gpr(30), next)
    }
    Done::End(Term::Reg(NEXT), [Flow::Jump, Flow::Call, Flow::Ret][k as usize])
}

/// d = a without its signature if it is valid, otherwise an invalid address. `key`: 0 IA, 1 IB, 2
/// DA, 3 DB.
fn authenticate(l: &mut Lifter, d: u8, a: u8, by: u8, key: u32) {
    if l.mode & own::SIGNED != 0 {
        l.call(F::auth.number(), RRR, d, a, by, key as i64);
    } else if d != a {
        l.op(K::Mov, 8, d, a, ZERO);
    }
}

fn put_signature(l: &mut Lifter, d: u8, a: u8, by: u8, key: u32) {
    if l.mode & own::SIGNED != 0 {
        l.call(F::sign.number(), RRR, d, a, by, key as i64);
    } else if d != a {
        l.op(K::Mov, 8, d, a, ZERO);
    }
}

fn hint(l: &mut Lifter, n: u32, next: u64) -> Done {
    let (lr, x16, x17) = (gpr(30), gpr(16), gpr(17));
    let by = if n & 1 == 0 { ZERO } else { SP };
    match n {
        3 if kernel(l) => return Done::End(Term::Out(Out::Halt, next), Flow::Jump),
        7 => {
            l.call(F::strip.number(), RR, lr, lr, ZERO, 0);
        }
        8 | 10 => put_signature(l, x17, x17, x16, n >> 1 & 1),
        12 | 14 => authenticate(l, x17, x17, x16, n >> 1 & 1),
        24..=27 => put_signature(l, lr, lr, by, n >> 1 & 1),
        28..=31 => authenticate(l, lr, lr, by, n >> 1 & 1),
        // WFE returns at once, since another thread may have sent an event
        _ => {}
    }
    Done::Next
}

fn system(l: &mut Lifter, w: u32, next: u64) -> Done {
    let (op1, n, m, op2, t) = (bits(w, 18, 16), bits(w, 15, 12), bits(w, 11, 8), bits(w, 7, 5), bits(w, 4, 0));
    match (bit(w, 21), bits(w, 20, 19)) {
        (read, 2..) => move_system(l, read, bits(w, 19, 5) as u16, t),
        (false, 1) => maintain(l, op1, n, m, op2, t),
        (true, _) => invalid(l),
        _ if (op1, n, m) == (3, 1, 0) && op2 < 2 => Done::Next,
        _ if t != 31 => invalid(l),
        _ => match (op1, n) {
            (3, 2) => hint(l, m << 3 | op2, next),
            (3, 3) => {
                match op2 {
                    2 => l.movi(RES, !0),
                    1 if m & 3 == 2 => {}
                    4..=6 => {}
                    7 if m == 0 => {}
                    _ => return invalid(l),
                }
                Done::Next
            }
            (_, 4) => state(l, op1, m, op2),
            _ => invalid(l),
        },
    }
}

fn state(l: &mut Lifter, op1: u32, m: u32, op2: u32) -> Done {
    let set = |l: &mut Lifter, id: u16, bit: u32| {
        l.movi(T0, (m as u64 & 1) << bit);
        l.call_big(F::msr_big.number(), ZERO, T0, ZERO, id as i64);
    };
    match (op1, op2) {
        (0, 0) if m == 0 => {
            l.opi(K::Xor, 8, FC, FC, 1);
        }
        (0, 1) if m == 0 => {
            l.op(K::Or, 8, T0, FC, FZ);
            l.opi(K::Xor, 8, T1, FC, 1);
            l.op(K::And, 8, FV, T1, FZ);
            l.opi(K::Xor, 8, FN, T0, 1);
            l.op(K::And, 8, FZ, FZ, FC);
            l.op(K::Mov, 8, FC, T0, ZERO);
        }
        (0, 2) if m == 0 => {
            l.op(K::Or, 8, FZ, FZ, FV);
            l.opi(K::Xor, 8, T0, FV, 1);
            l.op(K::And, 8, FC, FC, T0);
            l.movi(FN, 0);
            l.movi(FV, 0);
        }
        (0, 3) if kernel(l) => set(l, UAO, 23),
        (0, 4) if kernel(l) => set(l, PAN, 22),
        (0, 5) if kernel(l) => set(l, SPSEL, 0),
        (3, 1) => set(l, SSBS, 12),
        (3, 2) => set(l, DIT, 24),
        (3, 6 | 7) => {
            allowed(l, 9);
            l.call(F::daif.number(), 0, ZERO, ZERO, ZERO, (m | (op2 & 1) << 4) as i64);
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn maintain(l: &mut Lifter, op1: u32, n: u32, m: u32, op2: u32, t: u32) -> Done {
    match (op1, n, m, op2) {
        (3, 7, 4, 1) => {
            allowed(l, 14);
            l.opi(K::And, 8, TA, rz(t), !63);
            let a = mem::clean(l, mem::At::plain(TA));
            simd::zero(l, V0);
            for i in 0..4 {
                let o = l.op(K::VStore, 16, V0, a.a, ZERO);
                (o.c, o.imm) = (16, i * 16);
            }
        }
        (3, 7, 5, 1) | (3, 7, 10..=14, 1) => allowed(l, 26),
        (3, 7, 3, 4 | 5 | 7) => {}
        (0, 7, 1 | 5, 0) | (0, 7, 6 | 10 | 14, 2) | (0, 7, 6, 1) if kernel(l) => {}
        (0, 8, 1 | 3 | 7, 0..=3 | 5 | 7) | (0, 8, 2 | 5 | 6, 1 | 3 | 5 | 7) if kernel(l) => {
            l.call_big(F::forget.number(), ZERO, ZERO, ZERO, 0).im = true;
            return Done::Break;
        }
        (0, 7, 8, 0..=3) | (0, 7, 9, 0..=1) if kernel(l) => {
            l.call_big(F::msr_big.number(), ZERO, rz(t), ZERO, (TRANSLATE as u32 | (m & 1) << 3 | op2) as i64);
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn allowed(l: &mut Lifter, bit: i64) {
    if !kernel(l) {
        l.call(F::allow.number(), 0, ZERO, ZERO, ZERO, bit).im = true;
    }
}

fn move_system(l: &mut Lifter, read: bool, id: u16, t: u32) -> Done {
    let user = id >> 11 & 7 == 3;
    // Linux emulates reads of the ID registers for user programs
    let asks = read && id >> 7 == MIDR_EL1 >> 7;
    if !user && !kernel(l) && !asks {
        return invalid(l);
    }
    let Some(r) = find(id) else {
        if !(asks && id & 0x7f >= 8 && id & 0x7f < 64) {
            return invalid(l);
        }
        l.movi(wz(t), 0);
        return Done::Next;
    };
    if read {
        match r.how {
            _ if id == NZCV => {
                l.opi(K::Shl, 8, T0, FN, 31);
                for (f, s) in [(FZ, 30), (FC, 29), (FV, 28)] {
                    l.opi(K::Shl, 8, T1, f, s);
                    l.op(K::Or, 8, T0, T0, T1);
                }
                l.op(K::Mov, 8, wz(t), T0, ZERO);
            }
            _ if id == TPIDR_EL0 => {
                l.op(K::Mov, 8, wz(t), TPIDR, ZERO);
            }
            _ if id == TPIDRRO_EL0 => {
                l.op(K::Mov, 8, wz(t), TPIDRRO, ZERO);
            }
            How::Write => return invalid(l),
            How::Random => {
                l.call_big(F::random.number(), wz(t), ZERO, ZERO, 0);
                return Done::Alone;
            }
            How::Time => {
                l.call_big(F::mrs_time.number(), wz(t), ZERO, ZERO, id as i64);
                return Done::Alone;
            }
            _ if id == SP_EL0 => {
                l.call_big(F::mrs.number(), wz(t), ZERO, ZERO, id as i64);
            }
            _ => {
                l.call(F::mrs.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), wz(t), ZERO, ZERO, id as i64).im =
                    !kernel(l)
            }
        }
        return Done::Next;
    }
    match r.how {
        How::Read | How::Random => return invalid(l),
        How::Time if r.mask == 0 => return invalid(l),
        _ if id == NZCV => {
            for (f, s) in [(FN, 31), (FZ, 30), (FC, 29), (FV, 28)] {
                l.opi(K::Shr, 8, T0, rz(t), s);
                l.opi(K::And, 8, f, T0, 1);
            }
        }
        _ if id == TPIDR_EL0 => {
            l.op(K::Mov, 8, TPIDR, rz(t), ZERO);
        }
        _ if id == TPIDRRO_EL0 => {
            if !kernel(l) {
                return invalid(l);
            }
            l.op(K::Mov, 8, TPIDRRO, rz(t), ZERO);
        }
        _ if [SCTLR_EL1, TCR_EL1, TTBR0_EL1, TTBR1_EL1].contains(&id) => {
            l.call_big(F::msr_big.number(), ZERO, rz(t), ZERO, id as i64).im = true;
            return Done::Break;
        }
        How::Time => {
            l.call_big(F::msr_big.number(), ZERO, rz(t), ZERO, id as i64);
            return Done::Alone;
        }
        How::State => {
            l.call_big(F::msr_big.number(), ZERO, rz(t), ZERO, id as i64);
        }
        _ => {
            l.call(F::msr.number(), arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, rz(t), ZERO, id as i64).im =
                !kernel(l)
        }
    }
    Done::Next
}

fn shifted(l: &mut Lifter, sz: u8, t: u8, r: u8, kind: u32, n: u32) -> u8 {
    if n == 0 || r == ZERO {
        return r;
    }
    l.opi([K::Shl, K::Shr, K::Sar, K::Ror][kind as usize], sz, t, r, n as i64);
    t
}

fn extended(l: &mut Lifter, t: u8, r: u8, kind: u32, n: u32) -> u8 {
    let from = 1u8 << (kind & 3);
    let mut now = r;
    if from < 8 {
        l.extend(from, kind & 4 != 0, t, r);
        now = t
    }
    if n != 0 {
        l.opi(K::Shl, 8, t, now, n as i64);
        now = t
    }
    now
}

fn register(l: &mut Lifter, w: u32) -> Done {
    let wide = bit(w, 31);
    let sz = if wide { 8 } else { 4 };
    let size = sz as u32 * 8;
    let (opc, m, imm6, n, d) = (bits(w, 30, 29), bits(w, 20, 16), bits(w, 15, 10), bits(w, 9, 5), bits(w, 4, 0));
    match (bit(w, 28), bits(w, 24, 21)) {
        (false, 0..=7) => {
            if imm6 >= size {
                return invalid(l);
            }
            let mut b = shifted(l, sz, T1, rz(m), bits(w, 23, 22), imm6);
            let alone = opc == 1 && n == 31;
            if bit(w, 21) {
                let to = if alone { wz(d) } else { T1 };
                l.op(K::Not, sz, to, b, ZERO);
                b = to
            } else if alone {
                l.op(K::Mov, sz, wz(d), b, ZERO);
            }
            if !alone {
                l.op([K::And, K::Or, K::Xor, K::And][opc as usize], sz, wz(d), rz(n), b);
            }
            if opc == 3 {
                logic_flags(l, sz, wz(d))
            }
        }
        (false, op) => {
            let (sub, f) = (opc & 2 != 0, opc & 1 != 0);
            if op & 1 == 0 {
                let kind = bits(w, 23, 22);
                if kind == 3 || imm6 >= size {
                    return invalid(l);
                }
                if !sub && !f && kind == 0 && imm6 < 4 {
                    l.op(K::Lea, sz, wz(d), rz(n), rz(m)).c = imm6 as u8;
                    return Done::Next;
                }
                let b = shifted(l, sz, T1, rz(m), kind, imm6);
                add_sub(l, sz, sub, f, wz(d), rz(n), By::R(b))
            } else {
                let (kind, by) = (bits(w, 15, 13), bits(w, 12, 10));
                if bits(w, 23, 22) != 0 || by > 4 {
                    return invalid(l);
                }
                let b = extended(l, T1, rz(m), kind, by);
                add_sub(l, sz, sub, f, if f { wz(d) } else { rs(d) }, rs(n), By::R(b))
            }
        }
        (_, 0) => return carry_flags(l, w, sz),
        (_, 2) => {
            if opc & 1 == 0 || bit(w, 10) || bit(w, 4) {
                return invalid(l);
            }
            compare_if(l, sz, opc & 2 != 0, w)
        }
        (_, 4) => {
            if opc & 1 == 1 || bit(w, 11) {
                return invalid(l);
            }
            let (k, c) = (opc & 2 | bits(w, 10, 10), bits(w, 15, 12));
            if n == 31 && m == 31 && (k == 1 || k == 2) && c < 14 {
                let (r, not) = cond(l, c);
                match (k, not) {
                    (1, true) => l.op(K::Mov, sz, wz(d), r, ZERO),
                    (1, false) => l.opi(K::Xor, sz, wz(d), r, 1),
                    (_, true) => l.op(K::Sub, sz, wz(d), ZERO, r),
                    _ => l.opi(K::Sub, sz, wz(d), r, 1),
                };
                return Done::Next;
            }
            let no = if k == 0 { rz(m) } else { T2 };
            match k {
                0 => {}
                1 => _ = l.opi(K::Add, sz, T2, rz(m), 1),
                2 => _ = l.op(K::Not, sz, T2, rz(m), ZERO),
                _ => _ = l.op(K::Sub, sz, T2, ZERO, rz(m)),
            }
            choose(l, sz, wz(d), c, rz(n), no)
        }
        (_, 6) => {
            return match opc {
                0 => two(l, w, sz),
                2 => single(l, w, sz),
                _ => invalid(l),
            }
        }
        (_, 8..=15) if opc == 0 => return three(l, w, sz),
        _ => return invalid(l),
    }
    Done::Next
}

fn carry_flags(l: &mut Lifter, w: u32, sz: u8) -> Done {
    let (opc, m, n, d) = (bits(w, 30, 29), bits(w, 20, 16), bits(w, 9, 5), bits(w, 4, 0));
    let flag = |l: &mut Lifter, f: u8, r: u8, bit: i64| {
        l.opi(K::Shr, 8, T1, r, bit);
        l.opi(K::And, 8, f, T1, 1);
    };
    match bits(w, 15, 10) {
        0 => {
            let (sub, f) = (opc & 2 != 0, opc & 1 != 0);
            let mut b = rz(m);
            if sub {
                l.op(K::Not, sz, T1, b, ZERO);
                b = T1
            }
            l.op(K::Add, sz, T0, rz(n), b);
            l.op(K::Add, sz, T0, T0, FC);
            if f {
                l.op(K::Over, sz, FV, rz(n), b).c = FC;
                l.op(K::Carry, sz, FC, rz(n), b).c = FC;
                l.opi(K::Shr, sz, FN, T0, sz as i64 * 8 - 1);
                l.is_imm(4, sz, FZ, T0, 0);
            }
            l.op(K::Mov, 8, wz(d), T0, ZERO);
        }
        k if k & 31 == 1 && sz == 8 && opc == 1 && !bit(w, 4) => {
            l.opi(K::Ror, 8, T0, rz(n), bits(w, 20, 15) as i64);
            for (f, i) in [(FN, 3), (FZ, 2), (FC, 1), (FV, 0)] {
                if bit(w, i) {
                    flag(l, f, T0, i as i64)
                }
            }
        }
        k @ (2 | 18) if sz == 4 && opc == 1 && m == 0 && d == 13 => {
            let bytes = 1 + (k >> 4) as u8;
            let top = bytes as i64 * 8;
            l.is_imm(4, bytes, FZ, rz(n), 0);
            l.opi(K::Shr, 8, T0, rz(n), 1);
            l.op(K::Xor, 8, T0, T0, rz(n));
            flag(l, FV, T0, top - 1);
            flag(l, FN, rz(n), top - 1);
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn compare_if(l: &mut Lifter, sz: u8, sub: bool, w: u32) {
    let (m, c, n, no) = (bits(w, 20, 16), bits(w, 15, 12), rz(bits(w, 9, 5)), bits(w, 3, 0));
    let b = if bit(w, 11) { By::I(m as u64) } else { By::R(rz(m)) };
    let (r, not) = cond(l, c);
    l.opi(K::Xor, 8, T4, r, not as i64);
    l.opi(K::Xor, 8, T3, T4, 1);
    let put = |l: &mut Lifter, f: u8, i: u32| {
        if bit(no, i) {
            l.op(K::Or, 8, f, T0, T3);
        } else {
            l.op(K::And, 8, f, T0, T4);
        }
    };
    with(l, if sub { K::Sub } else { K::Add }, sz, T1, n, b, 0);
    l.is_imm(4, sz, T0, T1, 0);
    put(l, FZ, 2);
    if sub {
        with(l, K::Is, sz, T0, n, b, 3);
    } else {
        with(l, K::Carry, sz, T0, n, b, ZERO);
    }
    put(l, FC, 1);
    l.opi(K::Shr, sz, T2, T1, sz as i64 * 8 - 1);
    if sub {
        with(l, K::Is, sz, T0, n, b, 12);
        l.op(K::Xor, 8, T0, T0, T2);
    } else {
        with(l, K::Over, sz, T0, n, b, ZERO);
    }
    put(l, FV, 0);
    l.op(K::Mov, 8, T0, T2, ZERO);
    put(l, FN, 3);
}

fn two(l: &mut Lifter, w: u32, sz: u8) -> Done {
    let (d, n, m) = (wz(bits(w, 4, 0)), rz(bits(w, 9, 5)), rz(bits(w, 20, 16)));
    match bits(w, 15, 10) {
        2 => _ = l.op(K::DivU, sz, d, n, m),
        3 => _ = l.op(K::DivS, sz, d, n, m),
        8 => _ = l.op(K::Shl, sz, d, n, m),
        9 => _ = l.op(K::Shr, sz, d, n, m),
        10 => _ = l.op(K::Sar, sz, d, n, m),
        11 => _ = l.op(K::Ror, sz, d, n, m),
        12 if sz == 8 => _ = l.call(F::sign_generic.number(), RRR, d, n, rs(bits(w, 20, 16)), 0),
        k @ 16..=23 if (k & 3 == 3) == (sz == 8) => _ = l.call(F::crc32.number(), RRR, d, n, m, k as i64 & 7),
        k @ 24..=27 => best(l, sz, d, n, m, k & 3),
        0 | 4 | 5 if sz == 8 => return Done::NoRule,
        _ => return invalid(l),
    };
    Done::Next
}

fn single(l: &mut Lifter, w: u32, sz: u8) -> Done {
    let (k, op2, i) = (bits(w, 15, 10), bits(w, 20, 16), bits(w, 9, 5));
    let (d, n) = (wz(bits(w, 4, 0)), rz(i));
    if op2 == 1 && sz == 8 {
        let p = rz(bits(w, 4, 0));
        match k {
            0..=3 => put_signature(l, d, p, rs(i), k),
            4..=7 => authenticate(l, d, p, rs(i), k & 3),
            8..=11 if i == 31 => put_signature(l, d, p, ZERO, k & 3),
            12..=15 if i == 31 => authenticate(l, d, p, ZERO, k & 3),
            16 | 17 if i == 31 => _ = l.call(F::strip.number(), RR, d, p, ZERO, k as i64 & 1),
            _ => return invalid(l),
        }
        return Done::Next;
    }
    if op2 != 0 {
        return invalid(l);
    }
    match k {
        0 => l.call(F::rbit.number(), RR, d, n, ZERO, 0).sz = sz,
        1 => {
            let m = 0x00ff_00ff_00ff_00ff;
            l.opi(K::Shr, sz, T0, n, 8);
            l.opi(K::And, sz, T0, T0, m);
            l.opi(K::And, sz, T1, n, m);
            l.opi(K::Shl, sz, T1, T1, 8);
            l.op(K::Or, sz, d, T0, T1);
        }
        2 if sz == 8 => {
            l.op(K::Bswap, 8, T0, n, ZERO);
            l.opi(K::Ror, 8, d, T0, 32);
        }
        2 => l.swap(4, d, n),
        3 if sz == 8 => l.swap(8, d, n),
        4 => l.pure(Pure::Lzcnt, sz, d, n, ZERO).fl = 0,
        5 => {
            l.opi(K::Sar, sz, T0, n, sz as i64 * 8 - 1);
            l.op(K::Xor, sz, T0, T0, n);
            l.pure(Pure::Lzcnt, sz, T0, T0, ZERO).fl = 0;
            l.opi(K::Sub, sz, d, T0, 1);
        }
        6 => l.pure(Pure::Tzcnt, sz, d, n, ZERO).fl = 0,
        7 => l.pure(Pure::Popcnt, sz, d, n, ZERO).fl = 0,
        8 => {
            l.op(K::Sub, sz, T0, ZERO, n);
            l.is_imm(12, sz, T1, n, 0);
            l.pick(sz, d, T1, T0, n)
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn three(l: &mut Lifter, w: u32, sz: u8) -> Done {
    let (d, n, m, a) = (wz(bits(w, 4, 0)), rz(bits(w, 9, 5)), rz(bits(w, 20, 16)), rz(bits(w, 14, 10)));
    let sub = bit(w, 15);
    match bits(w, 23, 21) {
        0 if a == ZERO && !sub => _ = l.op(K::Mul, sz, d, n, m),
        0 => {
            l.op(K::Mul, sz, T0, n, m);
            l.op(if sub { K::Sub } else { K::Add }, sz, d, a, T0);
        }
        k @ (1 | 5) if sz == 8 => {
            l.extend(4, k == 1, T0, n);
            l.extend(4, k == 1, T1, m);
            l.op(K::Mul, 8, T0, T0, T1);
            l.op(if sub { K::Sub } else { K::Add }, 8, d, a, T0);
        }
        k @ (2 | 6) if sz == 8 && !sub => _ = l.op(if k == 2 { K::MulhS } else { K::MulhU }, 8, d, n, m),
        _ => return invalid(l),
    }
    Done::Next
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{Access, Cpu, Exit, Fault};
    use crate::mem::{Mem, R, W, X};

    const CODE: u64 = 0x1_0000;
    const DATA: u64 = 0x10_0000;
    const END: u64 = DATA + 0x1000;

    fn run(mode: u16, code: &[u32], at: u64, set: impl FnOnce(&mut Cpu)) -> (Box<Cpu>, Exit) {
        let mut m = Mem::new();
        m.map_zero(CODE, 0x1000, R | X);
        m.map_zero(DATA, 0x1000, R | W);
        let mut c = Cpu::new(m);
        c.regs = Regs { arch: Arch::Arm64, bits: 64, mode, pc: CODE, ..Default::default() };
        reset(&mut c.regs);
        c.regs.r[SP as usize] = 0x5550;
        let bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
        c.poke(CODE, &bytes);
        c.poke(DATA, &std::array::from_fn::<u8, 128, _>(|i| i as u8 + 1));
        c.regs.r[gpr(0) as usize] = at;
        set(&mut c);
        let e = c.run(c.icount + code.len() as u64);
        (c, e)
    }

    fn x(c: &Cpu, i: u8) -> u64 {
        c.regs.r[gpr(i) as usize]
    }

    #[test]
    fn a_reservation_lasts_until_a_store() {
        // ldxr, add, stxr twice; ldxr, clrex, stxr; ldxr, another store, stxr; ldxr, stxr elsewhere;
        // ldaxp, stlxp
        let code = [
            0xc85f_7c01,
            0x9100_0421,
            0xc802_7c01,
            0xc803_7c01,
            0xc85f_7c01,
            0xd503_3f5f,
            0xc804_7c01,
            0xc85f_7c01,
            0xf900_0005,
            0xc806_7c01,
            0xc85f_7c01,
            0xc807_7d01,
            0xc87f_a809,
            0xc82b_a40a,
        ];
        let (c, e) = run(0, &code, DATA, |c| {
            c.regs.r[gpr(5) as usize] = 77;
            c.regs.r[gpr(8) as usize] = DATA + 8;
            c.poke(DATA, &[9, 0, 0, 0, 0, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0]);
        });
        assert_eq!(e, Exit::Limit);
        assert_eq!([2, 3, 4, 6, 7, 11].map(|i| x(&c, i)), [0, 1, 1, 1, 1, 0]);
        let mut now = [0; 16];
        c.peek(DATA, &mut now);
        assert_eq!((now[0], now[8]), (11, 77));
    }

    #[test]
    fn a_fault_leaves_everything_as_it_was() {
        let all = [
            (0xa9bf_8801, END, true),
            (0xa9ff_8801, END, false),
            (0xf840_8401, END - 4, false),
            (0x4cdf_8000, END - 16, false),
            (0xad00_0400, END - 16, true),
            (0x0c9f_0000, END - 24, true),
            (0x4822_7c04, END, false),
            (0xf8e1_8002, END, false),
        ];
        for (w, at, write) in all {
            for mode in [0, mode::BIG] {
                let fill = |c: &mut Cpu| {
                    (1..31).for_each(|i| c.regs.r[gpr(i) as usize] = 0x1111 * i as u64);
                    (0..32).for_each(|i| c.regs.v[vr(i) as usize].0[0] = 0x2222 * i as u64);
                };
                let (c, e) = run(mode, &[w], at, fill);
                assert!(
                    matches!(e, Exit::Fault(Fault::Page { at: END, access, .. }) if (access == Access::Write) == write),
                    "{w:x} {e:?}"
                );
                assert_eq!((x(&c, 0), c.regs.pc), (at, CODE), "{w:x}");
                assert!((1..31).all(|i| x(&c, i) == 0x1111 * i as u64), "{w:x}");
                assert!((0..32).all(|i| c.regs.v[vr(i) as usize].0[0] == 0x2222 * i as u64), "{w:x}");
                let mut now = [0; 64];
                c.peek(END - 64, &mut now);
                assert_eq!(now, [0; 64], "{w:x}");
            }
        }
    }

    #[test]
    fn levels_have_their_own_stack_and_rights() {
        let code = [0xd500_40bf, 0x9100_03e1, 0xd518_4020, 0xd518_401f, 0xd69f_03e0, 0xd538_1002];
        let slot = |n: &str| FAMILY.slot(n).unwrap();
        let (c, e) = run(mode::KERNEL, &code, CODE + 20, |c| c.regs.write_slot(slot("sp_el0"), 0x7770));
        assert_eq!((e, c.regs.pc), (Exit::Fault(Fault::Invalid), CODE + 20));
        assert_eq!((x(&c, 1), c.regs.r[SP as usize], c.regs.mode & mode::KERNEL), (0x7770, 0x7770, 0));
        assert_eq!(c.regs.read_slot(slot("sp_el1")), 0x5550);
    }

    #[test]
    fn data_can_change_its_byte_order() {
        let (c, e) = run(mode::KERNEL, &[0xb940_00a4, 0xd518_1003, 0xb940_00a6], 0, |c| {
            c.regs.r[gpr(3) as usize] = 0x30d0_0800 | 1 << 25;
            c.regs.r[gpr(5) as usize] = DATA;
        });
        assert_eq!((e, x(&c, 4), x(&c, 6)), (Exit::Limit, 0x0403_0201, 0x0102_0304));
    }

    #[test]
    fn signatures_are_those_of_the_manual() {
        let key = |i: u64| (0x1111_1111_1111_1111 * (2 * i + 2), 0x1111_1111_1111_1111 * (2 * i + 1));
        assert_eq!(crypto::qarma(0x1234_5678_9000, 0x55, key(0)) >> 48 & 0xff7f, 0x182a);
        assert_eq!(crypto::qarma(0x1234_5678_9000, 0, key(0)) >> 48 & 0xff7f, 0x143e);
        assert_eq!(crypto::qarma(0x1234_5678_9000, 0x55, key(2)) >> 48 & 0xff7f, 0x7650);
    }

    #[test]
    fn newer_instructions_calculate_right() {
        let (c, e) = run(0, &[0x4f62_f020, 0x0e85_9c83, 0x11c3_f421, 0x9ac3_6c42, 0xdac0_1c84], 0, |c| {
            let mut v = |i: u8, v: u64| c.regs.v[vr(i) as usize].0 = [v, v, 0, 0];
            v(0, 0x3f00_0000_3f00_0000);
            v(1, 0x4040_3f80_4040_3f80);
            v(2, 0x4080_4000_0000_0000);
            v(3, 100 << 32 | 100);
            v(4, 0xc8c8_c8c8_c8c8_c8c8);
            v(5, 0xfdfd_fdfd_fdfd_fdfd);
            c.regs.r[gpr(1) as usize] = 0xffff_fff6;
            c.regs.r[gpr(2) as usize] = !0;
            c.regs.r[gpr(3) as usize] = 5;
            c.regs.r[gpr(4) as usize] = 0xff_00ff;
        });
        assert_eq!(e, Exit::Limit);
        assert_eq!(c.regs.v[vr(0) as usize].0, [0x4168_0000_4168_0000, 0x4168_0000_4168_0000, 0, 0]);
        assert_eq!(c.regs.v[vr(3) as usize].0, [0xffff_f704_ffff_f704, 0, 0, 0]);
        assert_eq!([1, 2, 4].map(|i| x(&c, i)), [0xffff_fffd, 5, 16]);
    }
}
