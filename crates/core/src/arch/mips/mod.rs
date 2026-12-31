//! MIPS, 32 and 64 bit: MIPS I to MIPS32/64 Release 6 with floating point, DSP, MSA, microMIPS and
//! MIPS16e, after "MIPS Architecture For Programrs", volumes I to IV.
//!
//! Bit 0 of a code address selects microMIPS or MIPS16e as on the processor. Bit 1 marks a delay
//! slot in standard code, see [`super::Arch::slot_tag`].

mod cp0;
mod dsp;
mod extra;
mod fpu;
mod handler;
mod micro;
mod msa;
mod short;
mod tables;
mod words;

use super::{arg, gpr, mode, vr, Arch, Family, Slot, RR, RRR};
use crate::cpu::{reg::*, Access, Cpu, Fault, Regs};
use crate::ir::*;
use crate::lift::{Done, Lifter};

/// Features as bits of [`crate::cpu::Profile::feat`]. 0 is Release 5 with DSP, MSA and microMIPS.
pub mod feat {
    pub const R6: u64 = 1;
    pub const MIPS16: u64 = 2;
    pub const LOONGSON_E: u64 = 4;
    pub const LOONGSON_F: u64 = 8;
    pub const VR54: u64 = 16;
    pub const FIXED: u64 = 32;
}

pub mod own {
    use super::mode::OWN;
    pub const FR: u16 = OWN;
    pub const NO_FP: u16 = OWN << 1;
    pub const DSP: u16 = OWN << 2;
    pub const MSA: u16 = OWN << 3;
    pub const FORBID: u16 = OWN << 4;
    pub const LOOSE: u16 = OWN << 5;
    pub const USER: u16 = OWN << 6;
    pub const SUPER: u16 = OWN << 7;
}

const HI: u8 = X0;
const LO: u8 = X0 + 1;
/// Address of the last load-linked and the value read. All bits set means no reservation.
const LL: u8 = X0 + 2;
const LL_V: u8 = X0 + 3;
const FCC: u8 = X0 + 4;
const COND: u8 = FN;
const T5: u8 = T4 + 1;

mod why {
    pub const INVALID: i64 = 1;
    pub const OVERFLOW: i64 = 2;
    pub const ALIGN: i64 = 5;
    pub const NO_UNIT: i64 = 0x1_000b;
    pub const TRAP: i64 = 0x1_000d;
    pub const NO_MSA: i64 = 0x1_0015;
    pub const NO_DSP: i64 = 0x1_001a;
}

const FP_TRAP: Fault = Fault::Trap(15);
const MSA_TRAP: Fault = Fault::Trap(14);

pub const HERE: Option<&'static Family> = Some(&FAMILY);
pub static FAMILY: Family = Family {
    arch: Arch::Mips,
    name64: "mips64",
    name32: "mips",
    regs: &REGS,
    more: &MORE,
    sp: gpr(29),
    ret: 2,
    link: gpr(31),
    args: &[4, 5, 6, 7],
    // the longest instruction has 4 bytes, but a compact branch also looks at the next one
    insn: (2, 8),
    flags: super::no_flags,
    set_flags: super::set_no_flags,
    special: cp0::special,
    set_special: cp0::set_special,
    enter: |r, at| {
        r.mode &= !(own::FORBID | mode::DELAY);
        r.pc = if at & 1 == 0 { at & !2 } else { at };
        if r.bits == 32 {
            r.pc = r.pc as u32 as u64
        }
    },
    reset: cp0::reset,
    one,
    funs: FUNS,
};

macro_rules! names {
    ($($n:expr => $s:expr,)*) => { [$(($n, $s)),*] };
}

const fn x(i: u8) -> Slot {
    if i == 0 {
        Slot::Zero
    } else {
        Slot::R(gpr(i), 0, 64)
    }
}

const fn f(i: u16) -> Slot {
    Slot::Special(cp0::F + i)
}

const fn w(i: u8) -> Slot {
    Slot::V(vr(i), 0, 16)
}

const fn c0(r: u16, s: u16) -> Slot {
    Slot::Special(r * 8 + s)
}

static REGS: [(&str, Slot); 68] = names! {
    "pc" => Slot::Pc,
    "zero" => x(0), "at" => x(1), "v0" => x(2), "v1" => x(3), "a0" => x(4), "a1" => x(5), "a2" => x(6), "a3" => x(7),
    "t0" => x(8), "t1" => x(9), "t2" => x(10), "t3" => x(11), "t4" => x(12), "t5" => x(13), "t6" => x(14), "t7" => x(15),
    "s0" => x(16), "s1" => x(17), "s2" => x(18), "s3" => x(19), "s4" => x(20), "s5" => x(21), "s6" => x(22), "s7" => x(23),
    "t8" => x(24), "t9" => x(25), "k0" => x(26), "k1" => x(27), "gp" => x(28), "sp" => x(29), "fp" => x(30), "ra" => x(31),
    "hi" => Slot::R(HI, 0, 64), "lo" => Slot::R(LO, 0, 64),
    "f0" => f(0), "f1" => f(1), "f2" => f(2), "f3" => f(3), "f4" => f(4), "f5" => f(5), "f6" => f(6), "f7" => f(7),
    "f8" => f(8), "f9" => f(9), "f10" => f(10), "f11" => f(11), "f12" => f(12), "f13" => f(13), "f14" => f(14), "f15" => f(15),
    "f16" => f(16), "f17" => f(17), "f18" => f(18), "f19" => f(19), "f20" => f(20), "f21" => f(21), "f22" => f(22), "f23" => f(23),
    "f24" => f(24), "f25" => f(25), "f26" => f(26), "f27" => f(27), "f28" => f(28), "f29" => f(29), "f30" => f(30), "f31" => f(31),
    "fcsr" => Slot::Special(cp0::FCSR),
};

static MORE: [(&str, Slot); 167] = names! {
    "0" => x(0), "1" => x(1), "2" => x(2), "3" => x(3), "4" => x(4), "5" => x(5), "6" => x(6), "7" => x(7),
    "8" => x(8), "9" => x(9), "10" => x(10), "11" => x(11), "12" => x(12), "13" => x(13), "14" => x(14), "15" => x(15),
    "16" => x(16), "17" => x(17), "18" => x(18), "19" => x(19), "20" => x(20), "21" => x(21), "22" => x(22), "23" => x(23),
    "24" => x(24), "25" => x(25), "26" => x(26), "27" => x(27), "28" => x(28), "29" => x(29), "30" => x(30), "31" => x(31),
    "s8" => x(30),
    "w0" => w(0), "w1" => w(1), "w2" => w(2), "w3" => w(3), "w4" => w(4), "w5" => w(5), "w6" => w(6), "w7" => w(7),
    "w8" => w(8), "w9" => w(9), "w10" => w(10), "w11" => w(11), "w12" => w(12), "w13" => w(13), "w14" => w(14), "w15" => w(15),
    "w16" => w(16), "w17" => w(17), "w18" => w(18), "w19" => w(19), "w20" => w(20), "w21" => w(21), "w22" => w(22), "w23" => w(23),
    "w24" => w(24), "w25" => w(25), "w26" => w(26), "w27" => w(27), "w28" => w(28), "w29" => w(29), "w30" => w(30), "w31" => w(31),
    "hi0" => Slot::R(HI, 0, 64), "hi1" => Slot::Sys(cp0::AC as u8, 64), "hi2" => Slot::Sys(cp0::AC as u8 + 1, 64), "hi3" => Slot::Sys(cp0::AC as u8 + 2, 64),
    "lo0" => Slot::R(LO, 0, 64), "lo1" => Slot::Sys(cp0::AC as u8 + 3, 64), "lo2" => Slot::Sys(cp0::AC as u8 + 4, 64), "lo3" => Slot::Sys(cp0::AC as u8 + 5, 64),
    "ac0" => Slot::Special(cp0::ACC), "ac1" => Slot::Special(cp0::ACC + 1), "ac2" => Slot::Special(cp0::ACC + 2), "ac3" => Slot::Special(cp0::ACC + 3),
    "dspcontrol" => Slot::Sys(cp0::DSPC as u8, 64), "msacsr" => Slot::Sys(cp0::MSACSR as u8, 32), "fir" => Slot::Special(cp0::FIR),
    "fcc" => Slot::R(FCC, 0, 8),
    "fcc0" => Slot::R(FCC, 0, 1), "fcc1" => Slot::R(FCC, 1, 1), "fcc2" => Slot::R(FCC, 2, 1), "fcc3" => Slot::R(FCC, 3, 1),
    "fcc4" => Slot::R(FCC, 4, 1), "fcc5" => Slot::R(FCC, 5, 1), "fcc6" => Slot::R(FCC, 6, 1), "fcc7" => Slot::R(FCC, 7, 1),
    "ll" => Slot::R(LL, 0, 64), "llval" => Slot::R(LL_V, 0, 64),
    "index" => c0(0, 0), "random" => c0(1, 0), "entrylo0" => c0(2, 0), "entrylo1" => c0(3, 0), "globalnumber" => c0(3, 1), "context" => c0(4, 0),
    "contextconfig" => c0(4, 1), "userlocal" => c0(4, 2), "cp0_userlocal" => c0(4, 2), "xcontextconfig" => c0(4, 3), "pagemask" => c0(5, 0), "pagegrain" => c0(5, 1), "segctl0" => c0(5, 2),
    "segctl1" => c0(5, 3), "segctl2" => c0(5, 4), "pwbase" => c0(5, 5), "pwfield" => c0(5, 6), "pwsize" => c0(5, 7), "wired" => c0(6, 0),
    "srsconf0" => c0(6, 1), "pwctl" => c0(6, 6), "hwrena" => c0(7, 0), "badvaddr" => c0(8, 0), "badinstr" => c0(8, 1), "badinstrp" => c0(8, 2),
    "count" => c0(9, 0), "saari" => c0(9, 6), "saar" => c0(9, 7), "entryhi" => c0(10, 0), "compare" => c0(11, 0), "status" => c0(12, 0), "cp0_status" => c0(12, 0),
    "intctl" => c0(12, 1), "srsctl" => c0(12, 2), "srsmap" => c0(12, 3), "cause" => c0(13, 0), "nestedexc" => c0(13, 5), "epc" => c0(14, 0),
    "nestedepc" => c0(14, 2), "prid" => c0(15, 0), "ebase" => c0(15, 1), "cdmmbase" => c0(15, 2), "cmgcrbase" => c0(15, 3),
    "config" => c0(16, 0), "config1" => c0(16, 1), "config2" => c0(16, 2), "config3" => c0(16, 3), "cp0_config3" => c0(16, 3), "config4" => c0(16, 4), "config5" => c0(16, 5),
    "config6" => c0(16, 6), "config7" => c0(16, 7), "lladdr" => c0(17, 0), "maar" => c0(17, 1), "maari" => c0(17, 2),
    "watchlo" => c0(18, 0), "watchhi" => c0(19, 0), "xcontext" => c0(20, 0), "debug" => c0(23, 0), "depc" => c0(24, 0), "perfctl0" => c0(25, 0),
    "errctl" => c0(26, 0), "cacheerr" => c0(27, 0), "taglo" => c0(28, 0), "datalo" => c0(28, 1), "taghi" => c0(29, 0), "datahi" => c0(29, 1),
    "errorepc" => c0(30, 0), "desave" => c0(31, 0), "kscratch1" => c0(31, 2), "kscratch2" => c0(31, 3), "kscratch3" => c0(31, 4),
    "kscratch4" => c0(31, 5), "kscratch5" => c0(31, 6), "kscratch6" => c0(31, 7),
    "ddr" => Slot::Sys(cp0::DDR as u8, 1),
};

functions!(Arch::Mips;
    forbid bitswap crc32 write_part mfc0 mtc0 eret toggle rdhwr tlb
    f_two f_madd f_one f_cond f_cmp f_minmax f_to_int f_from_int f_round f_class f_convert f_ps f_pick f_3d cfc1 ctc1
    d_two d_one d_shift d_wide d_extract_wide d_acc d_mul d_cmp d_control d_extract d_insv
    m_two m_three m_imm m_fp2 m_fp3 m_elm m_vec m_test m_control m_fill m_swap m_slide
    x_mmi x_compare);

use cp0::{eret, mfc0, mtc0, rdhwr, toggle};
use dsp::{d_acc, d_cmp, d_control, d_extract, d_extract_wide, d_insv, d_mul, d_one, d_shift, d_two, d_wide};
use extra::{x_compare, x_mmi};
use fpu::{
    cfc1, ctc1, f_3d, f_class, f_cmp, f_cond, f_convert, f_from_int, f_madd, f_minmax, f_one, f_pick, f_ps, f_round,
    f_to_int, f_two,
};

pub use handler::{handle, listens, ready};
use msa::{m_control, m_elm, m_fill, m_fp2, m_fp3, m_imm, m_slide, m_swap, m_test, m_three, m_two, m_vec};
use tables::tlb;
pub use tables::{elsewhere, walk};

macro_rules! reg {
    ($c:expr, $i:expr) => {
        *$c.regs.r.get_unchecked_mut($i as usize)
    };
}

pub(self) use reg;

unsafe fn forbid(c: &mut Cpu, o: &Op) -> bool {
    if reg!(c, o.a) == 0 {
        c.regs.mode |= own::FORBID
    }
    false
}

unsafe fn bitswap(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = u64::from_le_bytes(reg!(c, o.a).to_le_bytes().map(u8::reverse_bits)) & crate::cpu::mask(o.sz);
    false
}

unsafe fn crc32(c: &mut Cpu, o: &Op) -> bool {
    let (v, mut s) = (reg!(c, o.a), reg!(c, o.b) as u32);
    for i in 0..o.sz as u32 * 8 {
        let bit = (s ^ (v >> i) as u32) & 1;
        s = s >> 1 ^ if bit == 1 { o.imm as u32 } else { 0 }
    }
    reg!(c, o.d) = s as u64;
    false
}

#[derive(Clone, Copy, Default)]
struct Place {
    at: u64,
    next: u64,
    after: u64,
    shift: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum How {
    Slot,
    Likely,
    Compact,
}

fn wr(i: u32) -> u8 {
    if i == 0 {
        TA
    } else {
        gpr(i as u8)
    }
}

fn rd(i: u32) -> u8 {
    if i == 0 {
        ZERO
    } else {
        gpr(i as u8)
    }
}

fn cut(l: &Lifter, v: u64) -> u64 {
    if l.bits == 32 {
        v as u32 as u64
    } else {
        v
    }
}

fn half(l: &Lifter, i: usize) -> u32 {
    let b = [l.raw[2 * i], l.raw[2 * i + 1]];
    (if l.big() { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) }) as u32
}

fn full(l: &Lifter, i: usize) -> u32 {
    let b = [l.raw[4 * i], l.raw[4 * i + 1], l.raw[4 * i + 2], l.raw[4 * i + 3]];
    if l.big() {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}

fn one(l: &mut Lifter, at: u64, n: usize) -> (u8, Done) {
    if l.mode & own::FORBID != 0 {
        return (if at & 1 == 0 { 4 } else { 2 }, invalid(l));
    }
    if at & 1 != 0 {
        return if l.feat & feat::MIPS16 != 0 { short::one(l, at, n) } else { micro::one(l, at, n) };
    }
    if n < 4 {
        return (4, Done::NoRule);
    }
    let p = Place { at, next: cut(l, at.wrapping_add(4)), after: cut(l, at.wrapping_add(8)), shift: 2 };
    let w = full(l, 0);
    let jump = n >= 8 && r6(l) && is_jump(full(l, 1));
    (4, whole(l, &p, w, jump))
}

fn r6(l: &Lifter) -> bool {
    l.feat & feat::R6 != 0
}

fn invalid(l: &mut Lifter) -> Done {
    l.raise(why::INVALID);
    Done::Break
}

fn raise(l: &mut Lifter, n: i64) -> Done {
    l.raise(n);
    Done::Break
}

fn is_jump(w: u32) -> bool {
    let (rs, rt, f) = (w >> 21 & 31, w >> 16 & 31, w & 63);
    match w >> 26 {
        0 => f == 9,
        1 => matches!(rt, 0 | 1 | 16 | 17),
        2..=8 | 0x16..=0x18 | 0x32 | 0x36 | 0x3a | 0x3e => true,
        0x10 => rs >= 16 && matches!(f, 0x18 | 0x1f | 0x20),
        0x11 => matches!(rs, 9 | 13 | 11 | 15 | 24..=31),
        0x12 => matches!(rs, 9 | 13),
        _ => false,
    }
}

fn w32(l: &mut Lifter, d: u8, v: u8) {
    if l.word() == 4 {
        l.op(K::Mov, 4, d, v, ZERO);
    } else {
        l.op(K::Sext32, 8, d, v, ZERO);
    }
}

fn alu32(l: &mut Lifter, k: K, d: u8, a: u8, b: u8) {
    if l.word() == 4 {
        l.op(k, 4, d, a, b);
    } else {
        l.op(k, 4, T0, a, b);
        l.op(K::Sext32, 8, d, T0, ZERO);
    }
}

fn alu32i(l: &mut Lifter, k: K, d: u8, a: u8, imm: i64) {
    if l.word() == 4 {
        l.opi(k, 4, d, a, imm);
    } else {
        l.opi(k, 4, T0, a, imm);
        l.op(K::Sext32, 8, d, T0, ZERO);
    }
}

fn add_imm(l: &mut Lifter, sz: u8, d: u8, a: u8, imm: i64) {
    if sz == l.word() {
        l.op(K::Lea, sz, d, a, ZERO).imm = imm;
    } else {
        l.op(K::Lea, 4, T0, a, ZERO).imm = imm;
        l.op(K::Sext32, 8, d, T0, ZERO);
    }
}

fn loose(l: &Lifter) -> bool {
    r6(l) || l.mode & own::LOOSE != 0
}

fn mem(l: &mut Lifter, n: u8, a: u8, imm: i64) -> (u8, i64) {
    if n == 1 || loose(l) {
        return (a, imm);
    }
    exact(l, n, a, imm)
}

fn exact(l: &mut Lifter, n: u8, a: u8, imm: i64) -> (u8, i64) {
    if imm & (n as i64 - 1) == 0 {
        if a != ZERO {
            l.check_aligned(a, n)
        }
        return (a, imm);
    }
    l.at(TA, a, imm);
    l.check_aligned(TA, n);
    (TA, 0)
}

fn load(l: &mut Lifter, n: u8, signed: bool, d: u8, a: u8, imm: i64) {
    let (a, imm) = mem(l, n, a, imm);
    l.read(n, signed, d, a, imm)
}

fn store(l: &mut Lifter, n: u8, v: u8, a: u8, imm: i64) {
    let (a, imm) = mem(l, n, a, imm);
    l.write(n, v, a, imm, T4)
}

fn load_part(l: &mut Lifter, n: u8, left: bool, t: u32, a: u8, imm: i64) {
    let from = place_in(l, n, left, a, imm);
    l.read(n, false, T0, TA, 0);
    l.movi(T2, !0);
    let k = if left { K::Shl } else { K::Shr };
    l.op(k, n, T2, T2, from);
    l.op(k, n, T0, T0, from);
    l.op(K::Not, n, T2, T2, ZERO);
    l.op(K::And, n, T2, T2, rd(t));
    l.op(K::Or, n, T0, T0, T2);
    if n == 4 {
        w32(l, wr(t), T0)
    } else {
        l.op(K::Mov, 8, wr(t), T0, ZERO);
    }
}

fn store_part(l: &mut Lifter, n: u8, left: bool, t: u32, a: u8, imm: i64) {
    l.at(TA, a, imm);
    l.call_big(F::write_part.number(), ZERO, TA, rd(t), n as i64 | (left as i64) << 8);
}

unsafe fn write_part(c: &mut Cpu, o: &Op) -> bool {
    let (at, v, n) = (reg!(c, o.a), reg!(c, o.b), o.imm as usize & 15);
    let (left, big, k) = (o.imm >> 8 & 1 == 1, c.regs.big(), at as usize & (n - 1));
    let mut b = [0; 8];
    b[..n].copy_from_slice(&v.to_le_bytes()[..n]);
    let (from, bytes) = match (left, big) {
        (true, true) => (at, n - k),
        (true, false) => (at - k as u64, k + 1),
        (false, true) => (at - k as u64, k + 1),
        (false, false) => (at, n - k),
    };
    if left {
        b.copy_within(n - bytes..n, 0)
    }
    if big {
        b[..bytes].reverse()
    }
    if let Err(f) = c.write(from, &b[..bytes]) {
        c.fault = Some(f);
        return true;
    }
    false
}

fn place_in(l: &mut Lifter, n: u8, left: bool, a: u8, imm: i64) -> u8 {
    l.at(TA, a, imm);
    l.opi(K::And, 8, T1, TA, n as i64 - 1);
    if left != l.big() {
        l.opi(K::Xor, 8, T1, T1, n as i64 - 1);
    }
    l.opi(K::Shl, 8, T1, T1, 3);
    let w = l.word();
    l.opi(K::And, w, TA, TA, -(n as i64));
    T1
}

fn jump(l: &mut Lifter, p: &Place, c: Option<u8>, to: u64, how: How, flow: Flow, bad_next: bool) -> Done {
    if l.slot {
        // undefined in the manual before Release 6, which requires an exception
        return invalid(l);
    }
    let Some(c) = c else {
        if how == How::Compact {
            return Done::End(Term::Jump(to), flow);
        }
        l.movi(NEXT, to);
        return Done::Slot(Term::Jump(to), flow);
    };
    match how {
        How::Slot => {
            l.movi(T1, to);
            l.movi(T2, p.after);
            l.pick(8, NEXT, c, T1, T2);
            Done::Slot(Term::IfReg(c, to, p.after), flow)
        }
        How::Likely => {
            l.movi(NEXT, to);
            Done::End(Term::IfReg(c, p.next | 2, p.after), flow)
        }
        How::Compact => {
            if bad_next {
                l.call_big(F::forbid.number(), ZERO, c, ZERO, 0).im = true;
            }
            Done::End(Term::IfReg(c, to, p.next), flow)
        }
    }
}

fn jump_reg(l: &mut Lifter, a: u8, imm: i64, link: Option<(u32, u64)>, how: How, flow: Flow) -> Done {
    if l.slot {
        return invalid(l);
    }
    l.at(T0, a, imm);
    // the delay slot mark must not be controlled by the program
    l.opi(K::And, 4, T1, T0, 3);
    l.is_imm(4, 4, T1, T1, 2);
    l.raise_if(T1, why::ALIGN);
    l.op(K::Mov, 8, NEXT, T0, ZERO);
    if let Some((d, back)) = link {
        l.movi(wr(d), back)
    }
    match how {
        How::Compact => Done::End(Term::Reg(NEXT), flow),
        _ => Done::Slot(Term::Reg(NEXT), flow),
    }
}

/// Quotient in T0, remainder in T1. Division by 0 is undefined and treated as division by 1.
fn divide(l: &mut Lifter, sz: u8, signed: bool, a: u8, b: u8) {
    l.movi(T2, 1);
    l.pick(sz, T3, b, b, T2);
    let (q, r) = if signed { (K::DivS, K::RemS) } else { (K::DivU, K::RemU) };
    l.op(q, sz, T0, a, T3);
    l.op(r, sz, T1, a, T3);
}

fn hi_lo(l: &mut Lifter, sz: u8) {
    if sz == 4 {
        w32(l, LO, T0);
        w32(l, HI, T1);
    } else {
        l.op(K::Mov, 8, LO, T0, ZERO);
        l.op(K::Mov, 8, HI, T1, ZERO);
    }
}

fn product(l: &mut Lifter, sz: u8, signed: bool, a: u8, b: u8) {
    l.op(K::Mul, sz, T0, a, b);
    l.op(if signed { K::MulhS } else { K::MulhU }, sz, T1, a, b);
}

fn madd(l: &mut Lifter, signed: bool, sub: bool, a: u8, b: u8) {
    product(l, 4, signed, a, b);
    let k = if sub {
        l.is(2, 4, T2, LO, T0);
        K::Sub
    } else {
        l.op(K::Carry, 4, T2, T0, LO).c = ZERO;
        K::Add
    };
    l.op(k, 4, T0, LO, T0);
    l.op(k, 4, T1, HI, T1);
    l.op(k, 4, T1, T1, T2);
    hi_lo(l, 4)
}

fn add_trap(l: &mut Lifter, sz: u8, sub: bool, d: u8, a: u8, b: u8) {
    if sub {
        l.op(K::Not, sz, T1, b, ZERO);
        l.movi(T2, 1);
        l.op(K::Over, sz, T3, a, T1).c = T2;
    } else {
        l.op(K::Over, sz, T3, a, b).c = ZERO;
    }
    l.raise_if(T3, why::OVERFLOW);
    let k = if sub { K::Sub } else { K::Add };
    if sz == 4 {
        alu32(l, k, d, a, b)
    } else {
        l.op(k, sz, d, a, b);
    }
}

fn trap_if(l: &mut Lifter, cc: u8, a: u8, b: u8, imm: Option<i64>) {
    let w = l.word();
    match imm {
        Some(v) => l.is_imm(cc, w, T0, a, v),
        None => l.is(cc, w, T0, a, b),
    }
    l.raise_if(T0, why::TRAP)
}

fn extract(l: &mut Lifter, sz: u8, d: u8, a: u8, from: u32, n: u32) -> Done {
    if from + n > sz as u32 * 8 {
        return invalid(l);
    }
    let m = if n >= 64 { !0 } else { (1u64 << n) - 1 };
    l.opi(K::Shr, sz, T0, a, from as i64);
    l.opi(K::And, sz, T0, T0, m as i64);
    if sz == 4 {
        w32(l, d, T0)
    } else {
        l.op(K::Mov, 8, d, T0, ZERO);
    }
    Done::Next
}

fn insert(l: &mut Lifter, sz: u8, t: u32, a: u8, from: u32, to: u32) -> Done {
    if from > to || to >= sz as u32 * 8 {
        return invalid(l);
    }
    let n = to - from + 1;
    let m = if n >= 64 { !0 } else { (1u64 << n) - 1 };
    l.opi(K::And, sz, T0, a, m as i64);
    l.opi(K::Shl, sz, T0, T0, from as i64);
    l.opi(K::And, sz, T1, rd(t), !(m << from) as i64);
    l.op(K::Or, sz, T0, T0, T1);
    if sz == 4 {
        w32(l, wr(t), T0)
    } else {
        l.op(K::Mov, 8, wr(t), T0, ZERO);
    }
    Done::Next
}

fn swap_halves(l: &mut Lifter, sz: u8, d: u8, a: u8) {
    if sz == 4 {
        l.op(K::Bswap, 4, T0, a, ZERO);
        l.opi(K::Rol, 4, T0, T0, 16);
        return w32(l, d, T0);
    }

    const LOW: i64 = 0x00ff_00ff_00ff_00ff;
    l.opi(K::Shr, 8, T0, a, 8);
    l.opi(K::And, 8, T0, T0, LOW);
    l.opi(K::And, 8, T1, a, LOW);
    l.opi(K::Shl, 8, T1, T1, 8);
    l.op(K::Or, 8, d, T0, T1);
}

fn leading(l: &mut Lifter, sz: u8, ones: bool, d: u8, a: u8) {
    let mut a = a;
    if ones {
        l.op(K::Not, sz, T0, a, ZERO);
        a = T0
    }
    l.pure(Pure::Lzcnt, sz, d, a, ZERO).fl = 0;
}

fn align(l: &mut Lifter, sz: u8, d: u8, a: u8, b: u8, n: u32) {
    if n == 0 {
        l.op(K::Mov, sz, T0, b, ZERO);
    } else {
        l.opi(K::Shl, sz, T0, b, 8 * n as i64);
        l.opi(K::Shr, sz, T1, a, 8 * (sz as u32 - n) as i64);
        l.op(K::Or, sz, T0, T0, T1);
    }
    if sz == 4 {
        w32(l, d, T0)
    } else {
        l.op(K::Mov, 8, d, T0, ZERO);
    }
}

fn scaled(l: &mut Lifter, sz: u8, d: u8, a: u8, b: u8, n: u32) {
    if sz == l.word() {
        l.op(K::Lea, sz, d, b, a).c = n as u8;
    } else {
        l.op(K::Lea, 4, T0, b, a).c = n as u8;
        w32(l, d, T0)
    }
}

fn linked(l: &mut Lifter, sz: u8, t: u32, a: u8, imm: i64) {
    let w = l.word();
    l.at(TA, a, imm);
    l.check_aligned(TA, sz);
    l.read(sz, true, T0, TA, 0);
    l.op(K::Mov, w, LL, TA, ZERO);
    l.op(K::Mov, sz.max(w), LL_V, T0, ZERO);
    l.op(K::Mov, w, wr(t), T0, ZERO);
}

fn conditional(l: &mut Lifter, sz: u8, v: u8, t: u32, a: u8, imm: i64) {
    let w = l.word();
    l.at(TA, a, imm);
    l.check_aligned(TA, sz);
    l.is(4, w, T1, TA, LL);
    l.movi(T2, 0);
    l.op(K::LoadIf, sz, T2, TA, ZERO).c = T1;
    let mut v = v;
    if l.big() {
        l.swap(sz, T2, T2);
        l.swap(sz, T4, v);
        v = T4
    }
    l.is(4, sz, T3, T2, LL_V);
    l.op(K::And, 8, T3, T3, T1);
    l.op(K::StoreIf, sz, v, TA, ZERO).c = T3;
    l.movi(LL, !0);
    l.op(K::Mov, 8, wr(t), T3, ZERO);
}

fn privileged(l: &mut Lifter) -> bool {
    if l.mode & mode::KERNEL == 0 {
        l.raise(why::NO_UNIT);
        return false;
    }
    true
}

fn sx(v: u32, n: u32) -> i64 {
    (((v << (32 - n)) as i32) >> (32 - n)) as i64
}

fn whole(l: &mut Lifter, p: &Place, w: u32, bad_next: bool) -> Done {
    let (op, s, t) = (w >> 26, w >> 21 & 31, w >> 16 & 31);
    let (a, b) = (rd(s), rd(t));
    let imm = w as i16 as i64;
    let word = l.word();
    let wide = word == 8;
    let new = r6(l);
    let to = cut(l, p.next.wrapping_add((imm << p.shift) as u64));
    let branch = |l: &mut Lifter, cc: u8, a: u8, b: u8, how: How| {
        if a == b {
            if matches!(cc, 4 | 13 | 14 | 3 | 6) {
                return jump(l, p, None, to, if how == How::Likely { How::Slot } else { how }, Flow::Jump, false);
            }
        }
        l.is(cc, word, COND, a, b);
        jump(l, p, Some(COND), to, how, Flow::Jump, false)
    };
    match op {
        0x1a | 0x1b | 0x20..=0x27 | 0x30 | 0x34 | 0x37
            if t == 0 && l.feat & (feat::LOONGSON_E | feat::LOONGSON_F) != 0 => {}
        0 => return special(l, p, w),
        1 => return regimm(l, p, w),
        2 | 3 => {
            let to = p.next & !0xfff_ffff | (w as u64 & 0x3ff_ffff) << 2;
            if op == 3 && !l.slot {
                l.movi(wr(31), p.after)
            }
            return jump(l, p, None, to, How::Slot, if op == 3 { Flow::Call } else { Flow::Jump }, false);
        }
        4 => return branch(l, 4, a, b, How::Slot),
        5 => return branch(l, 5, a, b, How::Slot),
        6 | 7 if !new || t == 0 => return branch(l, if op == 6 { 14 } else { 15 }, a, ZERO, How::Slot),
        6..=8 | 0x16..=0x18 | 0x32 | 0x36 | 0x3a | 0x3e if new => return compact(l, p, w, bad_next),
        0x14 if !new => return branch(l, 4, a, b, How::Likely),
        0x15 if !new => return branch(l, 5, a, b, How::Likely),
        0x16 | 0x17 if !new => return branch(l, if op == 0x16 { 14 } else { 15 }, a, ZERO, How::Likely),
        8 | 0x18 => {
            let sz = if op == 8 { 4 } else { 8 };
            if sz > word {
                return invalid(l);
            }
            l.opi(K::Over, sz, T3, a, imm).c = ZERO;
            l.raise_if(T3, why::OVERFLOW);
            add_imm(l, sz, wr(t), a, imm)
        }
        9 => add_imm(l, 4, wr(t), a, imm),
        0x19 if wide => add_imm(l, 8, wr(t), a, imm),
        0xa => l.is_imm(12, word, wr(t), a, imm),
        0xb => l.is_imm(2, word, wr(t), a, imm),
        0xc..=0xe => {
            l.opi([K::And, K::Or, K::Xor][op as usize - 0xc], word, wr(t), a, w as u16 as i64);
        }
        0xf => {
            if s == 0 || !new {
                let v = cut(l, ((w << 16) as i32) as i64 as u64);
                l.movi(wr(t), v)
            } else {
                add_imm(l, 4, wr(t), a, imm << 16)
            }
        }
        0x10 => return cp0::cop0(l, p, w),
        0x11 => return fpu::cop1(l, p, w, bad_next),
        0x12 => return extra::cop2(l, w),
        0x13 if !new => return fpu::cop1x(l, w),
        0x1c if !new => return special2(l, p, w),
        0x1d if new && wide && s != 0 => l.at(wr(t), a, imm << 16),
        0x1d if !new => {
            let to = p.next & !0xfff_ffff | (w as u64 & 0x3ff_ffff) << 2 | 1;
            if !l.slot {
                l.movi(wr(31), p.after)
            }
            return jump(l, p, None, to, How::Slot, Flow::Call, false);
        }
        0x1e => return msa::msa(l, p, w),
        0x1f => return special3(l, w),
        0x20 | 0x21 | 0x23 | 0x24 | 0x25 => {
            let (n, signed) = [(1, true), (2, true), (0, true), (4, true), (1, false), (2, false)][op as usize - 0x20];
            load(l, n, signed, wr(t), a, imm)
        }
        0x27 if wide => load(l, 4, false, wr(t), a, imm),
        0x37 if wide => load(l, 8, false, wr(t), a, imm),
        0x28 => store(l, 1, b, a, imm),
        0x29 => store(l, 2, b, a, imm),
        0x2b => store(l, 4, b, a, imm),
        0x3f if wide => store(l, 8, b, a, imm),
        0x22 | 0x26 if !new => load_part(l, 4, op == 0x22, t, a, imm),
        0x1a | 0x1b if !new && wide => load_part(l, 8, op == 0x1a, t, a, imm),
        0x2a | 0x2e if !new => store_part(l, 4, op == 0x2a, t, a, imm),
        0x2c | 0x2d if !new && wide => store_part(l, 8, op == 0x2c, t, a, imm),
        0x2f if !new => return cp0::cache(l),
        0x33 if !new => {}
        0x30 if !new => linked(l, 4, t, a, imm),
        0x34 if !new && wide => linked(l, 8, t, a, imm),
        0x38 if !new => conditional(l, 4, b, t, a, imm),
        0x3c if !new && wide => conditional(l, 8, b, t, a, imm),
        0x31 | 0x35 | 0x39 | 0x3d => return fpu::memory(l, op, t, a, imm),
        0x32 | 0x3a | 0x36 | 0x3e => return extra::memory2(l, w),
        0x3b if new => {
            let base = p.at & !3;
            match t >> 3 {
                0 => {
                    let v = cut(l, base.wrapping_add((sx(w, 19) << 2) as u64));
                    l.movi(wr(s), if wide { v } else { v as u32 as u64 })
                }
                1 | 2 if t >> 3 == 1 || wide => {
                    let v = cut(l, base.wrapping_add((sx(w, 19) << 2) as u64));
                    l.movi(TA, v);
                    l.read(4, t >> 3 == 1, wr(s), TA, 0)
                }
                3 if t >> 2 == 6 && wide => {
                    let v = (p.at & !7).wrapping_add((sx(w, 18) << 3) as u64);
                    l.movi(TA, v);
                    l.read(8, false, wr(s), TA, 0)
                }
                3 if t == 0x1e || t == 0x1f => {
                    let v = (p.at & !1).wrapping_add((imm << 16) as u64);
                    let v = cut(l, if t == 0x1f { v & !0xffff } else { v });
                    l.movi(wr(s), v)
                }
                _ => return invalid(l),
            }
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn compact(l: &mut Lifter, p: &Place, w: u32, bad_next: bool) -> Done {
    let (op, s, t) = (w >> 26, w >> 21 & 31, w >> 16 & 31);
    let word = l.word();
    let imm = w as i16 as i64;
    let to = |l: &Lifter, off: i64| cut(l, p.next.wrapping_add((off << p.shift) as u64));
    let near = to(l, imm);
    if l.slot {
        return invalid(l);
    }
    let (cc, a, b, link) = match op {
        0x32 | 0x3a => {
            if op == 0x3a {
                l.movi(wr(31), p.next)
            }
            let far = to(l, sx(w, 26));
            return jump(l, p, None, far, How::Compact, if op == 0x3a { Flow::Call } else { Flow::Jump }, false);
        }
        0x36 | 0x3e if s == 0 => {
            let link = (op == 0x3e).then_some((31, p.next));
            let flow = if op == 0x3e {
                Flow::Call
            } else if t == 31 && imm == 0 {
                Flow::Ret
            } else {
                Flow::Jump
            };
            return jump_reg(l, rd(t), imm, link, How::Compact, flow);
        }
        0x36 | 0x3e => {
            let far = to(l, sx(w, 21));
            l.is(if op == 0x36 { 4 } else { 5 }, word, COND, rd(s), ZERO);
            return jump(l, p, Some(COND), far, How::Compact, Flow::Jump, bad_next);
        }
        6 if s == 0 => (14, rd(t), ZERO, true),
        6 if s == t => (13, rd(t), ZERO, true),
        6 => (3, rd(s), rd(t), false),
        7 if s == 0 => (15, rd(t), ZERO, true),
        7 if s == t => (12, rd(t), ZERO, true),
        7 => (2, rd(s), rd(t), false),
        0x16 | 0x17 if t == 0 => return invalid(l),
        0x16 if s == 0 => (14, rd(t), ZERO, false),
        0x16 if s == t => (13, rd(t), ZERO, false),
        0x16 => (13, rd(s), rd(t), false),
        0x17 if s == 0 => (15, rd(t), ZERO, false),
        0x17 if s == t => (12, rd(t), ZERO, false),
        0x17 => (12, rd(s), rd(t), false),
        _ if s >= t => {
            l.op(K::Over, 4, COND, rd(s), rd(t)).c = ZERO;
            if word == 8 {
                for r in [rd(s), rd(t)] {
                    l.op(K::Sext32, 8, T1, r, ZERO);
                    l.is(5, 8, T1, T1, r);
                    l.op(K::Or, 8, COND, COND, T1);
                }
            }
            if op == 0x18 {
                l.opi(K::Xor, 8, COND, COND, 1);
            }
            return jump(l, p, Some(COND), near, How::Compact, Flow::Jump, bad_next);
        }
        _ => (if op == 8 { 4 } else { 5 }, rd(s), rd(t), s == 0),
    };
    // testing register 31 with a link is undefined; only the compares with 0 see the old value here
    let zero = matches!(op, 8 | 0x18);
    if zero {
        l.is(cc, word, COND, a, b);
    }
    if link {
        l.movi(wr(31), p.next)
    }
    if !zero {
        l.is(cc, word, COND, a, b);
    }
    jump(l, p, Some(COND), near, How::Compact, if link { Flow::Call } else { Flow::Jump }, bad_next)
}

fn special(l: &mut Lifter, p: &Place, w: u32) -> Done {
    let (s, t, d, sa, f) = (w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63);
    let (a, b, to) = (rd(s), rd(t), wr(d));
    let word = l.word();
    let wide = word == 8;
    let new = r6(l);
    let n = sa as i64;
    let z = !new || sa == 0;
    match f {
        0 if s == 0 || !new => {
            if d != 0 {
                alu32i(l, K::Shl, to, b, n)
            }
        }
        1 if !new => {
            if !fpu::unit(l) {
                return Done::Break;
            }
            fpu::code_bit(l, T0, t >> 2);
            let (yes, no) = if t & 1 == 1 { (a, rd(d)) } else { (rd(d), a) };
            l.pick(word, to, T0, yes, no)
        }
        2 if s < 2 => alu32i(l, if s == 1 { K::Ror } else { K::Shr }, to, b, n),
        3 if s == 0 || !new => alu32i(l, K::Sar, to, b, n),
        4 if z => alu32(l, K::Shl, to, b, a),
        6 if sa < 2 => alu32(l, if sa == 1 { K::Ror } else { K::Shr }, to, b, a),
        7 if z => alu32(l, K::Sar, to, b, a),
        5 if sa < 4 => scaled(l, 4, to, a, b, sa + 1),
        0x15 if sa < 4 && wide => scaled(l, 8, to, a, b, sa + 1),
        8 if !new => return jump_reg(l, a, 0, None, How::Slot, if s == 31 { Flow::Ret } else { Flow::Jump }),
        9 if t == 0 || !new => {
            let flow = if d != 0 {
                Flow::Call
            } else if s == 31 {
                Flow::Ret
            } else {
                Flow::Jump
            };
            return jump_reg(l, a, 0, (d != 0).then_some((d, p.after)), How::Slot, flow);
        }
        0xa if !new => l.pick(word, to, b, rd(d), a),
        0xb if !new => l.pick(word, to, b, a, rd(d)),
        0xc => return Done::End(Term::Out(Out::Syscall, p.next), Flow::Jump),
        0xd => return Done::End(Term::Out(Out::Int(3), p.next), Flow::Jump),
        0xe if new => return Done::End(Term::Out(Out::Int(1), p.next), Flow::Jump),
        0xf => {}
        0x10 | 0x11 if new && t == 0 && sa == 1 => leading(l, 4, f == 0x11, to, a),
        0x12 | 0x13 if new && wide && t == 0 && sa == 1 => leading(l, 8, f == 0x13, to, a),
        0x10 | 0x12 if !new => {
            if s & 3 != 0 {
                return dsp::move_acc(l, w);
            }
            l.op(K::Mov, word, to, if f == 0x10 { HI } else { LO }, ZERO);
        }
        0x11 | 0x13 if !new => {
            if d & 3 != 0 {
                return dsp::move_acc(l, w);
            }
            l.op(K::Mov, word, if f == 0x11 { HI } else { LO }, a, ZERO);
        }
        0x14 if wide && z => _ = l.op(K::Shl, 8, to, b, a),
        0x16 if wide && sa < 2 => _ = l.op(if sa == 1 { K::Ror } else { K::Shr }, 8, to, b, a),
        0x17 if wide && z => _ = l.op(K::Sar, 8, to, b, a),
        0x18..=0x1f if new => {
            let sz = if f & 4 != 0 { 8 } else { 4 };
            if sz > word || sa != 2 && sa != 3 {
                return invalid(l);
            }
            let unsigned = f & 1 == 1;
            if f & 2 == 0 {
                let k = if sa == 2 {
                    K::Mul
                } else if unsigned {
                    K::MulhU
                } else {
                    K::MulhS
                };
                if sz == 4 {
                    alu32(l, k, to, a, b)
                } else {
                    l.op(k, 8, to, a, b);
                }
            } else {
                divide(l, sz, !unsigned, a, b);
                let r = if sa == 2 { T0 } else { T1 };
                if sz == 4 {
                    w32(l, to, r)
                } else {
                    l.op(K::Mov, 8, to, r, ZERO);
                }
            }
        }
        0x18..=0x1f => {
            let sz = if f & 4 != 0 { 8 } else { 4 };
            if sz > word {
                return invalid(l);
            }
            if sa != 0 && l.feat & feat::VR54 != 0 && f < 0x1a {
                return extra::vr54(l, w);
            }
            if d & 3 != 0 && f < 0x1a {
                return dsp::mult_acc(l, w);
            }
            if f & 2 == 0 {
                product(l, sz, f & 1 == 0, a, b)
            } else {
                divide(l, sz, f & 1 == 0, a, b)
            }
            hi_lo(l, sz)
        }
        0x20 | 0x22 if z => add_trap(l, 4, f == 0x22, to, a, b),
        0x21 if z => alu32(l, K::Add, to, a, b),
        0x23 if z => alu32(l, K::Sub, to, a, b),
        0x24..=0x26 if z => {
            l.op([K::And, K::Or, K::Xor][f as usize - 0x24], word, to, a, b);
        }
        0x27 if z => {
            l.op(K::Or, word, T0, a, b);
            l.op(K::Not, word, to, T0, ZERO);
        }
        0x2a if z => l.is(12, word, to, a, b),
        0x2b if z => l.is(2, word, to, a, b),
        0x2c | 0x2e if wide && z => add_trap(l, 8, f == 0x2e, to, a, b),
        0x2d if wide && z => _ = l.op(K::Add, 8, to, a, b),
        0x2f if wide && z => _ = l.op(K::Sub, 8, to, a, b),
        0x30..=0x34 | 0x36 => {
            let cc = [13, 3, 12, 2, 4, 0, 5][f as usize - 0x30];
            trap_if(l, cc, a, b, None)
        }
        0x35 if new && sa == 0 => l.pick(word, to, b, ZERO, a),
        0x37 if new && sa == 0 => l.pick(word, to, b, a, ZERO),
        0x38 if wide && (s == 0 || !new) => _ = l.opi(K::Shl, 8, to, b, n),
        0x3a if wide && s < 2 => _ = l.opi(if s == 1 { K::Ror } else { K::Shr }, 8, to, b, n),
        0x3b if wide && (s == 0 || !new) => _ = l.opi(K::Sar, 8, to, b, n),
        0x3c if wide && (s == 0 || !new) => _ = l.opi(K::Shl, 8, to, b, n + 32),
        0x3e if wide && s < 2 => _ = l.opi(if s == 1 { K::Ror } else { K::Shr }, 8, to, b, n + 32),
        0x3f if wide && (s == 0 || !new) => _ = l.opi(K::Sar, 8, to, b, n + 32),
        _ => return invalid(l),
    }
    Done::Next
}

fn regimm(l: &mut Lifter, p: &Place, w: u32) -> Done {
    let (s, t) = (w >> 21 & 31, w >> 16 & 31);
    let a = rd(s);
    let word = l.word();
    let imm = w as i16 as i64;
    let to = cut(l, p.next.wrapping_add((imm << p.shift) as u64));
    let new = r6(l);
    match t {
        0x10 | 0x11 if new && s != 0 => invalid(l),
        0..=3 | 0x10..=0x13 => {
            if new && t & 2 != 0 || l.slot {
                return invalid(l);
            }
            let (link, how) = (t & 16 != 0, if t & 2 != 0 { How::Likely } else { How::Slot });
            let flow = if link { Flow::Call } else { Flow::Jump };
            let always = s == 0 && t & 1 == 1;
            if !always {
                l.is_imm(if t & 1 == 1 { 13 } else { 12 }, word, COND, a, 0);
            }
            if link {
                l.movi(wr(31), p.after)
            }
            match always {
                true => jump(l, p, None, to, How::Slot, flow, false),
                false => jump(l, p, Some(COND), to, how, flow, false),
            }
        }
        8..=12 | 14 if !new => {
            let cc = [13, 3, 12, 2, 4, 0, 5][t as usize - 8];
            trap_if(l, cc, a, ZERO, Some(imm));
            Done::Next
        }
        6 | 0x1e if new && word == 8 => {
            l.at(wr(s), a, imm << if t == 6 { 32 } else { 48 });
            Done::Next
        }
        0x1c | 0x1d if !new => dsp::branch_pos(l, p, if t == 0x1c { 32 } else { 64 }, to),
        // SYNCI needs no work because modified code is detected anyway
        0x1f => Done::Break,
        _ => invalid(l),
    }
}

fn special2(l: &mut Lifter, p: &Place, w: u32) -> Done {
    let (s, t, d, f) = (w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w & 63);
    let (a, b, to) = (rd(s), rd(t), wr(d));
    match f {
        0 | 1 | 4 | 5 => {
            if d & 3 != 0 {
                return dsp::mult_acc(l, w);
            }
            madd(l, f & 1 == 0, f & 4 != 0, a, b)
        }
        2 => alu32(l, K::Mul, to, a, b),
        0x20 | 0x21 => leading(l, 4, f == 0x21, to, a),
        0x24 | 0x25 if l.word() == 8 => leading(l, 8, f == 0x25, to, a),
        0x3f => return Done::End(Term::Out(Out::Int(1), p.next), Flow::Jump),
        _ => return extra::special2(l, w),
    }
    Done::Next
}

fn special3(l: &mut Lifter, w: u32) -> Done {
    let (s, t, d, sa, f) = (w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63);
    let (a, b) = (rd(s), rd(t));
    let wide = l.word() == 8;
    let new = r6(l);
    let off = sx(w >> 7, 9);
    if l.feat & feat::LOONGSON_E != 0 {
        if let Some(d) = extra::loongson_e(l, w) {
            return d;
        }
    }
    match f {
        0 => return extract(l, 4, wr(t), a, sa, d + 1),
        1 if wide => return extract(l, 8, wr(t), a, sa, d + 33),
        2 if wide => return extract(l, 8, wr(t), a, sa + 32, d + 1),
        3 if wide => return extract(l, 8, wr(t), a, sa, d + 1),
        4 => return insert(l, 4, t, a, sa, d),
        5 if wide => return insert(l, 8, t, a, sa, d + 32),
        6 if wide => return insert(l, 8, t, a, sa + 32, d + 32),
        7 if wide => return insert(l, 8, t, a, sa, d),
        0xf if new && sa >> 3 == 0 => {
            let n = 1u8 << (sa & 3);
            if n == 8 && !wide {
                return invalid(l);
            }
            let poly: u32 = if sa & 4 == 0 { 0xedb8_8320 } else { 0x82f6_3b78 };
            l.call(F::crc32.number(), RRR, T0, a, b, poly as i64).sz = n;
            w32(l, wr(t), T0)
        }
        0x20 => match sa {
            2 if s == 0 => swap_halves(l, 4, wr(d), b),
            0x10 if s == 0 => l.extend(1, true, wr(d), b),
            0x18 if s == 0 => l.extend(2, true, wr(d), b),
            0 if new && s == 0 => {
                l.call(F::bitswap.number(), RR, T0, b, ZERO, 0).sz = 4;
                w32(l, wr(d), T0)
            }
            8..=11 if new => align(l, 4, wr(d), a, b, sa & 3),
            _ => return invalid(l),
        },
        0x24 if wide => match sa {
            2 if s == 0 => swap_halves(l, 8, wr(d), b),
            5 if s == 0 => {
                l.op(K::Bswap, 8, T2, b, ZERO);
                swap_halves(l, 8, wr(d), T2)
            }
            0 if new && s == 0 => _ = l.call(F::bitswap.number(), RR, wr(d), b, ZERO, 0),
            8..=15 if new => align(l, 8, wr(d), a, b, sa & 7),
            _ => return invalid(l),
        },
        0x35 if new && w >> 6 & 1 == 0 => {}
        0x25 if new => return cp0::cache(l),
        0x36 | 0x37 if new => {
            let sz = if f == 0x36 { 4 } else { 8 };
            match w >> 6 & 1 {
                _ if sz == 8 && !wide => return invalid(l),
                0 => linked(l, sz, t, a, off),
                _ if sz == 4 => {
                    linked(l, 8, 0, a, 0);
                    l.op(K::Mov, 8, T1, T0, ZERO);
                    w32(l, wr(t), T1);
                    l.opi(K::Shr, 8, T1, LL_V, 32);
                    w32(l, wr(d), T1)
                }
                _ => return Done::NoRule,
            }
        }
        0x26 | 0x27 if new => {
            let sz = if f == 0x26 { 4 } else { 8 };
            match w >> 6 & 1 {
                _ if sz == 8 && !wide => return invalid(l),
                0 => conditional(l, sz, rd(t), t, a, off),
                _ if sz == 4 => {
                    l.op(K::Mov, 4, T0, rd(t), ZERO);
                    l.opi(K::Shl, 8, T5, rd(d), 32);
                    l.op(K::Or, 8, T5, T5, T0);
                    conditional(l, 8, T5, t, a, 0)
                }
                _ => return Done::NoRule,
            }
        }
        0x3b if s == 0 => return cp0::hardware(l, w),
        0x19..=0x1f | 0x21..=0x23 | 0x28..=0x2f if w >> 6 & 1 == 0 => return user_access(l, w, off),
        _ if !new => return dsp::dsp(l, w),
        _ => return invalid(l),
    }
    Done::Next
}

/// The EVA instructions behave like normal accesses, since there is only one address space.
fn user_access(l: &mut Lifter, w: u32, off: i64) -> Done {
    let (t, a, f) = (w >> 16 & 31, rd(w >> 21 & 31), w & 63);
    if !privileged(l) {
        return Done::Break;
    }
    match f {
        0x28 => load(l, 1, false, wr(t), a, off),
        0x29 => load(l, 2, false, wr(t), a, off),
        0x2c => load(l, 1, true, wr(t), a, off),
        0x2d => load(l, 2, true, wr(t), a, off),
        0x2e => linked(l, 4, t, a, off),
        0x2f => load(l, 4, true, wr(t), a, off),
        0x1c => store(l, 1, rd(t), a, off),
        0x1d => store(l, 2, rd(t), a, off),
        0x1e => conditional(l, 4, rd(t), t, a, off),
        0x1f => store(l, 4, rd(t), a, off),
        0x19 | 0x1a if !r6(l) => load_part(l, 4, f == 0x19, t, a, off),
        0x21 | 0x22 if !r6(l) => store_part(l, 4, f == 0x21, t, a, off),
        0x1b | 0x23 => {}
        _ => return invalid(l),
    }
    Done::Next
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{Exit, Regs};
    use crate::mem::{Mem, R, W, X};

    const CODE: u64 = 0x1_0000;
    const DATA: u64 = 0x8_0000;

    fn machine(bits: u32, mode: u16, fast: bool, both: bool, code: &[(u64, &[u32])]) -> Box<Cpu> {
        let mut m = Mem::new();
        m.map_zero(CODE, if both { 0x2000 } else { 0x1000 }, R | X);
        m.map_zero(DATA, 0x1000, R | W);
        let mut c = Cpu::new(m);
        if fast {
            c.code.jit = Some(crate::jit::Jit::new().unwrap());
            (c.code.sync, c.code.hot) = (true, 0)
        }
        for (at, words) in code {
            let bytes: Vec<u8> =
                words.iter().flat_map(|w| if mode & 1 != 0 { w.to_be_bytes() } else { w.to_le_bytes() }).collect();
            c.poke(*at, &bytes);
        }
        c.regs = Regs { arch: Arch::Mips, bits, mode, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        (c.regs.pc, c.regs.r[gpr(4) as usize]) = (code[0].0, DATA);
        c
    }

    fn r(c: &Cpu, i: u8) -> u64 {
        c.regs.r[gpr(i) as usize]
    }

    fn every(f: impl Fn(u32, u16, bool)) {
        for (bits, big, fast) in (0..8).map(|i| (32 << (i & 1), i >> 1 & 1, i >> 2 == 1)) {
            f(bits, big, fast)
        }
    }

    #[test]
    fn slot_on_the_next_page() {
        let code: &[(u64, &[u32])] =
            &[(CODE + 0xffc, &[0x1000_0003, 0x2442_0001]), (CODE + 0x100c, &[0x2403_0007, 0xd])];
        every(|bits, big, fast| {
            for one in [false, true] {
                let mut c = machine(bits, big, fast, true, code);
                if one {
                    assert_eq!(c.run(1), Exit::Limit);
                    assert_eq!((r(&c, 2), r(&c, 3)), (0, 0));
                }
                assert_eq!(c.run(100), Exit::Int(3));
                assert_eq!((r(&c, 2), r(&c, 3), c.icount), (1, 7, 4));
            }
            let mut c = machine(bits, big, fast, false, &code[..1]);
            let e = c.run(100);
            assert!(matches!(e, Exit::Fault(Fault::Page { at, .. }) if at == CODE + 0x1000), "{e:?}");
            c.map(CODE + 0x1000, 0x1000, R | X, crate::mem::Back::Zero, 0, 0, 0);
            for (at, words) in [(CODE + 0x1000, &code[0].1[1..]), (CODE + 0x100c, code[1].1)] {
                let bytes: Vec<u8> =
                    words.iter().flat_map(|w| if big != 0 { w.to_be_bytes() } else { w.to_le_bytes() }).collect();
                c.poke(at, &bytes);
            }
            assert_eq!(c.run(100), Exit::Int(3));
            assert_eq!((r(&c, 2), r(&c, 3)), (1, 7));
        })
    }

    #[test]
    fn fault_in_a_slot() {
        let code: &[(u64, &[u32])] = &[(CODE, &[0x0c00_4040, 0x8c85_1000]), (CODE + 0x100, &[0xd])];
        every(|bits, big, fast| {
            let mut c = machine(bits, big, fast, true, code);
            c.regs.r[gpr(5) as usize] = 5;
            let e = c.run(100);
            assert!(matches!(e, Exit::Fault(Fault::Page { at, .. }) if at == DATA + 0x1000), "{e:?}");
            assert_eq!((r(&c, 5), r(&c, 31), c.icount), (5, CODE + 8, 1));
            c.map(DATA + 0x1000, 0x1000, R | W, crate::mem::Back::Zero, 0, 0, 0);
            assert_eq!(c.run(100), Exit::Int(3));
            assert_eq!((r(&c, 5), c.regs.pc), (0, CODE + 0x104));
        })
    }

    #[test]
    fn reservation() {
        every(|bits, big, fast| {
            for other in [0, 0xac85_0000] {
                let mut c = machine(
                    bits,
                    big,
                    fast,
                    true,
                    &[(CODE, &[0xc082_0000, other, 0x2443_0001, 0xe083_0000, 0x8c86_0000, 0xd])],
                );
                c.regs.r[gpr(5) as usize] = 9;
                assert_eq!(c.run(100), Exit::Int(3));
                assert_eq!((r(&c, 3), r(&c, 6)), if other == 0 { (1, 1) } else { (0, 9) });
            }
        })
    }

    #[test]
    fn parts_of_a_word() {
        every(|bits, big, fast| {
            let (left, right) = if big != 0 { (1, 4) } else { (4, 1) };
            let code =
                [0x8882_0000 | left, 0x9882_0000 | right, 0xa882_0020 + left, 0xb882_0020 + right, 0x8c83_0020, 0xd];
            let mut c = machine(bits, big, fast, true, &[(CODE, &code)]);
            c.poke(DATA, &[1, 2, 3, 0x84, 5, 6, 7, 8]);
            assert_eq!(c.run(100), Exit::Int(3));
            let want: u64 = if big != 0 { 0x0203_8405 } else { 0x0584_0302 };
            assert_eq!(r(&c, 2), want);
            let mut b = [0; 8];
            c.peek(DATA + 0x20, &mut b);
            assert_eq!(b, [0, 2, 3, 0x84, 5, 0, 0, 0]);
            assert_eq!(
                r(&c, 3),
                if big != 0 { 0x0002_0384 } else { 0xffff_ffff_8403_0200 & if bits == 64 { !0 } else { 0xffff_ffff } }
            );
        })
    }

    #[test]
    fn short_code_and_back() {
        for (feat, big, fast) in (0..8).map(|i| ([0, feat::MIPS16][i & 1], (i >> 1 & 1) as u16, i >> 2 == 1)) {
            let short: &[u16] = if feat == 0 { &[0x3040, 5, 0x45bf] } else { &[0x6a05, 0xe8a0] };
            let mut c = machine(32, big, fast, true, &[(CODE, &[0x7400_4040, 0, 0xd])]);
            c.profile.feat = feat;
            let bytes: Vec<u8> =
                short.iter().flat_map(|h| if big != 0 { h.to_be_bytes() } else { h.to_le_bytes() }).collect();
            c.poke(CODE + 0x100, &bytes);
            assert_eq!(c.run(100), Exit::Int(3));
            assert_eq!((r(&c, 2), r(&c, 31), c.regs.pc), (5, CODE + 8, CODE + 12));
        }
    }
}
