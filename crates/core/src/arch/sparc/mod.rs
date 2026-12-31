//! SPARC, 32 bit (V8 with the LEON additions) and 64 bit (V9 as in UltraSPARC and Niagara, with
//! VIS), after "The SPARC Architecture Manual" Version 8 and Version 9 and "UltraSPARC Architecture
//! 2005".
//!
//! Bit 1 of an address marks a delay slot, see [`super::Arch::slot_tag`]. A delay slot may contain
//! another jump, in which case one instruction runs at the first target before execution continues
//! at the second.

mod asi;
mod fpu;
mod handler;
mod state;
mod unit;
mod vis;

use super::{arg, gpr, mode, uses, vr, Arch, Family, Slot, RRR};
use crate::cpu::{reg::*, Access, Cpu, Fault, Regs};
use crate::ir::*;
use crate::lift::{Done, Lifter};
use fpu::{f_cmp, f_convert, f_from_int, f_half, f_madd, f_move, f_to_int, f_two, f_wide, getfsr, putfsr};
pub use handler::{handle, listens, ready};
pub(super) use state::moves;
use state::{done, mac, moved, rdasr, rdpr, rdpsr, rett, window, wrasr, wrpr, wrpsr};
pub use state::{kept, known_as, serve};
pub use unit::{goes_on, noted, walk};
use vis::{v_array, v_cmp, v_edge, v_mul, v_note, v_two};

pub mod feat {
    pub const SUN4V: u64 = 1;
}

pub(self) mod own {
    use super::mode::OWN;
    pub const NO_FP: u16 = OWN;
    pub const AM: u16 = OWN << 1;
}

const XN: u8 = X0;
const XZ: u8 = X0 + 1;
const XV: u8 = X0 + 2;
const XC: u8 = X0 + 3;
const FCC0: u8 = X0 + 4;
const FCCS: u8 = X0 + 5;
pub(super) const Y: u8 = FSB;
const ICC: [u8; 4] = [FN, FZ, FV, FC];
const XCC: [u8; 4] = [XN, XZ, XV, XC];
const SOFTWARE_RESET: i64 = 0x1_0004;
const T5: u8 = T4 + 1;
const COND: u8 = GSB;
const KEEP: u8 = T3;

mod why {
    pub const INVALID: i64 = 1;
    pub const DIVIDE: i64 = 4;
    pub const PRIVILEGED: [i64; 2] = [0x1_0003, 0x1_0011];
    pub const NO_FP: [i64; 2] = [0x1_0004, 0x1_0020];
    pub const TAG: [i64; 2] = [0x1_000a, 0x1_0023];
    pub const NO_COPROCESSOR: i64 = 0x1_0024;
    pub const OTHER: i64 = 0x1_0008;
    pub const SOFTWARE: [i64; 2] = [0x1_0080, 0x1_0100];
}

pub const HERE: Option<&'static Family> = Some(&FAMILY);
pub static FAMILY: Family = Family {
    arch: Arch::Sparc,
    name64: "sparc64",
    name32: "sparc",
    regs: &REGS,
    more: &MORE,
    sp: gpr(14),
    ret: gpr(8),
    link: gpr(15),
    args: &[8, 9, 10, 11, 12, 13],
    insn: (4, 4),
    flags: state::flags,
    set_flags: state::set_flags,
    special: state::special,
    set_special: state::set_special,
    enter: |r, at| r.pc = (if r.bits == 32 { at as u32 as u64 } else { at }) & !3,
    reset: state::reset,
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

const fn s(i: u16) -> Slot {
    Slot::Special(i)
}

const fn f(i: u16) -> Slot {
    s(state::F + i)
}

const fn sys(i: usize, n: u8) -> Slot {
    Slot::Sys(i as u8, n)
}

static REGS: [(&str, Slot); 85] = names! {
    "pc" => Slot::Pc, "npc" => s(state::NPC),
    "g0" => x(0), "g1" => x(1), "g2" => x(2), "g3" => x(3), "g4" => x(4), "g5" => x(5), "g6" => x(6), "g7" => x(7),
    "o0" => x(8), "o1" => x(9), "o2" => x(10), "o3" => x(11), "o4" => x(12), "o5" => x(13), "sp" => x(14), "o7" => x(15),
    "l0" => x(16), "l1" => x(17), "l2" => x(18), "l3" => x(19), "l4" => x(20), "l5" => x(21), "l6" => x(22), "l7" => x(23),
    "i0" => x(24), "i1" => x(25), "i2" => x(26), "i3" => x(27), "i4" => x(28), "i5" => x(29), "fp" => x(30), "i7" => x(31),
    "y" => Slot::R(Y, 0, 32), "ccr" => Slot::Flags, "fsr" => s(state::FSR),
    "f0" => f(0), "f1" => f(1), "f2" => f(2), "f3" => f(3), "f4" => f(4), "f5" => f(5), "f6" => f(6), "f7" => f(7),
    "f8" => f(8), "f9" => f(9), "f10" => f(10), "f11" => f(11), "f12" => f(12), "f13" => f(13), "f14" => f(14), "f15" => f(15),
    "f16" => f(16), "f17" => f(17), "f18" => f(18), "f19" => f(19), "f20" => f(20), "f21" => f(21), "f22" => f(22), "f23" => f(23),
    "f24" => f(24), "f25" => f(25), "f26" => f(26), "f27" => f(27), "f28" => f(28), "f29" => f(29), "f30" => f(30), "f31" => f(31),
    "f32" => f(32), "f34" => f(34), "f36" => f(36), "f38" => f(38), "f40" => f(40), "f42" => f(42), "f44" => f(44), "f46" => f(46),
    "f48" => f(48), "f50" => f(50), "f52" => f(52), "f54" => f(54), "f56" => f(56), "f58" => f(58), "f60" => f(60), "f62" => f(62),
};

const fn d(i: u8) -> Slot {
    Slot::V(vr(i), 0, 8)
}

static MORE: [(&str, Slot); 74] = names! {
    "o6" => x(14), "i6" => x(30),
    "d0" => d(0), "d2" => d(1), "d4" => d(2), "d6" => d(3), "d8" => d(4), "d10" => d(5), "d12" => d(6), "d14" => d(7),
    "d16" => d(8), "d18" => d(9), "d20" => d(10), "d22" => d(11), "d24" => d(12), "d26" => d(13), "d28" => d(14), "d30" => d(15),
    "d32" => d(16), "d34" => d(17), "d36" => d(18), "d38" => d(19), "d40" => d(20), "d42" => d(21), "d44" => d(22), "d46" => d(23),
    "d48" => d(24), "d50" => d(25), "d52" => d(26), "d54" => d(27), "d56" => d(28), "d58" => d(29), "d60" => d(30), "d62" => d(31),
    "icc" => s(state::ICC), "xcc" => s(state::XCC),
    "fcc0" => s(state::FCC), "fcc1" => s(state::FCC + 1), "fcc2" => s(state::FCC + 2), "fcc3" => s(state::FCC + 3),
    "psr" => s(state::PSR_ALL), "wim" => sys(state::WIM, 32), "tbr" => sys(state::TBR, 32),
    "mmuctrl" => s(state::MMU), "ctxptr" => sys(unit::POINTER, 32), "ctx" => sys(unit::CONTEXT, 32), "sfsr" => sys(unit::STATUS, 32), "sfar" => sys(unit::ADDRESS, 32),
    "pstate" => s(state::F_PSTATE), "fprs" => s(state::F_FPRS), "cwp" => s(state::F_CWP), "gl" => s(state::F_GL),
    "tpc" => s(state::LEVEL), "tnpc" => s(state::LEVEL + 1), "tstate" => s(state::LEVEL + 2), "tt" => s(state::LEVEL + 3),
    "tl" => sys(state::TL, 64), "tba" => sys(state::TBA, 64), "pil" => sys(state::PIL, 64), "asi" => sys(state::ASI, 8), "gsr" => sys(state::GSR, 64),
    "cansave" => sys(state::CANSAVE, 64), "canrestore" => sys(state::CANRESTORE, 64), "cleanwin" => sys(state::CLEANWIN, 64),
    "otherwin" => sys(state::OTHERWIN, 64), "wstate" => sys(state::WSTATE, 64), "ver" => sys(state::VER, 64), "tick" => sys(state::TICK, 64),
    "asr16" => sys(state::ASR + 16, 64), "asr17" => sys(state::ASR + 17, 64), "asr18" => sys(state::ASR + 18, 64),
    "softint" => sys(state::ASR + 22, 64), "tick_cmpr" => sys(state::ASR + 23, 64), "stick_cmpr" => sys(state::ASR + 25, 64),
};

functions!(Arch::Sparc;
    window moved done rett rdasr wrasr rdpr wrpr rdpsr wrpsr mac divide trap other
    getfsr putfsr f_two f_wide f_convert f_to_int f_from_int f_cmp f_move f_madd f_half
    v_two v_cmp v_edge v_array v_note v_mul);
use asi::other;

macro_rules! reg {
    ($c:expr, $i:expr) => {
        *$c.regs.r.get_unchecked_mut($i as usize)
    };
}

pub(self) use reg;

/// Divides 64 bits, with the upper half in register c, by 32 bits. Overflow saturates and sets bit
/// 32 of the result; imm 1 means signed.
unsafe fn divide(c: &mut Cpu, o: &Op) -> bool {
    let (n, by) = (reg!(c, o.c) << 32 | reg!(c, o.a) & 0xffff_ffff, reg!(c, o.b) as u32);
    if by == 0 {
        c.fault = Some(Fault::Divide);
        return true;
    }
    reg!(c, o.d) = if o.imm == 0 {
        let q = n / by as u64;
        if q >> 32 != 0 {
            0x1_ffff_ffff
        } else {
            q
        }
    } else {
        let q = n as i64 as i128 / by as i32 as i128;
        let r = q.clamp(i32::MIN as i128, i32::MAX as i128);
        r as u32 as u64 | ((r != q) as u64) << 32
    };
    false
}

unsafe fn trap(c: &mut Cpu, o: &Op) -> bool {
    if reg!(c, o.b) == 0 {
        return false;
    }
    let n = reg!(c, o.a) as u32 & (o.imm >> 32) as u32;
    let r = if n == 3 && o.imm >> 16 & 1 != 0 && !ready(&c.regs) {
        state::flush(c)
    } else {
        Err(Fault::Trap((o.imm as u32 & 0xffff) + n))
    };
    state::fail(c, r)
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

fn double(i: u32) -> u8 {
    (i >> 1 & 15 | (i & 1) << 4) as u8
}

fn sx(v: u32, n: u32) -> i64 {
    (((v << (32 - n)) as i32) >> (32 - n)) as i64
}

fn v9(l: &Lifter) -> bool {
    l.bits == 64
}

fn narrow(l: &Lifter) -> bool {
    l.bits == 32 || l.mode & own::AM != 0
}

fn cut(l: &Lifter, v: u64) -> u64 {
    if narrow(l) {
        v as u32 as u64
    } else {
        v
    }
}

fn raise(l: &mut Lifter, n: i64) -> Done {
    l.raise(n);
    Done::Break
}

fn invalid(l: &mut Lifter) -> Done {
    raise(l, why::INVALID)
}

fn kernel(l: &mut Lifter) -> bool {
    let ok = l.mode & mode::KERNEL != 0;
    if !ok {
        l.raise(why::PRIVILEGED[v9(l) as usize])
    }
    ok
}

#[derive(Clone, Copy)]
enum B {
    R(u8),
    I(i64),
}

fn second(w: u32) -> B {
    if w >> 13 & 1 != 0 {
        B::I(sx(w, 13))
    } else {
        B::R(rd(w & 31))
    }
}

fn two(l: &mut Lifter, k: K, sz: u8, d: u8, a: u8, b: B) -> &mut Op {
    match b {
        B::R(b) => l.op(k, sz, d, a, b),
        B::I(v) => l.opi(k, sz, d, a, v),
    }
}

fn sum(l: &mut Lifter, d: u8, a: u8, b: B) {
    let n = if narrow(l) { 4 } else { 8 };
    match b {
        B::R(b) => l.op(K::Lea, n, d, a, b).imm = 0,
        B::I(v) => l.op(K::Lea, n, d, a, ZERO).imm = v,
    }
}

fn mem(l: &mut Lifter, w: u32, n: u8) -> (u8, i64) {
    let a = rd(w >> 14 & 31);
    let b = match second(w) {
        B::R(ZERO) => B::I(0),
        b => b,
    };
    if let B::I(v) = b {
        if v & (n as i64 - 1) == 0 && l.mode & own::AM == 0 {
            if a != ZERO {
                l.check_aligned(a, n)
            }
            return (a, v);
        }
    }
    sum(l, TA, a, b);
    l.check_aligned(TA, n);
    (TA, 0)
}

fn codes(l: &mut Lifter, sub: bool, d: u8, a: u8, b: B, carry: u8) {
    let one = if !sub && carry == ZERO { ZERO } else { T2 };
    if one == T2 {
        l.opi(K::Xor, 8, T2, carry, sub as i64);
    }
    let nb = if sub { turned(l, b) } else { b };
    for sz in [4, 8] {
        let [n, z, v, c] = if sz == 4 { ICC } else { XCC };
        l.opi(K::Shr, sz, n, d, sz as i64 * 8 - 1);
        l.is_imm(4, sz, z, d, 0);
        two(l, K::Over, sz, v, a, nb).c = one;
        if sub && carry == ZERO {
            two(l, K::Is, sz, c, a, b).c = 2
        } else {
            two(l, K::Carry, sz, c, a, nb).c = one;
            if sub {
                l.opi(K::Xor, 8, c, c, 1);
            }
        }
        if !v9(l) {
            break;
        }
    }
}

fn turned(l: &mut Lifter, b: B) -> B {
    match b {
        B::R(b) => {
            l.op(K::Not, 8, T1, b, ZERO);
            B::R(T1)
        }
        B::I(v) => B::I(!v),
    }
}

fn codes_of(l: &mut Lifter, d: u8) {
    for sz in [4, 8] {
        let [n, z, v, c] = if sz == 4 { ICC } else { XCC };
        l.opi(K::Shr, sz, n, d, sz as i64 * 8 - 1);
        l.is_imm(4, sz, z, d, 0);
        l.movi(v, 0);
        l.movi(c, 0);
        if !v9(l) {
            break;
        }
    }
}

/// Whether condition `n` holds: known, or in register `k`. That is only `COND` for jumps, since
/// other instructions may be in the delay slot of a jump that still needs it.
fn condition(l: &mut Lifter, k: u8, long: bool, n: u32) -> Option<bool> {
    let (cn, cz, cv, cc) = if long { (XN, XZ, XV, XC) } else { (FN, FZ, FV, FC) };
    match n & 7 {
        0 => return Some(n & 8 != 0),
        1 => l.op(K::Mov, 8, k, cz, ZERO),
        2 | 3 => {
            l.op(K::Xor, 8, k, cn, cv);
            l.op(K::Or, 8, k, k, if n & 7 == 2 { cz } else { ZERO })
        }
        4 => l.op(K::Or, 8, k, cc, cz),
        5 => l.op(K::Mov, 8, k, cc, ZERO),
        6 => l.op(K::Mov, 8, k, cn, ZERO),
        _ => l.op(K::Mov, 8, k, cv, ZERO),
    };
    if n & 8 != 0 {
        l.opi(K::Xor, 8, k, k, 1);
    }
    None
}

fn float_condition(l: &mut Lifter, k: u8, cc: u32, n: u32) -> Option<bool> {
    if n & 7 == 0 {
        return Some(n != 0);
    }
    // the relations for which each condition holds: equal, less, greater, unordered
    const HOLDS: [u64; 16] = [0, 14, 6, 10, 2, 12, 4, 8, 15, 1, 9, 5, 13, 3, 11, 7];
    let from = if cc == 0 {
        FCC0
    } else {
        l.opi(K::Shr, 8, T1, FCCS, 2 * cc as i64 - 2);
        l.opi(K::And, 8, T1, T1, 3);
        T1
    };
    l.movi(k, HOLDS[n as usize]);
    l.op(K::Shr, 8, k, k, from);
    l.opi(K::And, 8, k, k, 1);
    None
}

fn register_condition(l: &mut Lifter, k: u8, a: u8, n: u32) -> Option<()> {
    let cc = [0, 4, 14, 12, 0, 5, 15, 13][n as usize & 7];
    if cc == 0 {
        return None;
    }
    l.is_imm(cc, 8, k, a, 0);
    Some(())
}

#[derive(Clone, Copy)]
struct Place {
    at: u64,
    next: u64,
    after: u64,
}

/// A branch to `to` if `COND` is not 0, or as given by `known`. With `annul`, the delay slot only
/// runs if a conditional branch is taken, and never after an unconditional one.
fn branch(l: &mut Lifter, p: &Place, known: Option<bool>, to: u64, annul: bool) -> Done {
    if l.slot {
        return second_jump(l, known, to, annul);
    }
    match (known, annul) {
        (Some(false), false) => Done::Next,
        (Some(false), true) => Done::End(Term::Jump(p.after), Flow::Jump),
        (Some(true), true) => Done::End(Term::Jump(to), Flow::Jump),
        (Some(true), false) => {
            l.movi(NEXT, to);
            Done::Slot(Term::Jump(to), Flow::Jump)
        }
        (None, false) => {
            l.movi(T1, to);
            l.movi(T2, p.after);
            l.pick(8, NEXT, COND, T1, T2);
            Done::Slot(Term::IfReg(COND, to, p.after), Flow::Jump)
        }
        (None, true) => {
            l.movi(NEXT, to);
            Done::End(Term::IfReg(COND, p.next | 2, p.after), Flow::Jump)
        }
    }
}

/// A branch in a delay slot: one instruction runs at the target of the first branch in `NEXT`, then
/// execution continues at `to`.
fn second_jump(l: &mut Lifter, known: Option<bool>, to: u64, annul: bool) -> Done {
    if known == Some(true) && annul {
        return Done::End(Term::Jump(to), Flow::Jump);
    }
    if known == Some(false) && !annul {
        return Done::Next;
    }
    let n = if narrow(l) { 4 } else { 8 };
    l.opi(K::Or, 8, T1, NEXT, 2);
    l.op(K::Lea, n, T2, NEXT, ZERO).imm = if annul { 4 } else { 0 };
    let go = match known {
        Some(true) => T1,
        Some(false) => T2,
        None => {
            l.pick(8, T1, COND, T1, T2);
            T1
        }
    };
    l.movi(NEXT, to);
    Done::End(Term::Reg(go), Flow::Jump)
}

fn jump_reg(l: &mut Lifter, to: u8, flow: Flow) -> Done {
    if l.slot {
        l.opi(K::Or, 8, T1, NEXT, 2);
        l.op(K::Mov, 8, NEXT, to, ZERO);
        return Done::End(Term::Reg(T1), flow);
    }
    l.op(K::Mov, 8, NEXT, to, ZERO);
    Done::Slot(Term::Reg(NEXT), flow)
}

fn one(l: &mut Lifter, at: u64, n: usize) -> (u8, Done) {
    if n < 4 {
        return (4, Done::NoRule);
    }
    let w = u32::from_be_bytes([l.raw[0], l.raw[1], l.raw[2], l.raw[3]]);
    let p = Place { at, next: cut(l, at.wrapping_add(4)), after: cut(l, at.wrapping_add(8)) };
    let done = match w >> 30 {
        0 => jumps(l, &p, w),
        1 => {
            l.movi(gpr(15), at);
            let to = cut(l, at.wrapping_add(((w << 2) as i32) as i64 as u64));
            match branch(l, &p, Some(true), to, false) {
                Done::Slot(t, _) => Done::Slot(t, Flow::Call),
                Done::End(t, _) => Done::End(t, Flow::Call),
                d => d,
            }
        }
        2 => arith(l, &p, w),
        _ => memory(l, w),
    };
    (4, done)
}

fn jumps(l: &mut Lifter, p: &Place, w: u32) -> Done {
    let (annul, cond) = (w >> 29 & 1 != 0, w >> 25 & 15);
    let far = |l: &Lifter, v: i64| cut(l, p.at.wrapping_add((v << 2) as u64));
    let kind = w >> 22 & 7;
    let new = v9(l);
    match kind {
        4 => {
            l.movi(wr(w >> 25 & 31), ((w & 0x3f_ffff) << 10) as u64);
            Done::Next
        }
        2 => {
            let k = condition(l, COND, false, cond);
            let to = far(l, sx(w, 22));
            branch(l, p, k, to, annul)
        }
        1 if new => {
            if w >> 20 & 1 != 0 {
                return invalid(l);
            }
            let k = condition(l, COND, w >> 21 & 1 != 0, cond);
            let to = far(l, sx(w, 19));
            branch(l, p, k, to, annul)
        }
        5 | 6 => {
            if kind == 5 && !new {
                return invalid(l);
            }
            if l.mode & own::NO_FP != 0 {
                return raise(l, why::NO_FP[new as usize]);
            }
            let k = float_condition(l, COND, if kind == 5 { w >> 20 & 3 } else { 0 }, cond);
            let to = far(l, if kind == 5 { sx(w, 19) } else { sx(w, 22) });
            branch(l, p, k, to, annul)
        }
        3 if new => {
            let a = rd(w >> 14 & 31);
            if w >> 28 & 1 != 0 {
                return compare_and_branch(l, p, w);
            }
            if register_condition(l, COND, a, w >> 25 & 7).is_none() {
                return invalid(l);
            }
            let to = far(l, sx((w >> 20 & 3) << 14 | w & 0x3fff, 16));
            branch(l, p, None, to, annul)
        }
        7 if !new => raise(l, why::NO_COPROCESSOR),
        _ => invalid(l),
    }
}

fn compare_and_branch(l: &mut Lifter, p: &Place, w: u32) -> Done {
    let (n, sz) = (w >> 29 << 3 & 8 | w >> 25 & 7, if w >> 21 & 1 != 0 { 8 } else { 4 });
    let cc = [0u8, 4, 14, 12, 6, 2, 0, 0][n as usize & 7];
    if l.slot || n & 7 == 0 {
        return invalid(l);
    }
    let (a, b) = (rd(w >> 14 & 31), if w >> 13 & 1 != 0 { B::I(sx(w, 5)) } else { B::R(rd(w & 31)) });
    match n & 7 {
        6 => {
            two(l, K::Sub, sz, T0, a, b);
            l.opi(K::Shr, sz, COND, T0, sz as i64 * 8 - 1);
        }
        7 => {
            let nb = turned(l, b);
            l.movi(T2, 1);
            two(l, K::Over, sz, COND, a, nb).c = T2
        }
        _ => two(l, K::Is, sz, COND, a, b).c = cc,
    }
    if n & 8 != 0 {
        l.opi(K::Xor, 8, COND, COND, 1);
    }
    let to = cut(l, p.at.wrapping_add((sx((w >> 19 & 3) << 8 | w >> 5 & 255, 10) << 2) as u64));
    Done::End(Term::IfReg(COND, to, p.next), Flow::Jump)
}

fn arith(l: &mut Lifter, p: &Place, w: u32) -> Done {
    let (op3, t, a, b) = (w >> 19 & 63, w >> 25 & 31, rd(w >> 14 & 31), second(w));
    let (d, new) = (wr(t), v9(l));
    let size = l.word();
    let set = op3 & 0x30 == 0x10;
    match op3 {
        0..=8 | 0xc | 0x10..=0x18 | 0x1c => {
            let k = op3 & 15;
            let r = if set { T0 } else { d };
            match k {
                0 | 8 => two(l, K::Add, size, r, a, b),
                4 | 0xc => two(l, K::Sub, size, r, a, b),
                1 => two(l, K::And, size, r, a, b),
                2 => two(l, K::Or, size, r, a, b),
                3 => two(l, K::Xor, size, r, a, b),
                _ => {
                    let nb = turned(l, b);
                    two(l, [K::And, K::Or, K::Xor][k as usize - 5], size, r, a, nb)
                }
            };
            if k == 8 || k == 0xc {
                l.op(if k == 8 { K::Add } else { K::Sub }, size, r, r, FC);
            }
            if set {
                match k {
                    0 | 4 => codes(l, k == 4, T0, a, b, ZERO),
                    8 | 0xc => codes(l, k == 0xc, T0, a, b, FC),
                    _ => codes_of(l, T0),
                }
                l.op(K::Mov, 8, d, T0, ZERO);
            }
        }
        9 if new => {
            two(l, K::Mul, 8, d, a, b);
        }
        0xd | 0x2d if new => {
            match b {
                B::I(0) => return raise(l, why::DIVIDE),
                B::I(_) => {}
                B::R(b) => {
                    l.is_imm(4, 8, T1, b, 0);
                    l.raise_if(T1, why::DIVIDE)
                }
            }
            two(l, if op3 == 0xd { K::DivU } else { K::DivS }, 8, d, a, b);
        }
        0xa | 0xb | 0x1a | 0x1b => {
            let signed = op3 & 1 != 0;
            let k = if signed { K::Sext32 } else { K::Mov };
            let sz = if signed { 8 } else { 4 };
            l.op(k, sz, T0, a, ZERO);
            match b {
                B::R(b) => {
                    l.op(k, sz, T1, b, ZERO);
                }
                B::I(v) => l.movi(T1, if signed { v as u64 } else { v as u32 as u64 }),
            }
            l.op(K::Mul, 8, T0, T0, T1);
            l.opi(K::Shr, 8, Y, T0, 32);
            if set {
                codes_of(l, T0)
            }
            l.op(K::Mov, size, d, T0, ZERO);
        }
        0xe | 0xf | 0x1e | 0x1f => {
            let signed = op3 & 1 != 0;
            let b = match b {
                B::R(b) => b,
                B::I(v) => {
                    l.movi(T1, v as u32 as u64);
                    T1
                }
            };
            let o = l.call(F::divide.number(), arg::of(arg::R, arg::R, arg::R, arg::R), T0, a, b, signed as i64);
            (o.im, o.c) = (true, Y);
            l.op(if signed && new { K::Sext32 } else { K::Mov }, if signed && new { 8 } else { 4 }, T1, T0, ZERO);
            if set {
                codes_of(l, T1);
                l.opi(K::Shr, 8, FV, T0, 32);
            }
            l.op(K::Mov, 8, d, T1, ZERO);
        }
        0x20..=0x23 => {
            let sub = op3 & 1 != 0;
            two(l, if sub { K::Sub } else { K::Add }, size, T0, a, b);
            two(l, K::Or, 8, T3, a, b);
            l.opi(K::And, 8, T3, T3, 3);
            l.is_imm(5, 8, T3, T3, 0);
            if op3 & 2 != 0 {
                let nb = if sub { turned(l, b) } else { b };
                l.movi(T2, sub as u64);
                two(l, K::Over, 4, T1, a, nb).c = T2;
                l.op(K::Or, 8, T1, T1, T3);
                l.raise_if(T1, why::TAG[new as usize])
            }
            codes(l, sub, T0, a, b, ZERO);
            l.op(K::Or, 8, FV, FV, T3);
            l.op(K::Mov, 8, d, T0, ZERO);
        }
        0x24 => {
            l.op(K::Mov, 4, T0, a, ZERO);
            l.opi(K::And, 8, T3, T0, 1);
            l.opi(K::Shr, 4, T0, T0, 1);
            l.op(K::Xor, 8, T1, FN, FV);
            l.opi(K::Shl, 4, T1, T1, 31);
            l.op(K::Or, 4, T0, T0, T1);
            l.opi(K::And, 8, T1, Y, 1);
            match b {
                B::R(b) => l.pick(4, T5, T1, b, ZERO),
                B::I(v) => {
                    l.movi(T5, v as u32 as u64);
                    l.pick(4, T5, T1, T5, ZERO)
                }
            }
            l.opi(K::Shr, 4, Y, Y, 1);
            l.opi(K::Shl, 4, T3, T3, 31);
            l.op(K::Or, 4, Y, Y, T3);
            l.op(K::Add, 8, T4, T0, T5);
            codes(l, false, T4, T0, B::R(T5), ZERO);
            l.op(K::Mov, size, d, T4, ZERO);
        }
        0x25..=0x27 => {
            let long = new && w >> 12 & 1 != 0;
            let most = if long { 63 } else { 31 };
            let b = match b {
                B::I(_) => B::I((w & most) as i64),
                B::R(b) => {
                    l.opi(K::And, 8, T1, b, most as i64);
                    B::R(T1)
                }
            };
            match op3 {
                0x25 => two(l, K::Shl, size, d, a, b),
                0x26 => two(l, K::Shr, if long { 8 } else { 4 }, d, a, b),
                _ if long || !new => two(l, K::Sar, size, d, a, b),
                _ => {
                    two(l, K::Sar, 4, T0, a, b);
                    l.op(K::Sext32, 8, d, T0, ZERO)
                }
            };
        }
        0x28 => return read_state(l, p, w),
        0x30 => return write_state(l, w),
        0x29..=0x2b | 0x31..=0x33 => return if new { privileged(l, w) } else { privileged_old(l, w) },
        0x2c | 0x2f if new => {
            let (known, v) = if op3 == 0x2c {
                let v = if w >> 13 & 1 != 0 { B::I(sx(w, 11)) } else { b };
                let (cc, n) = (w >> 11 & 3, w >> 14 & 15);
                if w >> 18 & 1 == 0 {
                    if l.mode & own::NO_FP != 0 {
                        return raise(l, why::NO_FP[1]);
                    }
                    (float_condition(l, KEEP, cc, n), v)
                } else if cc & 1 != 0 {
                    return invalid(l);
                } else {
                    (condition(l, KEEP, cc == 2, n), v)
                }
            } else {
                if register_condition(l, KEEP, a, w >> 10 & 7).is_none() {
                    return invalid(l);
                }
                (None, if w >> 13 & 1 != 0 { B::I(sx(w, 10)) } else { b })
            };
            let v = match v {
                B::R(b) => b,
                B::I(v) => {
                    l.movi(T0, v as u64);
                    T0
                }
            };
            match known {
                Some(false) => {}
                Some(true) => {
                    l.op(K::Mov, 8, d, v, ZERO);
                }
                None => l.pick(8, d, KEEP, v, rd(t)),
            }
        }
        0x2e if new => {
            if w >> 14 & 31 != 0 {
                return invalid(l);
            }
            let b = match b {
                B::R(b) => b,
                B::I(v) => {
                    l.movi(T0, v as u64);
                    T0
                }
            };
            l.pure(Pure::Popcnt, 8, d, b, ZERO).fl = 0;
        }
        0x34..=0x37 => return float(l, op3, w),
        0x38 => {
            sum(l, T0, a, b);
            l.check_aligned(T0, 4);
            l.movi(d, p.at);
            // `ret` and `retl` return after the call and its delay slot, 8 or 12 bytes further
            let back = t == 0 && matches!(w >> 14 & 31, 15 | 31) && matches!(b, B::I(8 | 12));
            return jump_reg(
                l,
                T0,
                if back {
                    Flow::Ret
                } else if t == 15 {
                    Flow::Call
                } else {
                    Flow::Jump
                },
            );
        }
        0x39 => {
            if !new && !kernel(l) {
                return Done::Break;
            }
            sum(l, T0, a, b);
            if new {
                l.call_big(F::window.number(), ZERO, T0, ZERO, 4);
                return jump_reg(l, T0, Flow::Ret);
            }
            l.check_aligned(T0, 4);
            // the mode changes, so the delay slot has to be its own block
            l.call_big(F::rett.number(), ZERO, ZERO, ZERO, 0).im = true;
            if l.slot {
                return jump_reg(l, T0, Flow::Ret);
            }
            l.op(K::Mov, 8, NEXT, T0, ZERO);
            return Done::End(Term::Jump(p.next | 2), Flow::Ret);
        }
        0x3a => return software_trap(l, w, a, b),
        0x3b => {}
        0x3c | 0x3d => {
            two(l, K::Add, size, T0, a, b);
            l.call_big(F::window.number(), ZERO, ZERO, ZERO, op3 as i64 & 1);
            l.op(K::Mov, 8, d, T0, ZERO);
        }
        0x3e if new => {
            if t > 1 || l.slot {
                return invalid(l);
            }
            if !kernel(l) {
                return Done::Break;
            }
            l.call_big(F::done.number(), ZERO, ZERO, ZERO, t as i64).im = true;
            return Done::End(Term::Reg(COND), Flow::Ret);
        }
        0x3e | 0x3f if !new => {
            let b = match b {
                B::R(b) => b,
                B::I(v) => {
                    l.movi(T1, v as u32 as u64);
                    T1
                }
            };
            l.call_big(F::mac.number(), T0, a, b, op3 as i64 & 1);
            l.op(K::Mov, 8, d, T0, ZERO);
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn software_trap(l: &mut Lifter, w: u32, a: u8, b: B) -> Done {
    let new = v9(l);
    if new && w >> 11 & 1 != 0 {
        return invalid(l);
    }
    let known = condition(l, KEEP, new && w >> 12 & 1 != 0, w >> 25 & 15);
    if known == Some(false) {
        return Done::Next;
    }
    let user = l.mode & mode::KERNEL == 0;
    let base = why::SOFTWARE[new as usize];
    // on sun4v, a system calls the hypervisor with the upper half of the trap numbers
    let most = if l.feat & feat::SUN4V != 0 && new && !user { 255 } else { 127 };
    let b = if let B::I(_) = b { B::I((w & most) as i64) } else { b };
    if let (B::I(n), ZERO) = (b, a) {
        if n != 3 || !user {
            if known.is_some() {
                return raise(l, base + n);
            }
            l.raise_if(KEEP, base + n);
            return Done::Next;
        }
    }
    if known.is_some() {
        l.movi(KEEP, 1)
    }
    two(l, K::Add, 8, T0, a, b);
    l.call_big(F::trap.number(), ZERO, T0, KEEP, (base & 0xffff) | (user as i64) << 16 | (most as i64) << 32);
    Done::Next
}

fn pack(l: &mut Lifter, d: u8, [n, z, v, c]: [u8; 4]) {
    l.op(K::Lea, 8, d, c, v).c = 1;
    l.op(K::Lea, 8, d, d, z).c = 2;
    l.op(K::Lea, 8, d, d, n).c = 3;
}

fn unpack(l: &mut Lifter, v: u8, from: i64, to: [u8; 4]) {
    for (i, f) in to.into_iter().enumerate() {
        l.opi(K::Shr, 8, f, v, from + 3 - i as i64);
        l.opi(K::And, 8, f, f, 1);
    }
}

const TO_R: u8 = arg::of(arg::R, arg::NO, arg::NO, arg::NO);
const FROM_R: u8 = arg::of(arg::NO, arg::R, arg::NO, arg::NO);

fn read_state(l: &mut Lifter, p: &Place, w: u32) -> Done {
    let (d, n, new) = (wr(w >> 25 & 31), w >> 14 & 31, v9(l));
    match n {
        0 => {
            l.op(K::Mov, 8, d, Y, ZERO);
        }
        15 => {}
        2 if new => {
            pack(l, T0, XCC);
            pack(l, T1, ICC);
            l.opi(K::Shl, 8, T0, T0, 4);
            l.op(K::Or, 8, d, T0, T1);
        }
        5 if new => l.movi(d, p.at),
        3 | 6 if new => {
            l.call(F::rdasr.number(), TO_R, d, ZERO, ZERO, n as i64);
        }
        4 | 24 if new => {
            l.call_big(F::rdasr.number(), d, ZERO, ZERO, n as i64);
            return Done::Alone;
        }
        19 if new => {
            if l.mode & own::NO_FP != 0 {
                return raise(l, why::NO_FP[1]);
            }
            l.call(F::rdasr.number(), TO_R, d, ZERO, ZERO, n as i64);
        }
        16..=18 | 22 | 23 | 25 | 26 if new => {
            if !kernel(l) {
                return Done::Break;
            }
            l.call(F::rdasr.number(), TO_R, d, ZERO, ZERO, n as i64);
        }
        _ if new => return invalid(l),
        _ => {
            l.call(F::rdasr.number(), TO_R, d, ZERO, ZERO, n as i64);
        }
    }
    Done::Next
}

fn write_state(l: &mut Lifter, w: u32) -> Done {
    let (n, new) = (w >> 25 & 31, v9(l));
    two(l, K::Xor, 8, T0, rd(w >> 14 & 31), second(w));
    match n {
        0 => {
            l.op(K::Mov, 4, Y, T0, ZERO);
        }
        2 if new => {
            unpack(l, T0, 0, ICC);
            unpack(l, T0, 4, XCC);
        }
        3 if new => {
            l.call(F::wrasr.number(), FROM_R, ZERO, T0, ZERO, 3);
        }
        6 if new => {
            l.call_big(F::wrasr.number(), ZERO, T0, ZERO, 6).im = true;
            return Done::Break;
        }
        15 if new => {
            if l.mode & mode::KERNEL != 0 {
                return raise(l, SOFTWARE_RESET);
            }
        }
        19 if new => {
            if l.mode & own::NO_FP != 0 {
                return raise(l, why::NO_FP[1]);
            }
            l.call(F::wrasr.number(), FROM_R, ZERO, T0, ZERO, 19);
        }
        16..=18 | 20..=25 if new => {
            if !kernel(l) {
                return Done::Break;
            }
            if n == 24 {
                l.call_big(F::wrasr.number(), ZERO, T0, ZERO, 24);
                return Done::Alone;
            }
            l.call(F::wrasr.number(), FROM_R, ZERO, T0, ZERO, n as i64);
        }
        27 if new => {}
        _ if new => return invalid(l),
        _ => {
            l.call(F::wrasr.number(), FROM_R, ZERO, T0, ZERO, n as i64);
        }
    }
    Done::Next
}

fn privileged(l: &mut Lifter, w: u32) -> Done {
    let (op3, t) = (w >> 19 & 63, w >> 25 & 31);
    if op3 == 0x2b {
        l.call_big(F::window.number(), ZERO, ZERO, ZERO, 2);
        return Done::Next;
    }
    if !kernel(l) {
        return Done::Break;
    }
    let sun4v = l.feat & feat::SUN4V != 0;
    match op3 {
        0x2a => {
            let n = w >> 14 & 31;
            if !(n < 15 || n == 16 && sun4v || n == 31) {
                return invalid(l);
            }
            if n == 4 {
                l.call_big(F::rdpr.number(), wr(t), ZERO, ZERO, 4);
                return Done::Alone;
            }
            l.call(F::rdpr.number(), TO_R, wr(t), ZERO, ZERO, n as i64).im = n < 4;
            Done::Next
        }
        0x32 => {
            if !(t < 15 || t == 16 && sun4v) {
                return invalid(l);
            }
            two(l, K::Xor, 8, T0, rd(w >> 14 & 31), second(w));
            l.call_big(F::wrpr.number(), ZERO, T0, ZERO, t as i64).im = true;
            if t == 4 {
                Done::Alone
            } else {
                Done::Break
            }
        }
        0x31 if t < 2 => {
            l.call_big(F::moved.number(), ZERO, ZERO, ZERO, t as i64);
            Done::Next
        }
        0x29 | 0x33 if sun4v => raise(l, why::PRIVILEGED[1]),
        _ => invalid(l),
    }
}

fn privileged_old(l: &mut Lifter, w: u32) -> Done {
    if !kernel(l) {
        return Done::Break;
    }
    let op3 = w >> 19 & 63;
    if op3 < 0x30 {
        l.call_big(F::rdpsr.number(), wr(w >> 25 & 31), ZERO, ZERO, op3 as i64 - 0x29);
        return Done::Next;
    }
    two(l, K::Xor, 8, T0, rd(w >> 14 & 31), second(w));
    l.op(K::Mov, 4, T0, T0, ZERO);
    l.call_big(F::wrpsr.number(), ZERO, T0, ZERO, op3 as i64 - 0x31).im = true;
    Done::Break
}

fn ordered(l: &mut Lifter, little: Option<bool>, f: impl FnOnce(&mut Lifter)) {
    let old = l.mode;
    if let Some(little) = little {
        l.mode = old & !mode::BIG | if little { 0 } else { mode::BIG }
    }
    f(l);
    l.mode = old
}

fn memory(l: &mut Lifter, w: u32) -> Done {
    let (op3, new) = (w >> 19 & 63, v9(l));
    if new && matches!(op3, 0x2d | 0x3d) {
        return Done::Next;
    }
    let casa = matches!(op3, 0x3c | 0x3e);
    if !new && op3 >= 0x30 && !(casa && op3 == 0x3c) {
        return if matches!(op3, 0x32 | 0x38..) { invalid(l) } else { raise(l, why::NO_COPROCESSOR) };
    }
    if !new && matches!(op3, 8 | 0xb | 0xe | 0x18 | 0x1b | 0x1e | 0x1c | 0xc) {
        return invalid(l);
    }
    if op3 & 0x10 == 0 {
        return if op3 < 0x10 { access(l, op3, w, None) } else { float_access(l, op3 & 15, w, None) };
    }
    if matches!(op3, 0x1c | 0x31 | 0x35 | 0x38..=0x3b | 0x3f) {
        return invalid(l);
    }
    let asi = (w >> 5) as u8;
    let float = op3 >= 0x30 && !casa;
    if !new {
        if w >> 13 & 1 != 0 {
            return invalid(l);
        }
        if !(casa && asi == 0xa) && !kernel(l) {
            return Done::Break;
        }
        return match asi {
            0x0b => access(l, if casa { op3 } else { op3 & 15 }, w & !0x1fe0, None),
            0x0a if l.mode & mode::KERNEL == 0 => access(l, op3, w & !0x1fe0, None),
            0x08..=0x0a | 0x1c | 0x20..=0x2f => alternate(l, w, true),
            3 | 4 | 0x18 | 0x19 if matches!(op3, 0x10 | 0x14) => {
                alternate(l, w, true);
                if op3 == 0x14 {
                    Done::Break
                } else {
                    Done::Next
                }
            }
            0x10..=0x14 | 0x1a | 0x1b if matches!(op3, 0x14..=0x17) => Done::Next,
            _ => Done::NoRule,
        };
    }
    if l.mode & own::NO_FP != 0 && float {
        return raise(l, why::NO_FP[1]);
    }
    let known = w >> 13 & 1 == 0;
    if known {
        let (what, little) = asi::space(asi, l.mode & mode::KERNEL != 0);
        match what {
            asi::Space::Plain if !float => {
                return access(l, if casa { op3 } else { op3 & 15 }, w & !0x1fe0, Some(little))
            }
            asi::Space::Plain => return float_access(l, op3 & 15, w & !0x1fe0, Some(little)),
            asi::Space::None if asi < 0x80 => return Done::NoRule,
            _ => {}
        }
    }
    alternate(l, w, known)
}

fn alternate(l: &mut Lifter, w: u32, known: bool) -> Done {
    let (op3, asi, t) = (w >> 19 & 63, (w >> 5) as u8, w >> 25 & 31);
    let second = if known { B::R(rd(w & 31)) } else { second(w) };
    let part = v9(l) && known && op3 == 0x37 && matches!(asi::space(asi, true).0, asi::Space::Part(_));
    sum(l, TA, rd(w >> 14 & 31), if matches!(op3, 0x3c | 0x3e) || part { B::I(0) } else { second });
    l.call_big(
        F::other.number(),
        ZERO,
        TA,
        rd(w & 31),
        (if known { asi as i64 } else { 256 }) | (op3 as i64) << 16 | (t as i64) << 24,
    );
    Done::Next
}

fn access(l: &mut Lifter, op3: u32, w: u32, little: Option<bool>) -> Done {
    let (t, new, size) = (w >> 25 & 31, v9(l), l.word());
    let (d, v) = (wr(t), rd(t));
    let load = |l: &mut Lifter, n: u8, signed: bool| {
        let (a, imm) = mem(l, w, n);
        ordered(l, little, |l| l.read(n, signed, d, a, imm));
        Done::Next
    };
    let store = |l: &mut Lifter, n: u8| {
        let (a, imm) = mem(l, w, n);
        ordered(l, little, |l| l.write(n, v, a, imm, T4));
        Done::Next
    };
    match op3 {
        0 => load(l, 4, false),
        1 => load(l, 1, false),
        2 => load(l, 2, false),
        8 if new => load(l, 4, true),
        9 => load(l, 1, true),
        0xa => load(l, 2, true),
        0xb if new => load(l, 8, false),
        4 => store(l, 4),
        5 => store(l, 1),
        6 => store(l, 2),
        0xe if new => store(l, 8),
        3 | 7 => {
            if t & 1 != 0 {
                return invalid(l);
            }
            let (a, imm) = mem(l, w, 8);
            let low = gpr(t as u8 | 1);
            ordered(l, little, |l| {
                let big = l.big();
                if op3 == 3 {
                    l.read(8, false, T0, a, imm);
                    let (first, other) = if big { (d, low) } else { (low, d) };
                    l.opi(K::Shr, 8, first, T0, 32);
                    l.op(K::Mov, 4, other, T0, ZERO);
                } else {
                    let (first, other) = if big { (v, low) } else { (low, v) };
                    l.opi(K::Shl, 8, T0, first, 32);
                    l.op(K::Mov, 4, T1, other, ZERO);
                    l.op(K::Or, 8, T0, T0, T1);
                    l.write(8, T0, a, imm, T4)
                }
            });
            Done::Next
        }
        0xd => {
            let (a, imm) = mem(l, w, 1);
            l.at(T3, a, imm);
            l.read(1, false, T0, T3, 0);
            l.movi(T1, 0xff);
            l.write(1, T1, T3, 0, T4);
            l.op(K::Mov, 8, d, T0, ZERO);
            Done::Next
        }
        0xf => {
            let (a, imm) = mem(l, w, 4);
            l.at(T3, a, imm);
            ordered(l, little, |l| {
                l.read(4, false, T0, T3, 0);
                l.write(4, v, T3, 0, T4)
            });
            l.op(K::Mov, 8, d, T0, ZERO);
            Done::Next
        }
        0x3c | 0x3e => {
            let n = if op3 == 0x3c { 4 } else { 8 };
            sum(l, T3, rd(w >> 14 & 31), B::I(0));
            l.check_aligned(T3, n);
            ordered(l, little, |l| {
                l.read(n, false, T0, T3, 0);
                l.op(K::Probe, 8, ZERO, T3, n);
                l.is(4, n, T1, T0, rd(w & 31));
                let mut v = v;
                if l.big() {
                    l.swap(n, T4, v);
                    v = T4
                }
                l.op(K::StoreIf, n, v, T3, ZERO).c = T1
            });
            l.op(K::Mov, size.max(4), d, T0, ZERO);
            Done::Next
        }
        _ => invalid(l),
    }
}

/// Vector register of a double. V8 has only 16 of them and ignores the lowest bit.
fn double_in(l: &Lifter, i: u32) -> u8 {
    vr(if v9(l) { double(i) } else { (i >> 1) as u8 })
}

fn from_single(l: &mut Lifter, t: u8, i: u32) {
    l.from_vec(t, vr(i as u8 / 2), false);
    if i & 1 == 0 {
        l.opi(K::Shr, 8, t, t, 32);
    } else {
        l.op(K::Mov, 4, t, t, ZERO);
    }
}

fn to_single(l: &mut Lifter, i: u32, t: u8) {
    l.from_vec(T5, vr(i as u8 / 2), false);
    if i & 1 == 0 {
        l.op(K::Mov, 4, T5, T5, ZERO);
        l.opi(K::Shl, 8, t, t, 32);
    } else {
        l.opi(K::And, 8, T5, T5, !0xffff_ffff);
    }
    l.op(K::Or, 8, T5, T5, t);
    l.to_vec(vr(i as u8 / 2), T5)
}

fn float_access(l: &mut Lifter, k: u32, w: u32, little: Option<bool>) -> Done {
    let (t, new) = (w >> 25 & 31, v9(l));
    if l.mode & own::NO_FP != 0 && k < 8 {
        return raise(l, why::NO_FP[new as usize]);
    }
    match k {
        0 => {
            let (a, imm) = mem(l, w, 4);
            ordered(l, little, |l| l.read(4, false, T0, a, imm));
            to_single(l, t, T0)
        }
        4 => {
            let (a, imm) = mem(l, w, 4);
            from_single(l, T0, t);
            ordered(l, little, |l| l.write(4, T0, a, imm, T4))
        }
        3 | 7 => {
            let v = double_in(l, t);
            let (a, imm) = mem(l, w, 8);
            if k == 3 {
                ordered(l, little, |l| l.read(8, false, T0, a, imm));
                l.to_vec(v, T0)
            } else {
                l.from_vec(T0, v, false);
                ordered(l, little, |l| l.write(8, T0, a, imm, T4))
            }
        }
        1 | 5 => {
            let n = match t {
                1 if new => 8,
                0 => 4,
                _ if !new => 4,
                _ => return invalid(l),
            };
            let (a, imm) = mem(l, w, n);
            if k == 1 {
                l.read(n, false, T0, a, imm);
                l.call(F::putfsr.number(), FROM_R, ZERO, T0, ZERO, 0);
                l.opi(K::Shr, 8, T1, T0, 10);
                l.opi(K::And, 8, FCC0, T1, 3);
                if n == 8 {
                    l.opi(K::Shr, 8, T1, T0, 32);
                    l.opi(K::And, 8, FCCS, T1, 63);
                }
            } else {
                l.call(F::getfsr.number(), RRR, T0, FCC0, FCCS, 0);
                l.write(n, T0, a, imm, T4);
                l.call(F::putfsr.number(), FROM_R, ZERO, ZERO, ZERO, 1);
            }
        }
        2 | 6 if new => {
            let v = double(t);
            if v & 1 != 0 {
                return invalid(l);
            }
            let (a, imm) = mem(l, w, 16);
            l.at(T3, a, imm);
            let (hi, lo) = (vr(v), vr(v | 1));
            if k == 2 {
                ordered(l, little, |l| {
                    l.read(8, false, T0, T3, 0);
                    l.read(8, false, T1, T3, 8)
                });
                l.to_vec(hi, T0);
                l.to_vec(lo, T1)
            } else {
                l.op(K::Probe, 8, ZERO, T3, 16);
                l.from_vec(T0, hi, false);
                l.from_vec(T1, lo, false);
                ordered(l, little, |l| {
                    l.write(8, T0, T3, 0, T4);
                    l.write(8, T1, T3, 8, T4)
                })
            }
        }
        6 => {
            if kernel(l) {
                l.call(F::putfsr.number(), FROM_R, ZERO, ZERO, ZERO, fpu::SEQUENCE);
                l.raise(why::OTHER)
            }
            return Done::Break;
        }
        _ => return invalid(l),
    }
    Done::Next
}

fn float_reg(l: &Lifter, format: u32, i: u32) -> u8 {
    if format == 0 {
        vr(i as u8 / 2)
    } else {
        double_in(l, i)
    }
}

fn no_quad(l: &Lifter, i: u32) -> bool {
    i & if v9(l) { 2 } else { 3 } != 0
}

fn no_register(l: &mut Lifter) -> Done {
    l.call(F::putfsr.number(), FROM_R, ZERO, ZERO, ZERO, fpu::NO_REGISTER);
    raise(l, if v9(l) { 0x1_0022 } else { why::OTHER })
}

fn call_float(l: &mut Lifter, f: F, imm: i64, to: u32, from: u32, w: u32, one: bool) {
    let (d, a, b) = (w >> 25 & 31, w >> 14 & 31, w & 31);
    let a = if one { b } else { a };
    let imm = imm | vis::formats(to, from, d, a, b, 0);
    let (vd, va, vb) = (float_reg(l, to, d), float_reg(l, from, a), float_reg(l, from, b));
    if to == 2 || from == 2 {
        l.call_big(f.number(), vd, va, vb, imm);
        return;
    }
    let how = arg::of(if to == 0 { arg::VV } else { arg::V }, arg::V, arg::V, arg::NO);
    l.call(f.number(), how, vd, va, vb, imm).im = f != F::f_move
}

fn float(l: &mut Lifter, op3: u32, w: u32) -> Done {
    let new = v9(l);
    if !new && op3 >= 0x36 {
        return raise(l, why::NO_COPROCESSOR);
    }
    if l.mode & own::NO_FP != 0 {
        return raise(l, why::NO_FP[new as usize]);
    }
    let opf = w >> 5 & 511;
    match op3 {
        0x36 => return pictures(l, w, opf),
        0x37 => {
            let k = opf & 15;
            if !matches!(k & 3, 1 | 2) {
                return invalid(l);
            }
            let (f, r3) = (k & 3, w >> 9 & 31);
            let f = f - 1;
            let (d, a, b) = (w >> 25 & 31, w >> 14 & 31, w & 31);
            let how = [0, 1, 3, 2][k as usize >> 2];
            let imm = how | vis::formats(f, f, d, a, b, r3);
            let (vd, va, vb, vc) = (float_reg(l, f, d), float_reg(l, f, a), float_reg(l, f, b), float_reg(l, f, r3));
            let o = l.call(F::f_madd.number(), arg::of(arg::VV, arg::V, arg::V, arg::V), vd, va, vb, imm);
            (o.c, o.im) = (vc, true);
            return Done::Next;
        }
        0x35 => return float_second(l, w, opf),
        _ => {}
    }
    let f = opf & 3;
    let long = opf >= 0x80 && opf < 0x90;
    if !new && (matches!(opf, 2 | 3 | 6 | 7 | 0xa | 0xb) || long) {
        return invalid(l);
    }
    let (to, from, one) = match opf {
        1..=3 | 5..=7 | 9..=0xb | 0x29..=0x2b => (f - 1, f - 1, true),
        0x41..=0x43 | 0x45..=0x47 | 0x49..=0x4b | 0x4d..=0x4f => (f - 1, f - 1, false),
        0x51 | 0x52 | 0x59 | 0x5a | 0x61 | 0x62 | 0x65 | 0x66 | 0x71 | 0x72 if new => (f - 1, f - 1, false),
        0x69 | 0x79 if opf == 0x69 || new => (1, 0, false),
        0x6e => (2, 1, false),
        0x81..=0x83 => (1, f - 1, true),
        0x84 | 0x88 | 0x8c => ((opf >> 2 & 3) - 1, 1, true),
        0xc4 | 0xc8 | 0xcc => ((opf >> 2 & 3) - 1, 0, true),
        0xc6 | 0xc7 | 0xc9 | 0xcb | 0xcd | 0xce => ((opf >> 2 & 3) - 1, f - 1, true),
        0xd1..=0xd3 => (0, f - 1, true),
        _ => return invalid(l),
    };
    if to == 2 && no_quad(l, w >> 25 & 31) || from == 2 && (no_quad(l, w & 31) || !one && no_quad(l, w >> 14 & 31)) {
        return no_register(l);
    }
    let (f, imm) = match opf {
        1..=3 => (F::f_move, 0),
        5..=7 => (F::f_move, 1),
        9..=0xb => (F::f_move, 2),
        0x29..=0x2b => (F::f_two, 4),
        0x41..=0x4f => (F::f_two, (opf >> 2 & 3) as i64),
        0x51 | 0x52 => (F::f_half, 4),
        0x59 | 0x5a => (F::f_half, 12),
        0x61 | 0x62 => (F::f_half, 2),
        0x65 | 0x66 => (F::f_half, 3),
        0x71 | 0x72 => (F::f_half, 6),
        0x69 | 0x6e => (F::f_wide, 0),
        0x79 => (F::f_wide, 1),
        0x81..=0x83 | 0xd1..=0xd3 => (F::f_to_int, 0),
        0x84 | 0x88 | 0x8c | 0xc4 | 0xc8 | 0xcc => (F::f_from_int, 0),
        _ => (F::f_convert, 0),
    };
    call_float(l, f, imm, to, from, w, one);
    Done::Next
}

fn float_second(l: &mut Lifter, w: u32, opf: u32) -> Done {
    let new = v9(l);
    let t = w >> 25 & 31;
    if matches!(opf, 0x51..=0x53 | 0x55..=0x57) {
        let f = (opf & 3) - 1;
        let cc = if new { t } else { 0 };
        if cc > 3 {
            return invalid(l);
        }
        let (a, b) = (w >> 14 & 31, w & 31);
        if f == 2 && (no_quad(l, a) || no_quad(l, b)) {
            return no_register(l);
        }
        let imm = (opf >> 2 & 1) as i64 | vis::formats(3, f, 1, a, b, 0);
        let (va, vb) = (float_reg(l, f, a), float_reg(l, f, b));
        let d = if cc == 0 { FCC0 } else { T0 };
        if f == 2 {
            l.call_big(F::f_cmp.number(), d, va, vb, imm);
        } else {
            l.call(F::f_cmp.number(), arg::of(arg::R, arg::V, arg::V, arg::NO), d, va, vb, imm).im = true;
        }
        if cc != 0 {
            let s = 2 * cc as i64 - 2;
            l.opi(K::And, 8, FCCS, FCCS, !(3 << s));
            l.opi(K::Shl, 8, T0, T0, s);
            l.op(K::Or, 8, FCCS, FCCS, T0);
        }
        return Done::Next;
    }
    if !new {
        return invalid(l);
    }
    let (known, f) = if opf & 0x1f >= 5 && opf & 0x1f <= 7 && opf & 0x100 == 0 {
        if register_condition(l, KEEP, rd(w >> 14 & 31), opf >> 5 & 7).is_none() {
            return invalid(l);
        }
        (None, (opf & 3) - 1)
    } else if matches!(opf & 0x3f, 1..=3) {
        let n = w >> 14 & 15;
        let k = match opf >> 6 {
            cc @ 0..=3 => float_condition(l, KEEP, cc, n),
            4 => condition(l, KEEP, false, n),
            6 => condition(l, KEEP, true, n),
            _ => return invalid(l),
        };
        (k, (opf & 3) - 1)
    } else {
        return invalid(l);
    };
    if f == 2 && (no_quad(l, t) || no_quad(l, w & 31)) {
        return no_register(l);
    }
    // a conditional move clears the exception state even if it does not happen
    l.call(F::putfsr.number(), FROM_R, ZERO, ZERO, ZERO, 2);
    if known == Some(false) {
        return Done::Next;
    }
    if known == Some(true) {
        l.movi(KEEP, 1)
    }
    let b = w & 31;
    if f == 0 {
        from_single(l, T0, b);
        from_single(l, T1, t);
        l.pick(8, T0, KEEP, T0, T1);
        to_single(l, t, T0);
        return Done::Next;
    }
    let (d, b) = (double(t), double(b));
    for i in 0..f as u8 {
        l.from_vec(T0, vr(b | i), false);
        l.from_vec(T1, vr(d | i), false);
        l.pick(8, T0, KEEP, T0, T1);
        l.to_vec(vr(d | i), T0)
    }
    Done::Next
}

fn pictures(l: &mut Lifter, w: u32, k: u32) -> Done {
    let (t, ra, rb) = (w >> 25 & 31, w >> 14 & 31, w & 31);
    let (d, a, b) = (wr(t), rd(ra), rd(rb));
    if let Some([sd, sa, sb]) = vis::kind(k) {
        let of = |single: bool, i: u32| vr(if single { i as u8 / 2 } else { double(i) });
        let up = |single: bool, i: u32, at: u32| ((single && i & 1 == 0) as i64) << at;
        let imm = k as i64 | up(sd, t, fpu::UP_D + 8) | up(sa, ra, fpu::UP_A + 8) | up(sb, rb, fpu::UP_B + 8);
        let how = arg::of(arg::VV, arg::V, arg::V, arg::NO);
        l.call(F::v_two.number(), how, of(sd, t), of(sa, ra), of(sb, rb), imm);
        return Done::Next;
    }
    match k {
        0..=0xb => {
            let imm = (k >> 2 << 1 | (k & 2) << 2 | if narrow(l) { 16 } else { 0 }) as i64;
            l.call(F::v_edge.number(), RRR, T5, a, b, imm);
            if k & 1 == 0 {
                l.op(K::Sub, 8, T0, a, b);
                codes(l, true, T0, a, B::R(b), ZERO)
            }
            l.op(K::Mov, 8, d, T5, ZERO);
        }
        0x10 | 0x12 | 0x14 => {
            l.call(F::v_array.number(), RRR, d, a, b, (k >> 1 & 3) as i64);
        }
        0x18 | 0x1a | 0x19 => {
            l.op(K::Add, 8, T0, a, b);
            l.call(F::v_note.number(), FROM_R, ZERO, T0, ZERO, [0, 2, 1][k as usize - 0x18]);
            if k == 0x19 {
                l.op(K::Mov, 8, d, T0, ZERO);
            } else {
                l.opi(K::And, if narrow(l) { 4 } else { 8 }, d, T0, !7);
            }
        }
        0x81 => {
            l.call(F::v_note.number(), 0, ZERO, ZERO, ZERO, 8 | (w & 7) as i64);
        }
        0x20 | 0x22 | 0x24 | 0x26 | 0x28 | 0x2a | 0x2c | 0x2e | 0x3f => {
            l.call(
                F::v_cmp.number(),
                arg::of(arg::R, arg::V, arg::V, arg::NO),
                d,
                vr(double(ra)),
                vr(double(rb)),
                k as i64,
            );
        }
        0x80 => return Done::NoRule,
        0x11 | 0x13 => {
            l.op(K::Add, 8, T0, a, b);
            l.op(K::Add, 8, T0, T0, XC);
            if k == 0x13 {
                codes(l, false, T0, a, B::R(b), XC)
            }
            l.op(K::Mov, 8, d, T0, ZERO);
        }
        0x16 | 0x115 | 0x116 => {
            l.call(
                F::v_mul.number(),
                RRR,
                d,
                a,
                b,
                match k {
                    0x16 => 0,
                    0x115 => 1,
                    _ => 2,
                },
            );
        }
        0x17 => l.pure(Pure::Lzcnt, 8, d, b, ZERO).fl = 0,
        0x110 => l.from_vec(d, vr(double(rb)), false),
        0x111 => from_single(l, d, rb),
        0x113 => {
            from_single(l, T0, rb);
            l.op(K::Sext32, 8, d, T0, ZERO);
        }
        0x118 => l.to_vec(vr(double(t)), b),
        0x119 => {
            l.op(K::Mov, 4, T0, b, ZERO);
            to_single(l, t, T0)
        }
        0x1b | 0x1d | 0x1f | 0x120..=0x1ff => return Done::NoRule,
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
    const NOP: u32 = 0x0100_0000;
    const STOP: u32 = 0x91d0_2005;

    fn machine(bits: u32, mode: u16, fast: bool, both: bool, code: &[(u64, &[u32])]) -> Box<Cpu> {
        let mut m = Mem::new();
        m.map_zero(CODE, if both { 0x2000 } else { 0x1000 }, R | X);
        m.map_zero(DATA, 0x1000, R | W);
        let mut c = Cpu::new(m);
        if fast {
            c.code.jit = Some(crate::jit::Jit::new().unwrap());
            (c.code.sync, c.code.hot) = (true, 0)
        }
        put(&mut c, code);
        c.regs = Regs { arch: Arch::Sparc, bits, mode, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        (c.regs.pc, c.regs.r[gpr(8) as usize]) = (code[0].0, DATA);
        c
    }

    fn put(c: &mut Cpu, code: &[(u64, &[u32])]) {
        for (at, words) in code {
            c.poke(*at, &words.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>());
        }
    }

    fn r(c: &Cpu, i: u8) -> u64 {
        c.regs.r[gpr(i) as usize]
    }

    fn every(f: impl Fn(u32, bool, Exit)) {
        for (bits, fast) in [(32, false), (64, false), (32, true), (64, true)] {
            f(bits, fast, Exit::Fault(Fault::Trap(if bits == 64 { 0x105 } else { 0x85 })))
        }
    }

    #[test]
    fn slot_on_the_next_page() {
        let code: &[(u64, &[u32])] =
            &[(CODE + 0xffc, &[0x1080_0004, 0x8400_a001]), (CODE + 0x100c, &[0x8610_2007, STOP])];
        every(|bits, fast, stop| {
            for one in [false, true] {
                let mut c = machine(bits, 0, fast, true, code);
                if one {
                    assert_eq!(c.run(1), Exit::Limit);
                    assert_eq!((r(&c, 2), r(&c, 3)), (0, 0));
                }
                assert_eq!(c.run(100), stop);
                assert_eq!((r(&c, 2), r(&c, 3), c.regs.pc), (1, 7, CODE + 0x1010));
            }
            let mut c = machine(bits, 0, fast, false, &code[..1]);
            let e = c.run(100);
            assert!(matches!(e, Exit::Fault(Fault::Page { at, .. }) if at == CODE + 0x1000), "{e:?}");
            c.map(CODE + 0x1000, 0x1000, R | X, crate::mem::Back::Zero, 0, 0, 0);
            put(&mut c, &[(CODE + 0x1000, &code[0].1[1..]), code[1]]);
            assert_eq!(c.run(100), stop);
            assert_eq!((r(&c, 2), r(&c, 3)), (1, 7));
        })
    }

    #[test]
    fn condition_in_a_slot() {
        // the trap must not happen, but the branch must, although their conditions differ: cmp
        // %g0,%g0; be; tne 1; mov 7,%g3; target: mov 8,%g3
        every(|bits, fast, stop| {
            let mut c = machine(
                bits,
                0,
                fast,
                true,
                &[
                    (CODE, &[0x80a0_0000, 0x0280_0040, 0x93d0_2001, 0x8610_2007, STOP]),
                    (CODE + 0x104, &[0x8610_2008, STOP]),
                ],
            );
            assert_eq!(c.run(100), stop);
            assert_eq!(r(&c, 3), 8);
            if bits == 64 {
                let mut c = machine(
                    bits,
                    0,
                    fast,
                    true,
                    &[
                        (CODE, &[0x80a0_0000, 0x0280_0040, 0x8966_6001, 0x8610_2007, STOP]),
                        (CODE + 0x104, &[0x8610_2008, STOP]),
                    ],
                );
                assert_eq!(c.run(100), stop);
                assert_eq!((r(&c, 3), r(&c, 4)), (8, 0));
            }
        })
    }

    #[test]
    fn jump_behind_a_jump() {
        every(|bits, fast, stop| {
            let code: &[(u64, &[u32])] = &[
                (CODE, &[0x1080_0040, 0x1080_0080]),
                (CODE + 0x100, &[0x8610_2007, 0x8610_2008, STOP]),
                (CODE + 0x204, &[0x8400_a001, STOP]),
            ];
            for budget in [1, 2, 3, 100] {
                let mut c = machine(bits, 0, fast, true, code);
                if budget < 100 {
                    assert_eq!(c.run(budget), Exit::Limit);
                }
                assert_eq!(c.run(100), stop);
                assert_eq!((r(&c, 3), r(&c, 2), c.regs.pc), (7, 1, CODE + 0x208));
            }
        })
    }

    #[test]
    fn fault_in_a_slot() {
        every(|bits, fast, stop| {
            let mut c = machine(bits, 0, fast, true, &[(CODE, &[0x4000_0040, 0xc402_3000]), (CODE + 0x100, &[STOP])]);
            c.regs.r[gpr(8) as usize] = DATA + 0x2000;
            c.regs.r[gpr(2) as usize] = 5;
            let e = c.run(100);
            assert!(matches!(e, Exit::Fault(Fault::Page { at, .. }) if at == DATA + 0x1000), "{e:?}");
            assert_eq!((r(&c, 2), r(&c, 15), c.icount), (5, CODE, 1));
            c.map(DATA + 0x1000, 0x1000, R | W, crate::mem::Back::Zero, 0, 0, 0);
            assert_eq!(c.run(100), stop);
            assert_eq!((r(&c, 2), c.regs.pc), (0, CODE + 0x100));
        })
    }

    #[test]
    fn more_calls_than_windows() {
        every(|bits, fast, stop| {
            let frame = 0x2000 - if bits == 64 { 176 } else { 96 };
            let f = [
                0x9de3_a000 | frame,
                0x90a6_2001,
                0x0280_0005,
                NOP,
                0x7fff_fffc,
                NOP,
                0xb002_0018,
                0x81c7_e008,
                0x81e8_0000,
            ];
            let code: &[(u64, &[u32])] = &[(CODE, &[0x9010_2014, 0x4000_003f, NOP, STOP]), (CODE + 0x100, &f)];
            let bias = if bits == 64 { 2047 } else { 0 };
            let mut c = machine(bits, 0, fast, true, code);
            c.regs.r[gpr(14) as usize] = DATA + 0x1000 - 256 - bias;
            c.regs.r[gpr(16) as usize] = 77;
            assert_eq!(c.run(1000), stop);
            assert_eq!((r(&c, 8), r(&c, 16), r(&c, 14)), (210, 77, DATA + 0x1000 - 256 - bias));
            let mut b = [0; 8];
            c.peek(DATA + 0x1000 - 256, &mut b);
            assert_eq!(if bits == 64 { u64::from_be_bytes(b) } else { u64::from_be_bytes(b) >> 32 }, 77);
            let mut c = machine(bits, 0, fast, true, code);
            c.regs.r[gpr(14) as usize] = DATA + 256 - bias;
            let e = c.run(1000);
            assert!(matches!(e, Exit::Fault(Fault::Page { .. })), "{e:?}");
            assert_eq!(c.regs.pc, CODE + 0x100);
            c.map(DATA - 0x1000, 0x1000, R | W, crate::mem::Back::Zero, 0, 0, 0);
            assert_eq!(c.run(1000), stop);
            assert_eq!((r(&c, 8), r(&c, 14)), (210, DATA + 256 - bias));
            let mut c = machine(bits, mode::KERNEL, fast, true, code);
            c.regs.r[gpr(14) as usize] = DATA + 0x1000 - 256 - bias;
            if bits == 32 {
                c.regs.sys[state::WIM] = 2
            }
            assert_eq!(c.run(1000), Exit::Fault(Fault::Trap(if bits == 64 { 0x80 } else { 5 })));
            assert_eq!(c.regs.pc, CODE + 0x100);
        })
    }
}
