//! RISC-V, 32 and 64 bit: I, M, A, F, D, C, Zba, Zbb, Zbs, Zicond, and machine and supervisor mode
//! with their page tables, after "The RISC-V Instruction Set Manual", volumes I and II.

use super::handler::{word_at, What};
use super::tables::{self, entry, forget, Found, Walk};
use super::{arg, gpr, mode, vr, Arch, Family, Slot, RR, RRR, RV, RVV, VR, VV, VVV};
use crate::cpu::{reg::*, Access, Cpu, Fault, Regs, V};
use crate::ir::*;
use crate::lift::{Done, Lifter};
use crate::mem::Why;
use crate::soft::{ex, Bad, Best, Class, Env, Fmt, Pick, Round, D, S};

pub mod feat {
    pub const NO_C: u64 = 1;
    pub const NO_FP: u64 = 2;
}

const RES: u8 = X0;
const RES_V: u8 = X0 + 1;

pub const HERE: Option<&'static Family> = Some(&FAMILY);
pub static FAMILY: Family = Family {
    arch: Arch::Riscv,
    name64: "riscv64",
    name32: "riscv32",
    regs: &REGS,
    more: &MORE,
    sp: 2,
    ret: 10,
    link: 1,
    args: &[10, 11, 12, 13, 14, 15, gpr(16), gpr(17)],
    insn: (2, 4),
    flags: super::no_flags,
    set_flags: super::set_no_flags,
    special,
    set_special,
    enter: |r, at| r.pc = at & !1,
    reset: |r| {
        r.r[RES as usize] = !0;
        r.sys[PRIV] = 3;
        r.sys[0] = 0x6000;
        enter(r)
    },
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

const fn f(i: u8) -> Slot {
    Slot::V(vr(i), 0, 8)
}

static REGS: [(&str, Slot); 65] = names! {
    "pc" => Slot::Pc,
    "zero" => x(0), "ra" => x(1), "sp" => x(2), "gp" => x(3), "tp" => x(4), "t0" => x(5), "t1" => x(6), "t2" => x(7),
    "s0" => x(8), "s1" => x(9), "a0" => x(10), "a1" => x(11), "a2" => x(12), "a3" => x(13), "a4" => x(14), "a5" => x(15),
    "a6" => x(16), "a7" => x(17), "s2" => x(18), "s3" => x(19), "s4" => x(20), "s5" => x(21), "s6" => x(22), "s7" => x(23),
    "s8" => x(24), "s9" => x(25), "s10" => x(26), "s11" => x(27), "t3" => x(28), "t4" => x(29), "t5" => x(30), "t6" => x(31),
    "ft0" => f(0), "ft1" => f(1), "ft2" => f(2), "ft3" => f(3), "ft4" => f(4), "ft5" => f(5), "ft6" => f(6), "ft7" => f(7),
    "fs0" => f(8), "fs1" => f(9), "fa0" => f(10), "fa1" => f(11), "fa2" => f(12), "fa3" => f(13), "fa4" => f(14), "fa5" => f(15),
    "fa6" => f(16), "fa7" => f(17), "fs2" => f(18), "fs3" => f(19), "fs4" => f(20), "fs5" => f(21), "fs6" => f(22), "fs7" => f(23),
    "fs8" => f(24), "fs9" => f(25), "fs10" => f(26), "fs11" => f(27), "ft8" => f(28), "ft9" => f(29), "ft10" => f(30), "ft11" => f(31),
};

static MORE: [(&str, Slot); 99] = names! {
    "x0" => x(0), "x1" => x(1), "x2" => x(2), "x3" => x(3), "x4" => x(4), "x5" => x(5), "x6" => x(6), "x7" => x(7),
    "x8" => x(8), "x9" => x(9), "x10" => x(10), "x11" => x(11), "x12" => x(12), "x13" => x(13), "x14" => x(14), "x15" => x(15),
    "x16" => x(16), "x17" => x(17), "x18" => x(18), "x19" => x(19), "x20" => x(20), "x21" => x(21), "x22" => x(22), "x23" => x(23),
    "x24" => x(24), "x25" => x(25), "x26" => x(26), "x27" => x(27), "x28" => x(28), "x29" => x(29), "x30" => x(30), "x31" => x(31),
    "f0" => f(0), "f1" => f(1), "f2" => f(2), "f3" => f(3), "f4" => f(4), "f5" => f(5), "f6" => f(6), "f7" => f(7),
    "f8" => f(8), "f9" => f(9), "f10" => f(10), "f11" => f(11), "f12" => f(12), "f13" => f(13), "f14" => f(14), "f15" => f(15),
    "f16" => f(16), "f17" => f(17), "f18" => f(18), "f19" => f(19), "f20" => f(20), "f21" => f(21), "f22" => f(22), "f23" => f(23),
    "f24" => f(24), "f25" => f(25), "f26" => f(26), "f27" => f(27), "f28" => f(28), "f29" => f(29), "f30" => f(30), "f31" => f(31),
    "fp" => x(8),
    "fflags" => Slot::Special(1), "frm" => Slot::Special(2), "fcsr" => Slot::Special(3),
    "mstatus" => csr(0x300), "misa" => csr(0x301), "medeleg" => csr(0x302), "mideleg" => csr(0x303), "mie" => csr(0x304),
    "mtvec" => csr(0x305), "mcounteren" => csr(0x306), "mscratch" => csr(0x340), "mepc" => csr(0x341), "mcause" => csr(0x342),
    "mtval" => csr(0x343), "mip" => csr(0x344), "mhartid" => csr(0xf14), "mvendorid" => csr(0xf11), "marchid" => csr(0xf12), "mimpid" => csr(0xf13),
    "sstatus" => csr(0x100), "sie" => csr(0x104), "stvec" => csr(0x105), "scounteren" => csr(0x106), "sscratch" => csr(0x140),
    "sepc" => csr(0x141), "scause" => csr(0x142), "stval" => csr(0x143), "sip" => csr(0x144), "satp" => csr(0x180),
    "cycle" => csr(0xc00), "time" => csr(0xc01), "instret" => csr(0xc02), "priv" => Slot::Special(LEVEL),
    "reserved" => Slot::R(RES, 0, 64),
};

const fn csr(n: u16) -> Slot {
    Slot::Special(0x1000 | n)
}

const PRIV: usize = 255;
const LEVEL: u16 = 0x2000;
const SATP: usize = 74;
const IN_USER: u16 = mode::OWN;
const IN_SUPER: u16 = mode::OWN << 1;
const MEMORY: u64 = 3 << 11 | 1 << 17 | 1 << 18 | 1 << 19;

fn enter(r: &mut Regs) {
    if r.mode & mode::KERNEL == 0 {
        return;
    }
    let (level, status) = (r.sys[PRIV], r.sys[0]);
    // MPRV: loads and stores use the privileges of the previous mode
    let data = if level == 3 && status >> 17 & 1 == 1 { status >> 11 & 3 } else { level };
    let on = r.sys[SATP] >> if r.bits == 32 { 31 } else { 60 } != 0;
    for (b, on) in [(mode::PAGED, on && data != 3), (IN_USER, level == 0), (IN_SUPER, level == 1)] {
        r.mode = r.mode & !b | if on { b } else { 0 }
    }
}

fn entered(c: &mut Cpu, tables: bool, rights: bool) {
    let before = c.paged();
    enter(&mut c.regs);
    if tables && (before || c.paged()) {
        c.flush()
    } else if (tables || rights) && (before || c.paged()) {
        c.empty()
    }
}

/// Page tables, "Supervisor-Level ISA" in the privileged manual: Sv32, Sv39, Sv48 and Sv57. The
/// processor sets the accessed and dirty bits itself.
pub fn walk(c: &Cpu, at: u64, access: Option<Access>) -> Walk {
    let (r, wide) = (&c.regs, c.regs.bits == 64);
    let (status, satp, mut level) = (r.sys[0], r.sys[SATP], r.sys[PRIV]);
    if level == 3 && status >> 17 & 1 == 1 && matches!(access, Some(Access::Read | Access::Write)) {
        level = status >> 11 & 3
    }
    let (levels, step, size) = match (wide, satp >> 60) {
        (false, _) if satp >> 31 == 1 => (2, 10, 4),
        (true, n @ 8..=10) => (n as u32 - 5, 9, 8),
        _ => (0, 0, 0),
    };
    if levels == 0 || level == 3 {
        return Ok(Found { real: at, entry: 0, mark: None });
    }
    let bad = |why| {
        Err(tables::Bad(
            why,
            match access {
                Some(Access::Run) => 12,
                Some(Access::Write) => 15,
                _ => 13,
            },
        ))
    };
    let at = if wide { at } else { at as u32 as u64 };
    let above = 64 - 12 - step * levels;
    if wide && at as i64 >> 63 != at as i64 >> (63 - above) {
        return bad(Why::Missing);
    }
    let mut table = (satp & if wide { (1 << 44) - 1 } else { 0x3f_ffff }) << 12;
    for i in (0..levels).rev() {
        let shift = 12 + step * i;
        let place = table + (at >> shift & ((1 << step) - 1)) * size;
        let e = entry(c, place, size as usize, false);
        if e & 1 == 0 || e & 6 == 4 || wide && e >> 54 != 0 {
            return bad(Why::Missing);
        }
        let page = e >> 10 << 12;
        if e & 14 == 0 {
            table = page;
            continue;
        }
        let low = (1u64 << shift) - 1;
        if page & low != 0 {
            return bad(Why::Missing);
        }
        let marks = 0x40 | if access == Some(Access::Write) { 0x80 } else { 0 };
        let mark = (e & marks != marks).then_some((place, size as u8, marks));
        let found = Found { real: page | at & low, entry: e, mark };
        let Some(a) = access else { return Ok(found) };
        let may = if e & 16 == 0 { level == 1 } else { level == 0 || a != Access::Run && status >> 18 & 1 == 1 };
        let can = match a {
            Access::Read => e & 2 != 0 || status >> 19 & 1 == 1 && e & 8 != 0,
            Access::Write => e & 4 != 0,
            Access::Run => e & 8 != 0,
        };
        return if may && can { Ok(found) } else { bad(Why::Refused) };
    }
    bad(Why::Missing)
}

fn place(n: u16) -> Option<usize> {
    Some(match n {
        0x300..=0x306 => n as usize - 0x300,
        0x310 => 7,
        0x320..=0x33f => 8 + n as usize - 0x320,
        0x340..=0x344 => 40 + n as usize - 0x340,
        0x3a0..=0x3a3 => 48 + n as usize - 0x3a0,
        0x3b0..=0x3bf => 52 + n as usize - 0x3b0,
        0x105 | 0x106 => 68 + n as usize - 0x105,
        0x140..=0x143 => 70 + n as usize - 0x140,
        0x180 => SATP,
        0xf11..=0xf14 => 76 + n as usize - 0xf11,
        0xb00 | 0xb02 => 80 + n as usize - 0xb00,
        0xb80 | 0xb82 => 84 + n as usize - 0xb80,
        0x7a0..=0x7a3 => 88 + n as usize - 0x7a0,
        _ => return None,
    })
}

const S_STATUS: u64 = 3 << 32 | 0xd_e122;
const S_INT: u64 = 0x222;

fn read_csr(r: &Regs, n: u16, now: u64) -> Option<u64> {
    let cut = |v: u64| if r.bits == 32 { v as u32 as u64 } else { v };
    let half = |v: u64| (r.bits == 32).then_some(v >> 32);
    // SD, the highest bit, summarizes the state of the extension units
    let status = |v: u64| if v >> 13 & 3 == 3 { v | 1 << (r.bits - 1) } else { v };
    Some(cut(match n {
        1 => fflags(r),
        2 => r.fcr & 7,
        3 => (r.fcr & 7) << 5 | fflags(r),
        0xc00..=0xc02 => now,
        0xc80..=0xc82 => half(now)?,
        0xb00 | 0xb02 => now.wrapping_add(r.sys[place(n)?]),
        0xb80 | 0xb82 => half(now.wrapping_add(r.sys[place(n - 0x80)?]))?,
        0x100 => status(r.sys[place(0x300)?] & S_STATUS),
        0x300 => status(r.sys[place(0x300)?]),
        0xb03..=0xb1f | 0xb83..=0xb9f | 0xc03..=0xc1f | 0xc83..=0xc9f => 0,
        0x104 => r.sys[place(0x304)?] & S_INT,
        0x144 => r.sys[place(0x344)?] & S_INT,
        0x301 if r.sys[1] != 0 => r.sys[1],
        0x301 => {
            let ext = "imafdcsu".bytes().fold(0u64, |v, b| v | 1 << (b - b'a'));
            ext | if r.bits == 32 { 1 << 30 } else { 2 << 62 }
        }
        _ => r.sys[place(n)?],
    }))
}

pub fn known_as(r: &mut Regs, number: u64) {
    r.sys[1] = number
}

fn write_csr(r: &mut Regs, n: u16, v: u64, now: u64) -> Option<()> {
    match n {
        1 => set_fflags(r, v),
        2 => r.fcr = v & 7,
        3 => {
            r.fcr = v >> 5 & 7;
            set_fflags(r, v)
        }
        0x100 => {
            let s = &mut r.sys[place(0x300)?];
            *s = *s & !S_STATUS | v & S_STATUS
        }
        0x104 => {
            let s = &mut r.sys[place(0x304)?];
            *s = *s & !S_INT | v & S_INT
        }
        0x144 => {
            let s = &mut r.sys[place(0x344)?];
            *s = *s & !2 | v & 2
        }
        0xb00 | 0xb02 => r.sys[place(n)?] = v.wrapping_sub(now),
        0xb80 | 0xb82 | 0xb03..=0xb1f | 0xb83..=0xb9f => {}
        0x301 => {}
        0x141 | 0x341 => r.sys[place(n)?] = v & !1,
        _ if n >> 10 == 3 => return None,
        // writes with an unsupported mode are ignored
        0x180 if r.bits == 64 && !matches!(v >> 60, 0 | 8..=10) => {}
        _ => r.sys[place(n)?] = v,
    }
    Some(())
}

fn special(r: &Regs, n: u16) -> u64 {
    if n == LEVEL {
        return r.sys[PRIV];
    }
    read_csr(r, n & 0xfff, 0).unwrap_or(0)
}

fn set_special(r: &mut Regs, n: u16, v: u64) {
    if n == LEVEL {
        r.sys[PRIV] = v & 3
    } else {
        let _ = write_csr(r, n & 0xfff, v, 0);
    }
    enter(r)
}

/// The fflags bits are in the opposite order of the engine's exception bits.
fn fflags(r: &Regs) -> u64 {
    let e = r.fpe as u64;
    (e & 1) << 4 | (e & 2) << 2 | e & 4 | (e & 8) >> 2 | (e & 16) >> 4
}

fn set_fflags(r: &mut Regs, v: u64) {
    r.fpe = ((v >> 4 & 1) | (v >> 2 & 2) | v & 4 | (v << 2 & 8) | (v << 4 & 16)) as u32
}

macro_rules! reg {
    ($c:expr, $i:expr) => {
        *$c.regs.r.get_unchecked_mut($i as usize)
    };
}

functions!(Arch::Riscv;
    csr_op csr_time csr_memory forget clmul_op orc_b mulhsu
    f_add f_sub f_mul f_div f_sqrt f_fma f_sgnj f_minmax f_cmp f_class
    f_to_int f_from_int f_move_s f_convert x_ret fence_i);

fn rounding(c: &Cpu, rm: i64) -> Option<Round> {
    let rm = if rm == 7 { c.regs.fcr as i64 & 7 } else { rm };
    [Round::Even, Round::Zero, Round::Down, Round::Up, Round::Away].get(rm as usize).copied()
}

fn env(c: &Cpu, round: Round) -> Env {
    Env { round, pick: Pick::Default, loose: c.regs.fpe & ex::INEXACT != 0, ..Env::default() }
}

fn fmt(o: &Op) -> Fmt {
    if o.sz == 4 {
        S
    } else {
        D
    }
}

/// Singles are NaN-boxed: the upper bits of the register have to be ones, otherwise the value is a
/// NaN.
fn take(c: &Cpu, r: u8, f: Fmt) -> u128 {
    let v = c.regs.v[r as usize].0[0];
    if f == D {
        v as u128
    } else if v >> 32 == 0xffff_ffff {
        v as u32 as u128
    } else {
        0x7fc0_0000
    }
}

fn give(c: &mut Cpu, r: u8, f: Fmt, v: u128) {
    let v = if f == D { v as u64 } else { v as u64 | !0 << 32 };
    c.regs.v[r as usize] = V([v, 0, 0, 0])
}

unsafe fn bad(c: &mut Cpu) -> bool {
    c.fault = Some(Fault::Invalid);
    true
}

macro_rules! rounded {
    ($c:expr, $o:expr) => {
        match rounding($c, $o.imm & 7) {
            Some(r) => env($c, r),
            None => return bad($c),
        }
    };
}

macro_rules! arith {
    ($($name:ident $f:ident;)*) => {$(
        unsafe fn $name(c: &mut Cpu, o: &Op) -> bool {
            let f = fmt(o);
            let mut e = rounded!(c, o);
            let v = e.$f(f, take(c, o.a, f), take(c, o.b, f));
            c.regs.fpe |= e.ex;
            give(c, o.d, f, v);
            false
        }
    )*};
}
arith!(f_add add; f_sub sub; f_mul mul; f_div div;);

unsafe fn f_sqrt(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let mut e = rounded!(c, o);
    let v = e.sqrt(f, take(c, o.a, f));
    c.regs.fpe |= e.ex;
    give(c, o.d, f, v);
    false
}

unsafe fn f_fma(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let mut e = rounded!(c, o);
    let turn = |v: u128, bit: u32| if o.imm >> bit & 1 == 1 { v ^ f.sign() } else { v };
    let v = e.fma(f, turn(take(c, o.a, f), 3), take(c, o.b, f), turn(take(c, o.c, f), 4), [0, 1, 2]);
    c.regs.fpe |= e.ex;
    give(c, o.d, f, v);
    false
}

unsafe fn f_sgnj(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let (a, b) = (take(c, o.a, f), take(c, o.b, f));
    let s = match o.imm {
        0 => b,
        1 => !b,
        _ => a ^ b,
    } & f.sign();
    give(c, o.d, f, a & !f.sign() | s);
    false
}

unsafe fn f_minmax(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let mut e = env(c, Round::Even);
    let v = e.best(f, take(c, o.a, f), take(c, o.b, f), o.imm == 1, false, Best::AnyNumber);
    c.regs.fpe |= e.ex;
    give(c, o.d, f, v);
    false
}

unsafe fn f_cmp(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let mut e = env(c, Round::Even);
    let r = e.compare(f, take(c, o.a, f), take(c, o.b, f), o.imm != 2);
    c.regs.fpe |= e.ex;
    reg!(c, o.d) = r.is_some_and(|r| match o.imm {
        0 => r.is_le(),
        1 => r.is_lt(),
        _ => r.is_eq(),
    }) as u64;
    false
}

unsafe fn f_class(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let v = take(c, o.a, f);
    let n = Env::default().open(f, v);
    let small = v & f.inf() == 0;
    let k = match (n.c, n.neg) {
        (Class::Nan, _) => 8 + !n.sig as u32,
        (Class::Inf, true) => 0,
        (Class::Num, true) => 1 + small as u32,
        (Class::Zero, true) => 3,
        (Class::Zero, false) => 4,
        (Class::Num, false) => 6 - small as u32,
        (Class::Inf, false) => 7,
    };
    reg!(c, o.d) = 1 << k;
    false
}

unsafe fn f_to_int(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let mut e = rounded!(c, o);
    let (bits, signed) = (if o.imm & 8 != 0 { 64 } else { 32 }, o.imm & 16 == 0);
    let v = match e.to_int(f, take(c, o.a, f), bits, signed, 0) {
        Ok(v) => v,
        Err(Bad::TooSmall) if signed => -1i128 << (bits - 1),
        Err(Bad::TooSmall) => 0,
        Err(_) if signed => (1 << (bits - 1)) - 1,
        Err(_) => (1 << bits) - 1,
    };
    c.regs.fpe |= e.ex;
    let v = if bits == 32 { v as i32 as u64 } else { v as u64 };
    reg!(c, o.d) = if c.regs.bits == 32 { v as u32 as u64 } else { v };
    false
}

unsafe fn f_from_int(c: &mut Cpu, o: &Op) -> bool {
    let f = fmt(o);
    let mut e = rounded!(c, o);
    let a = reg!(c, o.a);
    let v = match (o.imm & 8 != 0, o.imm & 16 == 0) {
        (true, true) => a as i64 as i128,
        (true, false) => a as i128,
        (false, true) => a as i32 as i128,
        (false, false) => a as u32 as i128,
    };
    let v = e.from_int(f, v, 0);
    c.regs.fpe |= e.ex;
    give(c, o.d, f, v);
    false
}

unsafe fn f_move_s(c: &mut Cpu, o: &Op) -> bool {
    c.regs.v[o.d as usize] = V([reg!(c, o.a) | !0 << 32, 0, 0, 0]);
    false
}

unsafe fn f_convert(c: &mut Cpu, o: &Op) -> bool {
    let (to, from) = if o.sz == 4 { (S, D) } else { (D, S) };
    let mut e = rounded!(c, o);
    let v = e.convert(from, to, take(c, o.a, from));
    c.regs.fpe |= e.ex;
    give(c, o.d, to, v);
    false
}

/// imm: CSR number, bits 12 and 13: 1 write, 2 set, 3 clear, bit 14: the CSR is written, bit 15:
/// immediate operand.
unsafe fn csr_op(c: &mut Cpu, o: &Op) -> bool {
    csr_at(c, o, c.icount)
}

unsafe fn csr_time(c: &mut Cpu, o: &Op) -> bool {
    csr_at(c, o, c.icount)
}

unsafe fn csr_memory(c: &mut Cpu, o: &Op) -> bool {
    let before = (c.regs.sys[0] & MEMORY, c.regs.sys[SATP]);
    if csr_at(c, o, c.icount) {
        return true;
    }
    entered(c, c.regs.sys[SATP] != before.1, c.regs.sys[0] & MEMORY != before.0);
    false
}

unsafe fn csr_at(c: &mut Cpu, o: &Op, now: u64) -> bool {
    let (n, how, writes) = (o.imm as u16 & 0xfff, o.imm >> 12 & 3, o.imm >> 14 & 1 == 1);
    let own = c.regs.mode & mode::KERNEL != 0;
    let level = if own { c.regs.sys[PRIV] } else { 0 };
    // TVM: the machine reserves satp for itself
    let kept = n == 0x180 && level == 1 && c.regs.sys[0] >> 20 & 1 == 1;
    if (n as u64 >> 8 & 3) > level || writes && n >> 10 == 3 || kept {
        return bad(c);
    }
    let Some(old) = read_csr(&c.regs, n, now) else { return bad(c) };
    if writes {
        let v = if o.imm >> 15 & 1 == 1 { o.a as u64 } else { reg!(c, o.a) };
        let new = match how {
            1 => v,
            2 => old | v,
            _ => old & !v,
        };
        if write_csr(&mut c.regs, n, new, now).is_none() {
            return bad(c);
        }
    }
    if o.d != ZERO {
        reg!(c, o.d) = old
    }
    false
}

pub fn ready(r: &Regs) -> bool {
    r.sys[place(0x305).unwrap()] != 0
}

fn given_on(r: &Regs, n: u32, line: bool) -> bool {
    r.sys[PRIV] < 3 && r.sys[place(if line { 0x303 } else { 0x302 }).unwrap()] >> n & 1 == 1
}

/// The numbers are those of mcause: 3 software, 7 timer, 11 external, minus 2 for supervisor mode.
pub fn listens(r: &Regs, line: u32) -> bool {
    if line >= r.bits as u32 - 1 || r.sys[place(0x304).unwrap()] >> line & 1 == 0 {
        return false;
    }
    let (level, status) = (r.sys[PRIV], r.sys[0]);
    if given_on(r, line, true) {
        level == 0 || status >> 1 & 1 == 1
    } else {
        level < 3 || status >> 3 & 1 == 1
    }
}

pub fn handle(c: &mut Cpu, what: What, from: u64) -> Result<(), Fault> {
    let level = c.regs.sys[PRIV];
    let of = |a: Access, all: [u32; 3]| {
        all[match a {
            Access::Run => 0,
            Access::Read => 1,
            Access::Write => 2,
        }]
    };
    let (n, value) = match what {
        What::Call => (8 + level as u32, 0),
        What::Break => (3, from),
        What::Line(n) => (n, 0),
        What::Fault(Fault::Page { at, access, .. }) => (of(access, [12, 13, 15]), at),
        What::Fault(Fault::Align) => {
            let o = c.odd_access();
            (of(o.access, [0, 4, 6]), o.at)
        }
        What::Fault(_) => {
            let w = word_at(c, from) as u64;
            (2, if w & 3 == 3 { w } else { w & 0xffff })
        }
    };
    let line = matches!(what, What::Line(_));
    let r = &mut c.regs;
    let back = if line { r.pc } else { from };
    let up = given_on(r, n, line);
    let first = if up { 0x100 } else { 0x300 };
    let top = if line { 1 << (r.bits - 1) } else { 0 };
    for (k, v) in [(0x41, back), (0x42, top | n as u64), (0x43, value)] {
        r.sys[place(first + k).unwrap()] = if r.bits == 32 { v as u32 as u64 } else { v }
    }
    let s = r.sys[0];
    r.sys[0] = if up {
        s & !(1 << 8 | 1 << 5 | 1 << 1) | (level & 1) << 8 | (s >> 1 & 1) << 5
    } else {
        s & !(3 << 11 | 1 << 7 | 1 << 3) | level << 11 | (s >> 3 & 1) << 7
    };
    r.sys[PRIV] = if up { 1 } else { 3 };
    let table = r.sys[place(first + 5).unwrap()];
    let to = (table & !3) + if line && table & 3 == 1 { 4 * n as u64 } else { 0 };
    r.write_slot(Slot::Pc, to as u128);
    entered(c, false, true);
    Ok(())
}

unsafe fn x_ret(c: &mut Cpu, o: &Op) -> bool {
    let r = &mut c.regs;
    let (epc, up) = if o.imm == 3 { (0x341, 0x300) } else { (0x141, 0x300) };
    if r.mode & mode::KERNEL == 0 || r.sys[PRIV] < o.imm as u64 {
        return bad(c);
    }
    let s = r.sys[place(up).unwrap()];
    if o.imm == 1 && r.sys[PRIV] == 1 && s >> 22 & 1 == 1 {
        return bad(c);
    }
    let (to, pie, ie) = if o.imm == 3 { (s >> 11 & 3, 7, 3) } else { (s >> 8 & 1, 5, 1) };
    let mut s = s & !(1 << ie) | (s >> pie & 1) << ie | 1 << pie;
    s &= !(if o.imm == 3 { 3 << 11 } else { 1 << 8 });
    if to != 3 {
        s &= !(1 << 17)
    }
    r.sys[place(up).unwrap()] = s;
    r.sys[PRIV] = to;
    r.r[NEXT as usize] = r.sys[place(epc).unwrap()];
    entered(c, false, true);
    false
}

/// A no-op, since modified code is detected anyway.
unsafe fn fence_i(_: &mut Cpu, _: &Op) -> bool {
    false
}

unsafe fn clmul_op(c: &mut Cpu, o: &Op) -> bool {
    let bits = o.sz as u32 * 8;
    let (a, b) = (reg!(c, o.a) as u128, reg!(c, o.b));
    let p = (0..bits).filter(|i| b >> i & 1 == 1).fold(0u128, |p, i| p ^ a << i);
    let v = match o.imm {
        1 => p,
        2 => p >> (bits - 1),
        _ => p >> bits,
    } as u64;
    reg!(c, o.d) = v & crate::cpu::mask(o.sz);
    false
}

unsafe fn orc_b(c: &mut Cpu, o: &Op) -> bool {
    let b = reg!(c, o.a).to_le_bytes().map(|b| if b == 0 { 0 } else { 255 });
    reg!(c, o.d) = u64::from_le_bytes(b);
    false
}

unsafe fn mulhsu(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a), reg!(c, o.b));
    reg!(c, o.d) = if o.sz == 8 {
        ((a as i64 as i128 * b as i128) >> 64) as u64
    } else {
        ((a as i32 as i64 * b as u32 as i64) >> 32) as u32 as u64
    };
    false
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

fn one(l: &mut Lifter, at: u64, n: usize) -> (u8, Done) {
    let low = u16::from_le_bytes([l.raw[0], l.raw[1]]);
    if low & 3 == 3 {
        if n < 4 {
            return (4, Done::NoRule);
        }
        let w = u32::from_le_bytes([l.raw[0], l.raw[1], l.raw[2], l.raw[3]]);
        return (4, whole(l, at, w, 4));
    }
    let done = match short(low, l.bits) {
        Some(w) if l.feat & feat::NO_C == 0 => whole(l, at, w, 2),
        _ => {
            l.raise(1);
            Done::Break
        }
    };
    (2, done)
}

fn short(h: u16, bits: u32) -> Option<u32> {
    let h = h as u32;
    let b = |hi: u32, lo: u32| h >> lo & ((1 << (hi - lo + 1)) - 1);
    let sx = |v: u32, n: u32| ((v << (32 - n)) as i32) >> (32 - n);
    let wide = bits == 64;
    let i = |op: u32, f3: u32, d: u32, a: u32, imm: i32| (imm as u32) << 20 | a << 15 | f3 << 12 | d << 7 | op;
    let r = |op: u32, f7: u32, f3: u32, d: u32, a: u32, b: u32| f7 << 25 | b << 20 | a << 15 | f3 << 12 | d << 7 | op;
    let s = |op: u32, f3: u32, a: u32, b: u32, imm: u32| {
        (imm >> 5) << 25 | b << 20 | a << 15 | f3 << 12 | (imm & 31) << 7 | op
    };
    let branch = |f3: u32, a: u32, imm: u32| {
        (imm >> 12 & 1) << 31
            | (imm >> 5 & 63) << 25
            | a << 15
            | f3 << 12
            | (imm >> 1 & 15) << 8
            | (imm >> 11 & 1) << 7
            | 0x63
    };
    let jal = |d: u32, imm: u32| {
        (imm >> 20 & 1) << 31
            | (imm >> 1 & 0x3ff) << 21
            | (imm >> 11 & 1) << 20
            | (imm >> 12 & 0xff) << 12
            | d << 7
            | 0x6f
    };
    let (d, d1, r2) = (b(11, 7), b(9, 7) + 8, b(6, 2));
    let d2 = b(4, 2) + 8;
    let imm6 = sx(b(12, 12) << 5 | b(6, 2), 6);
    let lw = b(5, 5) << 6 | b(12, 10) << 3 | b(6, 6) << 2;
    let ld = b(6, 5) << 6 | b(12, 10) << 3;
    let cj = sx(
        b(12, 12) << 11
            | b(8, 8) << 10
            | b(10, 9) << 8
            | b(6, 6) << 7
            | b(7, 7) << 6
            | b(2, 2) << 5
            | b(11, 11) << 4
            | b(5, 3) << 1,
        12,
    ) as u32;
    Some(match (h & 3, h >> 13) {
        (0, 0) => {
            let imm = b(10, 7) << 6 | b(12, 11) << 4 | b(5, 5) << 3 | b(6, 6) << 2;
            if imm == 0 {
                return None;
            }
            i(0x13, 0, d2, 2, imm as i32)
        }
        (0, 1) => i(0x07, 3, d2, d1, ld as i32),
        (0, 2) => i(0x03, 2, d2, d1, lw as i32),
        (0, 3) if wide => i(0x03, 3, d2, d1, ld as i32),
        (0, 3) => i(0x07, 2, d2, d1, lw as i32),
        (0, 4) => match b(12, 10) {
            0 => i(0x03, 4, d2, d1, (b(5, 5) << 1 | b(6, 6)) as i32),
            1 => i(0x03, if b(6, 6) == 1 { 1 } else { 5 }, d2, d1, (b(5, 5) << 1) as i32),
            2 => s(0x23, 0, d1, d2, b(5, 5) << 1 | b(6, 6)),
            3 if b(6, 6) == 0 => s(0x23, 1, d1, d2, b(5, 5) << 1),
            _ => return None,
        },
        (0, 5) => s(0x27, 3, d1, d2, ld),
        (0, 6) => s(0x23, 2, d1, d2, lw),
        (0, 7) if wide => s(0x23, 3, d1, d2, ld),
        (0, 7) => s(0x27, 2, d1, d2, lw),
        (1, 0) => i(0x13, 0, d, d, imm6),
        (1, 1) if wide => {
            if d == 0 {
                return None;
            }
            i(0x1b, 0, d, d, imm6)
        }
        (1, 1) => jal(1, cj),
        (1, 2) => i(0x13, 0, d, 0, imm6),
        (1, 3) if d == 2 => {
            let imm = sx(b(12, 12) << 9 | b(4, 3) << 7 | b(5, 5) << 6 | b(2, 2) << 5 | b(6, 6) << 4, 10);
            if imm == 0 {
                return None;
            }
            i(0x13, 0, 2, 2, imm)
        }
        (1, 3) => {
            if imm6 == 0 {
                return None;
            }
            (imm6 as u32) << 12 | d << 7 | 0x37
        }
        (1, 4) => {
            let n = b(12, 12) << 5 | b(6, 2);
            match b(11, 10) {
                0 | 1 if !wide && n > 31 => return None,
                0 => i(0x13, 5, d1, d1, n as i32),
                1 => i(0x13, 5, d1, d1, (n | 0x400) as i32),
                2 => i(0x13, 7, d1, d1, imm6),
                _ => match (b(12, 12), b(6, 5)) {
                    (0, 0) => r(0x33, 0x20, 0, d1, d1, d2),
                    (0, 1) => r(0x33, 0, 4, d1, d1, d2),
                    (0, 2) => r(0x33, 0, 6, d1, d1, d2),
                    (0, 3) => r(0x33, 0, 7, d1, d1, d2),
                    (1, 0) if wide => r(0x3b, 0x20, 0, d1, d1, d2),
                    (1, 1) if wide => r(0x3b, 0, 0, d1, d1, d2),
                    (1, 2) => r(0x33, 1, 0, d1, d1, d2),
                    (1, 3) => match b(4, 2) {
                        0 => i(0x13, 7, d1, d1, 255),
                        1 => i(0x13, 1, d1, d1, 0x604),
                        2 => r(if wide { 0x3b } else { 0x33 }, 4, 4, d1, d1, 0),
                        3 => i(0x13, 1, d1, d1, 0x605),
                        4 if wide => r(0x3b, 4, 0, d1, d1, 0),
                        5 => i(0x13, 4, d1, d1, -1),
                        _ => return None,
                    },
                    _ => return None,
                },
            }
        }
        (1, 5) => jal(0, cj),
        (1, k) => {
            let imm = sx(b(12, 12) << 8 | b(6, 5) << 6 | b(2, 2) << 5 | b(11, 10) << 3 | b(4, 3) << 1, 9) as u32;
            branch(k - 6, d1, imm)
        }
        (2, 0) => {
            let n = b(12, 12) << 5 | b(6, 2);
            if !wide && n > 31 {
                return None;
            }
            i(0x13, 1, d, d, n as i32)
        }
        (2, 1) => i(0x07, 3, d, 2, (b(4, 2) << 6 | b(12, 12) << 5 | b(6, 5) << 3) as i32),
        (2, 2) if d == 0 => return None,
        (2, 2) => i(0x03, 2, d, 2, (b(3, 2) << 6 | b(12, 12) << 5 | b(6, 4) << 2) as i32),
        (2, 3) if wide => {
            if d == 0 {
                return None;
            }
            i(0x03, 3, d, 2, (b(4, 2) << 6 | b(12, 12) << 5 | b(6, 5) << 3) as i32)
        }
        (2, 3) => i(0x07, 2, d, 2, (b(3, 2) << 6 | b(12, 12) << 5 | b(6, 4) << 2) as i32),
        (2, 4) => match (b(12, 12), d, r2) {
            (0, 0, 0) => return None,
            (0, _, 0) => i(0x67, 0, 0, d, 0),
            (0, ..) => r(0x33, 0, 0, d, 0, r2),
            (_, 0, 0) => 0x0010_0073,
            (_, _, 0) => i(0x67, 0, 1, d, 0),
            _ => r(0x33, 0, 0, d, d, r2),
        },
        (2, 5) => s(0x27, 3, 2, r2, b(9, 7) << 6 | b(12, 10) << 3),
        (2, 6) => s(0x23, 2, 2, r2, b(8, 7) << 6 | b(12, 9) << 2),
        (2, 7) if wide => s(0x23, 3, 2, r2, b(9, 7) << 6 | b(12, 10) << 3),
        (2, 7) => s(0x27, 2, 2, r2, b(8, 7) << 6 | b(12, 9) << 2),
        _ => return None,
    })
}

fn whole(l: &mut Lifter, at: u64, w: u32, len: u64) -> Done {
    let b = |hi: u32, lo: u32| w >> lo & ((1u32 << (hi - lo)) * 2 - 1);
    let (op, d, f3, a, r2, f7) = (w & 0x7f, b(11, 7), b(14, 12), b(19, 15), b(24, 20), b(31, 25));
    let imm = (w as i32 >> 20) as i64;
    let sz = l.word();
    let wide = sz == 8;
    let cut = |v: u64| if wide { v } else { v as u32 as u64 };
    let next = cut(at.wrapping_add(len));
    match op {
        0x37 => l.movi(wr(d), cut((w & 0xffff_f000) as i32 as i64 as u64)),
        0x17 => l.movi(wr(d), cut(at.wrapping_add((w & 0xffff_f000) as i32 as i64 as u64))),
        0x6f => {
            let off = (w as i32 >> 31 << 20) | (b(19, 12) << 12 | b(20, 20) << 11 | b(30, 21) << 1) as i32;
            if d != 0 {
                l.movi(wr(d), next)
            }
            let to = cut(at.wrapping_add(off as i64 as u64));
            return Done::End(Term::Jump(to), if d == 1 || d == 5 { Flow::Call } else { Flow::Jump });
        }
        0x67 if f3 == 0 => {
            l.at(NEXT, rd(a), imm);
            l.opi(K::And, sz, NEXT, NEXT, !1);
            if d != 0 {
                l.movi(wr(d), next)
            }
            let (link, back) = (d == 1 || d == 5, a == 1 || a == 5);
            return Done::End(
                Term::Reg(NEXT),
                if link {
                    Flow::Call
                } else if back && imm == 0 {
                    Flow::Ret
                } else {
                    Flow::Jump
                },
            );
        }
        0x63 => {
            let off = (w as i32 >> 31 << 12) | (b(7, 7) << 11 | b(30, 25) << 5 | b(11, 8) << 1) as i32;
            let to = cut(at.wrapping_add(off as i64 as u64));
            let cc = match f3 {
                0 => 4,
                1 => 5,
                4 => 12,
                5 => 13,
                6 => 2,
                7 => 3,
                _ => return invalid(l),
            };
            l.is(cc, sz, T0, rd(a), rd(r2));
            return Done::End(Term::IfReg(T0, to, next), Flow::Jump);
        }
        0x03 => {
            let (n, signed) = match f3 {
                0..=2 => (1 << f3, true),
                3 if wide => (8, true),
                4 | 5 => (1 << (f3 - 4), false),
                6 if wide => (4, false),
                _ => return invalid(l),
            };
            l.read(n, signed, wr(d), rd(a), imm)
        }
        0x23 => {
            if f3 > 3 || f3 == 3 && !wide {
                return invalid(l);
            }
            let off = ((w as i32 >> 25) << 5 | d as i32) as i64;
            l.write(1 << f3, rd(r2), rd(a), off, T4)
        }
        0x13 => return by_imm(l, w, sz),
        0x1b if wide => {
            let n = r2 as i64;
            match (f3, f7) {
                (0, _) => {
                    l.op(K::Lea, 4, T0, rd(a), ZERO).imm = imm;
                    l.op(K::Sext32, 8, wr(d), T0, ZERO);
                }
                (1, 0) => shift_w(l, K::Shl, d, a, n),
                (5, 0) => shift_w(l, K::Shr, d, a, n),
                (5, 0x20) => shift_w(l, K::Sar, d, a, n),
                (5, 0x30) => shift_w(l, K::Ror, d, a, n),
                (1, 4 | 5) => {
                    l.op(K::Mov, 4, T0, rd(a), ZERO);
                    l.opi(K::Shl, 8, wr(d), T0, b(25, 20) as i64);
                }
                (1, 0x30) if r2 < 3 => {
                    let p = [Pure::Lzcnt, Pure::Tzcnt, Pure::Popcnt][r2 as usize];
                    l.pure(p, 4, wr(d), rd(a), ZERO).fl = 0;
                }
                _ => return invalid(l),
            }
        }
        0x33 => return by_reg(l, w, sz),
        0x3b if wide => return by_reg_w(l, w),
        0x0f => {
            if f3 == 1 {
                l.call_big(F::fence_i.number(), ZERO, ZERO, ZERO, 0);
                return Done::Break;
            }
            if f3 > 1 {
                return invalid(l);
            }
        }
        0x73 => return system(l, w, next),
        0x2f => return atomic(l, w, sz),
        0x07 | 0x27 | 0x43 | 0x47 | 0x4b | 0x4f | 0x53 if l.feat & feat::NO_FP == 0 => return float(l, w),
        _ => return invalid(l),
    }
    Done::Next
}

fn invalid(l: &mut Lifter) -> Done {
    l.raise(1);
    Done::Break
}

fn shift_w(l: &mut Lifter, k: K, d: u32, a: u32, n: i64) {
    l.opi(k, 4, T0, rd(a), n);
    l.op(K::Sext32, 8, wr(d), T0, ZERO);
}

fn by_imm(l: &mut Lifter, w: u32, sz: u8) -> Done {
    let (d, a) = (w >> 7 & 31, w >> 15 & 31);
    let (d, a) = (wr(d), rd(a));
    let imm = (w as i32 >> 20) as i64;
    let bits = sz as u32 * 8;
    let n = w >> 20 & (bits - 1);
    let top = w >> 20 & 0xfff & !(bits - 1);
    match w >> 12 & 7 {
        0 => l.at(d, a, imm),
        2 => l.is_imm(12, sz, d, a, imm),
        3 => l.is_imm(2, sz, d, a, imm),
        4 => {
            l.opi(K::Xor, sz, d, a, imm);
        }
        6 => {
            l.opi(K::Or, sz, d, a, imm);
        }
        7 => {
            l.opi(K::And, sz, d, a, imm);
        }
        1 => match top {
            0 => {
                l.opi(K::Shl, sz, d, a, n as i64);
            }
            0x280 => {
                l.opi(K::Or, sz, d, a, 1 << n);
            }
            0x480 => {
                l.opi(K::And, sz, d, a, !(1 << n));
            }
            0x680 => {
                l.opi(K::Xor, sz, d, a, 1 << n);
            }
            _ => match w >> 20 {
                0x600..=0x602 => {
                    let p = [Pure::Lzcnt, Pure::Tzcnt, Pure::Popcnt][(w >> 20 & 3) as usize];
                    l.pure(p, sz, d, a, ZERO).fl = 0
                }
                0x604 => l.extend(1, true, d, a),
                0x605 => l.extend(2, true, d, a),
                _ => return invalid(l),
            },
        },
        _ => match top {
            0 => {
                l.opi(K::Shr, sz, d, a, n as i64);
            }
            0x400 => {
                l.opi(K::Sar, sz, d, a, n as i64);
            }
            0x600 => {
                l.opi(K::Ror, sz, d, a, n as i64);
            }
            0x480 => {
                l.opi(K::Shr, sz, d, a, n as i64);
                l.opi(K::And, sz, d, d, 1);
            }
            _ => match w >> 20 {
                0x287 => {
                    l.call(F::orc_b.number(), RR, d, a, ZERO, 0);
                }
                0x6b8 if sz == 8 => l.swap(8, d, a),
                0x698 if sz == 4 => l.swap(4, d, a),
                _ => return invalid(l),
            },
        },
    }
    Done::Next
}

fn by_reg(l: &mut Lifter, w: u32, sz: u8) -> Done {
    let (d, a, b) = (wr(w >> 7 & 31), rd(w >> 15 & 31), rd(w >> 20 & 31));
    let mask = sz as i64 * 8 - 1;
    let plain = |l: &mut Lifter, k: K| {
        l.op(k, sz, d, a, b);
    };
    let bit = |l: &mut Lifter| {
        l.opi(K::And, sz, T1, b, mask);
        l.movi(T2, 1);
        l.op(K::Shl, sz, T1, T2, T1);
    };
    match (w >> 25, w >> 12 & 7) {
        (0, 0) => plain(l, K::Add),
        (0x20, 0) => plain(l, K::Sub),
        (0, 1) => plain(l, K::Shl),
        (0, 2) => l.is(12, sz, d, a, b),
        (0, 3) => l.is(2, sz, d, a, b),
        (0, 4) => plain(l, K::Xor),
        (0, 5) => plain(l, K::Shr),
        (0x20, 5) => plain(l, K::Sar),
        (0, 6) => plain(l, K::Or),
        (0, 7) => plain(l, K::And),
        (1, 0) => plain(l, K::Mul),
        (1, 1) => plain(l, K::MulhS),
        (1, 2) => {
            l.call(F::mulhsu.number(), RRR, d, a, b, 0).sz = sz;
        }
        (1, 3) => plain(l, K::MulhU),
        (1, k) => divide(l, sz, k, d, a, b),
        (0x20, 4 | 6 | 7) => {
            l.op(K::Not, sz, T0, b, ZERO);
            let k = [K::Xor, K::Or, K::And][[0, 0, 0, 0, 0, 0, 1, 2][(w >> 12 & 7) as usize]];
            l.op(k, sz, d, a, T0);
        }
        (5, k @ 4..=7) => {
            l.is([12, 2, 15, 7][k as usize - 4], sz, T0, a, b);
            l.pick(sz, d, T0, a, b)
        }
        (0x30, 1) => plain(l, K::Rol),
        (0x30, 5) => plain(l, K::Ror),
        (4, 4) if sz == 4 && b == ZERO => l.extend(2, false, d, a),
        (5, k @ 1..=3) => {
            l.call(F::clmul_op.number(), RRR, d, a, b, k as i64).sz = sz;
        }
        (0x10, k @ (2 | 4 | 6)) => l.op(K::Lea, sz, d, b, a).c = k as u8 / 2,
        (0x14, 1) => {
            bit(l);
            l.op(K::Or, sz, d, a, T1);
        }
        (0x24, 1) => {
            bit(l);
            l.op(K::Not, sz, T1, T1, ZERO);
            l.op(K::And, sz, d, a, T1);
        }
        (0x34, 1) => {
            bit(l);
            l.op(K::Xor, sz, d, a, T1);
        }
        (0x24, 5) => {
            l.op(K::Shr, sz, T0, a, b);
            l.opi(K::And, sz, d, T0, 1);
        }
        (7, 5) => l.pick(sz, d, b, a, ZERO),
        (7, 7) => l.pick(sz, d, b, ZERO, a),
        _ => return invalid(l),
    }
    Done::Next
}

fn divide(l: &mut Lifter, sz: u8, k: u32, d: u8, a: u8, b: u8) {
    let op = [K::DivS, K::DivU, K::RemS, K::RemU][k as usize - 4];
    l.op(op, sz, T0, a, b);
    if k < 6 {
        l.movi(T1, !0);
        l.pick(sz, T0, b, T0, T1);
    }
    l.op(K::Mov, sz, d, T0, ZERO);
}

fn by_reg_w(l: &mut Lifter, w: u32) -> Done {
    let (d, a, b) = (wr(w >> 7 & 31), rd(w >> 15 & 31), rd(w >> 20 & 31));
    let k = match (w >> 25, w >> 12 & 7) {
        (0, 0) => K::Add,
        (0x20, 0) => K::Sub,
        (0, 1) => K::Shl,
        (0, 5) => K::Shr,
        (0x20, 5) => K::Sar,
        (1, 0) => K::Mul,
        (0x30, 1) => K::Rol,
        (0x30, 5) => K::Ror,
        (1, k @ 4..=7) => {
            l.op(K::Mov, 4, T2, b, ZERO);
            divide(l, 4, k, T0, a, T2);
            l.op(K::Sext32, 8, d, T0, ZERO);
            return Done::Next;
        }
        (4, 0) => {
            l.op(K::Mov, 4, T0, a, ZERO);
            l.op(K::Add, 8, d, T0, b);
            return Done::Next;
        }
        (4, 4) if b == ZERO => {
            l.extend(2, false, d, a);
            return Done::Next;
        }
        (0x10, k @ (2 | 4 | 6)) => {
            l.op(K::Mov, 4, T0, a, ZERO);
            l.op(K::Lea, 8, d, b, T0).c = k as u8 / 2;
            return Done::Next;
        }
        _ => return invalid(l),
    };
    l.op(k, 4, T0, a, b);
    l.op(K::Sext32, 8, d, T0, ZERO);
    Done::Next
}

fn system(l: &mut Lifter, w: u32, next: u64) -> Done {
    let (d, f3, a, n) = (w >> 7 & 31, w >> 12 & 7, w >> 15 & 31, w >> 20);
    if f3 == 0 {
        return match w {
            0x0000_0073 => Done::End(Term::Out(Out::Syscall, next), Flow::Jump),
            0x0010_0073 => Done::End(Term::Out(Out::Int(3), next), Flow::Jump),
            0x3020_0073 | 0x1020_0073 => {
                l.call_big(F::x_ret.number(), ZERO, ZERO, ZERO, if w >> 28 == 3 { 3 } else { 1 });
                Done::End(Term::Reg(NEXT), Flow::Ret)
            }
            0x1050_0073 if l.mode & mode::KERNEL != 0 => Done::End(Term::Out(Out::Halt, next), Flow::Jump),
            _ if w >> 25 == 9 && d == 0 && l.mode & mode::KERNEL != 0 => {
                l.call_big(F::forget.number(), ZERO, ZERO, ZERO, 0).im = true;
                Done::Break
            }
            _ => invalid(l),
        };
    }
    if f3 == 4 {
        return invalid(l);
    }
    let how = f3 & 3;
    let writes = how == 1 || a != 0;
    let imm = (n | how << 12 | (writes as u32) << 14 | (f3 >> 2) << 15) as i64;
    let time = matches!(n, 0xc00..=0xc02 | 0xc80..=0xc82 | 0xb00..=0xb02 | 0xb80..=0xb82);
    let from = if f3 >= 4 { a as u8 } else { rd(a) };
    let to = if d == 0 { ZERO } else { wr(d) };
    if time {
        l.call_big(F::csr_time.number(), to, from, ZERO, imm);
        return Done::Alone;
    }
    if writes && matches!(n, 0x100 | 0x180 | 0x300) {
        l.call_big(F::csr_memory.number(), to, from, ZERO, imm).im = true;
        return Done::Break;
    }
    let f = arg::of(if d == 0 { arg::NO } else { arg::R }, if f3 >= 4 { arg::NO } else { arg::R }, arg::NO, arg::NO);
    l.call(F::csr_op.number(), f, to, from, ZERO, imm).im = true;
    Done::Next
}

fn atomic(l: &mut Lifter, w: u32, word: u8) -> Done {
    let (d, f3, a, b) = (w >> 7 & 31, w >> 12 & 7, rd(w >> 15 & 31), rd(w >> 20 & 31));
    let sz = match f3 {
        2 => 4,
        3 if word == 8 => 8,
        _ => return invalid(l),
    };
    let kind = w >> 27;
    match kind {
        2 if b == ZERO => {
            l.check_aligned(a, sz);
            l.read(sz, true, T0, a, 0);
            l.op(K::Mov, word, RES, a, ZERO);
            l.op(K::Mov, word, RES_V, T0, ZERO);
            l.op(K::Mov, word, wr(d), T0, ZERO);
        }
        3 => {
            l.check_aligned(a, sz);
            l.is(4, word, T1, a, RES);
            l.op(K::Mov, word, T2, RES_V, ZERO);
            let o = l.op(K::LoadIf, sz, T2, a, ZERO);
            o.c = T1;
            l.extend(sz, true, T2, T2);
            l.is(4, word, T3, T2, RES_V);
            l.op(K::And, 8, T3, T3, T1);
            l.op(K::StoreIf, sz, b, a, ZERO).c = T3;
            l.movi(RES, !0);
            l.opi(K::Xor, 8, wr(d), T3, 1);
        }
        _ => {
            let k = match kind {
                0 => K::Add,
                1 => K::Mov,
                4 => K::Xor,
                8 => K::Or,
                12 => K::And,
                16 | 20 | 24 | 28 => K::Selz,
                _ => return invalid(l),
            };
            l.check_aligned(a, sz);
            l.read(sz, true, T0, a, 0);
            match k {
                K::Mov => {
                    l.op(K::Mov, 8, T1, b, ZERO);
                }
                K::Selz => {
                    let cc = [12, 15, 2, 7][(kind as usize - 16) / 4];
                    l.is(cc, sz, T2, T0, b);
                    l.pick(8, T1, T2, T0, b)
                }
                k => {
                    l.op(k, 8, T1, T0, b);
                }
            }
            l.write(sz, T1, a, 0, T2);
            l.op(K::Mov, word, wr(d), T0, ZERO);
        }
    }
    Done::Next
}

fn float(l: &mut Lifter, w: u32) -> Done {
    let (op, d, f3, a, b, f7) = (w & 0x7f, w >> 7 & 31, w >> 12 & 7, w >> 15 & 31, w >> 20 & 31, w >> 25);
    let word = l.word();
    let mem = |l: &mut Lifter, imm: i64| -> (u8, i64) {
        if word == 8 {
            return (rd(a), imm);
        }
        l.at(TA, rd(a), imm);
        (TA, 0)
    };
    if op == 0x07 {
        let imm = (w as i32 >> 20) as i64;
        match f3 {
            2 => {
                l.read(4, false, T0, rd(a), imm);
                l.call(F::f_move_s.number(), VR, vr(d as u8), T0, ZERO, 0);
            }
            3 => {
                let (r, imm) = mem(l, imm);
                let o = l.op(K::VLoad, 16, vr(d as u8), r, ZERO);
                (o.c, o.fl, o.imm) = (8, 1, imm);
            }
            _ => return invalid(l),
        }
        return Done::Next;
    }
    if op == 0x27 {
        if f3 != 2 && f3 != 3 {
            return invalid(l);
        }
        let (r, imm) = mem(l, ((w as i32 >> 25) << 5 | d as i32) as i64);
        let o = l.op(K::VStore, 16, vr(b as u8), r, ZERO);
        (o.c, o.imm) = (1 << f3, imm);
        return Done::Next;
    }
    let sz = match f7 & 3 {
        0 => 4,
        1 => 8,
        _ => return invalid(l),
    };
    if f3 == 5 || f3 == 6 {
        return invalid(l);
    }
    let (vd, va, vb) = (vr(d as u8), vr(a as u8), vr(b as u8));
    let call = |l: &mut Lifter, f: F, how: u8, d: u8, a: u8, b: u8, imm: i64, rounds: bool| {
        let o = l.call(f.number(), how, d, a, b, imm);
        o.sz = sz;
        o.im = rounds && f3 == 7
    };
    if op != 0x53 {
        let turn: i64 = [0, 2, 1, 3][(op as usize >> 2) - 0x10];
        let o = l.call(F::f_fma.number(), super::VVVV, vd, va, vb, f3 as i64 | turn << 3);
        (o.sz, o.c, o.im) = (sz, vr((w >> 27) as u8), f3 == 7);
        return Done::Next;
    }
    let rm = f3 as i64;
    match f7 >> 2 {
        0 => call(l, F::f_add, VVV, vd, va, vb, rm, true),
        1 => call(l, F::f_sub, VVV, vd, va, vb, rm, true),
        2 => call(l, F::f_mul, VVV, vd, va, vb, rm, true),
        3 => call(l, F::f_div, VVV, vd, va, vb, rm, true),
        0x0b if b == 0 => call(l, F::f_sqrt, VV, vd, va, ZERO, rm, true),
        4 if f3 < 3 => call(l, F::f_sgnj, VVV, vd, va, vb, rm, false),
        5 if f3 < 2 => call(l, F::f_minmax, VVV, vd, va, vb, rm, false),
        0x14 if f3 < 3 => call(l, F::f_cmp, RVV, wr(d), va, vb, rm, false),
        8 if b < 2 && b != f7 & 3 => call(l, F::f_convert, VV, vd, va, ZERO, rm, true),
        0x18 | 0x1a if b < if word == 8 { 4 } else { 2 } => {
            let imm = rm | (b as i64 >> 1) << 3 | (b as i64 & 1) << 4;
            if f7 >> 2 == 0x18 {
                call(l, F::f_to_int, RV, wr(d), va, ZERO, imm, true)
            } else {
                call(l, F::f_from_int, VR, vd, rd(a), ZERO, imm, true)
            }
        }
        0x1c if b == 0 && f3 == 1 => call(l, F::f_class, RV, wr(d), va, ZERO, 0, false),
        0x1c if b == 0 && f3 == 0 && (sz == 4 || word == 8) => {
            l.from_vec(T0, va, false);
            l.extend(sz, true, wr(d), T0)
        }
        0x1e if b == 0 && f3 == 0 && sz == 4 => {
            l.op(K::Mov, 4, T0, rd(a), ZERO);
            l.call(F::f_move_s.number(), VR, vd, T0, ZERO, 0);
        }
        0x1e if b == 0 && f3 == 0 && word == 8 => l.to_vec(vd, rd(a)),
        _ => return invalid(l),
    }
    Done::Next
}
