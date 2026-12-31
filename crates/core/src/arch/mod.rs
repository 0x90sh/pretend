//! Processor families, which all lift to the same intermediate form.
//!
//! A family is a module here with
//! * `FAMILY`: register names and their slots, see [`Family`],
//! * `one`: lifts one instruction, see [`crate::lift::Lifter`],
//! * `FUNS`: helpers for what plain operations do not cover, see [`crate::ir::K::Fn`] and
//!   [`crate::ir::K::Big`].

use crate::code::H;
use crate::cpu::{reg, reg::ZERO, Cpu, Fault, Regs, V};
use crate::ir::{arg, Op, K};
use crate::lift::{Done, Lifter};
use pretend_keep::Keep;

/// The families. Their number is part of the key that decoded code is looked up by.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Hash, Keep)]
#[repr(u8)]
pub enum Arch {
    #[default]
    X86 = 0,
    Arm64,
    Arm,
    Riscv,
    Mips,
    Ppc,
    Sparc,
    S390x,
    M68k,
    Tricore,
}

pub const ARCHS: [Arch; 10] = [
    Arch::X86,
    Arch::Arm64,
    Arch::Arm,
    Arch::Riscv,
    Arch::Mips,
    Arch::Ppc,
    Arch::Sparc,
    Arch::S390x,
    Arch::M68k,
    Arch::Tricore,
];

/// Bits of `Regs::mode`, which are part of the key that decoded code is looked up by. Bits from
/// [`mode::OWN`] on belong to the family.
pub mod mode {
    pub const BIG: u16 = 1;
    /// The next instruction is in the delay slot of a taken jump whose target is in
    /// [`crate::cpu::reg::NEXT`]. Only used if the address has no spare bit for this, see
    /// [`super::Arch::slot_tag`].
    pub const DELAY: u16 = 2;
    pub const KERNEL: u16 = 4;
    /// First of the 8 bits that a family defines itself. Bit 10 is the last one.
    pub const OWN: u16 = 8;
    pub const CODE: u16 = 0x7ff;
    /// Addresses are translated by the page tables of the program, see [`crate::cpu::Cpu::place`].
    /// Not part of the lookup key for decoded code.
    pub const PAGED: u16 = 0x8000;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot {
    /// General register: number, first bit, width in bits.
    R(u8, u8, u8),
    /// Vector register: number, first byte, size in bytes.
    V(u8, u8, u8),
    Pc,
    Flags,
    Flag(u8),
    Fcr,
    Fsr,
    Sys(u8, u8),
    Special(u16),
    St(u8),
    Zero,
}

pub struct Family {
    pub arch: Arch,
    pub name64: &'static str,
    pub name32: &'static str,
    pub regs: &'static [(&'static str, Slot)],
    pub more: &'static [(&'static str, Slot)],
    pub sp: u8,
    pub ret: u8,
    pub link: u8,
    pub args: &'static [u8],
    pub insn: (u8, u8),
    pub flags: fn(&Regs) -> u64,
    pub set_flags: fn(&mut Regs, u64),
    pub special: fn(&Regs, u16) -> u64,
    pub set_special: fn(&mut Regs, u16, u64),
    pub enter: fn(&mut Regs, u64),
    pub reset: fn(&mut Regs),
    /// Lifts the instruction in `l.raw`, given its address (with the Thumb bit on ARM) and the
    /// number of available bytes. Returns its length; if that exceeds the available bytes, the rest
    /// of the result is meaningless.
    pub one: fn(&mut Lifter, u64, usize) -> (u8, Done),
    pub funs: &'static [(&'static str, H)],
}

pub fn no_flags(_: &Regs) -> u64 {
    0
}

pub fn set_no_flags(_: &mut Regs, _: u64) {}
pub fn no_special(_: &Regs, _: u16) -> u64 {
    0
}

pub fn set_no_special(_: &mut Regs, _: u16, _: u64) {}
pub fn no_reset(_: &mut Regs) {}
pub fn enter_plain(r: &mut Regs, at: u64) {
    r.pc = at
}

impl Arch {
    pub fn family(self) -> Option<&'static Family> {
        FAMILIES[self as usize]
    }

    pub fn names(self) -> Option<&'static Family> {
        if self == Arch::X86 {
            Some(&x86::FAMILY)
        } else {
            self.family()
        }
    }

    pub fn by_name(name: &str) -> Option<(Arch, u32)> {
        kinds::find(name).map(|k| (k.arch, k.bits))
    }

    pub fn from_number(n: u8) -> Option<Arch> {
        ARCHS.get(n as usize).copied()
    }

    /// The address bit that marks a delay slot, whose jump continues at `NEXT`. 0 if the addresses
    /// have no spare bit, in which case a mode bit is used.
    #[inline]
    pub fn slot_tag(self, pc: u64) -> u64 {
        match self {
            Arch::Sparc => 2,
            Arch::Mips if pc & 1 == 0 => 2,
            _ => 0,
        }
    }

    #[inline]
    pub fn code_at(self, pc: u64) -> u64 {
        match self {
            Arch::Sparc => pc & !3,
            Arch::Mips if pc & 1 == 0 => pc & !2,
            Arch::Mips | Arch::Arm => pc & !1,
            _ => pc,
        }
    }
}

static FAMILIES: [Option<&Family>; 10] = [
    None,
    arm64::HERE,
    arm::HERE,
    riscv::HERE,
    mips::HERE,
    ppc::HERE,
    sparc::HERE,
    s390x::HERE,
    m68k::HERE,
    tricore::HERE,
];

pub const FUN_BITS: u32 = 11;
pub const fn fun_number(a: Arch, i: u16) -> u16 {
    (a as u16) << FUN_BITS | i
}

macro_rules! common {
    ($($(#[$m:meta])* $n:ident = $i:expr, $f:ident;)*) => {
        $($(#[$m])* pub const $n: u16 = $i;)*
        static COMMON: &[(&str, H)] = &[$((stringify!($f), $f as H)),*];
    };
}
common! {
    SET_MODE = 0, set_mode;
    ALIGNED = 1, aligned;
    RAISE_IF = 2, raise_if;
    X86SYS = 3, x86sys;
    WIDE = 4, wide;
    WIDE_MEM = 5, wide_mem;
}
use crate::vec::wide::{reach as wide_mem, run as wide};
use crate::x86sys::run as x86sys;
unsafe fn set_mode(c: &mut Cpu, o: &Op) -> bool {
    c.regs.mode = c.regs.mode & !mode::CODE | o.imm as u16 & mode::CODE;
    false
}

unsafe fn aligned(c: &mut Cpu, o: &Op) -> bool {
    if c.regs.r[o.a as usize] & o.imm as u64 == 0 {
        return false;
    }
    c.fault = Some(Fault::Align);
    true
}

unsafe fn raise_if(c: &mut Cpu, o: &Op) -> bool {
    if c.regs.r[o.a as usize] == 0 {
        return false;
    }
    c.fault = Some(fault_number(o.imm));
    true
}

pub fn fault_number(n: i64) -> Fault {
    match n {
        0 => Fault::Protection,
        1 => Fault::Invalid,
        2 => Fault::Overflow,
        3 => Fault::Bound,
        4 => Fault::Divide,
        5 => Fault::Align,
        n => Fault::Trap(n as u16 as u32),
    }
}

pub fn fun(v: u16) -> (&'static str, H) {
    if v >> FUN_BITS == 0 {
        return COMMON[v as usize];
    }
    let f = Arch::from_number((v >> FUN_BITS) as u8).and_then(|a| a.family()).expect("a family with functions");
    f.funs[v as usize & ((1 << FUN_BITS) - 1)]
}

/// Defines the helper functions of a family: `functions!(Arch::Arm64; fadd fsub ...)` creates an
/// enum `F` with these names for the lifter and the list `FUNS` of the functions with the same
/// names.
#[macro_export]
macro_rules! functions {
    ($a:expr; $($n:ident)*) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        #[repr(u16)]
        pub enum F { $($n),* }
        pub static FUNS: &[(&str, $crate::code::H)] = &[$((stringify!($n), $n as $crate::code::H)),*];
        impl F {
            pub const fn number(self) -> u16 {
                $crate::arch::fun_number($a, self as u16)
            }
        }
    };
}

pub mod arm;
pub mod arm64;
pub mod handler;
pub mod kinds;
pub mod m68k;
pub mod mips;
pub mod models;
pub mod ppc;
pub mod riscv;
pub mod s390x;
pub mod sparc;
pub mod tables;
pub mod tricore;
pub mod uses;
pub mod x86;

/// General register `i` of a family with 32 of them. Slots 16 to 31 of the intermediate form are
/// temporaries, so the upper half is stored after them.
pub const fn gpr(i: u8) -> u8 {
    if i < 16 {
        i
    } else {
        reg::G16 + i - 16
    }
}

pub const fn vr(i: u8) -> u8 {
    if i < 16 {
        i
    } else {
        reg::V16 + i - 16
    }
}

impl Regs {
    pub fn family(&self) -> &'static Family {
        self.arch.names().expect("a processor that runs has a family")
    }

    pub fn sp(&self) -> u64 {
        self.r[self.sp_reg()]
    }

    #[inline]
    pub fn sp_reg(&self) -> usize {
        if self.arch == Arch::X86 {
            reg::RSP as usize
        } else {
            self.family().sp as usize
        }
    }

    pub fn word(&self) -> usize {
        self.bits as usize / 8
    }

    pub fn result(&self) -> u64 {
        if self.arch == Arch::X86 {
            self.r[0]
        } else {
            self.r[self.family().ret as usize]
        }
    }

    pub fn link(&self) -> Option<u8> {
        Some(self.family().link).filter(|r| *r != ZERO)
    }

    pub fn number(&self, b: &[u8]) -> u64 {
        let mut v = [0; 8];
        if self.big() {
            v[8 - b.len()..].copy_from_slice(b);
            return u64::from_be_bytes(v);
        }
        v[..b.len()].copy_from_slice(b);
        u64::from_le_bytes(v)
    }

    pub fn bytes_of(&self, v: u64, n: usize) -> [u8; 8] {
        if self.big() {
            (v << (64 - 8 * n)).to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    }

    #[inline(always)]
    pub fn at(&self) -> u64 {
        self.arch.code_at(self.pc)
    }

    pub fn big(&self) -> bool {
        self.mode & mode::BIG != 0
    }

    pub fn read_slot(&self, s: Slot) -> u128 {
        let f = self.arch.names();
        let cut = |v: u64, n: u8| (if n >= 64 { v } else { v & ((1 << n) - 1) }) as u128;
        match s {
            Slot::R(r, from, n) => cut(self.r[r as usize] >> from, n),
            Slot::V(r, from, n) => {
                let (mut b, n) = ([0; 16], n.min(16));
                b[..n as usize].copy_from_slice(&self.v[r as usize].bytes()[from as usize..][..n as usize]);
                u128::from_le_bytes(b)
            }
            Slot::Pc => self.at() as u128,
            Slot::Flags => f.map_or(0, |f| (f.flags)(self)) as u128,
            Slot::Flag(n) => (f.map_or(0, |f| (f.flags)(self)) >> n & 1) as u128,
            Slot::Fcr => self.fcr as u128,
            Slot::Fsr => self.fsr as u128,
            Slot::Sys(i, n) => cut(self.sys[i as usize], n),
            Slot::Special(i) => f.map_or(0, |f| (f.special)(self, i)) as u128,
            Slot::St(i) => x86::st(self, i),
            Slot::Zero => 0,
        }
    }

    pub fn read_wide(&self, s: Slot) -> ([V; 2], usize) {
        let mut v = V::default();
        if let Slot::V(r, from, n) = s {
            if n > 32 {
                return (self.zmm(r as usize), n as usize);
            }
            v.bytes_mut()[..n as usize].copy_from_slice(&self.v[r as usize].bytes()[from as usize..][..n as usize]);
            return ([v, V::default()], n as usize);
        }
        v.bytes_mut()[..16].copy_from_slice(&self.read_slot(s).to_le_bytes());
        ([v, V::default()], self.slot_size(s))
    }

    pub fn slot_size(&self, s: Slot) -> usize {
        match s {
            Slot::R(.., n) | Slot::Sys(_, n) => {
                (n as usize).div_ceil(8).next_power_of_two().min(if self.bits == 64 || n < 64 { 8 } else { 4 })
            }
            Slot::V(.., n) => n as usize,
            Slot::St(i) => {
                if i < 16 {
                    10
                } else {
                    8
                }
            }
            Slot::Flag(_) => 1,
            _ => {
                if self.bits == 64 {
                    8
                } else {
                    4
                }
            }
        }
    }

    pub fn write_wide(&mut self, s: Slot, v: &[V; 2]) {
        match s {
            Slot::V(r, _, 33..) => self.set_zmm(r as usize, *v),
            Slot::V(r, from, n) => self.v[r as usize].bytes_mut()[from as usize..][..n as usize]
                .copy_from_slice(&v[0].bytes()[..n as usize]),
            s => self.write_slot(s, v[0].0[0] as u128 | (v[0].0[1] as u128) << 64),
        }
    }

    pub fn write_slot(&mut self, s: Slot, v: u128) {
        let f = self.arch.names();
        let low = v as u64;
        match s {
            Slot::R(r, from, n) => {
                let m = if n >= 64 { u64::MAX } else { ((1 << n) - 1) << from };
                let d = &mut self.r[r as usize];
                *d = *d & !m | low << from & m
            }
            Slot::V(r, from, n) => self.v[r as usize].bytes_mut()[from as usize..][..n.min(16) as usize]
                .copy_from_slice(&v.to_le_bytes()[..n.min(16) as usize]),
            Slot::St(i) => x86::set_st(self, i, v),
            Slot::Pc => match f {
                Some(f) => (f.enter)(self, low),
                None => self.pc = low,
            },
            Slot::Flags => {
                if let Some(f) = f {
                    (f.set_flags)(self, low)
                }
            }
            Slot::Flag(n) => {
                if let Some(f) = f {
                    let old = (f.flags)(self);
                    (f.set_flags)(self, old & !(1 << n) | (low & 1) << n)
                }
            }
            Slot::Fcr => self.fcr = low,
            Slot::Fsr => self.fsr = low,
            Slot::Sys(i, n) => self.sys[i as usize] = if n >= 64 { low } else { low & ((1 << n) - 1) },
            Slot::Special(i) => {
                if let Some(f) = f {
                    (f.set_special)(self, i, low)
                }
            }
            Slot::Zero => {}
        }
    }
}

impl Family {
    pub fn slot(&self, name: &str) -> Option<Slot> {
        self.regs.iter().chain(self.more).find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|x| x.1)
    }
}

pub const RRR: u8 = arg::of(arg::R, arg::R, arg::R, arg::NO);
pub const RR: u8 = arg::of(arg::R, arg::R, arg::NO, arg::NO);
pub const VVV: u8 = arg::of(arg::V, arg::V, arg::V, arg::NO);
pub const VV: u8 = arg::of(arg::V, arg::V, arg::NO, arg::NO);
pub const VVVV: u8 = arg::of(arg::V, arg::V, arg::V, arg::V);
pub const RVV: u8 = arg::of(arg::R, arg::V, arg::V, arg::NO);
pub const RV: u8 = arg::of(arg::R, arg::V, arg::NO, arg::NO);
pub const VR: u8 = arg::of(arg::V, arg::R, arg::NO, arg::NO);

impl Lifter {
    pub fn big(&self) -> bool {
        self.mode & mode::BIG != 0
    }

    pub fn word(&self) -> u8 {
        self.bits as u8 / 8
    }

    pub fn call(&mut self, f: u16, how: u8, d: u8, a: u8, b: u8, imm: i64) -> &mut Op {
        let o = self.op(K::Fn, 8, d, a, b);
        (o.v, o.fl, o.c, o.imm) = (f, how, ZERO, imm);
        o
    }

    pub fn call_big(&mut self, f: u16, d: u8, a: u8, b: u8, imm: i64) -> &mut Op {
        let o = self.op(K::Big, 8, d, a, b);
        (o.v, o.c, o.imm) = (f, ZERO, imm);
        o
    }

    pub fn is(&mut self, cc: u8, sz: u8, d: u8, a: u8, b: u8) {
        self.op(K::Is, sz, d, a, b).c = cc
    }

    pub fn is_imm(&mut self, cc: u8, sz: u8, d: u8, a: u8, imm: i64) {
        self.opi(K::Is, sz, d, a, imm).c = cc
    }

    pub fn pick(&mut self, sz: u8, d: u8, c: u8, yes: u8, no: u8) {
        self.op(K::Selz, sz, d, no, yes).c = c
    }

    pub fn extend(&mut self, sz: u8, signed: bool, d: u8, v: u8) {
        let k = match sz {
            1 => K::Sext8,
            2 => K::Sext16,
            _ => K::Sext32,
        };
        let w = self.word();
        if !signed || sz >= w {
            self.op(K::Mov, sz.min(w), d, v, ZERO);
        } else {
            self.op(k, w, d, v, ZERO);
        }
    }

    pub fn swap(&mut self, sz: u8, d: u8, v: u8) {
        match sz {
            1 => {
                self.op(K::Mov, 1, d, v, ZERO);
            }
            2 => {
                self.opi(K::Rol, 2, d, v, 8);
            }
            _ => {
                self.op(K::Bswap, sz, d, v, ZERO);
            }
        }
    }

    pub fn read(&mut self, sz: u8, signed: bool, d: u8, a: u8, imm: i64) {
        self.read_at(sz, signed, d, a, ZERO, 0, imm)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_at(&mut self, sz: u8, signed: bool, d: u8, a: u8, b: u8, shift: u8, imm: i64) {
        let cut = self.bits == 32;
        let o = self.op(K::Load, sz, d, a, b);
        (o.c, o.im, o.imm) = (shift, cut, imm);
        if self.big() && sz > 1 {
            self.swap(sz, d, d)
        }
        if signed && sz < self.word() {
            self.extend(sz, true, d, d)
        }
    }

    pub fn write(&mut self, sz: u8, v: u8, a: u8, imm: i64, t: u8) {
        self.write_at(sz, v, a, ZERO, 0, imm, t)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write_at(&mut self, sz: u8, v: u8, a: u8, b: u8, shift: u8, imm: i64, t: u8) {
        let mut v = v;
        if self.big() && sz > 1 {
            self.swap(sz, t, v);
            v = t
        }
        let cut = self.bits == 32;
        let o = self.op(K::Store, sz, v, a, b);
        (o.c, o.im, o.imm) = (shift, cut, imm);
    }

    pub fn at(&mut self, d: u8, a: u8, imm: i64) {
        let w = self.word();
        self.op(K::Lea, w, d, a, ZERO).imm = imm
    }

    pub fn check_aligned(&mut self, a: u8, n: u8) {
        if n > 1 {
            let o = self.call(ALIGNED, arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, a, ZERO, n as i64 - 1);
            o.im = true
        }
    }

    pub fn raise_if(&mut self, a: u8, what: i64) {
        let o = self.call(RAISE_IF, arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, a, ZERO, what);
        o.im = true
    }

    pub fn to_vec(&mut self, d: u8, v: u8) {
        let o = self.op(K::V, 16, d, ZERO, v);
        (o.v, o.fl) = (crate::vec::VOp::Fromq as u16, 1)
    }

    pub fn from_vec(&mut self, d: u8, v: u8, upper: bool) {
        let o = self.op(K::V, 16, d, v, ZERO);
        (o.v, o.imm) = (crate::vec::VOp::Pextrq as u16, upper as i64)
    }
}
