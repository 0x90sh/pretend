//! Motorola 68000 family and ColdFire, after the "M68000 Family Programr's Reference Manual" and
//! the "ColdFire Family Programr's Reference Manual". Undefined flags behave as on the 68040.

mod fpu;
mod handler;
mod mac;
mod math;
mod more;
mod unit;

pub use handler::{handle, listens, ready};
pub use unit::{used, walk};

use super::{arg, mode, Arch, Family, Slot, RR};
use crate::cpu::{reg::*, Cpu, Fault, Regs};
use crate::ir::*;
use crate::lift::{Done, Lifter, RAW};

/// Features as bits of [`crate::cpu::Profile::feat`]. 0 enables everything of both families, and the
/// 68000 family wins where encodings overlap.
pub mod feat {
    pub const M68: u64 = 1;
    pub const M10: u64 = 1 << 1;
    pub const M20: u64 = 1 << 2;
    pub const CALLM: u64 = 1 << 3;
    pub const NOT60: u64 = 1 << 4;
    pub const M40: u64 = 1 << 5;
    pub const MSP: u64 = 1 << 6;
    pub const FPU: u64 = 1 << 7;
    pub const CF_A: u64 = 1 << 8;
    pub const CF_AP: u64 = 1 << 9;
    pub const CF_B: u64 = 1 << 10;
    pub const CF_C: u64 = 1 << 11;
    pub const USP: u64 = 1 << 12;
    pub const EMAC: u64 = 1 << 14;
    pub const CF_FPU: u64 = 1 << 15;
    /// A restriction: words at odd addresses fault (68000, 68010).
    pub const EVEN: u64 = 1 << 16;
    pub const M30: u64 = 1 << 17;
    pub const M60: u64 = 1 << 18;

    pub const M68000: u64 = M68 | NOT60 | USP | EVEN;
    pub const M68010: u64 = M68000 | M10;
    pub const M68020: u64 = M68 | M10 | M20 | CALLM | NOT60 | MSP | FPU | USP;
    pub const M68030: u64 = M68 | M10 | M20 | NOT60 | MSP | FPU | USP | M30;
    pub const M68040: u64 = M68 | M10 | M20 | NOT60 | M40 | MSP | FPU | USP;
    pub const M68060: u64 = M68 | M10 | M20 | M40 | M60 | FPU | USP;
    pub const M5206: u64 = CF_A;
    pub const M5208: u64 = CF_A | CF_AP | EMAC | USP;
    pub const CFV4E: u64 = CF_A | CF_B | CF_FPU | EMAC | USP;
    pub const CF_ALL: u64 = CF_A | CF_AP | CF_B | CF_C | CF_FPU | EMAC | USP;
}

pub const MODELS: &[(&str, u64)] = &[
    ("m68000", feat::M68000),
    ("m68010", feat::M68010),
    ("m68020", feat::M68020),
    ("m68030", feat::M68030),
    ("m68040", feat::M68040),
    ("m68060", feat::M68060),
    ("m5206", feat::M5206),
    ("m5208", feat::M5208),
    ("cfv4e", feat::CFV4E),
    ("any", 0),
];

const FX: u8 = X0;
const FPIAR: u8 = X0 + 1;
const A7: u8 = 15;

pub const HERE: Option<&'static Family> = Some(&FAMILY);
pub static FAMILY: Family = Family {
    arch: Arch::M68k,
    name64: "",
    name32: "m68k",
    regs: &REGS,
    more: &MORE,
    sp: A7,
    ret: 0,
    link: ZERO,
    args: &[],
    insn: (2, 22),
    flags: |r| get_sr(r) as u64,
    set_flags: |r, v| set_sr(r, v as u16),
    special,
    set_special,
    enter: |r, at| r.pc = at as u32 as u64,
    reset: |r| {
        if r.mode & mode::KERNEL != 0 {
            r.sys[SR] = 0x2700
        }
        r.sys[MASK] = 0xffff;
        for i in 0..8 {
            fpu::put(r, i, fpu::OWN_NAN)
        }
    },
    one,
    funs: FUNS,
};

const fn d(i: u8) -> Slot {
    Slot::R(i, 0, 32)
}

const fn fp(i: u8) -> Slot {
    Slot::V(i, 0, 10)
}

const fn sys(i: usize) -> Slot {
    Slot::Sys(i as u8, 32)
}

/// Slots in `Regs::sys`: the upper byte of the status register and the stack pointers. The active
/// one lives in a7, and its slot here is stale.
const SR: usize = 0;
const STACKS: usize = 1;
const ONE_STACK: usize = 4;
const ACC: usize = 8;
const MACSR: usize = 12;
const MASK: usize = 13;
const CONTROL: usize = 32;

static REGS: [(&str, Slot); 29] = [
    ("pc", Slot::Pc),
    ("d0", d(0)),
    ("d1", d(1)),
    ("d2", d(2)),
    ("d3", d(3)),
    ("d4", d(4)),
    ("d5", d(5)),
    ("d6", d(6)),
    ("d7", d(7)),
    ("a0", d(8)),
    ("a1", d(9)),
    ("a2", d(10)),
    ("a3", d(11)),
    ("a4", d(12)),
    ("a5", d(13)),
    ("a6", d(14)),
    ("a7", d(15)),
    ("sr", Slot::Flags),
    ("fp0", fp(0)),
    ("fp1", fp(1)),
    ("fp2", fp(2)),
    ("fp3", fp(3)),
    ("fp4", fp(4)),
    ("fp5", fp(5)),
    ("fp6", fp(6)),
    ("fp7", fp(7)),
    ("fpcr", Slot::Fcr),
    ("fpsr", Slot::Fsr),
    ("fpiar", d(FPIAR)),
];

const S_CCR: u16 = 1;
const S_STACK: u16 = 2;
const S_ACC: u16 = 8;
const S_EXT: u16 = 12;
const S_UNIT: u16 = 0x100;
static MORE: [(&str, Slot); 54] = [
    ("fp", d(14)),
    ("sp", d(15)),
    ("ccr", Slot::Special(S_CCR)),
    ("x", Slot::R(FX, 0, 1)),
    ("n", Slot::R(FN, 0, 1)),
    ("z", Slot::R(FZ, 0, 1)),
    ("v", Slot::R(FV, 0, 1)),
    ("c", Slot::R(FC, 0, 1)),
    ("usp", Slot::Special(S_STACK)),
    ("msp", Slot::Special(S_STACK + 1)),
    ("isp", Slot::Special(S_STACK + 2)),
    ("cr_usp", Slot::Special(S_STACK)),
    ("cr_msp", Slot::Special(S_STACK + 1)),
    ("cr_isp", Slot::Special(S_STACK + 2)),
    ("sfc", control(0)),
    ("dfc", control(1)),
    ("cacr", control(2)),
    ("tc", place(3)),
    ("itt0", place(4)),
    ("itt1", place(5)),
    ("dtt0", place(6)),
    ("dtt1", place(7)),
    ("vbr", control(0x801)),
    ("caar", control(0x802)),
    ("mmusr", control(0x805)),
    ("urp", control(0x806)),
    ("srp", control(0x807)),
    ("cr_sfc", control(0)),
    ("cr_dfc", control(1)),
    ("cr_cacr", control(2)),
    ("cr_tc", place(3)),
    ("cr_itt0", place(4)),
    ("cr_itt1", place(5)),
    ("cr_dtt0", place(6)),
    ("cr_dtt1", place(7)),
    ("cr_vbr", control(0x801)),
    ("cr_mmusr", control(0x805)),
    ("cr_urp", control(0x806)),
    ("cr_srp", control(0x807)),
    ("macsr", sys(MACSR)),
    ("mask", sys(MASK)),
    ("acc0", Slot::Special(S_ACC)),
    ("acc1", Slot::Special(S_ACC + 1)),
    ("acc2", Slot::Special(S_ACC + 2)),
    ("acc3", Slot::Special(S_ACC + 3)),
    ("accext01", Slot::Special(S_EXT)),
    ("accext23", Slot::Special(S_EXT + 1)),
    ("rombar0", control(0xc00)),
    ("rombar1", control(0xc01)),
    ("rambar0", control(0xc04)),
    ("rambar1", control(0xc05)),
    ("mpcr", control(0xc0c)),
    ("secmbar", control(0xc0e)),
    ("mbar", control(0xc0f)),
];

const fn control(n: u16) -> Slot {
    sys(control_at(n))
}

const fn place(n: u16) -> Slot {
    Slot::Special(S_UNIT + control_at(n) as u16)
}

const fn control_at(n: u16) -> usize {
    CONTROL + (n & 15) as usize + (n >> 10) as usize * 16
}

fn ccr(r: &Regs) -> u16 {
    (r.r[FX as usize] << 4 | r.r[FN as usize] << 3 | r.r[FZ as usize] << 2 | r.r[FV as usize] << 1 | r.r[FC as usize])
        as u16
}

fn set_ccr(r: &mut Regs, v: u16) {
    for (i, f) in [FC, FV, FZ, FN, FX].into_iter().enumerate() {
        r.r[f as usize] = (v >> i & 1) as u64
    }
}

fn get_sr(r: &Regs) -> u16 {
    r.sys[SR] as u16 & 0xd700 | if r.mode & mode::KERNEL != 0 { 0x2000 } else { 0 } | ccr(r)
}

fn stack_of(r: &Regs, sr: u16) -> usize {
    STACKS
        + if sr & 0x2000 == 0 {
            0
        } else if sr & 0x1000 != 0 && r.sys[ONE_STACK] == 0 {
            1
        } else {
            2
        }
}

fn set_sr(r: &mut Regs, v: u16) {
    let (old, new) = (stack_of(r, get_sr(r)), stack_of(r, v));
    if old != new {
        r.sys[old] = r.r[A7 as usize];
        r.r[A7 as usize] = r.sys[new];
    }
    r.sys[SR] = (v & 0xf700) as u64;
    r.mode = r.mode & !mode::KERNEL | if v & 0x2000 != 0 { mode::KERNEL } else { 0 };
    set_ccr(r, v)
}

fn special(r: &Regs, n: u16) -> u64 {
    match n {
        S_CCR => ccr(r) as u64,
        2..=4 if stack_of(r, get_sr(r)) == (n - S_STACK) as usize + STACKS => r.r[A7 as usize],
        2..=4 => r.sys[(n - S_STACK) as usize + STACKS],
        8..=11 => mac::get(r, (n - S_ACC) as usize) as u64,
        12 | 13 => mac::get_ext(r, (n - S_EXT) as usize) as u64,
        S_UNIT.. => r.sys[(n - S_UNIT) as usize],
        _ => 0,
    }
}

fn set_special(r: &mut Regs, n: u16, v: u64) {
    let v = v as u32;
    match n {
        S_CCR => set_ccr(r, v as u16),
        2..=4 if stack_of(r, get_sr(r)) == (n - S_STACK) as usize + STACKS => r.r[A7 as usize] = v as u64,
        2..=4 => r.sys[(n - S_STACK) as usize + STACKS] = v as u64,
        8..=11 => mac::set(r, (n - S_ACC) as usize, v),
        12 | 13 => mac::set_ext(r, (n - S_EXT) as usize, v),
        S_UNIT.. => {
            r.sys[(n - S_UNIT) as usize] = v as u64;
            unit::sync(r)
        }
        _ => {}
    }
}

macro_rules! reg {
    ($c:expr, $i:expr) => {
        *$c.regs.r.get_unchecked_mut($i as usize)
    };
}
use crate::arch::tables::{as_before, forget};
use reg;
use {fpu::*, mac::*, more::*, unit::*};

functions!(Arch::M68k;
    rox abcd sbcd bitrev sr_get sr_set movec_from movec_to rte movem fields
    f_in f_out f_const f_calc f_both f_test f_cond f_control f_set_control f_movem f_list f_restore
    m_acc m_get m_set
    moves as_before forget ptest plpa);

enum No {
    Raise(i64),
    NoRule,
}

type R<T> = Result<T, No>;
const ILLEGAL: No = No::Raise(1);
const PRIVILEGE: No = No::Raise(0);
const fn trap(n: i64) -> i64 {
    0x1_0000 | n
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Ea {
    D(u8),
    A(u8),
    M(u8, u8, u8, i64),
    I(u32),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum V {
    R(u8),
    I(u32),
}

const DN: u16 = 1;
const AN: u16 = 2;
const IND: u16 = 4;
const INC: u16 = 8;
const DEC: u16 = 16;
const OFF: u16 = 32;
const IDX: u16 = 64;
const ABS: u16 = 3 << 7;
const PCR: u16 = 3 << 9;
const IMM: u16 = 1 << 11;
const CONTROL_ALT: u16 = IND | OFF | IDX | ABS;
const MEM_ALT: u16 = CONTROL_ALT | INC | DEC;
const DATA_ALT: u16 = DN | MEM_ALT;
const ALT: u16 = AN | DATA_ALT;
const DATA: u16 = DATA_ALT | PCR | IMM;
const ANY: u16 = DATA | AN;

struct I<'a> {
    l: &'a mut Lifter,
    at: u32,
    pos: usize,
    /// New values of address registers, written at the end of the instruction. ZERO means unchanged.
    new: [u8; 8],
    temps: u8,
}

fn one(l: &mut Lifter, at: u64, _: usize) -> (u8, Done) {
    let start = l.ops.len();
    let mut i = I { l, at: at as u32, pos: 0, new: [ZERO; 8], temps: 0 };
    let r = i.go();
    if r.is_ok() {
        i.commit()
    }
    let len = i.pos as u8;
    let done = match r {
        Ok(d) => d,
        Err(No::Raise(n)) => {
            l.ops.truncate(start);
            l.raise(n);
            Done::Break
        }
        Err(No::NoRule) => Done::NoRule,
    };
    (len, done)
}

impl I<'_> {
    fn has(&self, f: u64) -> bool {
        self.l.feat == 0 || self.l.feat & f != 0
    }

    fn need(&self, f: u64) -> R<()> {
        if self.has(f) {
            Ok(())
        } else {
            Err(ILLEGAL)
        }
    }

    fn kernel(&self) -> R<()> {
        if self.l.mode & mode::KERNEL != 0 {
            Ok(())
        } else {
            Err(PRIVILEGE)
        }
    }

    fn w(&mut self) -> u16 {
        let p = self.pos;
        self.pos += 2;
        if p + 1 < RAW {
            u16::from_be_bytes([self.l.raw[p], self.l.raw[p + 1]])
        } else {
            0
        }
    }

    fn long(&mut self) -> u32 {
        (self.w() as u32) << 16 | self.w() as u32
    }

    fn next(&self) -> u32 {
        self.at.wrapping_add(self.pos as u32)
    }

    fn t(&mut self) -> u8 {
        let t = T0 + self.temps;
        self.temps += 1;
        assert!(t < TA, "an instruction with too many temporaries");
        t
    }

    fn a(&self, i: u16) -> u8 {
        let i = i as usize & 7;
        if self.new[i] != ZERO {
            self.new[i]
        } else {
            8 + i as u8
        }
    }

    fn set_a(&mut self, i: u16, v: u8) {
        self.new[i as usize & 7] = v
    }

    fn commit(&mut self) {
        for i in 0..8 {
            if self.new[i] != ZERO {
                self.l.op(K::Mov, 4, 8 + i as u8, self.new[i], ZERO);
                self.new[i] = ZERO
            }
        }
    }

    fn op(&mut self, k: K, sz: u8, d: u8, a: u8, b: V) {
        match b {
            V::R(b) => self.l.op(k, sz, d, a, b),
            V::I(v) => self.l.opi(k, sz, d, a, v as i64),
        };
    }

    fn opi(&mut self, k: K, sz: u8, d: u8, a: u8, v: i64) {
        self.l.opi(k, sz, d, a, v);
    }

    fn mov(&mut self, sz: u8, d: u8, a: u8) {
        self.l.op(K::Mov, sz, d, a, ZERO);
    }

    fn ea(&mut self, w: u16, sz: u8, which: u16) -> R<Ea> {
        let (m, r) = (w >> 3 & 7, w & 7);
        let kind = if m < 7 { m } else { 7 + r };
        if kind > 11 || which >> kind & 1 == 0 {
            return Err(ILLEGAL);
        }
        // byte accesses keep the stack pointer even, except on ColdFire
        let step = if sz == 1 && r == 7 && self.has(feat::M68) { 2 } else { sz } as i64;
        Ok(match kind {
            0 => Ea::D(r as u8),
            1 => Ea::A(self.a(r)),
            2 => Ea::M(self.a(r), ZERO, 0, 0),
            3 => {
                let (old, t) = (self.a(r), self.t());
                self.l.at(t, old, step);
                self.set_a(r, t);
                Ea::M(old, ZERO, 0, 0)
            }
            4 => {
                let (old, t) = (self.a(r), self.t());
                self.l.at(t, old, -step);
                self.set_a(r, t);
                Ea::M(t, ZERO, 0, 0)
            }
            5 => {
                let d = self.w() as i16 as i64;
                Ea::M(self.a(r), ZERO, 0, d)
            }
            6 => {
                let base = self.a(r);
                self.index(base, 0)?
            }
            7 => Ea::M(ZERO, ZERO, 0, self.w() as i16 as i64),
            8 => Ea::M(ZERO, ZERO, 0, self.long() as i64),
            9 => {
                let pc = self.next();
                let d = self.w() as i16 as u32;
                Ea::M(ZERO, ZERO, 0, pc.wrapping_add(d) as i64)
            }
            10 => {
                let pc = self.next();
                self.index(ZERO, pc)?
            }
            _ => Ea::I(match sz {
                1 => self.w() as u8 as u32,
                2 => self.w() as u32,
                _ => self.long(),
            }),
        })
    }

    fn index(&mut self, base: u8, pc: u32) -> R<Ea> {
        let x = self.w();
        let n = x >> 12 & 7;
        let mut r = if x >> 15 == 0 { n as u8 } else { self.a(n) };
        let mut shift = (x >> 9 & 3) as u8;
        if !self.has(feat::M20) {
            if self.has(feat::M68) {
                // the 68000 ignores the scale and the full-format bit
                shift = 0
            } else if x >> 11 & 1 == 0 || x & 0x100 != 0 || shift == 3 && !self.has(feat::CF_FPU) {
                return Err(ILLEGAL);
            }
        }
        let long = x & 0x100 != 0 && self.has(feat::M20);
        if x >> 11 & 1 == 0 && !(long && x & 0x40 != 0) {
            let t = self.t();
            self.l.op(K::Sext16, 4, t, r, ZERO);
            r = t
        }
        if !long {
            return Ok(Ea::M(base, r, shift, pc as i64 + x as i8 as i64));
        }
        let size = |s: &mut Self, n: u16| match n {
            1 => Ok(0),
            2 => Ok(s.w() as i16 as i64),
            3 => Ok(s.long() as i32 as i64),
            _ => Err(ILLEGAL),
        };
        let (mut base, mut pc) = (base, pc as i64);
        if x & 0x80 != 0 {
            (base, pc) = (ZERO, 0)
        }
        let away = x & 0x40 != 0;
        if away {
            (r, shift) = (ZERO, 0)
        }
        let how = x & 7;
        if x & 8 != 0 || how == 4 || away && how > 4 {
            return Err(ILLEGAL);
        }
        let disp = pc + size(self, x >> 4 & 3)?;
        if how == 0 {
            return Ok(Ea::M(base, r, shift, disp));
        }
        let outer = size(self, how & 3)?;
        let t = self.t();
        if how < 4 {
            self.l.read_at(4, false, t, base, r, shift, disp);
            return Ok(Ea::M(t, ZERO, 0, outer));
        }
        self.l.read_at(4, false, t, base, ZERO, 0, disp);
        Ok(Ea::M(t, r, shift, outer))
    }

    fn place(&mut self, e: Ea) -> R<u8> {
        match e {
            Ea::M(a, ZERO, 0, 0) if a != ZERO => Ok(a),
            Ea::M(a, b, s, imm) => {
                let t = self.t();
                let o = self.l.op(K::Lea, 4, t, a, b);
                (o.c, o.imm) = (s, imm);
                Ok(t)
            }
            _ => Err(ILLEGAL),
        }
    }

    fn fixed(&mut self, e: Ea) -> R<Ea> {
        Ok(match e {
            Ea::M(..) => Ea::M(self.place(e)?, ZERO, 0, 0),
            e => e,
        })
    }

    fn even(&mut self, sz: u8, e: Ea) {
        if sz == 1 || self.l.feat & feat::EVEN == 0 {
            return;
        }
        if let Ok(a) = self.place(e) {
            self.l.check_aligned(a, 2)
        }
    }

    fn get(&mut self, e: Ea, sz: u8) -> V {
        match e {
            Ea::D(r) | Ea::A(r) => V::R(r),
            Ea::I(v) => V::I(v),
            Ea::M(a, b, s, imm) => {
                self.even(sz, e);
                let t = self.t();
                self.l.read_at(sz, false, t, a, b, s, imm);
                V::R(t)
            }
        }
    }

    fn reg(&mut self, v: V) -> u8 {
        match v {
            V::R(r) => r,
            V::I(v) => {
                let t = self.t();
                self.l.movi(t, v as u64);
                t
            }
        }
    }

    fn load(&mut self, e: Ea, sz: u8) -> u8 {
        let v = self.get(e, sz);
        self.reg(v)
    }

    fn store(&mut self, e: Ea, sz: u8, v: V) {
        if let Ea::M(a, b, s, imm) = e {
            self.even(sz, e);
            let (v, t) = (self.reg(v), self.t());
            self.l.write_at(sz, v, a, b, s, imm, t)
        }
    }

    fn keep(&mut self, e: Ea, sz: u8, v: u8) {
        if let Ea::D(r) = e {
            match sz {
                1 => self.l.op(K::Merge8, 8, r, v, ZERO),
                2 => self.l.op(K::Merge16, 8, r, v, ZERO),
                _ => self.l.op(K::Mov, 4, r, v, ZERO),
            };
        }
    }

    fn nz(&mut self, sz: u8, r: u8) {
        self.opi(K::Shr, sz, FN, r, sz as i64 * 8 - 1);
        self.l.is_imm(4, sz, FZ, r, 0)
    }

    fn set(&mut self, f: u8, v: bool) {
        self.l.movi(f, v as u64)
    }

    fn logic(&mut self, sz: u8, v: V) {
        match v {
            V::R(r) => self.nz(sz, r),
            V::I(v) => {
                let v = v as u64 & crate::cpu::mask(sz);
                self.set(FN, v >> (sz * 8 - 1) != 0);
                self.set(FZ, v == 0)
            }
        }
        self.set(FV, false);
        self.set(FC, false)
    }

    fn added(&mut self, sz: u8, a: u8, b: V, r: u8) {
        self.nz(sz, r);
        for (k, f) in [(K::Carry, FC), (K::Over, FV)] {
            self.op(k, sz, f, a, b);
            self.l.ops.last_mut().unwrap().c = ZERO
        }
    }

    fn subbed(&mut self, sz: u8, a: u8, b: V, r: u8) {
        self.nz(sz, r);
        self.op(K::Is, sz, FC, a, b);
        self.l.ops.last_mut().unwrap().c = 2;
        let (x, y) = (self.t(), self.t());
        self.op(K::Xor, sz, x, a, b);
        self.l.op(K::Xor, sz, y, a, r);
        self.l.op(K::And, sz, x, x, y);
        self.opi(K::Shr, sz, FV, x, sz as i64 * 8 - 1)
    }

    fn x_is_c(&mut self) {
        self.mov(8, FX, FC)
    }

    fn cond(&mut self, cc: u16) -> (u8, bool) {
        let r = match cc >> 1 {
            0 => ZERO,
            1 => {
                let t = self.t();
                self.l.op(K::Or, 8, t, FC, FZ);
                t
            }
            2 => FC,
            3 => FZ,
            4 => FV,
            5 => FN,
            k => {
                let t = self.t();
                self.l.op(K::Xor, 8, t, FN, FV);
                if k == 7 {
                    self.l.op(K::Or, 8, t, t, FZ);
                }
                t
            }
        };
        (r, cc & 1 == 0)
    }

    fn yes(&mut self, cc: u16) -> u8 {
        let (r, no) = self.cond(cc);
        if !no {
            return r;
        }
        let t = self.t();
        self.opi(K::Xor, 8, t, r, 1);
        t
    }

    fn jump_if(&self, (r, no): (u8, bool), to: u32) -> Done {
        let (to, next) = (to as u64, self.next() as u64);
        Done::End(if no { Term::IfReg(r, next, to) } else { Term::IfReg(r, to, next) }, Flow::Jump)
    }

    fn push(&mut self, v: V) {
        let (sp, t) = (self.a(7), self.t());
        self.l.at(t, sp, -4);
        self.store(Ea::M(t, ZERO, 0, 0), 4, v);
        self.set_a(7, t)
    }

    fn go(&mut self) -> R<Done> {
        let w = self.w();
        let (d, m) = ((w >> 9 & 7) as u8, w >> 6 & 7);
        match w >> 12 {
            0 => self.bits(w),
            1 => self.moves(w, 1),
            2 => self.moves(w, 4),
            3 => self.moves(w, 2),
            4 => self.mixed(w),
            5 => self.quick(w),
            6 => {
                let from = self.next();
                let by = match w as u8 {
                    0 => self.w() as i16 as u32,
                    0xff if self.has(feat::M20 | feat::CF_B) => self.long(),
                    v => v as i8 as u32,
                };
                let to = from.wrapping_add(by);
                match w >> 8 & 15 {
                    0 => Ok(Done::End(Term::Jump(to as u64), Flow::Jump)),
                    1 => {
                        let back = self.next();
                        self.push(V::I(back));
                        Ok(Done::End(Term::Jump(to as u64), Flow::Call))
                    }
                    cc => {
                        let c = self.cond(cc);
                        Ok(self.jump_if(c, to))
                    }
                }
            }
            7 if w & 0x100 == 0 => {
                let v = w as i8 as u32;
                self.l.movi(d, v as u64);
                self.logic(4, V::I(v));
                Ok(Done::Next)
            }
            7 => {
                self.need(feat::CF_B)?;
                let sz = 1 + (w >> 6 & 1) as u8;
                let e = self.ea(w, sz, ANY)?;
                let v = self.load(e, sz);
                self.l.extend(sz, w & 0x80 == 0, d, v);
                // MVZ clears N even for a negative operand, as the manual specifies
                self.logic(4, V::R(d));
                Ok(Done::Next)
            }
            8 | 12 => match (m, w >> 4 & 3) {
                (3 | 7, _) => self.by_word(w, d),
                (4, 0) => self.decimal(w),
                (5 | 6, 0) if w >> 12 == 8 => self.pack(w),
                (5 | 6, 0) => self.exchange(w),
                _ => self.two(w, if w >> 12 == 8 { K::Or } else { K::And }),
            },
            9 | 13 => {
                let k = if w >> 12 == 9 { K::Sub } else { K::Add };
                match m {
                    3 | 7 => self.to_address(w, k),
                    4..=6 if w >> 4 & 3 == 0 => self.with_x(w, k),
                    _ => self.two(w, k),
                }
            }
            10 => self.line_a(w).map_err(|e| if let No::Raise(1) = e { No::Raise(trap(10)) } else { e }),
            11 => match m {
                3 | 7 => {
                    let sz = if m == 3 { 2 } else { 4 };
                    self.small(sz, feat::M68 | feat::CF_B)?;
                    let e = self.ea(w, sz, ANY)?;
                    let v = self.get(e, sz);
                    let v = self.wide(v, sz);
                    let a = self.a(d as u16);
                    self.compare(4, a, v)
                }
                4..=6 if w >> 3 & 7 == 1 => {
                    let sz = self.size(m & 3)?;
                    self.need(feat::M68)?;
                    let from = self.ea(w & 7 | 0x18, sz, INC)?;
                    let v = self.get(from, sz);
                    let to = self.ea(d as u16 | 0x18, sz, INC)?;
                    let a = self.load(to, sz);
                    self.compare(sz, a, v)
                }
                4..=6 => {
                    let sz = self.size(m & 3)?;
                    let e = self.ea(w, sz, DATA_ALT)?;
                    self.change(K::Xor, sz, e, V::R(d))
                }
                _ => {
                    let sz = 1 << m;
                    self.small(sz, feat::M68 | feat::CF_B)?;
                    let e = self.ea(w, sz, if sz == 1 { DATA } else { ANY })?;
                    let v = self.get(e, sz);
                    self.compare(sz, d, v)
                }
            },
            14 if m & 3 == 3 && w & 0x800 != 0 => self.bit_field(w),
            14 => self.shifts(w),
            _ => self.line_f(w),
        }
    }

    fn small(&self, sz: u8, f: u64) -> R<()> {
        if sz == 4 {
            Ok(())
        } else {
            self.need(f)
        }
    }

    fn size(&self, n: u16) -> R<u8> {
        let sz = *[1, 2, 4].get(n as usize).ok_or(ILLEGAL)?;
        self.small(sz, feat::M68)?;
        Ok(sz)
    }

    fn wide(&mut self, v: V, sz: u8) -> V {
        match v {
            V::R(r) if sz == 2 => {
                let t = self.t();
                self.l.op(K::Sext16, 4, t, r, ZERO);
                V::R(t)
            }
            V::I(v) if sz == 2 => V::I(v as i16 as u32),
            v => v,
        }
    }

    fn compare(&mut self, sz: u8, a: u8, v: V) -> R<Done> {
        let t = self.t();
        self.op(K::Sub, sz, t, a, v);
        self.subbed(sz, a, v, t);
        Ok(Done::Next)
    }

    fn change(&mut self, k: K, sz: u8, e: Ea, v: V) -> R<Done> {
        let e = if matches!(e, Ea::M(_, ZERO, 0, _)) { e } else { self.fixed(e)? };
        let a = self.load(e, sz);
        let logic = matches!(k, K::And | K::Or | K::Xor);
        if let (true, 4, Ea::D(r)) = (logic, sz, e) {
            self.op(k, 4, r, r, v);
            self.logic(4, V::R(r));
            return Ok(Done::Next);
        }
        let r = self.t();
        self.op(k, sz, r, a, v);
        self.store(e, sz, V::R(r));
        match k {
            K::Add => self.added(sz, a, v, r),
            K::Sub => self.subbed(sz, a, v, r),
            _ => self.logic(sz, V::R(r)),
        }
        if !logic {
            self.x_is_c()
        }
        self.keep(e, sz, r);
        Ok(Done::Next)
    }

    fn two(&mut self, w: u16, k: K) -> R<Done> {
        let (d, sz) = ((w >> 9 & 7) as u8, self.size(w >> 6 & 3)?);
        if w & 0x100 != 0 {
            let e = self.ea(w, sz, MEM_ALT)?;
            return self.change(k, sz, e, V::R(d));
        }
        let logic = matches!(k, K::And | K::Or);
        let e = self.ea(w, sz, if logic || sz == 1 { DATA } else { ANY })?;
        let v = self.get(e, sz);
        self.change(k, sz, Ea::D(d), v)
    }

    fn to_address(&mut self, w: u16, k: K) -> R<Done> {
        let (d, sz) = (w >> 9 & 7, if w & 0x100 == 0 { 2 } else { 4 });
        self.small(sz, feat::M68)?;
        let e = self.ea(w, sz, ANY)?;
        let v = self.get(e, sz);
        let v = self.wide(v, sz);
        let (a, t) = (self.a(d), self.t());
        self.op(k, 4, t, a, v);
        self.set_a(d, t);
        Ok(Done::Next)
    }

    fn exchange(&mut self, w: u16) -> R<Done> {
        self.need(feat::M68)?;
        let (a, b) = ((w >> 9 & 7) as u8, (w & 7) as u8);
        let (x, y) = match w >> 3 & 31 {
            8 => (a, b),
            9 => (8 + a, 8 + b),
            17 => (a, 8 + b),
            _ => return Err(ILLEGAL),
        };
        let t = self.t();
        self.mov(4, t, x);
        self.mov(4, x, y);
        self.mov(4, y, t);
        Ok(Done::Next)
    }

    fn pair(&mut self, w: u16, sz: u8) -> R<(Ea, u8, u8)> {
        let bits = if w & 8 == 0 { 0 } else { 0x20 };
        let from = self.ea(w & 7 | bits, sz, DN | DEC)?;
        let b = self.load(from, sz);
        let to = self.ea(w >> 9 & 7 | bits, sz, DN | DEC)?;
        Ok((to, self.load(to, sz), b))
    }

    fn with_x(&mut self, w: u16, k: K) -> R<Done> {
        let sz = self.size(w >> 6 & 3)?;
        if w & 8 != 0 {
            self.need(feat::M68)?
        }
        let (e, a, b) = self.pair(w, sz)?;
        self.x_sum(sz, k, e, a, b)
    }

    /// e = a + b + X or a - b - X. Z is only ever cleared, so that it covers multi-word numbers.
    fn x_sum(&mut self, sz: u8, k: K, e: Ea, a: u8, b: u8) -> R<Done> {
        let (r, t) = (self.t(), self.t());
        self.l.op(k, sz, r, a, b);
        self.l.op(k, sz, r, r, FX);
        self.store(e, sz, V::R(r));
        let (b, x) = if k == K::Sub {
            let n = self.t();
            self.l.op(K::Not, sz, n, b, ZERO);
            self.opi(K::Xor, 8, t, FX, 1);
            (n, t)
        } else {
            (b, FX)
        };
        self.opi(K::Shr, sz, FN, r, sz as i64 * 8 - 1);
        self.l.is_imm(4, sz, FC, r, 0);
        self.l.op(K::And, 8, FZ, FZ, FC);
        self.l.op(K::Over, sz, FV, a, b).c = x;
        self.l.op(K::Carry, sz, FC, a, b).c = x;
        if k == K::Sub {
            self.opi(K::Xor, 8, FC, FC, 1)
        }
        self.x_is_c();
        self.keep(e, sz, r);
        Ok(Done::Next)
    }

    fn moves(&mut self, w: u16, sz: u8) -> R<Done> {
        let (m, r) = (w >> 6 & 7, w >> 9 & 7);
        let from = self.ea(w, sz, if sz == 1 { DATA } else { ANY })?;
        let v = self.get(from, sz);
        if m == 1 {
            if sz == 1 {
                return Err(ILLEGAL);
            }
            let v = self.wide(v, sz);
            let v = self.reg(v);
            self.set_a(r, v);
            return Ok(Done::Next);
        }
        let e = self.ea(m << 3 | r, sz, DATA_ALT)?;
        self.store(e, sz, v);
        self.logic(sz, v);
        match (e, v) {
            (Ea::D(r), V::I(v)) if sz == 4 => self.l.movi(r, v as u64),
            (Ea::D(_), v) => {
                let v = self.reg(v);
                self.keep(e, sz, v)
            }
            _ => {}
        }
        Ok(Done::Next)
    }

    fn quick(&mut self, w: u16) -> R<Done> {
        let (n, m) = (w >> 6 & 3, w >> 3 & 7);
        if n < 3 {
            let (v, k) =
                (V::I([8, 1, 2, 3, 4, 5, 6, 7][(w >> 9 & 7) as usize]), if w & 0x100 == 0 { K::Add } else { K::Sub });
            let sz = self.size(n)?;
            let e = self.ea(w, sz, if sz == 1 { DATA_ALT } else { ALT })?;
            if let Ea::A(a) = e {
                let t = self.t();
                self.op(k, 4, t, a, v);
                self.set_a(w, t);
                return Ok(Done::Next);
            }
            return self.change(k, sz, e, v);
        }
        let cc = w >> 8 & 15;
        if m == 1 {
            self.need(feat::M68)?;
            let from = self.next();
            let to = from.wrapping_add(self.w() as i16 as u32);
            let (r, t, go) = ((w & 7) as u8, self.t(), self.t());
            self.opi(K::Sub, 2, t, r, 1);
            self.l.is_imm(5, 2, go, t, 0xffff);
            if cc != 1 {
                let c = self.yes(cc);
                self.l.pick(4, t, c, r, t);
                self.l.pick(8, go, c, ZERO, go);
            }
            self.l.op(K::Merge16, 8, r, t, ZERO);
            return Ok(self.jump_if((go, false), to));
        }
        if m == 7 && (2..5).contains(&(w & 7)) {
            self.need(if cc == 1 { feat::M20 | feat::CF_A } else { feat::M20 })?;
            match w & 7 {
                2 => _ = self.w(),
                3 => _ = self.long(),
                _ => {}
            }
            if cc != 1 {
                let c = self.yes(cc);
                self.l.raise_if(c, trap(7))
            }
            return Ok(Done::Next);
        }
        if m != 0 {
            self.need(feat::M68)?
        }
        let e = self.ea(w, 1, DATA_ALT)?;
        let (c, t) = (self.yes(cc), self.t());
        self.l.op(K::Neg, 1, t, c, ZERO);
        self.store(e, 1, V::R(t));
        self.keep(e, 1, t);
        Ok(Done::Next)
    }

    fn by_word(&mut self, w: u16, d: u8) -> R<Done> {
        let signed = w & 0x100 != 0;
        let e = self.ea(w, 2, DATA)?;
        let v = self.load(e, 2);
        let (x, y) = (self.t(), self.t());
        self.l.extend(2, signed, y, v);
        if w >> 12 == 12 {
            self.l.extend(2, signed, x, d);
            self.l.op(K::Mul, 4, d, x, y);
            self.logic(4, V::R(d));
            return Ok(Done::Next);
        }
        self.l.is_imm(4, 4, x, y, 0);
        self.l.raise_if(x, 4);
        let (q, r, ok) = (self.t(), self.t(), self.t());
        let (div, rem) = if signed { (K::DivS, K::RemS) } else { (K::DivU, K::RemU) };
        self.l.op(div, 4, q, d, y);
        self.l.op(rem, 4, r, d, y);
        // the quotient fits if truncation does not change it, and the smallest number divided by -1
        // does not fit
        self.l.extend(2, signed, x, q);
        self.l.is(4, 4, ok, x, q);
        self.opi(K::Shl, 4, r, r, 16);
        self.mov(2, x, q);
        self.l.op(K::Or, 4, r, r, x);
        self.quotient(2, ok, q);
        self.l.pick(4, d, ok, r, d);
        Ok(Done::Next)
    }

    fn quotient(&mut self, sz: u8, ok: u8, q: u8) {
        let t = self.t();
        self.opi(K::Shr, sz, t, q, sz as i64 * 8 - 1);
        self.l.pick(8, FN, ok, t, FN);
        self.l.is_imm(4, sz, t, q, 0);
        self.l.op(K::And, 8, FZ, t, ok);
        self.opi(K::Xor, 8, FV, ok, 1);
        self.set(FC, false)
    }
}

#[cfg(test)]
mod tests;
