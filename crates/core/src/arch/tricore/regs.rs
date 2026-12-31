use super::super::{gpr, mode, Slot};
use super::feat;
use crate::cpu::{reg::*, Regs};

/// SV is 0 or 1 like C and V; AV and SAV hold their flag in bit 31, the bits below are undefined.
pub const SV: u8 = X0;
pub const AV: u8 = X0 + 1;
pub const SAV: u8 = X0 + 2;
pub const fn a(i: u8) -> u8 {
    gpr(16 + i)
}

pub const PCXI: usize = 0;
pub const PSW: usize = 1;
pub const ICR: usize = 11;
pub const FCX: usize = 14;
pub const LCX: usize = 15;
pub const DBGSR: usize = 16;

pub const fn place(n: u16) -> Option<usize> {
    if n & 3 != 0 {
        return None;
    }
    let i = n as usize >> 2;
    Some(match n {
        0xfe0c | 0xfe10 | 0xfe30 | 0xfe34 => return None,
        0xfe00..=0xfe3c => i - (0xfe00 >> 2),
        0xfd00..=0xfd48 => 16 + i - (0xfd00 >> 2),
        0xfc00..=0xfc14 => 36 + i - (0xfc00 >> 2),
        0x8000..=0x8018 => 42 + i - (0x8000 >> 2),
        0x8100..=0x8108 => 49 + i - (0x8100 >> 2),
        0x9000..=0x9044 => 52 + i - (0x9000 >> 2),
        0x9200..=0x9218 => 70 + i - (0x9200 >> 2),
        0x9400 => 77,
        0x1030 => 78,
        0xa000..=0xa018 => 80 + i - (0xa000 >> 2),
        0xe400..=0xe41c => 88 + i - (0xe400 >> 2),
        0xc000..=0xc07c => 96 + i - (0xc000 >> 2),
        0xd000..=0xd07c => 128 + i - (0xd000 >> 2),
        0xe000..=0xe05c => 160 + i - (0xe000 >> 2),
        0xe080 | 0xe100 | 0xe180 | 0xe200 | 0xe280 | 0xe300 | 0xe380 => 183 + ((n as usize - 0xe000) >> 7),
        0xf000..=0xf07c => 192 + i - (0xf000 >> 2),
        _ => return None,
    })
}

const fn core(n: u16) -> Slot {
    match place(n) {
        Some(i) => Slot::Sys(i as u8, 32),
        None => panic!("no such core register"),
    }
}

pub const CDE: u32 = 1 << 7;
/// Mode bits besides KERNEL: user mode 1, and write protection of a0, a1, a8 and a9.
pub const USER1: u16 = mode::OWN;
pub const LOCKED: u16 = mode::OWN << 1;

pub fn psw(r: &Regs) -> u32 {
    let f = |i: u8, bit: u8| (r.r[i as usize] as u32 >> bit & 1) << 31;
    r.sys[PSW] as u32 & 0x07ff_ffff | f(FC, 0) | f(FV, 0) >> 1 | f(SV, 0) >> 2 | f(AV, 31) >> 3 | f(SAV, 31) >> 4
}

pub fn set_psw(r: &mut Regs, v: u32) {
    r.sys[PSW] = (v & 0x07ff_ffff) as u64;
    for (i, f) in [FC, FV, SV].into_iter().enumerate() {
        r.r[f as usize] = (v >> (31 - i) & 1) as u64
    }
    r.r[AV as usize] = (v << 3 & 1 << 31) as u64;
    r.r[SAV as usize] = (v << 4 & 1 << 31) as u64;
    let m = match v >> 10 & 3 {
        2 => mode::KERNEL,
        1 => USER1,
        _ => 0,
    } | if v & 0x100 == 0 { LOCKED } else { 0 };
    r.mode = r.mode & !(mode::KERNEL | USER1 | LOCKED) | m
}

pub struct Bits {
    pub ie: u32,
    pub pie: u32,
    pub pcpn: u32,
    pub ul: u32,
}

pub fn bits(f: u64) -> Bits {
    if f == 0 || f & feat::V161 != 0 {
        Bits { ie: 15, pie: 21, pcpn: 22, ul: 20 }
    } else {
        Bits { ie: 8, pie: 23, pcpn: 24, ul: 22 }
    }
}

const S_DATA: u16 = 0x100;
const S_ADDRESS: u16 = 0x200;
fn pair(n: u16) -> (usize, usize) {
    let i = (n & 15) as u8;
    if n & S_DATA != 0 {
        (i as usize, i as usize + 1)
    } else {
        (a(i) as usize, a(i + 1) as usize)
    }
}

pub fn special(r: &Regs, n: u16) -> u64 {
    let (l, h) = pair(n);
    r.r[l] | r.r[h] << 32
}

pub fn set_special(r: &mut Regs, n: u16, v: u64) {
    let (l, h) = pair(n);
    r.r[l] = v as u32 as u64;
    r.r[h] = v >> 32
}

const fn d(i: u8) -> Slot {
    Slot::R(i, 0, 32)
}

const fn ad(i: u8) -> Slot {
    Slot::R(a(i), 0, 32)
}

const fn e(i: u16) -> Slot {
    Slot::Special(S_DATA | i)
}

const fn p(i: u16) -> Slot {
    Slot::Special(S_ADDRESS | i)
}

pub static REGS: &[(&str, Slot)] = &[
    ("pc", Slot::Pc),
    ("d0", d(0)),
    ("d1", d(1)),
    ("d2", d(2)),
    ("d3", d(3)),
    ("d4", d(4)),
    ("d5", d(5)),
    ("d6", d(6)),
    ("d7", d(7)),
    ("d8", d(8)),
    ("d9", d(9)),
    ("d10", d(10)),
    ("d11", d(11)),
    ("d12", d(12)),
    ("d13", d(13)),
    ("d14", d(14)),
    ("d15", d(15)),
    ("a0", ad(0)),
    ("a1", ad(1)),
    ("a2", ad(2)),
    ("a3", ad(3)),
    ("a4", ad(4)),
    ("a5", ad(5)),
    ("a6", ad(6)),
    ("a7", ad(7)),
    ("a8", ad(8)),
    ("a9", ad(9)),
    ("a10", ad(10)),
    ("a11", ad(11)),
    ("a12", ad(12)),
    ("a13", ad(13)),
    ("a14", ad(14)),
    ("a15", ad(15)),
    ("psw", Slot::Flags),
    ("pcxi", core(0xfe00)),
    ("fcx", core(0xfe38)),
    ("lcx", core(0xfe3c)),
    ("icr", core(0xfe2c)),
    ("biv", core(0xfe20)),
    ("btv", core(0xfe24)),
];

pub static MORE: &[(&str, Slot)] = &[
    ("sp", ad(10)),
    ("ra", ad(11)),
    ("lr", ad(11)),
    ("ia", ad(15)),
    ("id", d(15)),
    ("ga0", ad(0)),
    ("ga1", ad(1)),
    ("ga8", ad(8)),
    ("ga9", ad(9)),
    ("e0", e(0)),
    ("e2", e(2)),
    ("e4", e(4)),
    ("e6", e(6)),
    ("e8", e(8)),
    ("e10", e(10)),
    ("e12", e(12)),
    ("e14", e(14)),
    ("p0", p(0)),
    ("p2", p(2)),
    ("p4", p(4)),
    ("p6", p(6)),
    ("p8", p(8)),
    ("p10", p(10)),
    ("p12", p(12)),
    ("p14", p(14)),
    ("psw_usb_c", Slot::R(FC, 0, 1)),
    ("psw_usb_v", Slot::R(FV, 0, 1)),
    ("psw_usb_sv", Slot::R(SV, 0, 1)),
    ("psw_usb_av", Slot::R(AV, 31, 1)),
    ("psw_usb_sav", Slot::R(SAV, 31, 1)),
    ("syscon", core(0xfe14)),
    ("cpu_id", core(0xfe18)),
    ("core_id", core(0xfe1c)),
    ("isp", core(0xfe28)),
    ("compat", core(0x9400)),
    ("dpr0_l", core(0xc000)),
    ("dpr0_u", core(0xc004)),
    ("dpr1_l", core(0xc008)),
    ("dpr1_u", core(0xc00c)),
    ("dpr2_l", core(0xc010)),
    ("dpr2_u", core(0xc014)),
    ("dpr3_l", core(0xc018)),
    ("dpr3_u", core(0xc01c)),
    ("cpr0_l", core(0xd000)),
    ("cpr0_u", core(0xd004)),
    ("cpr1_l", core(0xd008)),
    ("cpr1_u", core(0xd00c)),
    ("cpr2_l", core(0xd010)),
    ("cpr2_u", core(0xd014)),
    ("cpr3_l", core(0xd018)),
    ("cpr3_u", core(0xd01c)),
    ("dpm0", core(0xe000)),
    ("dpm1", core(0xe080)),
    ("dpm2", core(0xe100)),
    ("dpm3", core(0xe180)),
    ("cpm0", core(0xe200)),
    ("cpm1", core(0xe280)),
    ("cpm2", core(0xe300)),
    ("cpm3", core(0xe380)),
    ("mmu_con", core(0x8000)),
    ("mmu_asi", core(0x8004)),
    ("mmu_tva", core(0x800c)),
    ("mmu_tpa", core(0x8010)),
    ("mmu_tpx", core(0x8014)),
    ("mmu_tfa", core(0x8018)),
    ("bmacon", core(0x9004)),
    ("smacon", core(0x900c)),
    ("diear", core(0x9020)),
    ("dietr", core(0x9024)),
    ("ccdier", core(0x9028)),
    ("miecon", core(0x9044)),
    ("dcon0", core(0x9040)),
    ("dcon2", core(0x9000)),
    ("dstr", core(0x9010)),
    ("datr", core(0x9018)),
    ("deadd", core(0x901c)),
    ("pstr", core(0x9200)),
    ("pcon1", core(0x9204)),
    ("pcon2", core(0x9208)),
    ("pcon0", core(0x920c)),
    ("piear", core(0x9210)),
    ("pietr", core(0x9214)),
    ("ccpier", core(0x9218)),
    ("dbgsr", core(0xfd00)),
    ("exevt", core(0xfd08)),
    ("crevt", core(0xfd0c)),
    ("swevt", core(0xfd10)),
    ("tr0evt", core(0xfd20)),
    ("tr1evt", core(0xfd24)),
    ("dms", core(0xfd40)),
    ("dcx", core(0xfd44)),
    ("dbgtcr", core(0xfd48)),
    ("cctrl", core(0xfc00)),
    ("ccnt", core(0xfc04)),
    ("icnt", core(0xfc08)),
    ("m1cnt", core(0xfc0c)),
    ("m2cnt", core(0xfc10)),
    ("m3cnt", core(0xfc14)),
];
