//! The x86 registers by name, for machines without a guest system. The lifter is in [`crate::lift`].

use super::{Family, Slot};
use crate::cpu::{reg::*, Regs};
use crate::x86sys::{self, at, BASE};

pub static FAMILY: Family = Family {
    arch: super::Arch::X86,
    name64: "x64",
    name32: "x86",
    regs: &REGS64,
    more: &MORE,
    sp: RSP,
    ret: RAX,
    link: ZERO,
    args: &[RCX, RDX, 8, 9],
    insn: (1, 15),
    flags: |r| r.eflags(),
    set_flags: |r, v| r.set_eflags(v),
    special,
    set_special,
    enter: |r, at| r.pc = at,
    reset: x86sys::reset,
    one: |_, _, _| unreachable!("x86 has its own lifter"),
    funs: &[],
};

const fn r(i: u8) -> Slot {
    Slot::R(i, 0, 64)
}

const IP: u16 = 0;
const CPL: u16 = 1;
const FPCW: u16 = 2;
const FPSW: u16 = 3;
const FPTAG: u16 = 4;
const FIP: u16 = 5;
const FDP: u16 = 6;
const FOP: u16 = 7;
const MXCSR: u16 = 8;
const TSC: u16 = 9;
const SEG: u16 = 16;
const SYS: u16 = 32;

macro_rules! sys {
    ($i:expr) => {
        Slot::Special(SYS + $i as u16)
    };
}

pub static REGS64: [(&str, Slot); 18] = [
    ("rax", r(0)),
    ("rbx", r(3)),
    ("rcx", r(1)),
    ("rdx", r(2)),
    ("rsi", r(6)),
    ("rdi", r(7)),
    ("rbp", r(5)),
    ("rsp", r(4)),
    ("r8", r(8)),
    ("r9", r(9)),
    ("r10", r(10)),
    ("r11", r(11)),
    ("r12", r(12)),
    ("r13", r(13)),
    ("r14", r(14)),
    ("r15", r(15)),
    ("rip", Slot::Special(IP)),
    ("rflags", Slot::Flags),
];

macro_rules! more {
    ($($n:expr => $s:expr,)*) => { [$(($n, $s)),*] };
}

static MORE: [(&str, Slot); 250] = more! {
    "eax" => Slot::R(0, 0, 32), "ebx" => Slot::R(3, 0, 32), "ecx" => Slot::R(1, 0, 32), "edx" => Slot::R(2, 0, 32),
    "esi" => Slot::R(6, 0, 32), "edi" => Slot::R(7, 0, 32), "ebp" => Slot::R(5, 0, 32), "esp" => Slot::R(4, 0, 32),
    "r8d" => Slot::R(8, 0, 32), "r9d" => Slot::R(9, 0, 32), "r10d" => Slot::R(10, 0, 32), "r11d" => Slot::R(11, 0, 32),
    "r12d" => Slot::R(12, 0, 32), "r13d" => Slot::R(13, 0, 32), "r14d" => Slot::R(14, 0, 32), "r15d" => Slot::R(15, 0, 32),
    "ax" => Slot::R(0, 0, 16), "bx" => Slot::R(3, 0, 16), "cx" => Slot::R(1, 0, 16), "dx" => Slot::R(2, 0, 16),
    "si" => Slot::R(6, 0, 16), "di" => Slot::R(7, 0, 16), "bp" => Slot::R(5, 0, 16), "sp" => Slot::R(4, 0, 16),
    "r8w" => Slot::R(8, 0, 16), "r9w" => Slot::R(9, 0, 16), "r10w" => Slot::R(10, 0, 16), "r11w" => Slot::R(11, 0, 16),
    "r12w" => Slot::R(12, 0, 16), "r13w" => Slot::R(13, 0, 16), "r14w" => Slot::R(14, 0, 16), "r15w" => Slot::R(15, 0, 16),
    "al" => Slot::R(0, 0, 8), "bl" => Slot::R(3, 0, 8), "cl" => Slot::R(1, 0, 8), "dl" => Slot::R(2, 0, 8),
    "ah" => Slot::R(0, 8, 8), "bh" => Slot::R(3, 8, 8), "ch" => Slot::R(1, 8, 8), "dh" => Slot::R(2, 8, 8),
    "sil" => Slot::R(6, 0, 8), "dil" => Slot::R(7, 0, 8), "bpl" => Slot::R(5, 0, 8), "spl" => Slot::R(4, 0, 8),
    "r8b" => Slot::R(8, 0, 8), "r9b" => Slot::R(9, 0, 8), "r10b" => Slot::R(10, 0, 8), "r11b" => Slot::R(11, 0, 8),
    "r12b" => Slot::R(12, 0, 8), "r13b" => Slot::R(13, 0, 8), "r14b" => Slot::R(14, 0, 8), "r15b" => Slot::R(15, 0, 8),
    "eip" => Slot::Special(IP), "ip" => Slot::Special(IP), "pc" => Slot::Pc, "eflags" => Slot::Flags, "flags" => Slot::Flags,
    "cf" => Slot::Flag(0), "pf" => Slot::Flag(2), "af" => Slot::Flag(4), "zf" => Slot::Flag(6), "sf" => Slot::Flag(7),
    "tf" => Slot::Flag(8), "if" => Slot::Flag(9), "df" => Slot::Flag(10), "of" => Slot::Flag(11),
    "es" => Slot::Special(SEG), "cs" => Slot::Special(SEG + 1), "ss" => Slot::Special(SEG + 2), "ds" => Slot::Special(SEG + 3),
    "fs" => Slot::Special(SEG + 4), "gs" => Slot::Special(SEG + 5),
    "es_base" => r(BASE[0]), "cs_base" => r(BASE[1]), "ss_base" => r(BASE[2]), "ds_base" => r(BASE[3]),
    "fs_base" => r(FSB), "gs_base" => r(GSB), "cpl" => Slot::Special(CPL),
    "cr0" => sys!(at::CR0), "cr2" => sys!(at::CR2), "cr3" => sys!(at::CR3), "cr4" => sys!(at::CR4), "cr8" => sys!(at::CR8),
    "xcr0" => sys!(at::XCR0), "efer" => sys!(at::EFER),
    "dr0" => sys!(at::DR), "dr1" => sys!(at::DR + 1), "dr2" => sys!(at::DR + 2), "dr3" => sys!(at::DR + 3),
    "dr4" => sys!(at::DR + 6), "dr5" => sys!(at::DR + 7), "dr6" => sys!(at::DR + 6), "dr7" => sys!(at::DR + 7),
    "gdtr_base" => sys!(at::GDT), "gdtr_limit" => sys!(at::GDT_LIMIT), "idtr_base" => sys!(at::IDT), "idtr_limit" => sys!(at::IDT_LIMIT),
    "ldtr" => sys!(at::LDT), "ldtr_base" => sys!(at::LDT + 1), "ldtr_limit" => sys!(at::LDT + 2), "ldtr_flags" => sys!(at::LDT + 3),
    "tr" => sys!(at::TR), "tr_base" => sys!(at::TR + 1), "tr_limit" => sys!(at::TR + 2), "tr_flags" => sys!(at::TR + 3),
    "star" => sys!(at::STAR), "lstar" => sys!(at::LSTAR), "cstar" => sys!(at::CSTAR), "fmask" => sys!(at::FMASK),
    "kernel_gs_base" => sys!(at::KERNEL_GS), "sysenter_cs" => sys!(at::SYSENTER_CS), "sysenter_esp" => sys!(at::SYSENTER_ESP),
    "sysenter_eip" => sys!(at::SYSENTER_EIP), "tsc" => Slot::Special(TSC),
    "st0" => Slot::St(0), "st1" => Slot::St(1), "st2" => Slot::St(2), "st3" => Slot::St(3),
    "st4" => Slot::St(4), "st5" => Slot::St(5), "st6" => Slot::St(6), "st7" => Slot::St(7),
    "fp0" => Slot::St(8), "fp1" => Slot::St(9), "fp2" => Slot::St(10), "fp3" => Slot::St(11),
    "fp4" => Slot::St(12), "fp5" => Slot::St(13), "fp6" => Slot::St(14), "fp7" => Slot::St(15),
    "mm0" => Slot::St(16), "mm1" => Slot::St(17), "mm2" => Slot::St(18), "mm3" => Slot::St(19),
    "mm4" => Slot::St(20), "mm5" => Slot::St(21), "mm6" => Slot::St(22), "mm7" => Slot::St(23),
    "fpcw" => Slot::Special(FPCW), "fpsw" => Slot::Special(FPSW), "fptag" => Slot::Special(FPTAG),
    "fip" => Slot::Special(FIP), "fdp" => Slot::Special(FDP), "fop" => Slot::Special(FOP), "mxcsr" => Slot::Special(MXCSR),
    "xmm0" => Slot::V(0, 0, 16), "xmm1" => Slot::V(1, 0, 16), "xmm2" => Slot::V(2, 0, 16), "xmm3" => Slot::V(3, 0, 16),
    "xmm4" => Slot::V(4, 0, 16), "xmm5" => Slot::V(5, 0, 16), "xmm6" => Slot::V(6, 0, 16), "xmm7" => Slot::V(7, 0, 16),
    "xmm8" => Slot::V(8, 0, 16), "xmm9" => Slot::V(9, 0, 16), "xmm10" => Slot::V(10, 0, 16), "xmm11" => Slot::V(11, 0, 16),
    "xmm12" => Slot::V(12, 0, 16), "xmm13" => Slot::V(13, 0, 16), "xmm14" => Slot::V(14, 0, 16), "xmm15" => Slot::V(15, 0, 16),
    "ymm0" => Slot::V(0, 0, 32), "ymm1" => Slot::V(1, 0, 32), "ymm2" => Slot::V(2, 0, 32), "ymm3" => Slot::V(3, 0, 32),
    "ymm4" => Slot::V(4, 0, 32), "ymm5" => Slot::V(5, 0, 32), "ymm6" => Slot::V(6, 0, 32), "ymm7" => Slot::V(7, 0, 32),
    "ymm8" => Slot::V(8, 0, 32), "ymm9" => Slot::V(9, 0, 32), "ymm10" => Slot::V(10, 0, 32), "ymm11" => Slot::V(11, 0, 32),
    "ymm12" => Slot::V(12, 0, 32), "ymm13" => Slot::V(13, 0, 32), "ymm14" => Slot::V(14, 0, 32), "ymm15" => Slot::V(15, 0, 32),
    "xmm16" => Slot::V(24, 0, 16), "xmm17" => Slot::V(25, 0, 16), "xmm18" => Slot::V(26, 0, 16), "xmm19" => Slot::V(27, 0, 16),
    "xmm20" => Slot::V(28, 0, 16), "xmm21" => Slot::V(29, 0, 16), "xmm22" => Slot::V(30, 0, 16), "xmm23" => Slot::V(31, 0, 16),
    "xmm24" => Slot::V(32, 0, 16), "xmm25" => Slot::V(33, 0, 16), "xmm26" => Slot::V(34, 0, 16), "xmm27" => Slot::V(35, 0, 16),
    "xmm28" => Slot::V(36, 0, 16), "xmm29" => Slot::V(37, 0, 16), "xmm30" => Slot::V(38, 0, 16), "xmm31" => Slot::V(39, 0, 16),
    "ymm16" => Slot::V(24, 0, 32), "ymm17" => Slot::V(25, 0, 32), "ymm18" => Slot::V(26, 0, 32), "ymm19" => Slot::V(27, 0, 32),
    "ymm20" => Slot::V(28, 0, 32), "ymm21" => Slot::V(29, 0, 32), "ymm22" => Slot::V(30, 0, 32), "ymm23" => Slot::V(31, 0, 32),
    "ymm24" => Slot::V(32, 0, 32), "ymm25" => Slot::V(33, 0, 32), "ymm26" => Slot::V(34, 0, 32), "ymm27" => Slot::V(35, 0, 32),
    "ymm28" => Slot::V(36, 0, 32), "ymm29" => Slot::V(37, 0, 32), "ymm30" => Slot::V(38, 0, 32), "ymm31" => Slot::V(39, 0, 32),
    "zmm0" => Slot::V(0, 0, 64), "zmm1" => Slot::V(1, 0, 64), "zmm2" => Slot::V(2, 0, 64), "zmm3" => Slot::V(3, 0, 64),
    "zmm4" => Slot::V(4, 0, 64), "zmm5" => Slot::V(5, 0, 64), "zmm6" => Slot::V(6, 0, 64), "zmm7" => Slot::V(7, 0, 64),
    "zmm8" => Slot::V(8, 0, 64), "zmm9" => Slot::V(9, 0, 64), "zmm10" => Slot::V(10, 0, 64), "zmm11" => Slot::V(11, 0, 64),
    "zmm12" => Slot::V(12, 0, 64), "zmm13" => Slot::V(13, 0, 64), "zmm14" => Slot::V(14, 0, 64), "zmm15" => Slot::V(15, 0, 64),
    "zmm16" => Slot::V(24, 0, 64), "zmm17" => Slot::V(25, 0, 64), "zmm18" => Slot::V(26, 0, 64), "zmm19" => Slot::V(27, 0, 64),
    "zmm20" => Slot::V(28, 0, 64), "zmm21" => Slot::V(29, 0, 64), "zmm22" => Slot::V(30, 0, 64), "zmm23" => Slot::V(31, 0, 64),
    "zmm24" => Slot::V(32, 0, 64), "zmm25" => Slot::V(33, 0, 64), "zmm26" => Slot::V(34, 0, 64), "zmm27" => Slot::V(35, 0, 64),
    "zmm28" => Slot::V(36, 0, 64), "zmm29" => Slot::V(37, 0, 64), "zmm30" => Slot::V(38, 0, 64), "zmm31" => Slot::V(39, 0, 64),
    "k0" => r(K0 + 0), "k1" => r(K0 + 1), "k2" => r(K0 + 2), "k3" => r(K0 + 3),
    "k4" => r(K0 + 4), "k5" => r(K0 + 5), "k6" => r(K0 + 6), "k7" => r(K0 + 7),
};

fn special(r: &Regs, n: u16) -> u64 {
    match n {
        IP => x86sys::ip(r),
        CPL => x86sys::cpl(r) as u64,
        FPCW => r.x87.cw as u64,
        FPSW => r.x87.sw as u64 & !0x3800 | (r.x87.top as u64 & 7) << 11,
        FPTAG => (0..8).fold(0, |t, i| {
            let s = r.x87.st[i];
            let kind = match (r.x87.used >> i & 1, s.se & 0x7fff, s.m) {
                (0, ..) => 3,
                (_, 0, 0) => 1,
                (_, 0 | 0x7fff, _) => 2,
                (_, _, m) if m >> 63 == 0 => 2,
                _ => 0,
            };
            t | kind << (2 * i)
        }),
        FIP => r.x87.ip,
        FDP => r.x87.dp,
        FOP => r.x87.op as u64,
        MXCSR => r.mxcsr as u64,
        TSC => 0,
        _ if n < SYS => r.seg[(n - SEG) as usize] as u64,
        _ => r.sys[(n - SYS) as usize],
    }
}

/// Sets only the selector; [`crate::x86sys::load_seg`] loads the descriptor as well.
fn set_special(r: &mut Regs, n: u16, v: u64) {
    match n {
        IP => x86sys::set_ip(r, v),
        CPL => {}
        FPCW => r.x87.set_control(v as u16),
        FPSW => r.x87.set_status(v as u16),
        FPTAG => r.x87.used = (0..8).fold(0, |u, i| u | ((v >> (2 * i) & 3 != 3) as u8) << i),
        FIP => r.x87.ip = v,
        FDP => r.x87.dp = v,
        FOP => r.x87.op = v as u16 & 0x7ff,
        MXCSR => r.mxcsr = v as u32 & 0xffff,
        TSC => {}
        _ if n < SYS => r.seg[(n - SEG) as usize] = v as u16,
        _ => {
            r.sys[(n - SYS) as usize] = v;
            x86sys::refresh_regs(r)
        }
    }
}

/// 80 bit register: 0 to 7 by stack position, from 8 on by number, from 16 on the low half as MMX.
pub(super) fn st(r: &Regs, i: u8) -> u128 {
    let s = r.x87.st[if i < 8 { (r.x87.top + i) & 7 } else { i & 7 } as usize];
    if i < 16 {
        s.m as u128 | (s.se as u128) << 64
    } else {
        s.m as u128
    }
}

pub(super) fn set_st(r: &mut Regs, i: u8, v: u128) {
    let k = if i < 8 { (r.x87.top + i) & 7 } else { i & 7 } as usize;
    r.x87.st[k].m = v as u64;
    r.x87.st[k].se = if i < 16 { (v >> 64) as u16 } else { 0xffff };
    if i >= 16 {
        r.x87.used |= 1 << k
    }
}
