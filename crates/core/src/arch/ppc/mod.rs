//! PowerPC and Power ISA, 32 and 64 bit, after "Power ISA" version 3.0 C and the "Programming
//! Environments Manual for 32-Bit Implementations of the PowerPC Architecture".
//!
//! The lower half of `regs.fsr` holds OV, OV32 and the rest of XER, the upper half VSCR, and
//! `regs.fcr` holds FPSCR.
//!
//! The 64 vector-scalar registers are halves of the 32-byte registers: vs32 to vs63 (v0 to v31) the
//! lower ones, vs0 to vs31 the upper ones, whose highest 8 bytes are f0 to f31. Each half is one
//! 128-bit number with element 0 at the top in both byte orders.

mod dpd;
mod entries;
mod fpu;
mod handler;
mod int;
mod server;
mod spe;
mod tables;
mod vmx;
mod vsx;

use super::{arg, gpr, mode, vr, Arch, Family, Slot};
use crate::cpu::{reg::*, Access, Cpu, Fault, Regs};
use crate::ir::*;
use crate::lift::{Done, Lifter};

use dpd::*;
use entries::{mas, settle, tlb_find, tlb_get, tlb_none, tlb_put};
use fpu::*;
pub use handler::{handle, listens, ready};
use int::*;
use server::slb;
use spe::*;
pub use tables::walk;
use tables::{change, segment_put, spr_maps, tlb_drop, tlb_load};
use vmx::*;
use vsx::*;

/// Features as bits of [`crate::cpu::Profile::feat`]. 0 is the newest processor with everything that
/// does not conflict.
pub mod feat {
    pub const SPE: u64 = 1;
    pub const MAC: u64 = 2;
    pub const OLD: u64 = 4;
    pub const UNIT: u64 = 7 << 4;
    pub const SOFT: u64 = 1 << 4;
    pub const ZONES: u64 = 2 << 4;
    pub const E440: u64 = 3 << 4;
    pub const E500: u64 = 4 << 4;
    pub const NONE: u64 = 5 << 4;
    pub const HASHED: u64 = 6 << 4;
}

/// Condition register fields: less 8, greater 4, equal 2, summary overflow 1.
pub const fn cr(i: u32) -> u8 {
    FN + i as u8
}

pub const LR: u8 = X0 + 4;
pub(super) const VMX_LOW: u32 = vmx::LOW;
pub const CTR: u8 = X0 + 5;
pub const CA: u8 = FSB;
pub const SO: u8 = GSB;
pub const CA32: u8 = NEXT;

pub const TRAPS: u16 = mode::OWN;

const XER: u16 = 1;
const FPSCR: u16 = 2;
const MSR: u16 = 3;
const VSCR: u16 = 4;
const ACC: u16 = 5;
const EV: u16 = 0x20;

const MSR_AT: usize = 0;
/// Address of the reservation (all bits set for none), then the value read and its size.
const RES: usize = 1;
const RES_V: usize = 2;
const RES_W: usize = 3;
const RES_N: usize = 4;
const ACC_AT: usize = 5;
const SPEFSCR_AT: usize = 6;
const MACHINE: usize = 7;
const SEGS: usize = 8;
const ON: usize = 24;
const VICTIM: usize = 25;
const FOUR: usize = 26;
const SPRS: usize = 32;

const TRAP_WORD: i64 = 0x700;
const TRAP_POINT: u32 = 0x701;

pub const HERE: Option<&'static Family> = Some(&FAMILY);
pub static FAMILY: Family = Family {
    arch: Arch::Ppc,
    name64: "ppc64",
    name32: "ppc",
    regs: &REGS,
    more: &MORE,
    sp: 1,
    ret: 3,
    link: LR,
    args: &[3, 4, 5, 6, 7, 8, 9, 10],
    insn: (4, 8),
    flags: |r| (0..8).fold(0, |v, i| v << 4 | r.r[cr(i) as usize] & 15),
    set_flags: |r, v| (0..8).for_each(|i| r.r[cr(i) as usize] = v >> (28 - 4 * i) & 15),
    special,
    set_special,
    enter: |r, at| r.pc = at & !3,
    reset: |r| {
        let wide = r.bits == 64;
        r.sys[MACHINE] = (r.mode & mode::KERNEL != 0) as u64;
        r.sys[MSR_AT] = if wide { 1 << 63 } else { 0x40 };
        r.sys[RES] = !0;
        r.fsr = NJ;
        r.sys[place(287, wide).unwrap()] = if wide { 0x80_0100 } else { 0x8003_0102 };
    },
    one,
    funs: FUNS,
};

macro_rules! names {
    ($($n:expr => $s:expr,)*) => { [$(($n, $s)),*] };
}

const fn x(i: u8) -> Slot {
    Slot::R(gpr(i), 0, 64)
}

const fn f(i: u8) -> Slot {
    Slot::V(vr(i), 24, 8)
}

const fn vs(i: u8) -> Slot {
    if i < 32 {
        Slot::V(vr(i), 16, 16)
    } else {
        Slot::V(vr(i - 32), 0, 16)
    }
}

const fn spr(n: u16) -> Slot {
    Slot::Special(0x1000 | n)
}

static REGS: [(&str, Slot); 71] = names! {
    "pc" => Slot::Pc, "r0" => x(0), "r1" => x(1), "r2" => x(2), "r3" => x(3), "r4" => x(4), "r5" => x(5), "r6" => x(6),
    "r7" => x(7), "r8" => x(8), "r9" => x(9), "r10" => x(10), "r11" => x(11), "r12" => x(12), "r13" => x(13), "r14" => x(14),
    "r15" => x(15), "r16" => x(16), "r17" => x(17), "r18" => x(18), "r19" => x(19), "r20" => x(20), "r21" => x(21), "r22" => x(22),
    "r23" => x(23), "r24" => x(24), "r25" => x(25), "r26" => x(26), "r27" => x(27), "r28" => x(28), "r29" => x(29), "r30" => x(30),
    "r31" => x(31), "lr" => Slot::R(LR, 0, 64), "ctr" => Slot::R(CTR, 0, 64), "cr" => Slot::Flags, "xer" => Slot::Special(XER), "f0" => f(0), "f1" => f(1), "f2" => f(2),
    "f3" => f(3), "f4" => f(4), "f5" => f(5), "f6" => f(6), "f7" => f(7), "f8" => f(8), "f9" => f(9), "f10" => f(10),
    "f11" => f(11), "f12" => f(12), "f13" => f(13), "f14" => f(14), "f15" => f(15), "f16" => f(16), "f17" => f(17), "f18" => f(18),
    "f19" => f(19), "f20" => f(20), "f21" => f(21), "f22" => f(22), "f23" => f(23), "f24" => f(24), "f25" => f(25), "f26" => f(26),
    "f27" => f(27), "f28" => f(28), "f29" => f(29), "f30" => f(30), "f31" => f(31), "fpscr" => Slot::Special(FPSCR), "msr" => Slot::Special(MSR),
};

static MORE: [(&str, Slot); 296] = names! {
    "0" => x(0), "1" => x(1), "2" => x(2), "3" => x(3), "4" => x(4), "5" => x(5), "6" => x(6), "7" => x(7),
    "8" => x(8), "9" => x(9), "10" => x(10), "11" => x(11), "12" => x(12), "13" => x(13), "14" => x(14), "15" => x(15),
    "16" => x(16), "17" => x(17), "18" => x(18), "19" => x(19), "20" => x(20), "21" => x(21), "22" => x(22), "23" => x(23),
    "24" => x(24), "25" => x(25), "26" => x(26), "27" => x(27), "28" => x(28), "29" => x(29), "30" => x(30), "31" => x(31),
    "cr0" => Slot::R(cr(0), 0, 4), "cr1" => Slot::R(cr(1), 0, 4), "cr2" => Slot::R(cr(2), 0, 4), "cr3" => Slot::R(cr(3), 0, 4), "cr4" => Slot::R(cr(4), 0, 4), "cr5" => Slot::R(cr(5), 0, 4), "cr6" => Slot::R(cr(6), 0, 4), "cr7" => Slot::R(cr(7), 0, 4),
    "fpr0" => f(0), "fpr1" => f(1), "fpr2" => f(2), "fpr3" => f(3), "fpr4" => f(4), "fpr5" => f(5), "fpr6" => f(6), "fpr7" => f(7),
    "fpr8" => f(8), "fpr9" => f(9), "fpr10" => f(10), "fpr11" => f(11), "fpr12" => f(12), "fpr13" => f(13), "fpr14" => f(14), "fpr15" => f(15),
    "fpr16" => f(16), "fpr17" => f(17), "fpr18" => f(18), "fpr19" => f(19), "fpr20" => f(20), "fpr21" => f(21), "fpr22" => f(22), "fpr23" => f(23),
    "fpr24" => f(24), "fpr25" => f(25), "fpr26" => f(26), "fpr27" => f(27), "fpr28" => f(28), "fpr29" => f(29), "fpr30" => f(30), "fpr31" => f(31),
    "v0" => vs(32), "v1" => vs(33), "v2" => vs(34), "v3" => vs(35), "v4" => vs(36), "v5" => vs(37), "v6" => vs(38), "v7" => vs(39),
    "v8" => vs(40), "v9" => vs(41), "v10" => vs(42), "v11" => vs(43), "v12" => vs(44), "v13" => vs(45), "v14" => vs(46), "v15" => vs(47),
    "v16" => vs(48), "v17" => vs(49), "v18" => vs(50), "v19" => vs(51), "v20" => vs(52), "v21" => vs(53), "v22" => vs(54), "v23" => vs(55),
    "v24" => vs(56), "v25" => vs(57), "v26" => vs(58), "v27" => vs(59), "v28" => vs(60), "v29" => vs(61), "v30" => vs(62), "v31" => vs(63),
    "vr0" => vs(32), "vr1" => vs(33), "vr2" => vs(34), "vr3" => vs(35), "vr4" => vs(36), "vr5" => vs(37), "vr6" => vs(38), "vr7" => vs(39),
    "vr8" => vs(40), "vr9" => vs(41), "vr10" => vs(42), "vr11" => vs(43), "vr12" => vs(44), "vr13" => vs(45), "vr14" => vs(46), "vr15" => vs(47),
    "vr16" => vs(48), "vr17" => vs(49), "vr18" => vs(50), "vr19" => vs(51), "vr20" => vs(52), "vr21" => vs(53), "vr22" => vs(54), "vr23" => vs(55),
    "vr24" => vs(56), "vr25" => vs(57), "vr26" => vs(58), "vr27" => vs(59), "vr28" => vs(60), "vr29" => vs(61), "vr30" => vs(62), "vr31" => vs(63),
    "vs0" => vs(0), "vs1" => vs(1), "vs2" => vs(2), "vs3" => vs(3), "vs4" => vs(4), "vs5" => vs(5), "vs6" => vs(6), "vs7" => vs(7),
    "vs8" => vs(8), "vs9" => vs(9), "vs10" => vs(10), "vs11" => vs(11), "vs12" => vs(12), "vs13" => vs(13), "vs14" => vs(14), "vs15" => vs(15),
    "vs16" => vs(16), "vs17" => vs(17), "vs18" => vs(18), "vs19" => vs(19), "vs20" => vs(20), "vs21" => vs(21), "vs22" => vs(22), "vs23" => vs(23),
    "vs24" => vs(24), "vs25" => vs(25), "vs26" => vs(26), "vs27" => vs(27), "vs28" => vs(28), "vs29" => vs(29), "vs30" => vs(30), "vs31" => vs(31),
    "vs32" => vs(32), "vs33" => vs(33), "vs34" => vs(34), "vs35" => vs(35), "vs36" => vs(36), "vs37" => vs(37), "vs38" => vs(38), "vs39" => vs(39),
    "vs40" => vs(40), "vs41" => vs(41), "vs42" => vs(42), "vs43" => vs(43), "vs44" => vs(44), "vs45" => vs(45), "vs46" => vs(46), "vs47" => vs(47),
    "vs48" => vs(48), "vs49" => vs(49), "vs50" => vs(50), "vs51" => vs(51), "vs52" => vs(52), "vs53" => vs(53), "vs54" => vs(54), "vs55" => vs(55),
    "vs56" => vs(56), "vs57" => vs(57), "vs58" => vs(58), "vs59" => vs(59), "vs60" => vs(60), "vs61" => vs(61), "vs62" => vs(62), "vs63" => vs(63),
    "dsisr" => spr(18), "dar" => spr(19), "dec" => spr(22), "sdr1" => spr(25), "srr0" => spr(26), "srr1" => spr(27), "cfar" => spr(28), "pid" => spr(48),
    "csrr0" => spr(58), "csrr1" => spr(59), "dear" => spr(61), "esr" => spr(62), "ivpr" => spr(63), "fscr" => spr(153), "vrsave" => spr(256), "tbl" => spr(268),
    "tb" => spr(268), "tbu" => spr(269), "sprg0" => spr(272), "sprg1" => spr(273), "sprg2" => spr(274), "sprg3" => spr(275), "sprg4" => spr(276), "sprg5" => spr(277),
    "sprg6" => spr(278), "sprg7" => spr(279), "ear" => spr(282), "pvr" => spr(287), "spefscr" => spr(512), "tar" => spr(815), "ppr" => spr(896), "hid0" => spr(1008),
    "hid1" => spr(1009), "iabr" => spr(1010), "dabr" => spr(1013), "l2cr" => spr(1017), "pir" => spr(1023), "amr" => spr(13), "mq" => spr(0), "dscr" => spr(17),
    "vscr" => Slot::Special(VSCR), "sp" => x(1), "nip" => Slot::Pc, "iar" => Slot::Pc, "reserved" => Slot::Sys(RES as u8, 64), "ca" => Slot::R(CA, 0, 1), "so" => Slot::R(SO, 0, 1), "sr0" => Slot::Sys((SEGS + 0) as u8, 32),
    "sr1" => Slot::Sys((SEGS + 1) as u8, 32), "sr2" => Slot::Sys((SEGS + 2) as u8, 32), "sr3" => Slot::Sys((SEGS + 3) as u8, 32), "sr4" => Slot::Sys((SEGS + 4) as u8, 32), "sr5" => Slot::Sys((SEGS + 5) as u8, 32), "sr6" => Slot::Sys((SEGS + 6) as u8, 32), "sr7" => Slot::Sys((SEGS + 7) as u8, 32), "sr8" => Slot::Sys((SEGS + 8) as u8, 32),
    "sr9" => Slot::Sys((SEGS + 9) as u8, 32), "sr10" => Slot::Sys((SEGS + 10) as u8, 32), "sr11" => Slot::Sys((SEGS + 11) as u8, 32), "sr12" => Slot::Sys((SEGS + 12) as u8, 32), "sr13" => Slot::Sys((SEGS + 13) as u8, 32), "sr14" => Slot::Sys((SEGS + 14) as u8, 32), "sr15" => Slot::Sys((SEGS + 15) as u8, 32), "ev0" => Slot::Special(EV + 0),
    "ev1" => Slot::Special(EV + 1), "ev2" => Slot::Special(EV + 2), "ev3" => Slot::Special(EV + 3), "ev4" => Slot::Special(EV + 4), "ev5" => Slot::Special(EV + 5), "ev6" => Slot::Special(EV + 6), "ev7" => Slot::Special(EV + 7), "ev8" => Slot::Special(EV + 8),
    "ev9" => Slot::Special(EV + 9), "ev10" => Slot::Special(EV + 10), "ev11" => Slot::Special(EV + 11), "ev12" => Slot::Special(EV + 12), "ev13" => Slot::Special(EV + 13), "ev14" => Slot::Special(EV + 14), "ev15" => Slot::Special(EV + 15), "ev16" => Slot::Special(EV + 16),
    "ev17" => Slot::Special(EV + 17), "ev18" => Slot::Special(EV + 18), "ev19" => Slot::Special(EV + 19), "ev20" => Slot::Special(EV + 20), "ev21" => Slot::Special(EV + 21), "ev22" => Slot::Special(EV + 22), "ev23" => Slot::Special(EV + 23), "ev24" => Slot::Special(EV + 24),
    "ev25" => Slot::Special(EV + 25), "ev26" => Slot::Special(EV + 26), "ev27" => Slot::Special(EV + 27), "ev28" => Slot::Special(EV + 28), "ev29" => Slot::Special(EV + 29), "ev30" => Slot::Special(EV + 30), "ev31" => Slot::Special(EV + 31), "acc" => Slot::Special(ACC),
};

functions!(Arch::Ppc;
    xer_get xer_put ov_put spr_get spr_put spr_time msr_get msr_put msr_ret reserve reserved_at reserved_is reserve_end
    spr_maps segment_put tlb_drop tlb_load tlb_get tlb_put tlb_find tlb_none settle mas slb
    bitwise divide_wide load_string store_string random old_way
    f_arith f_fma f_round f_sel f_cmp f_to_int f_from_int f_of_single f_to_single f_test f_scr_get f_scr_put f_scr_bit f_scr_field
    v_two v_three v_perm v_cmp v_all v_sigma v_float v_status v_to_gpr v_from_ea v_splat v_order v_element v_element_of v_bcd v_bcd_says
    e_single e_all e_memory decimals
    x_arith x_two x_cmp x_test x_class x_classes x_one x_part x_store_part x_quad x_quad_cmp x_quad_parts);

macro_rules! reg {
    ($c:expr, $i:expr) => {
        *$c.regs.r.get_unchecked_mut($i as usize)
    };
}
use reg;

unsafe fn bad(c: &mut Cpu, f: Fault) -> bool {
    c.fault = Some(f);
    true
}

const KEPT64: [(u16, u16); 28] = [
    (13, 13),
    (17, 19),
    (22, 22),
    (25, 29),
    (31, 31),
    (48, 48),
    (61, 61),
    (128, 131),
    (136, 136),
    (144, 144),
    (153, 153),
    (157, 157),
    (159, 159),
    (256, 256),
    (272, 275),
    (282, 282),
    (284, 287),
    (308, 309),
    (314, 315),
    (318, 319),
    (446, 446),
    (464, 464),
    (784, 798),
    (800, 806),
    (815, 815),
    (848, 849),
    (888, 896),
    (1023, 1023),
];

const KEPT32: [(u16, u16); 31] = [
    (0, 0),
    (13, 13),
    (18, 19),
    (22, 22),
    (25, 27),
    (48, 48),
    (58, 63),
    (256, 256),
    (272, 279),
    (282, 287),
    (304, 304),
    (308, 319),
    (336, 336),
    (340, 340),
    (400, 415),
    (512, 517),
    (528, 543),
    (560, 575),
    (604, 605),
    (624, 634),
    (688, 689),
    (702, 702),
    (880, 888),
    (912, 927),
    (944, 958),
    (976, 984),
    (986, 987),
    (990, 991),
    (1008, 1013),
    (1014, 1019),
    (1023, 1023),
];

fn place(n: u16, wide: bool) -> Option<usize> {
    let n = match n {
        3 => 17,
        259..=263 => n + 16,
        768..=783 if wide => n + 16,
        928..=930 | 936..=942 if !wide => n + 16,
        512 if !wide => return Some(SPEFSCR_AT),
        n => n,
    };
    let mut at = SPRS;
    for (a, b) in if wide { &KEPT64[..] } else { &KEPT32[..] } {
        if (*a..=*b).contains(&n) {
            return Some(at + (n - a) as usize);
        }
        at += (b - a + 1) as usize
    }
    None
}

fn has(n: u16, wide: bool) -> u64 {
    match n {
        18 | 159 | 256 | 801 | 803 if wide => 0xffff_ffff,
        13 | 29 | 61 | 157 if wide => 0,
        _ if wide => !0,
        63 => 0xffff_0000,
        400..=415 => 0xfff7,
        1017 => 0,
        1023 => 0xf,
        _ => 0xffff_ffff,
    }
}

const OV_BIT: u64 = 1 << 30;
const OV32_BIT: u64 = 1 << 19;
const XER_REST: u64 = 0xffff_ffff & !(7 << 29 | 3 << 18);
const SAT: u64 = 1 << 32;
const NJ: u64 = 1 << 48;

fn xer(r: &Regs) -> u64 {
    let b = |i: u8| r.r[i as usize] & 1;
    r.fsr & 0xffff_ffff | b(SO) << 31 | b(CA) << 29 | b(CA32) << 18
}

fn xer_rest(r: &Regs) -> u64 {
    XER_REST | if r.bits == 64 { OV_BIT | OV32_BIT } else { OV_BIT }
}

fn set_xer(r: &mut Regs, v: u64) {
    r.r[SO as usize] = v >> 31 & 1;
    r.r[CA as usize] = v >> 29 & 1;
    r.r[CA32 as usize] = if r.bits == 64 { v >> 18 & 1 } else { 0 };
    r.fsr = r.fsr & !0xffff_ffff | v & xer_rest(r)
}

const LE: u64 = 1;
const PR: u64 = 1 << 14;
const FE: u64 = 1 << 11 | 1 << 8;
fn msr(r: &Regs) -> u64 {
    let bit = |on: bool, b: u64| if on { b } else { 0 };
    r.sys[MSR_AT] & !(LE | PR) | bit(r.mode & mode::BIG == 0, LE) | bit(r.mode & mode::KERNEL == 0, PR)
}

fn set_msr(r: &mut Regs, v: u64) {
    let bit = |on: bool, b: u16| if on { b } else { 0 };
    r.sys[MSR_AT] = if r.bits == 32 { v & 0xffff_ffff } else { v | 1 << 63 };
    let maps = r.sys[MACHINE] != 0 && (v & (tables::IR | tables::DR) != 0 || r.sys[ON] != 0);
    let new =
        bit(v & LE == 0, mode::BIG) | bit(v & PR == 0, mode::KERNEL) | bit(v & FE != 0, TRAPS) | bit(maps, mode::PAGED);
    r.mode = r.mode & !(mode::BIG | mode::KERNEL | TRAPS | mode::PAGED) | new
}

fn set_msr_now(c: &mut Cpu, new: u64) {
    let old = c.regs.sys[MSR_AT];
    change(c, |c| set_msr(&mut c.regs, new));
    handler::own_four(c, old);
    entries::begin(c, true)
}

fn special(r: &Regs, n: u16) -> u64 {
    let wide = r.bits == 64;
    match n {
        XER => xer(r),
        FPSCR => r.fcr,
        MSR => msr(r),
        VSCR => r.fsr >> 32,
        ACC => r.sys[ACC_AT],
        EV..=0x3f => ev(r, (n - EV) as u32),
        _ => match n & 0xfff {
            1 => xer(r),
            8 => r.r[LR as usize],
            9 => r.r[CTR as usize],
            n => place(n, wide).map_or(0, |p| r.sys[p]),
        },
    }
}

fn set_special(r: &mut Regs, n: u16, v: u64) {
    let wide = r.bits == 64;
    match n {
        XER => set_xer(r, v),
        FPSCR => r.fcr = settled(v & if wide { FPSCR_HAS | 7 << 32 } else { FPSCR_HAS }),
        MSR => set_msr(r, v),
        VSCR => r.fsr = r.fsr & 0xffff_ffff | (v & 0x1_0001) << 32,
        ACC => r.sys[ACC_AT] = v,
        EV..=0x3f => set_ev(r, (n - EV) as u32, v),
        _ => match n & 0xfff {
            1 => set_xer(r, v),
            8 => r.r[LR as usize] = if wide { v } else { v & 0xffff_ffff },
            9 => r.r[CTR as usize] = if wide { v } else { v & 0xffff_ffff },
            n => {
                if let Some(p) = place(n, wide) {
                    r.sys[p] = v & if n == 287 { 0xffff_ffff } else { has(n, wide) }
                }
                if n == 287 && !wide {
                    let sizes = entries::config(v);
                    (0..2).for_each(|i| tables::put(r, 688 + i, sizes[i as usize]))
                }
            }
        },
    }
}

unsafe fn xer_get(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = xer(&c.regs);
    false
}

unsafe fn xer_put(c: &mut Cpu, o: &Op) -> bool {
    c.regs.fsr = c.regs.fsr & !0xffff_ffff | reg!(c, o.a) & xer_rest(&c.regs);
    false
}

unsafe fn ov_put(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a) & 1, reg!(c, o.b) & 1);
    c.regs.fsr = c.regs.fsr & !(OV_BIT | OV32_BIT) | a << 30 | b << 19;
    reg!(c, o.d) = reg!(c, o.c) & 1 | a;
    false
}

unsafe fn spr_get(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = c.regs.sys[o.imm as usize & 0xff];
    false
}

unsafe fn spr_put(c: &mut Cpu, o: &Op) -> bool {
    let (n, wide, mut v) = ((o.imm >> 16) as u16, c.regs.bits == 64, reg!(c, o.a));
    if !wide && matches!(n, 528..=542 | 560..=574) && n & 1 == 0 && c.profile.feat & feat::OLD == 0 {
        v &= 0xfffe_1fff & !(v >> 2 << 17 & 0x0ffe_0000)
    }
    c.regs.sys[o.imm as usize & 0xff] = v & has(n, wide);
    false
}

unsafe fn spr_time(c: &mut Cpu, o: &Op) -> bool {
    let t = c.tsc();
    let v = match o.imm {
        1 => t >> 32,
        4 => t / 1_000_000_000,
        5 => t % 1_000_000_000 & !127,
        _ => t,
    };
    reg!(c, o.d) = if c.regs.bits == 32 { v & 0xffff_ffff } else { v };
    false
}

unsafe fn msr_get(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = msr(&c.regs);
    false
}

unsafe fn msr_put(c: &mut Cpu, o: &Op) -> bool {
    let (old, v) = (msr(&c.regs), reg!(c, o.a));
    let wide = c.regs.bits == 64;
    let keep = match o.imm & 0xff {
        0 if wide => !0xffff_ffff | 1 << 12 | 1,
        1 => 1 << 60 | 1 << 12 | 1,
        2 => !(1 << 15 | 2),
        3 | 4 => !(1 << 15),
        _ => 0,
    };
    let keep = keep | o.imm as u64 >> 20 & 1;
    let v = if o.imm & 0xff == 4 { (o.imm as u64 >> 8 & 1) << 15 } else { v };
    let mut new = old & keep | v & !keep;
    if wide && o.imm & 0xff < 2 && new & PR != 0 {
        new |= 1 << 15 | 0x30
    }
    set_msr_now(c, new);
    false
}

unsafe fn msr_ret(c: &mut Cpu, o: &Op) -> bool {
    let (at, m) = (c.regs.sys[o.imm as usize & 0xff], c.regs.sys[o.imm as usize >> 8 & 0xff]);
    let keep = o.imm as u64 >> 20 & 1;
    let mut new = m & !keep | msr(&c.regs) & keep;
    if c.regs.bits == 64 {
        // these SRR1 bits describe the interrupt and are not part of the MSR
        new = m & !(1 << 60 | 0x783f_0000) | msr(&c.regs) & 1 << 60;
        if new & PR != 0 {
            new |= 1 << 15 | 0x30
        }
    } else if matches!(tables::unit(c), 0 | feat::SOFT) {
        new = new & !0x783f_0000 | msr(&c.regs) & 1 << 16
    }
    set_msr_now(c, new);
    reg!(c, o.d) = at & !3;
    false
}

unsafe fn reserve(c: &mut Cpu, o: &Op) -> bool {
    let v = [reg!(c, o.a), reg!(c, o.b), reg!(c, o.c), o.imm as u64];
    let s = &mut c.regs.sys;
    (s[RES], s[RES_V], s[RES_W], s[RES_N]) = (v[0], v[1], v[2], v[3]);
    false
}

unsafe fn reserved_at(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = (c.regs.sys[RES] == reg!(c, o.a) && c.regs.sys[RES_N] == o.imm as u64) as u64;
    false
}

unsafe fn reserved_is(c: &mut Cpu, o: &Op) -> bool {
    let s = &c.regs.sys;
    reg!(c, o.d) = (reg!(c, o.a) != 0 && s[RES_V] == reg!(c, o.b) && s[RES_W] == reg!(c, o.c)) as u64;
    false
}

unsafe fn reserve_end(c: &mut Cpu, _: &Op) -> bool {
    c.regs.sys[RES] = !0;
    false
}

#[derive(Clone, Copy)]
struct Word(u32);
impl Word {
    fn d(self) -> u32 {
        self.0 >> 21 & 31
    }

    fn a(self) -> u32 {
        self.0 >> 16 & 31
    }

    fn b(self) -> u32 {
        self.0 >> 11 & 31
    }

    fn c(self) -> u32 {
        self.0 >> 6 & 31
    }

    fn xo(self) -> u32 {
        self.0 >> 1 & 0x3ff
    }

    fn rc(self) -> bool {
        self.0 & 1 != 0
    }

    fn si(self) -> i64 {
        self.0 as i16 as i64
    }

    fn ui(self) -> i64 {
        self.0 as u16 as i64
    }
}

fn invalid(l: &mut Lifter) -> Done {
    l.raise(1);
    Done::Break
}

fn user(l: &Lifter) -> bool {
    l.mode & mode::KERNEL == 0
}

fn g(i: u32) -> u8 {
    gpr(i as u8)
}

fn g0(i: u32) -> u8 {
    if i == 0 {
        ZERO
    } else {
        gpr(i as u8)
    }
}

fn one(l: &mut Lifter, at: u64, n: usize) -> (u8, Done) {
    if n < 4 {
        return (4, Done::NoRule);
    }
    let b = [l.raw[0], l.raw[1], l.raw[2], l.raw[3]];
    let w = Word(if l.big() { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) });
    let wide = l.bits == 64;
    let cut = |v: u64| if wide { v } else { v as u32 as u64 };
    let next = cut(at.wrapping_add(4));
    let op = w.0 >> 26;
    let done = match op {
        1 if wide => return (8, Done::NoRule),
        _ if wide && later(w) => Done::NoRule,
        4 if l.feat & feat::SPE != 0 => signal(l, w),
        4 if l.feat & feat::MAC != 0 => multiply_add(l, w),
        4 => vector(l, w),
        16 => {
            let off = (w.0 & 0xfffc) as i16 as i64 as u64;
            let to = cut(if w.0 & 2 != 0 { off } else { at.wrapping_add(off) });
            branch(l, w, Some(to), next)
        }
        17 if w.0 & 2 != 0 || w.rc() && wide => {
            if w.0 & 2 == 0 {
                l.movi(LR, next);
                l.call(F::msr_get.number(), arg::R, CTR, ZERO, ZERO, 0);
            }
            Done::End(Term::Out(Out::Syscall, next), Flow::Jump)
        }
        18 => {
            let off = ((w.0 << 6) as i32 >> 6 & !3) as i64 as u64;
            let to = cut(if w.0 & 2 != 0 { off } else { at.wrapping_add(off) });
            if w.rc() {
                l.movi(LR, next)
            }
            Done::End(Term::Jump(to), if w.rc() { Flow::Call } else { Flow::Jump })
        }
        19 => match w.xo() {
            16 | 528 => branch(l, w, None, next),
            560 if wide => branch(l, w, None, next),
            x if x & 31 == 2 && wide => {
                let v = (w.0 & 0xffc0 | w.a() << 1 | w.0 & 1) as i16 as i64;
                l.movi(g(w.d()), next.wrapping_add((v << 16) as u64));
                Done::Next
            }
            18 if wide => back(l, 26, 27),
            274 if wide => back(l, 314, 315),
            50 if !wide => back(l, 26, 27),
            51 if l.feat & feat::UNIT == feat::ZONES => back(l, 990, 991),
            51 if !wide => back(l, 58, 59),
            39 if !wide => back(l, 574, 575),
            38 if !wide => back(l, 570, 571),
            370 | 402 | 434 | 466 | 498 if wide && !user(l) => Done::End(Term::Out(Out::Halt, next), Flow::Jump),
            _ => conditions(l, w),
        },
        31 if wide && w.xo() == 30 && w.d() & 3 == 0 => Done::End(Term::Out(Out::Halt, next), Flow::Jump),
        48..=55 | 59 | 63 => point(l, w, op),
        57 | 60 | 61 => vector_scalar(l, w, op),
        _ => whole(l, w, op),
    };
    (4, done)
}

/// Instructions of versions 3.0 and 3.1 that are not implemented: vector pairs and masks, matrices,
/// some 128-bit operations, return address checks, event-based branches and hypervisor instructions.
fn later(w: Word) -> bool {
    let (xo, a) = (w.xo(), w.a());
    match w.0 >> 26 {
        4 => {
            let v = w.0 & 0x7ff;
            matches!(v & 63, 20..=22 | 24..=31)
                || v & 0x47f == 0x4f
                || matches!(
                    v,
                    13 | 1037
                        | 15
                        | 143
                        | 271
                        | 399
                        | 527
                        | 655
                        | 783
                        | 911
                        | 69
                        | 325
                        | 523
                        | 779
                        | 397
                        | 461
                        | 1228
                        | 1357
                        | 1421
                        | 1485
                        | 1602
                        | 1924
                        | 1988
                )
        }
        6 => w.0 & 15 < 2,
        19 => matches!(xo, 82 | 146 | 306),
        31 => matches!(xo, 333 | 461 | 658 | 690 | 722 | 754) || xo == 177 && matches!(a, 0 | 1 | 3),
        59 => {
            w.d() & 3 == 0
                && w.0 & 1 == 0
                && matches!(
                    w.0 >> 3 & 255,
                    2 | 3
                        | 18
                        | 19
                        | 26
                        | 27
                        | 34
                        | 35
                        | 42
                        | 43
                        | 50
                        | 51
                        | 58
                        | 59
                        | 75
                        | 82
                        | 90
                        | 99
                        | 107
                        | 114
                        | 122
                        | 146
                        | 154
                        | 178
                        | 186
                        | 210
                        | 218
                        | 242
                        | 250
                )
        }
        60 => {
            matches!(xo, 916 | 917 | 948 | 949)
                || xo == 360 && a == 31
                || w.0 >> 2 & 511 == 475 && matches!(a, 2 | 16 | 17)
        }
        63 => matches!(xo, 68 | 196 | 228 | 676 | 740) || xo == 836 && matches!(a, 0 | 3 | 8),
        _ => false,
    }
}

fn back(l: &mut Lifter, at: u16, msr: u16) -> Done {
    if user(l) {
        return invalid(l);
    }
    let p = |n: u16| place(n, l.bits == 64).unwrap() as i64;
    let imm = p(at) | p(msr) << 8 | one_order(l);
    l.call_big(F::msr_ret.number(), T0, ZERO, ZERO, imm).im = true;
    Done::End(Term::Reg(T0), Flow::Ret)
}

fn branch(l: &mut Lifter, w: Word, to: Option<u64>, next: u64) -> Done {
    let (bo, link, sz) = (w.d(), w.rc(), l.word());
    let by = match w.xo() {
        _ if to.is_some() => ZERO,
        16 => LR,
        528 => CTR,
        _ => TA,
    };
    if bo & 4 == 0 && by == CTR {
        return invalid(l);
    }
    if by == TA {
        let p = place(815, true).unwrap() as i64;
        l.call(F::spr_get.number(), arg::R, TA, ZERO, ZERO, p);
    }
    if to.is_none() {
        l.opi(K::And, sz, T4, by, !3);
    }
    let mut when = if bo & 0x10 == 0 { Some(condition(l, w.a(), bo & 8 == 0)) } else { None };
    if bo & 4 == 0 {
        l.opi(K::Sub, sz, CTR, CTR, 1);
        let zero = bo & 2 != 0;
        when = Some(match when {
            None => (CTR, zero),
            Some((c, no)) => {
                l.is_imm(if no { 4 } else { 5 }, 8, T0, c, 0);
                l.is_imm(if zero { 4 } else { 5 }, sz, T1, CTR, 0);
                l.op(K::And, 8, T0, T0, T1);
                (T0, false)
            }
        })
    }
    let flow = match to {
        // the usual way to read the program counter, not a real call
        Some(to) if link && to == next => Flow::Jump,
        _ if link => Flow::Call,
        None if by == LR => Flow::Ret,
        _ => Flow::Jump,
    };
    if link {
        l.movi(LR, next)
    }
    let term = match (to, when) {
        (Some(to), None) => Term::Jump(to),
        (Some(to), Some((c, true))) => Term::IfReg(c, next, to),
        (Some(to), Some((c, false))) => Term::IfReg(c, to, next),
        (None, None) => Term::Reg(T4),
        (None, Some((c, no))) => {
            l.movi(T3, next);
            if no {
                l.pick(8, T4, c, T3, T4)
            } else {
                l.pick(8, T4, c, T4, T3)
            }
            Term::Reg(T4)
        }
    };
    Done::End(term, flow)
}

/// A register that is not zero if bit `bi` of the condition register is set, inverted with `no`. If
/// the second value is true, zero means yes.
fn condition(l: &mut Lifter, bi: u32, no: bool) -> (u8, bool) {
    let field = cr(bi >> 2);
    let n = l.ops.len();
    if n >= 5 && bi & 3 != 3 {
        let o = &l.ops[n - 5..];
        let lasts = |r: u8| !(T0..=TA).contains(&r);
        if o[0].k == K::Is
            && o[0].d == T0
            && o[1].k == K::Is
            && o[1].d == T1
            && o[4].k == K::Lea
            && (o[4].d, o[4].a, o[4].b) == (field, SO, T1)
            && lasts(o[0].a)
            && lasts(o[0].b)
        {
            let mut c = o[0];
            (c.d, c.c) = (T2, [o[0].c, o[1].c, 4][bi as usize & 3] ^ no as u8);
            l.push(c);
            return (T2, false);
        }
    }
    l.opi(K::And, 8, T2, field, 8 >> (bi & 3));
    (T2, no)
}

fn compare(l: &mut Lifter, to: u8, signed: bool, sz: u8, a: u8, b: Result<u8, i64>) {
    let (less, more) = if signed { (12, 15) } else { (2, 7) };
    for (d, cc) in [(T0, less), (T1, more)] {
        match b {
            Ok(b) => l.is(cc, sz, d, a, b),
            Err(v) => l.is_imm(cc, sz, d, a, v),
        }
    }
    // 2 * (3 * less + greater + 1) gives 8, 4 or 2
    l.op(K::Lea, 8, T1, T1, T0).c = 1;
    l.op(K::Lea, 8, T1, T1, T0);
    let o = l.op(K::Lea, 8, to, SO, T1);
    (o.c, o.imm) = (1, 2);
}

fn record(l: &mut Lifter, w: Word, v: u8) {
    if w.rc() {
        let sz = l.word();
        compare(l, cr(0), true, sz, v, Err(0))
    }
}

fn conditions(l: &mut Lifter, w: Word) -> Done {
    let (d, a, b) = (w.d(), w.a(), w.b());
    let (k, turn_b, turn) = match w.xo() {
        0 => {
            l.op(K::Mov, 8, cr(d >> 2), cr(a >> 2), ZERO);
            return Done::Next;
        }
        150 => {
            if matches!(l.feat & feat::UNIT, feat::E440 | feat::E500) && !user(l) {
                l.call_big(F::settle.number(), ZERO, ZERO, ZERO, 0);
            }
            return Done::Break;
        }
        257 => (K::And, false, false),
        129 => (K::And, true, false),
        225 => (K::And, false, true),
        449 => (K::Or, false, false),
        417 => (K::Or, true, false),
        33 => (K::Or, false, true),
        193 => (K::Xor, false, false),
        289 => (K::Xor, false, true),
        _ => return invalid(l),
    };
    let (field, bit) = (cr(d >> 2), 8 >> (d & 3));
    if a == b && k == K::Xor {
        if turn {
            l.opi(K::Or, 8, field, field, bit)
        } else {
            l.opi(K::And, 8, field, field, !bit)
        };
        return Done::Next;
    }
    l.opi(K::Shr, 8, T0, cr(a >> 2), 3 - (a & 3) as i64);
    if a != b || turn_b {
        l.opi(K::Shr, 8, T1, cr(b >> 2), 3 - (b & 3) as i64);
        if turn_b {
            l.opi(K::Xor, 8, T1, T1, 1);
        }
        l.op(k, 8, T0, T0, T1);
    }
    if turn {
        l.opi(K::Xor, 8, T0, T0, 1);
    }
    l.opi(K::And, 8, T0, T0, 1);
    l.opi(K::And, 8, field, field, !bit);
    l.op(K::Lea, 8, field, field, T0).c = 3 - (d & 3) as u8;
    Done::Next
}

#[cfg(test)]
mod tests;
