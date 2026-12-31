//! System registers, exception levels and pointer authentication (section D8 of the manual).
//! Breakpoint and event counter registers only store what is written.

use super::tables::ask;
use super::{own, SP, TPIDR, TPIDRRO};
use crate::arch::arm64::crypto::qarma;
use crate::arch::{mode, tables};
use crate::cpu::{reg::*, Cpu, Fault, Regs};
use crate::ir::Op;
use crate::soft::ex;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum How {
    Read,
    Write,
    Both,
    State,
    Time,
    Random,
    /// Not accessible by any instruction at EL0 and EL1.
    Outside,
}

pub struct Reg {
    pub name: &'static str,
    pub id: u16,
    pub how: How,
    pub mask: u64,
    pub start: u64,
}

const fn id(op0: u16, op1: u16, n: u16, m: u16, op2: u16) -> u16 {
    (op0 & 1) << 14 | op1 << 11 | n << 7 | m << 3 | op2
}

macro_rules! registers {
    ($($n:literal $a:literal $b:literal $c:literal $d:literal $e:literal $how:ident $mask:expr, $start:expr;)*) => {
        &[$(Reg { name: $n, id: id($a, $b, $c, $d, $e), how: How::$how, mask: $mask, start: $start }),*]
    };
}

const ANY: u64 = !0;
const COUNTERS: u64 = 0x8000_000f;
/// The index in this list is the slot in `Regs::sys`.
pub const ALL: &[Reg] = registers! {
    "midr_el1" 3 0 0 0 0 Read 0, 0x000f_0510;
    "mpidr_el1" 3 0 0 0 5 Read 0, 0x8000_0000;
    "revidr_el1" 3 0 0 0 6 Read 0, 0;
    "id_aa64pfr0_el1" 3 0 0 4 0 Read 0, 0x0001_0000_0011_0011;
    "id_aa64pfr1_el1" 3 0 0 4 1 Read 0, 0x20;
    "id_aa64dfr0_el1" 3 0 0 5 0 Read 0, 0x1030_5106;
    "id_aa64isar0_el1" 3 0 0 6 0 Read 0, 0x1221_1111_1021_2120;
    "id_aa64isar1_el1" 3 0 0 6 1 Read 0, 0x0011_1111_0121_1012;
    "id_aa64isar2_el1" 3 0 0 6 2 Read 0, 0x0010_0000_0010_0002;
    "id_aa64mmfr0_el1" 3 0 0 7 0 Read 0, 0x1124;
    "id_aa64mmfr1_el1" 3 0 0 7 1 Read 0, 0x0020_0000;
    "id_aa64mmfr2_el1" 3 0 0 7 2 Read 0, 0x10;
    "ctr_el0" 3 3 0 0 1 Read 0, 0x8444_c004;
    "dczid_el0" 3 3 0 0 7 Read 0, 4;
    "ccsidr_el1" 3 1 0 0 0 Read 0, 0x701f_e00a;
    "clidr_el1" 3 1 0 0 1 Read 0, 0x0a20_0023;
    "aidr_el1" 3 1 0 0 7 Read 0, 0;
    "csselr_el1" 3 2 0 0 0 Both 0xf, 0;
    "cbar_el1" 3 1 15 3 0 Read 0, 0;
    "sctlr_el1" 3 0 1 0 0 State ANY, 0x00c5_0838;
    "actlr_el1" 3 0 1 0 1 Both 0, 0;
    "cpacr_el1" 3 0 1 0 2 Both ANY, 0;
    "ttbr0_el1" 3 0 2 0 0 State ANY, 0;
    "ttbr1_el1" 3 0 2 0 1 State ANY, 0;
    "tcr_el1" 3 0 2 0 2 State ANY, 0;
    "mair_el1" 3 0 10 2 0 Both ANY, 0;
    "amair_el1" 3 0 10 3 0 Both 0, 0;
    "lorsa_el1" 3 0 10 4 0 Both 0, 0;
    "lorea_el1" 3 0 10 4 1 Both 0, 0;
    "lorn_el1" 3 0 10 4 2 Both 0, 0;
    "lorc_el1" 3 0 10 4 3 Both 0, 0;
    "lorid_el1" 3 0 10 4 7 Read 0, 0;
    "contextidr_el1" 3 0 13 0 1 Both ANY, 0;
    "apiakeylo_el1" 3 0 2 1 0 Both ANY, 0;
    "apiakeyhi_el1" 3 0 2 1 1 Both ANY, 0;
    "apibkeylo_el1" 3 0 2 1 2 Both ANY, 0;
    "apibkeyhi_el1" 3 0 2 1 3 Both ANY, 0;
    "apdakeylo_el1" 3 0 2 2 0 Both ANY, 0;
    "apdakeyhi_el1" 3 0 2 2 1 Both ANY, 0;
    "apdbkeylo_el1" 3 0 2 2 2 Both ANY, 0;
    "apdbkeyhi_el1" 3 0 2 2 3 Both ANY, 0;
    "apgakeylo_el1" 3 0 2 3 0 Both ANY, 0;
    "apgakeyhi_el1" 3 0 2 3 1 Both ANY, 0;
    "spsr_el1" 3 0 4 0 0 Both ANY, 0;
    "elr_el1" 3 0 4 0 1 Both ANY, 0;
    "sp_el0" 3 0 4 1 0 State ANY, 0;
    "sp_el1" 3 4 4 1 0 Outside ANY, 0;
    "afsr0_el1" 3 0 5 1 0 Both 0, 0;
    "afsr1_el1" 3 0 5 1 1 Both 0, 0;
    "esr_el1" 3 0 5 2 0 Both ANY, 0;
    "far_el1" 3 0 6 0 0 Both ANY, 0;
    "par_el1" 3 0 7 4 0 Both ANY, 0;
    "vbar_el1" 3 0 12 0 0 Both !31, 0;
    "isr_el1" 3 0 12 1 0 Read 0, 0;
    "spsel" 3 0 4 2 0 State 1, 0;
    "currentel" 3 0 4 2 2 Read 0, 0;
    "pan" 3 0 4 2 3 State 1 << 22, 0;
    "uao" 3 0 4 2 4 State 1 << 23, 0;
    "nzcv" 3 3 4 2 0 State 0xf000_0000, 0;
    "daif" 3 3 4 2 1 State 0x3c0, 0;
    "dit" 3 3 4 2 5 State 1 << 24, 0;
    "ssbs" 3 3 4 2 6 State 1 << 12, 0;
    "fpcr" 3 3 4 4 0 Both 0x07ff_0000, 0;
    "fpsr" 3 3 4 4 1 Both 0xf800_009f, 0;
    "rndr" 3 3 2 4 0 Random 0, 0;
    "rndrrs" 3 3 2 4 1 Random 0, 0;
    "tpidr_el0" 3 3 13 0 2 Both ANY, 0;
    "tpidrro_el0" 3 3 13 0 3 Both ANY, 0;
    "tpidr_el1" 3 0 13 0 4 Both ANY, 0;
    "cntkctl_el1" 3 0 14 1 0 Both ANY, 0;
    "cntfrq_el0" 3 3 14 0 0 Read 0, TICKS;
    "cntpct_el0" 3 3 14 0 1 Time 0, 0;
    "cntvct_el0" 3 3 14 0 2 Time 0, 0;
    "cntp_tval_el0" 3 3 14 2 0 Time 0xffff_ffff, 0;
    "cntp_ctl_el0" 3 3 14 2 1 Time 3, 0;
    "cntp_cval_el0" 3 3 14 2 2 Both ANY, 0;
    "cntv_tval_el0" 3 3 14 3 0 Time 0xffff_ffff, 0;
    "cntv_ctl_el0" 3 3 14 3 1 Time 3, 0;
    "cntv_cval_el0" 3 3 14 3 2 Both ANY, 0;
    "pmcr_el0" 3 3 9 12 0 Time 0x79, 0x2040;
    "pmcntenset_el0" 3 3 9 12 1 Time COUNTERS, 0;
    "pmcntenclr_el0" 3 3 9 12 2 Time COUNTERS, 0;
    "pmovsclr_el0" 3 3 9 12 3 Both COUNTERS, 0;
    "pmswinc_el0" 3 3 9 12 4 Write 0, 0;
    "pmselr_el0" 3 3 9 12 5 Both 31, 0;
    "pmceid0_el0" 3 3 9 12 6 Read 0, 0;
    "pmceid1_el0" 3 3 9 12 7 Read 0, 0;
    "pmccntr_el0" 3 3 9 13 0 Time ANY, 0;
    "pmxevtyper_el0" 3 3 9 13 1 Both EVENT, 0;
    "pmxevcntr_el0" 3 3 9 13 2 Both 0xffff_ffff, 0;
    "pmuserenr_el0" 3 3 9 14 0 Both 15, 0;
    "pmovsset_el0" 3 3 9 14 3 Both COUNTERS, 0;
    "pmintenset_el1" 3 0 9 14 1 Both COUNTERS, 0;
    "pmintenclr_el1" 3 0 9 14 2 Both COUNTERS, 0;
    "pmmir_el1" 3 0 9 14 6 Read 0, 0;
    "pmevcntr0_el0" 3 3 14 8 0 Both 0xffff_ffff, 0;
    "pmevcntr1_el0" 3 3 14 8 1 Both 0xffff_ffff, 0;
    "pmevcntr2_el0" 3 3 14 8 2 Both 0xffff_ffff, 0;
    "pmevcntr3_el0" 3 3 14 8 3 Both 0xffff_ffff, 0;
    "pmevtyper0_el0" 3 3 14 12 0 Both EVENT, 0;
    "pmevtyper1_el0" 3 3 14 12 1 Both EVENT, 0;
    "pmevtyper2_el0" 3 3 14 12 2 Both EVENT, 0;
    "pmevtyper3_el0" 3 3 14 12 3 Both EVENT, 0;
    "pmccfiltr_el0" 3 3 14 15 7 Both 0xfc00_0000, 0;
    "mdccint_el1" 2 0 0 2 0 Both 0x6000_0000, 0;
    "mdscr_el1" 2 0 0 2 2 Both ANY, 0;
    "mdccsr_el0" 2 3 0 1 0 Read 0, 0;
    "mdrar_el1" 2 0 1 0 0 Read 0, 0;
    "oslar_el1" 2 0 1 0 4 Write 1, 0;
    "oslsr_el1" 2 0 1 1 4 Read 0, 10;
    "osdlr_el1" 2 0 1 3 4 Both 1, 0;
    "dbgbvr0_el1" 2 0 0 0 4 Both ANY, 0;
    "dbgbvr1_el1" 2 0 0 1 4 Both ANY, 0;
    "dbgbvr2_el1" 2 0 0 2 4 Both ANY, 0;
    "dbgbvr3_el1" 2 0 0 3 4 Both ANY, 0;
    "dbgbvr4_el1" 2 0 0 4 4 Both ANY, 0;
    "dbgbvr5_el1" 2 0 0 5 4 Both ANY, 0;
    "dbgbcr0_el1" 2 0 0 0 5 Both BREAK, 0;
    "dbgbcr1_el1" 2 0 0 1 5 Both BREAK, 0;
    "dbgbcr2_el1" 2 0 0 2 5 Both BREAK, 0;
    "dbgbcr3_el1" 2 0 0 3 5 Both BREAK, 0;
    "dbgbcr4_el1" 2 0 0 4 5 Both BREAK, 0;
    "dbgbcr5_el1" 2 0 0 5 5 Both BREAK, 0;
    "dbgwvr0_el1" 2 0 0 0 6 Both WATCH, 0;
    "dbgwvr1_el1" 2 0 0 1 6 Both WATCH, 0;
    "dbgwvr2_el1" 2 0 0 2 6 Both WATCH, 0;
    "dbgwvr3_el1" 2 0 0 3 6 Both WATCH, 0;
    "dbgwcr0_el1" 2 0 0 0 7 Both ANY, 0;
    "dbgwcr1_el1" 2 0 0 1 7 Both ANY, 0;
    "dbgwcr2_el1" 2 0 0 2 7 Both ANY, 0;
    "dbgwcr3_el1" 2 0 0 3 7 Both ANY, 0;
    // EL2 and EL3 do not exist, these names are only for access from outside
    "sp_el2" 3 6 4 1 0 Outside ANY, 0;
    "elr_el2" 3 4 4 0 1 Outside ANY, 0;
    "elr_el3" 3 6 4 0 1 Outside ANY, 0;
    "esr_el2" 3 4 5 2 0 Outside ANY, 0;
    "esr_el3" 3 6 5 2 0 Outside ANY, 0;
    "far_el2" 3 4 6 0 0 Outside ANY, 0;
    "far_el3" 3 6 6 0 0 Outside ANY, 0;
    "vbar_el2" 3 4 12 0 0 Outside !31, 0;
    "vbar_el3" 3 6 12 0 0 Outside !31, 0;
};

const EVENT: u64 = 0xfe00_ffff;
const BREAK: u64 = !0x140;
const WATCH: u64 = !3;

pub const MIDR_EL1: u16 = id(3, 0, 0, 0, 0);
pub const SCTLR_EL1: u16 = id(3, 0, 1, 0, 0);
pub const TTBR0_EL1: u16 = id(3, 0, 2, 0, 0);
pub const TTBR1_EL1: u16 = id(3, 0, 2, 0, 1);
pub const TCR_EL1: u16 = id(3, 0, 2, 0, 2);
pub const MAIR_EL1: u16 = id(3, 0, 10, 2, 0);
const APIAKEYLO_EL1: u16 = id(3, 0, 2, 1, 0);
const APGAKEYLO_EL1: u16 = id(3, 0, 2, 3, 0);
pub const SPSR_EL1: u16 = id(3, 0, 4, 0, 0);
pub const ELR_EL1: u16 = id(3, 0, 4, 0, 1);
pub const ESR_EL1: u16 = id(3, 0, 5, 2, 0);
pub const FAR_EL1: u16 = id(3, 0, 6, 0, 0);
pub const VBAR_EL1: u16 = id(3, 0, 12, 0, 0);
pub const SP_EL0: u16 = id(3, 0, 4, 1, 0);
const SP_EL1: u16 = id(3, 4, 4, 1, 0);
const PAR_EL1: u16 = id(3, 0, 7, 4, 0);
pub const SPSEL: u16 = id(3, 0, 4, 2, 0);
const CURRENT_EL: u16 = id(3, 0, 4, 2, 2);
pub const PAN: u16 = id(3, 0, 4, 2, 3);
pub const UAO: u16 = id(3, 0, 4, 2, 4);
pub const NZCV: u16 = id(3, 3, 4, 2, 0);
const DAIF: u16 = id(3, 3, 4, 2, 1);
pub const DIT: u16 = id(3, 3, 4, 2, 5);
pub const SSBS: u16 = id(3, 3, 4, 2, 6);
pub const FPCR: u16 = id(3, 3, 4, 4, 0);
pub const FPSR: u16 = id(3, 3, 4, 4, 1);
pub const TPIDR_EL0: u16 = id(3, 3, 13, 0, 2);
pub const TPIDRRO_EL0: u16 = id(3, 3, 13, 0, 3);
const CTR_EL0: u16 = id(3, 3, 0, 0, 1);
const DCZID_EL0: u16 = id(3, 3, 0, 0, 7);
const CNTKCTL_EL1: u16 = id(3, 0, 14, 1, 0);
const CNTFRQ_EL0: u16 = id(3, 3, 14, 0, 0);
const CNTPCT_EL0: u16 = id(3, 3, 14, 0, 1);
const CNTVCT_EL0: u16 = id(3, 3, 14, 0, 2);
const CNTP: u16 = id(3, 3, 14, 2, 0);
const CNTV: u16 = id(3, 3, 14, 3, 0);
const PMCR_EL0: u16 = id(3, 3, 9, 12, 0);
const PMCNTENSET_EL0: u16 = id(3, 3, 9, 12, 1);
const PMCNTENCLR_EL0: u16 = id(3, 3, 9, 12, 2);
const PMOVSCLR_EL0: u16 = id(3, 3, 9, 12, 3);
const PMSELR_EL0: u16 = id(3, 3, 9, 12, 5);
const PMCCNTR_EL0: u16 = id(3, 3, 9, 13, 0);
const PMXEVTYPER_EL0: u16 = id(3, 3, 9, 13, 1);
const PMXEVCNTR_EL0: u16 = id(3, 3, 9, 13, 2);
const PMUSERENR_EL0: u16 = id(3, 3, 9, 14, 0);
const PMOVSSET_EL0: u16 = id(3, 3, 9, 14, 3);
const PMINTENSET_EL1: u16 = id(3, 0, 9, 14, 1);
const PMINTENCLR_EL1: u16 = id(3, 0, 9, 14, 2);
const PMEVCNTR0_EL0: u16 = id(3, 3, 14, 8, 0);
const PMEVTYPER0_EL0: u16 = id(3, 3, 14, 12, 0);
const PMCCFILTR_EL0: u16 = id(3, 3, 14, 15, 7);
pub const PSTATE: u16 = 0x8000;
pub const TRANSLATE: u16 = 0x8010;

pub const STATE: usize = 250;
const SINCE: usize = 251;

const TICKS: u64 = 62_500_000;
const TSC_PER_TICK: u64 = 48;

const NONE: u8 = 255;
static PLACE: [u8; 1 << 15] = {
    let mut t = [NONE; 1 << 15];
    let mut i = 0;
    while i < ALL.len() {
        t[ALL[i].id as usize] = i as u8;
        i += 1;
    }
    t
};

pub fn find(id: u16) -> Option<&'static Reg> {
    ALL.get(PLACE[id as usize & 0x7fff] as usize).filter(|r| r.how != How::Outside)
}

pub fn numbered(op0: u32, op1: u32, n: u32, m: u32, op2: u32) -> Option<u16> {
    let i = (op0 & 1) << 14 | op1 << 11 | n << 7 | m << 3 | op2;
    (matches!(op0, 2 | 3) && op1 < 8 && n < 16 && m < 16 && op2 < 8 && find(i as u16).is_some()).then_some(i as u16)
}

fn at(id: u16) -> usize {
    PLACE[id as usize] as usize
}

pub fn get(r: &Regs, id: u16) -> u64 {
    r.sys[at(id)]
}

pub fn keep(r: &mut Regs, id: u16, v: u64) {
    r.sys[at(id)] = v
}

const M: u64 = 1;
const UMA: u64 = 1 << 9;
const ENDB: u64 = 1 << 13;
const DZE: u64 = 1 << 14;
const UCT: u64 = 1 << 15;
const E0E: u64 = 1 << 24;
pub const EE: u64 = 1 << 25;
const UCI: u64 = 1 << 26;
const ENDA: u64 = 1 << 27;
const ENIB: u64 = 1 << 30;
const ENIA: u64 = 1 << 31;

pub fn reset(r: &mut Regs) {
    ALL.iter().enumerate().filter(|(_, x)| x.start != 0).for_each(|(i, x)| r.sys[i] = x.start);
    r.r[super::RES as usize] = !0;
    let big = r.big();
    let s = &mut r.sys[at(SCTLR_EL1)];
    if big {
        *s |= EE | E0E
    }
    if r.mode & mode::KERNEL != 0 {
        r.sys[STATE] = 0x3c4 | 1;
        r.r[FZ as usize] = 1;
    } else {
        // the same rights that Linux gives to user programs
        *s |= UCT | DZE | UCI;
        r.sys[at(CNTKCTL_EL1)] = 2;
    }
    enter(r)
}

fn enter(r: &mut Regs) {
    let (s, t) = (get(r, SCTLR_EL1), get(r, TCR_EL1));
    let up = r.sys[STATE] & 0xc != 0;
    let bits = [
        (mode::KERNEL, up),
        (mode::BIG, s & if up { EE } else { E0E } != 0),
        (mode::PAGED, s & M != 0),
        (own::SIGNED, s & (ENIA | ENIB | ENDA | ENDB) != 0),
        (own::TAG_LOW, t >> 37 & 1 != 0),
        (own::TAG_HIGH, t >> 38 & 1 != 0),
        (own::JUMP_LOW, layout(r, false, false).0),
        (own::JUMP_HIGH, layout(r, true, false).0),
    ];
    for (b, on) in bits {
        r.mode = r.mode & !b | if on { b } else { 0 }
    }
}

fn bank(r: &Regs) -> usize {
    at(if r.sys[STATE] & 5 == 5 { SP_EL1 } else { SP_EL0 })
}

fn set_state(r: &mut Regs, v: u64) {
    let old = bank(r);
    r.sys[old] = r.r[SP as usize];
    r.sys[STATE] = v;
    r.r[SP as usize] = r.sys[bank(r)];
}

fn put_state(r: &mut Regs, mask: u64, v: u64) {
    let new = r.sys[STATE] & !mask | v & mask;
    if mask & 5 == 0 {
        r.sys[STATE] = new
    } else {
        set_state(r, new)
    }
}

const SAVED: u64 = 1 << 24 | 1 << 23 | 1 << 22 | 1 << 12 | 0x3c0 | 0xd;

pub fn special(r: &Regs, id: u16) -> u64 {
    match id {
        PSTATE => super::flags(r) | r.sys[STATE],
        NZCV => super::flags(r),
        CURRENT_EL => r.sys[STATE] & 0xc,
        DAIF | PAN | UAO | DIT | SSBS => r.sys[STATE] & ALL[at(id)].mask,
        SPSEL => r.sys[STATE] & 1,
        FPCR => r.fcr,
        FPSR => {
            let e = r.fpe;
            r.fsr
                | (e & ex::INVALID) as u64
                | if e & ex::DIVZERO != 0 { 2 } else { 0 }
                | if e & ex::OVERFLOW != 0 { 4 } else { 0 }
                | if e & (ex::UNDERFLOW | ex::OUT_FLUSHED) != 0 { 8 } else { 0 }
                | if e & ex::INEXACT != 0 { 16 } else { 0 }
                | if e & ex::IN_FLUSHED != 0 { 128 } else { 0 }
        }
        TPIDR_EL0 => r.r[TPIDR as usize],
        TPIDRRO_EL0 => r.r[TPIDRRO as usize],
        SP_EL0 | SP_EL1 if bank(r) == at(id) => r.r[SP as usize],
        PMCNTENCLR_EL0 => get(r, PMCNTENSET_EL0),
        PMOVSCLR_EL0 => get(r, PMOVSSET_EL0),
        PMINTENCLR_EL1 => get(r, PMINTENSET_EL1),
        PMXEVTYPER_EL0 | PMXEVCNTR_EL0 => selected(r, id).map_or(0, |i| r.sys[i]),
        DCZID_EL0 if r.sys[STATE] & 0xc == 0 && get(r, SCTLR_EL1) & DZE == 0 => get(r, id) | 16,
        _ => get(r, id),
    }
}

fn selected(r: &Regs, id: u16) -> Option<usize> {
    let base = if id == PMXEVCNTR_EL0 { PMEVCNTR0_EL0 } else { PMEVTYPER0_EL0 };
    match get(r, PMSELR_EL0) as u16 {
        n @ 0..=3 => Some(at(base + n)),
        31 if id == PMXEVTYPER_EL0 => Some(at(PMCCFILTR_EL0)),
        _ => None,
    }
}

pub fn set_special(r: &mut Regs, id: u16, v: u64) {
    match id {
        PSTATE => {
            super::set_flags(r, v);
            put_state(r, SAVED, v);
            enter(r)
        }
        NZCV => super::set_flags(r, v),
        CURRENT_EL | CNTFRQ_EL0 | CTR_EL0 | DCZID_EL0 => r.sys[at(id)] = v,
        _ if ALL[at(id)].how == How::Read => r.sys[at(id)] = v,
        _ => write(r, id, v),
    }
}

fn write(r: &mut Regs, id: u16, v: u64) {
    let m = ALL[at(id)].mask;
    match id {
        SCTLR_EL1 | TCR_EL1 => {
            r.sys[at(id)] = v;
            enter(r)
        }
        DAIF | PAN | UAO | DIT | SSBS | SPSEL => put_state(r, m, v),
        FPCR => r.fcr = v & m,
        FPSR => {
            r.fsr = v & 0xf800_0000;
            let bits = [
                (1, ex::INVALID),
                (2, ex::DIVZERO),
                (4, ex::OVERFLOW),
                (8, ex::UNDERFLOW),
                (16, ex::INEXACT),
                (128, ex::IN_FLUSHED),
            ];
            r.fpe = bits.iter().filter(|(b, _)| v & b != 0).fold(0, |e, (_, x)| e | x)
        }
        TPIDR_EL0 => r.r[TPIDR as usize] = v,
        TPIDRRO_EL0 => r.r[TPIDRRO as usize] = v,
        SP_EL0 | SP_EL1 if bank(r) == at(id) => r.r[SP as usize] = v,
        PMCNTENSET_EL0 | PMOVSSET_EL0 | PMINTENSET_EL1 => r.sys[at(id)] |= v & m,
        PMCNTENCLR_EL0 => r.sys[at(PMCNTENSET_EL0)] &= !(v & m),
        PMOVSCLR_EL0 => r.sys[at(PMOVSSET_EL0)] &= !(v & m),
        PMINTENCLR_EL1 => r.sys[at(PMINTENSET_EL1)] &= !(v & m),
        PMXEVTYPER_EL0 | PMXEVCNTR_EL0 => {
            if let Some(i) = selected(r, id) {
                r.sys[i] = v & ALL[i].mask
            }
        }
        PMCR_EL0 => {
            let i = at(id);
            r.sys[i] = r.sys[i] & !m | v & m;
        }
        _ => r.sys[at(id)] = v & m,
    }
}

fn open(r: &Regs, id: u16) -> bool {
    let (s, k, p) = (get(r, SCTLR_EL1), get(r, CNTKCTL_EL1), get(r, PMUSERENR_EL0));
    match id {
        DAIF => s & UMA != 0,
        CTR_EL0 => s & UCT != 0,
        CNTPCT_EL0 => k & 1 != 0,
        CNTVCT_EL0 => k & 2 != 0,
        CNTFRQ_EL0 => k & 3 != 0,
        PMUSERENR_EL0 => true,
        _ if id & !7 == CNTP => k >> 9 & 1 != 0,
        _ if id & !7 == CNTV => k >> 8 & 1 != 0,
        _ => !ALL[at(id)].name.starts_with("pm") || p & 1 != 0,
    }
}

fn kernel(c: &Cpu) -> bool {
    c.regs.mode & mode::KERNEL != 0
}

fn bad(c: &mut Cpu) -> bool {
    c.fault = Some(Fault::Invalid);
    true
}

macro_rules! reg {
    ($c:expr, $i:expr) => {
        $c.regs.r[$i as usize]
    };
}

pub unsafe fn mrs(c: &mut Cpu, o: &Op) -> bool {
    let id = o.imm as u16;
    if !kernel(c) && !open(&c.regs, id) || id == SP_EL0 && bank(&c.regs) == at(id) {
        return bad(c);
    }
    reg!(c, o.d) = special(&c.regs, id);
    false
}

pub unsafe fn mrs_time(c: &mut Cpu, o: &Op) -> bool {
    let id = o.imm as u16;
    if !kernel(c) && !open(&c.regs, id) {
        return bad(c);
    }
    let now = c.tsc() / TSC_PER_TICK;
    let timer = id & !7;
    let left = now.wrapping_sub(if timer == CNTP || timer == CNTV { get(&c.regs, timer + 2) } else { 0 });
    reg!(c, o.d) = match id {
        CNTPCT_EL0 | CNTVCT_EL0 => now,
        CNTP | CNTV => left.wrapping_neg() as u32 as u64,
        _ if timer == CNTP || timer == CNTV => {
            let v = get(&c.regs, id);
            v | if v & 1 != 0 && left as i64 >= 0 { 4 } else { 0 }
        }
        PMCCNTR_EL0 => cycles(c),
        _ => special(&c.regs, id),
    };
    false
}

fn cycles(c: &Cpu) -> u64 {
    let r = &c.regs;
    let on = get(r, PMCR_EL0) & 1 != 0 && get(r, PMCNTENSET_EL0) >> 31 & 1 != 0;
    get(r, PMCCNTR_EL0).wrapping_add(if on { c.tsc().wrapping_sub(r.sys[SINCE]) } else { 0 })
}

/// d = a random number. NZCV = 0 reports success.
pub unsafe fn random(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = c.random();
    super::set_flags(&mut c.regs, 0);
    false
}

pub unsafe fn msr(c: &mut Cpu, o: &Op) -> bool {
    let id = o.imm as u16;
    if !kernel(c) && !open(&c.regs, id) {
        return bad(c);
    }
    let v = reg!(c, o.a);
    write(&mut c.regs, id, v);
    false
}

pub unsafe fn msr_big(c: &mut Cpu, o: &Op) -> bool {
    let (id, v) = (o.imm as u16, reg!(c, o.a));
    if !kernel(c) && !open(&c.regs, id) || id == SP_EL0 && bank(&c.regs) == at(id) {
        return bad(c);
    }
    match id {
        SCTLR_EL1 | TCR_EL1 | TTBR0_EL1 | TTBR1_EL1 => {
            let before = c.paged();
            write(&mut c.regs, id, v);
            if before || c.paged() {
                c.flush()
            }
        }
        PAN => {
            write(&mut c.regs, id, v);
            other_rights(c)
        }
        _ if id & !15 == TRANSLATE => {
            let i = at(PAR_EL1);
            c.regs.sys[i] = ask(c, v, id as u64)
        }
        PMCR_EL0 | PMCCNTR_EL0 | PMCNTENSET_EL0 | PMCNTENCLR_EL0 => {
            let (now, i) = (cycles(c), at(PMCCNTR_EL0));
            c.regs.sys[i] = if id == PMCR_EL0 && v & 4 != 0 { 0 } else { now };
            c.regs.sys[SINCE] = c.tsc();
            if id == PMCR_EL0 && v & 2 != 0 {
                (0..4).for_each(|n| c.regs.sys[at(PMEVCNTR0_EL0 + n)] = 0)
            }
            write(&mut c.regs, id, v)
        }
        CNTP | CNTV => {
            let end = (c.tsc() / TSC_PER_TICK).wrapping_add(v as i32 as u64);
            c.regs.sys[at(id + 2)] = end
        }
        _ => write(&mut c.regs, id, v),
    }
    false
}

pub unsafe fn as_user(c: &mut Cpu, o: &Op) -> bool {
    c.regs.sys[STATE] >> 23 & 1 == 0 && tables::as_user(c, o)
}

pub fn go_to(c: &mut Cpu, state: u64) {
    set_state(&mut c.regs, state);
    enter(&mut c.regs);
    other_rights(c)
}

fn other_rights(c: &mut Cpu) {
    if c.paged() {
        c.empty()
    }
}

pub unsafe fn daif(c: &mut Cpu, o: &Op) -> bool {
    let bits = (o.imm as u64 & 15) << 6;
    put_state(&mut c.regs, bits, if o.imm & 16 != 0 { 0 } else { bits });
    false
}

pub unsafe fn allow(c: &mut Cpu, o: &Op) -> bool {
    get(&c.regs, SCTLR_EL1) >> o.imm & 1 == 0 && bad(c)
}

pub unsafe fn eret(c: &mut Cpu, o: &Op) -> bool {
    let (s, mut to) = (get(&c.regs, SPSR_EL1), get(&c.regs, ELR_EL1));
    if s >> 4 & 1 != 0 || !matches!(s & 15, 0 | 4 | 5) {
        return bad(c);
    }
    if o.imm != 0 {
        to = authenticate(&c.regs, to, reg!(c, SP), o.imm as u32 - 1)
    }
    let r = &mut c.regs;
    super::set_flags(r, s);
    r.r[super::RES as usize] = !0;
    go_to(c, s & SAVED);
    if layout(&c.regs, to >> 55 & 1 != 0, false).0 {
        to = ((to << 8) as i64 >> 8) as u64
    }
    c.regs.r[NEXT as usize] = to;
    false
}

fn key(r: &Regs, k: u32) -> (u64, u64) {
    let lo = at(if k == 4 { APGAKEYLO_EL1 } else { APIAKEYLO_EL1 }) + if k == 4 { 0 } else { 2 * k as usize };
    (r.sys[lo + 1], r.sys[lo])
}

fn enabled(r: &Regs, k: u32) -> bool {
    get(r, SCTLR_EL1) & [ENIA, ENIB, ENDA, ENDB][k as usize] != 0
}

/// Whether the top byte belongs to the program, and the lowest bit of the signature.
fn layout(r: &Regs, high: bool, data: bool) -> (bool, u32) {
    let t = get(r, TCR_EL1);
    let (tbi, tbid, size) = if high { (38, 52, t >> 16) } else { (37, 51, t) };
    let free = t >> tbi & 1 != 0 && (data || t >> tbid & 1 == 0);
    (free, 64 - (size as u32 & 63).clamp(16, 39))
}

fn plain(p: u64, high: bool, free: bool, from: u32) -> u64 {
    let low = (1u64 << from) - 1;
    let v = p & low | if high { !low } else { 0 };
    if free {
        v & (!0 >> 8) | p & 0xff << 56
    } else {
        v
    }
}

fn place(free: bool, from: u32) -> u64 {
    (!0u64 << from) & !(1 << 55) & if free { !0 >> 8 } else { !0 }
}

fn authenticate(r: &Regs, p: u64, by: u64, k: u32) -> u64 {
    if !enabled(r, k) {
        return p;
    }
    let high = p >> 55 & 1 != 0;
    let (free, from) = layout(r, high, k >= 2);
    let good = plain(p, high, free, from);
    let m = place(free, from);
    if (qarma(good, by, key(r, k)) ^ p) & m == 0 {
        return good;
    }
    let at = if free { 53 } else { 61 };
    good & !(3 << at) | (1 + (k as u64 & 1)) << at
}

/// d = a without its signature, or an invalid address if the signature is wrong. imm: the key.
pub unsafe fn auth(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = authenticate(&c.regs, reg!(c, o.a), reg!(c, o.b), o.imm as u32);
    false
}

pub unsafe fn sign(c: &mut Cpu, o: &Op) -> bool {
    let (p, by, k) = (reg!(c, o.a), reg!(c, o.b), o.imm as u32);
    let r = &c.regs;
    let mut v = p;
    if enabled(r, k) {
        let any = layout(r, false, k >= 2).0 || layout(r, true, k >= 2).0;
        let high = p >> if any { 55 } else { 63 } & 1 != 0;
        let (free, from) = layout(r, high, k >= 2);
        let mut s = qarma(plain(p, high, free, from), by, key(r, k));
        // signing an invalid address must not produce a valid one
        let top = if free { 55 } else { 63 };
        let above = (p << (63 - top)) as i64 >> (63 - top + from);
        if above != 0 && above != -1 {
            s ^= 1 << (top - 1)
        }
        let m = place(free, from);
        v = p & !m & !(1 << 55) | s & m | (high as u64) << 55
    }
    reg!(c, o.d) = v;
    false
}

pub unsafe fn strip(c: &mut Cpu, o: &Op) -> bool {
    let p = reg!(c, o.a);
    let high = p >> 55 & 1 != 0;
    let (free, from) = layout(&c.regs, high, o.imm == 1);
    reg!(c, o.d) = plain(p, high, free, from);
    false
}

pub unsafe fn sign_generic(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = qarma(reg!(c, o.a), reg!(c, o.b), key(&c.regs, 4)) & !0 << 32;
    false
}
