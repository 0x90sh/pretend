//! System state: modes and banked registers, status registers, coprocessors 14 and 15, and the
//! special registers of the M profile.

use super::*;
use crate::cpu::Cpu;

pub const CTRL: usize = 0;
pub const CTRL_BITS: u64 = 0x50_01df;
const IL: u64 = 1 << 20;
pub const IPSR: usize = 1;
pub const FPEXC: usize = 2;
pub const FPINST: usize = 3;
pub const ELR_HYP: usize = 5;
/// SP, LR and SPSR of the inactive modes, four slots each.
const BANK: usize = 8;
/// r8 to r12 of FIQ mode while another mode is active, and vice versa.
const FIQ: usize = 40;
pub(super) const M_SP: usize = 46;
/// PRIMASK, BASEPRI, FAULTMASK, CONTROL, MSPLIM and PSPLIM, then the same for the other security
/// state after MSP and PSP.
pub(super) const M_REG: usize = 48;
pub(super) const M_TABLE: usize = 4;
pub(super) const M_OWN: usize = 7;
const CP_AT: usize = 64;

pub mod sp {
    pub const FPSCR: u16 = 0;
    pub const APSR: u16 = 1;
    pub const APSR_NZCV: u16 = 2;
    pub const APSR_NZCVQ: u16 = 3;
    pub const APSR_G: u16 = 4;
    pub const SPSR: u16 = 5;
    pub const ITSTATE: u16 = 6;
    pub const MODE: u16 = 7;
    pub const FPSCR_NZCV: u16 = 8;
    pub const FPSID: u16 = 9;
    pub const VTOR: u16 = 13;
    pub const MVFR0: u16 = 10;
    pub const BANK: u16 = 0x40;
    pub const M: u16 = 0x100;
    pub const CP: u16 = 0x4000;
}

const fn key(cp: u32, n: u32, op1: u32, m: u32, op2: u32) -> u16 {
    ((cp & 1) << 14 | op1 << 11 | n << 7 | m << 3 | op2) as u16
}

pub const fn cp15(n: u32, op1: u32, m: u32, op2: u32) -> Slot {
    Slot::Special(sp::CP | key(14, n, op1, m, op2))
}

type Kept = (u16, u32, u32);
const ALL: u32 = !0;
macro_rules! k15 {
    ($n:expr, $op1:expr, $m:expr, $op2:expr) => {
        key(14, $n, $op1, $m, $op2)
    };
}

const MIDR: u16 = k15!(0, 0, 0, 0);
const MPIDR: u16 = k15!(0, 0, 0, 5);
const SCTLR: u16 = k15!(1, 0, 0, 0);
const CPACR: u16 = k15!(1, 0, 0, 2);
const TTBR0: u16 = k15!(2, 0, 0, 0);
const TTBR1: u16 = k15!(2, 0, 0, 1);
const TTBCR: u16 = k15!(2, 0, 0, 2);
const DACR: u16 = k15!(3, 0, 0, 0);
const DFSR: u16 = k15!(5, 0, 0, 0);
const IFSR: u16 = k15!(5, 0, 0, 1);
const DFAR: u16 = k15!(6, 0, 0, 0);
const IFAR: u16 = k15!(6, 0, 0, 2);
const PAR: u16 = k15!(7, 0, 4, 0);
const VBAR: u16 = k15!(12, 0, 0, 0);
const PMCR: u16 = k15!(9, 0, 12, 0);
const PMCNTEN: u16 = k15!(9, 0, 12, 1);
const PMOVS: u16 = k15!(9, 0, 14, 3);
const PMCCNTR: u16 = k15!(9, 0, 13, 0);
const PMUSERENR: u16 = k15!(9, 0, 14, 0);
const PMINTEN: u16 = k15!(9, 0, 14, 1);
const TPIDRURO: u16 = k15!(13, 0, 0, 3);
const TIMERS: [u16; 2] = [k15!(14, 0, 2, 0), k15!(14, 0, 3, 0)];

/// The ID registers describe what is implemented: ARMv8 with cryptography, no stage 2 translation,
/// no security extension. The order defines the slot in `Regs::sys`.
const CP: &[Kept] = &[
    (MIDR, 0, 0x412f_c0f1),
    (k15!(0, 0, 0, 1), 0, 0x8444_c004),
    (MPIDR, 0, 0x8000_0000),
    (k15!(0, 0, 1, 0), 0, 0x1131),
    (k15!(0, 0, 1, 1), 0, 0x1_1011),
    (k15!(0, 0, 1, 2), 0, 0x201_0555),
    (k15!(0, 0, 1, 4), 0, 0x1020_1105),
    (k15!(0, 0, 1, 5), 0, 0x2000_0000),
    (k15!(0, 0, 1, 6), 0, 0x124_0000),
    (k15!(0, 0, 1, 7), 0, 0x212_2211),
    (k15!(0, 0, 2, 0), 0, 0x210_1110),
    (k15!(0, 0, 2, 1), 0, 0x1311_2111),
    (k15!(0, 0, 2, 2), 0, 0x2123_2041),
    (k15!(0, 0, 2, 3), 0, 0x1111_2131),
    (k15!(0, 0, 2, 4), 0, 0x1001_1142),
    (k15!(0, 0, 2, 5), 0, 0x1101_1120),
    (k15!(0, 0, 2, 6), 0, 0x1_1010),
    (k15!(0, 0, 2, 7), 0, 0x1_1111),
    (k15!(0, 1, 0, 0), 0, 0x701f_e00a),
    (k15!(0, 1, 0, 1), 0, 0x0a20_0023),
    (k15!(0, 2, 0, 0), 15, 0),
    (SCTLR, ALL, 0x00c5_0078),
    (CPACR, 0xff0f_ffff | 0x00f0_0000, 0x00f0_0000),
    (TTBR0, ALL, 0),
    (TTBR1, ALL, 0),
    (TTBCR, ALL, 0),
    (k15!(2, 0, 0, 3), ALL, 0),
    (DACR, ALL, 0),
    (DFSR, ALL, 0),
    (IFSR, ALL, 0),
    (DFAR, ALL, 0),
    (IFAR, ALL, 0),
    (PAR, ALL, 0),
    (k15!(10, 0, 2, 0), ALL, 0),
    (k15!(10, 0, 2, 1), ALL, 0),
    (VBAR, !31, 0),
    (k15!(13, 0, 0, 0), ALL, 0),
    (k15!(13, 0, 0, 1), ALL, 0),
    (k15!(13, 0, 0, 2), ALL, 0),
    (k15!(13, 0, 0, 4), ALL, 0),
    (PMCR, 0x39, 0x4100_2040),
    (PMCNTEN, 0x8000_000f, 0),
    (PMOVS, 0x8000_000f, 0),
    (k15!(9, 0, 12, 5), 31, 0),
    (k15!(9, 0, 12, 6), 0, 0x2_0001),
    (PMCCNTR, ALL, 0),
    (k15!(9, 0, 13, 1), 0xfe00_ffff, 0),
    (k15!(9, 0, 13, 2), ALL, 0),
    (PMUSERENR, 15, 0),
    (PMINTEN, 0x8000_000f, 0),
    (k15!(9, 1, 0, 2), 0, 0x80_0000),
    (k15!(9, 0, 0, 0), ALL, 0),
    (k15!(9, 0, 0, 1), ALL, 0),
    (k15!(14, 0, 0, 0), 0, 0x03b9_aca0),
    (k15!(14, 0, 1, 0), ALL, 0),
    (TIMERS[0], ALL, 0),
    (k15!(14, 0, 2, 1), 3, 0),
    (TIMERS[1], ALL, 0),
    (k15!(14, 0, 3, 1), 3, 0),
    (k15!(14, 0, 8, 0), ALL, 0),
    (k15!(14, 0, 8, 1), ALL, 0),
    (k15!(14, 0, 8, 2), ALL, 0),
    (k15!(14, 0, 8, 3), ALL, 0),
    (k15!(14, 0, 12, 0), 0xfe00_ffff, 0),
    (k15!(14, 0, 12, 1), 0xfe00_ffff, 0),
    (k15!(14, 0, 12, 2), 0xfe00_ffff, 0),
    (k15!(14, 0, 12, 3), 0xfe00_ffff, 0),
    (k15!(14, 0, 15, 7), 0xf800_0000, 0),
    (key(15, 0, 0, 0, 0), 0, 0x3515_f021),
    (key(15, 1, 0, 1, 4), 0, 10),
    (key(15, 0, 0, 0, 4), ALL, 0),
    (key(15, 0, 0, 1, 4), ALL, 0),
    (key(15, 0, 0, 2, 4), ALL, 0),
    (key(15, 0, 0, 3, 4), ALL, 0),
    (key(15, 0, 0, 4, 4), ALL, 0),
    (key(15, 0, 0, 5, 4), ALL, 0),
    (key(15, 0, 0, 0, 5), ALL, 0),
    (key(15, 0, 0, 1, 5), ALL, 0),
    (key(15, 0, 0, 2, 5), ALL, 0),
    (key(15, 0, 0, 3, 5), ALL, 0),
    (key(15, 0, 0, 4, 5), ALL, 0),
    (key(15, 0, 0, 5, 5), ALL, 0),
    (key(15, 0, 0, 0, 6), !3, 0),
    (key(15, 0, 0, 1, 6), !3, 0),
    (key(15, 0, 0, 2, 6), !3, 0),
    (key(15, 0, 0, 3, 6), !3, 0),
    (key(15, 0, 0, 0, 7), ALL, 0),
    (key(15, 0, 0, 1, 7), ALL, 0),
    (key(15, 0, 0, 2, 7), ALL, 0),
    (key(15, 0, 0, 3, 7), ALL, 0),
    (key(15, 0, 6, 0, 0), 1, 0),
    (key(15, 1, 6, 0, 0), ALL, 0),
    (FPSID, 0, 0x4104_30f0),
    (MVFR, 0, 0x1111_0222),
    (MVFR + 1, 0, 0x1211_1111),
    (MVFR + 2, 0, 0x43),
];

const FPSID: u16 = key(15, 15, 7, 15, 0);
const MVFR: u16 = key(15, 15, 7, 15, 1);

const fn index(k: u16) -> usize {
    let mut i = 0;
    while CP[i].0 != k {
        i += 1
    }
    CP_AT + i
}

pub const MIDR_AT: usize = index(MIDR);
pub const SCTLR_AT: usize = index(SCTLR);
pub const TTBR0_AT: usize = index(TTBR0);
pub const TTBR1_AT: usize = index(TTBR1);
pub const TTBCR_AT: usize = index(TTBCR);
pub const DACR_AT: usize = index(DACR);
pub const DFSR_AT: usize = index(DFSR);
pub const IFSR_AT: usize = index(IFSR);
pub const DFAR_AT: usize = index(DFAR);
pub const IFAR_AT: usize = index(IFAR);
pub const VBAR_AT: usize = index(VBAR);
pub const EE: u64 = 1 << 25;
pub fn word(r: &Regs, at: usize) -> u64 {
    r.sys[at] as u32 as u64
}

pub(super) fn paging(r: &mut Regs) {
    r.mode = r.mode & !mode::PAGED | if r.sys[SCTLR_AT] & 1 == 1 { mode::PAGED } else { 0 }
}

pub(super) fn rights(r: &Regs) -> (u16, u64) {
    (r.mode & mode::KERNEL, r.sys[CTRL] >> 22 & 1)
}

pub(super) fn crossed(c: &mut Cpu, before: (u16, u64)) {
    if c.paged() && rights(&c.regs) != before {
        c.empty()
    }
}

fn place(k: u16) -> Option<(usize, u32)> {
    CP.iter().position(|x| x.0 == k).map(|i| (CP_AT + i, CP[i].1))
}

fn region(r: &Regs, k: u16) -> Option<(usize, u32)> {
    if k >> 7 == MIDR >> 7 | 6 {
        super::regions::place(r, k as u32 >> 3 & 15, k as u32 & 7)
    } else {
        None
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Else {
    Zero,
    Fixed,
    Work,
}

fn other(k: u16) -> Option<Else> {
    let (cp, op1, n, m, op2) = (k >> 14 & 1, k >> 11 & 7, k >> 7 & 15, k >> 3 & 15, k & 7);
    Some(match (cp, op1, n, m, op2) {
        (0, 0, 0, 0..=7, _) | (0, 1, 0, 0, 7) => Else::Fixed,
        (0, 0, 1, 0, 1 | 3) | (0, 0, 5, 1, 0 | 1) | (0, 0, 6, 0, 1) | (0, 0, 10, 3, 0 | 1) => Else::Zero,
        (0, 0, 1, 1, 2) | (0, 0, 12, 1, 0) | (0, 0, 9, 12, 7) | (0, 4, 15, 0, 0) => Else::Fixed,
        (0, 1, 9, 0, 3) => Else::Zero,
        (0, 0, 7 | 8, ..) | (0, 0, 9, 12, 4) => Else::Work,
        (0, _, 15, ..) => Else::Zero,
        (1, 0, 0, 1, 0) | (1, 0, 1 | 2, 0, 0) | (1, 7, 0, 0, 0) => Else::Fixed,
        (1, 0, 0, 2 | 7, 0) | (1, 0, 1, 3, 4) | (1, 7, 1 | 2, 0, 0) => Else::Zero,
        (1, 0, 1, 0, 4) => Else::Work,
        _ => return None,
    })
}

pub fn numbered(cp: u32, op1: u32, n: u32, m: u32, op2: u32) -> Option<u16> {
    let k = key(cp ^ 1, n, op1, m, op2);
    (matches!(cp, 14 | 15)
        && op1 < 8
        && n < 16
        && m < 16
        && op2 < 8
        && (k == TPIDRURO || place(k).is_some() || other(k).is_some() || region(&Regs::default(), k).is_some()))
    .then_some(sp::CP + k)
}

fn is_time(k: u16) -> bool {
    TIMERS.contains(&k) || k == PMCCNTR
}

fn cp_get(r: &Regs, k: u16, now: u64) -> u32 {
    let k = match k {
        TPIDRURO => return r.r[TLS as usize] as u32,
        _ if k == MIDR + 4 || k == MIDR + 7 => MIDR,
        _ if k == PMCNTEN + 1 => PMCNTEN,
        _ if k == PMCNTEN + 2 => PMOVS,
        _ if k == PMINTEN + 1 => PMINTEN,
        _ => k,
    };
    let v = place(k).or_else(|| region(r, k)).map_or(0, |p| r.sys[p.0] as u32);
    if TIMERS.contains(&k) {
        return v.wrapping_sub(now as u32);
    }
    if k == PMCCNTR && counts(r) {
        return v.wrapping_add(now as u32);
    }
    v
}

fn counts(r: &Regs) -> bool {
    r.sys[place(PMCR).unwrap().0] & 1 == 1 && r.sys[place(PMCNTEN).unwrap().0] >> 31 & 1 == 1
}

fn cp_set(r: &mut Regs, k: u16, v: u32, now: u64) {
    let at = |k: u16| place(k).unwrap().0;
    let clear = |r: &mut Regs, k: u16| r.sys[at(k)] &= !v as u64;
    match k {
        TPIDRURO => r.r[TLS as usize] = v as u64,
        PMCNTEN | PMINTEN | PMOVS => r.sys[at(k)] |= (v & 0x8000_000f) as u64,
        _ if k == PMCNTEN + 1 => clear(r, PMCNTEN),
        _ if k == PMCNTEN + 2 => clear(r, PMOVS),
        _ if k == PMINTEN + 1 => clear(r, PMINTEN),
        _ => {
            if let Some((i, m)) = place(k).or_else(|| region(r, k)) {
                let v = if TIMERS.contains(&k) { v.wrapping_add(now as u32) } else { v };
                let v = if k == PMCCNTR && counts(r) { v.wrapping_sub(now as u32) } else { v };
                r.sys[i] = r.sys[i] & !(m as u64) | (v & m) as u64
            }
        }
    }
}

pub(super) unsafe fn cp_read(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = cp_get(&c.regs, o.imm as u16, 0) as u64;
    false
}

pub(super) unsafe fn cp_write(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let v = reg!(c, o.a) as u32;
    cp_set(&mut c.regs, o.imm as u16, v, 0);
    false
}

pub(super) unsafe fn cp_system(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (k, v, before) = (o.imm as u16, reg!(c, o.a) as u32, c.paged());
    if k & !7 == k15!(7, 0, 8, 0) {
        c.regs.sys[place(PAR).unwrap().0] = super::tables::ask(c, v as u64, k as u64 & 3);
        return false;
    }
    if k >> 7 & 15 != 8 {
        cp_set(&mut c.regs, k, v, 0);
        paging(&mut c.regs)
    }
    if before || c.paged() {
        c.flush()
    }
    false
}

pub(super) unsafe fn cp_time(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (k, now) = (o.imm as u16, c.icount);
    if o.imm >> 16 & 1 == 1 {
        let v = reg!(c, o.a) as u32;
        cp_set(&mut c.regs, k, v, now)
    } else {
        reg!(c, o.d) = cp_get(&c.regs, k, now) as u64
    }
    false
}

pub(super) unsafe fn cp_wide(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let at = |k: u16| place(k).unwrap().0;
    let i = match o.imm & 255 {
        0 => at(TTBR0),
        1 => at(TTBR1),
        2 => at(PAR),
        3 => {
            let now = c.icount;
            (reg!(c, o.d), reg!(c, o.b)) = (now as u32 as u64, now >> 32);
            return false;
        }
        4 => at(PMCCNTR),
        n => at(TIMERS[n as usize - 5]),
    };
    if o.imm >> 8 & 1 == 1 {
        c.regs.sys[i] = reg!(c, o.d) | reg!(c, o.b) << 32;
        if o.imm & 255 < 2 && c.paged() {
            c.flush()
        }
    } else {
        let v = c.regs.sys[i];
        (reg!(c, o.d), reg!(c, o.b)) = (v as u32 as u64, v >> 32)
    }
    false
}

impl Cx<'_> {
    pub fn coproc(&mut self, w: u32) -> Done {
        let cp = w >> 8 & 15;
        if matches!(cp, 8..=13) {
            return self.fp(w);
        }
        if self.is_m() || w >> 28 == 15 || !matches!(cp, 14 | 15) {
            return self.undef();
        }
        let (n, t, m) = (w >> 16 & 15, w >> 12 & 15, w & 15);
        let load = w >> 20 & 1 == 1;
        if w >> 24 & 15 == 14 && w & 16 != 0 {
            return self.cp_reg(key(cp + 1, n, w >> 21 & 7, m, w >> 5 & 7), t, load);
        }
        if w >> 21 & 127 != 0x62 {
            return self.undef();
        }
        let user = !self.kernel();
        if cp == 15 && !load && matches!((w >> 4 & 15, m), (0, 5 | 6 | 14) if !user)
            || cp == 15 && !load && matches!((w >> 4 & 15, m), (0..=2, 12))
        {
            return Done::Next;
        }
        let which = match (cp, w >> 4 & 15, m) {
            (15, 0, 2) if !user => 0,
            (15, 1, 2) if !user => 1,
            (15, 0, 7) if !user => 2,
            (15, 0 | 1, 14) if load => 3,
            (15, 0, 9) if !user => 4,
            (15, 2, 14) if !user => 5,
            (15, 3, 14) if !user => 6,
            (14, 0, 1 | 2) if load => {
                self.l.movi(TR, 0);
                self.put(t, TR);
                return self.put(n, TR);
            }
            _ => return self.undef(),
        };
        if t == 15 || n == 15 {
            return self.undef();
        }
        self.big(F::cp_wide, t as u8, ZERO, n as u8, which | (!load as i64) << 8);
        if which == 3 {
            Done::Alone
        } else {
            Done::Next
        }
    }

    fn cp_reg(&mut self, k: u16, t: u32, load: bool) -> Done {
        let (what, kept) = (other(k), place(k));
        let is_15 = k >> 14 == 0;
        let user = match k {
            TPIDRURO => load,
            _ if k == TPIDRURO - 1 => true,
            _ if k == k15!(7, 0, 5, 4) || k == k15!(7, 0, 10, 4) || k == k15!(7, 0, 10, 5) => !load,
            _ if k == k15!(14, 0, 0, 0) => load,
            _ => !is_15 && k >> 11 & 7 != 0,
        };
        if !user && !self.kernel() {
            return self.undef();
        }
        if k == TPIDRURO {
            if load {
                return self.cp_put(t, TLS);
            }
            let v = self.r(t);
            self.put_own(TLS, v);
            return Done::Next;
        }
        if self.l.feat & feat::REGIONS != 0 {
            if load && k == MIDR + 4 {
                self.l.movi(TR, super::regions::TYPE);
                return self.cp_put(t, TR);
            }
            if region(&Regs::default(), k).is_some() {
                return self.cp_kept(k, t, load);
            }
        }
        let twice = [MIDR + 4, MIDR + 7, PMCNTEN + 1, PMCNTEN + 2, PMINTEN + 1].contains(&k);
        if load {
            if kept.is_none() && !twice {
                return match what {
                    // older processors loop on this test-and-clean operation until Z reports a clean
                    // cache
                    Some(Else::Work) if k == k15!(7, 0, 10, 3) || k == k15!(7, 0, 14, 3) => {
                        self.l.movi(TR, 1 << 30);
                        self.cp_put(t, TR)
                    }
                    Some(Else::Zero | Else::Fixed) => {
                        self.l.movi(TR, 0);
                        self.cp_put(t, TR)
                    }
                    _ => self.undef(),
                };
            }
            if is_time(k) {
                self.l.movi(TR, 0);
                self.big(F::cp_time, TR, ZERO, ZERO, k as i64);
                self.cp_put(t, TR);
                return Done::Alone;
            }
            return self.cp_kept(k, t, load);
        }
        if !twice && (what == Some(Else::Fixed) && kept.is_none() || kept.is_some_and(|p| p.1 == 0))
            || k == MIDR + 4
            || k == MIDR + 7
        {
            return self.undef();
        }
        if !twice && kept.is_none() && what.is_none() {
            return self.undef();
        }
        let v = self.r(t);
        if is_time(k) {
            self.big(F::cp_time, ZERO, v, ZERO, k as i64 | 1 << 16);
            return Done::Alone;
        }
        if !twice && matches!(what, Some(Else::Zero)) && kept.is_none() {
            return Done::Next;
        }
        if [SCTLR, TTBR0, TTBR1, TTBCR, DACR].contains(&k)
            || k & !7 == k15!(7, 0, 8, 0)
            || k >> 7 == k15!(8, 0, 0, 0) >> 7
        {
            return self.cp_kept(k, t, load);
        }
        self.fun(F::cp_write, arg::of(arg::NO, arg::R, arg::NO, arg::NO), ZERO, v, ZERO, k as i64);
        if k == CPACR || k >> 7 & 15 == 7 {
            Done::Break
        } else {
            Done::Next
        }
    }

    fn cp_kept(&mut self, k: u16, t: u32, load: bool) -> Done {
        if load {
            self.l.call(F::cp_read.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), TR, ZERO, ZERO, k as i64);
            return self.cp_put(t, TR);
        }
        let v = self.r(t);
        self.big(F::cp_system, ZERO, v, ZERO, k as i64).im = true;
        Done::Break
    }

    fn cp_put(&mut self, t: u32, v: u8) -> Done {
        if t == 15 {
            return self.flags_from(v);
        }
        self.put(t, v)
    }

    pub fn flags_from(&mut self, v: u8) -> Done {
        for (i, f) in [FV, FC, FZ, FN].into_iter().enumerate() {
            let t = self.flag(f);
            self.l.opi(K::Shr, 4, t, v, 28 + i as i64);
            self.l.opi(K::And, 4, t, t, 1);
        }
        self.keep(&[FN, FZ, FC, FV]);
        Done::Next
    }
}

/// 0 user and system, then svc, abt, und, irq, fiq, mon, hyp.
fn bank_of(m: u64) -> usize {
    match m & 31 {
        0x13 => 1,
        0x17 => 2,
        0x1b => 3,
        0x12 => 4,
        0x11 => 5,
        0x16 => 6,
        0x1a => 7,
        _ => 0,
    }
}

fn banked(r: &Regs, bank: usize, what: usize) -> u64 {
    if what < 2 && bank_of(r.sys[CTRL]) == bank {
        r.r[13 + what]
    } else {
        r.sys[BANK + 4 * bank + what]
    }
}

fn set_bank(r: &mut Regs, bank: usize, what: usize, v: u64) {
    if what < 2 && bank_of(r.sys[CTRL]) == bank {
        r.r[13 + what] = v
    } else {
        r.sys[BANK + 4 * bank + what] = v
    }
}

/// Swaps in the banked registers of another mode. A switch to monitor, hypervisor or an undefined
/// mode is refused and sets IL.
fn change_mode(r: &mut Regs, m: u64) {
    if !matches!(m & 31, 0x10..=0x13 | 0x17 | 0x1b | 0x1f) {
        r.sys[CTRL] |= IL;
        return;
    }
    let (old, new) = (bank_of(r.sys[CTRL]), bank_of(m));
    r.sys[CTRL] = r.sys[CTRL] & !31 | m & 31;
    if old == new {
        return;
    }
    let (sp, lr) = (r.r[13], r.r[14]);
    (r.sys[BANK + 4 * old], r.sys[BANK + 4 * old + 1]) = (sp, lr);
    (r.r[13], r.r[14]) = (r.sys[BANK + 4 * new], r.sys[BANK + 4 * new + 1]);
    if (old == 5) != (new == 5) {
        for i in 0..5 {
            let v = r.r[8 + i];
            r.r[8 + i] = r.sys[FIQ + i];
            r.sys[FIQ + i] = v
        }
    }
}

pub(super) fn set_saved(r: &mut Regs, v: u64) {
    let bank = bank_of(r.sys[CTRL]);
    r.sys[BANK + 4 * bank + 2] = v
}

pub fn mode_bits(r: &mut Regs, v: u64) {
    r.mode = r.mode & !(mode::BIG | mode::KERNEL)
        | (v >> 9) as u16 & mode::BIG
        | if v & 31 == 0x10 { 0 } else { mode::KERNEL }
}

fn step_it(r: &mut Regs) {
    if it_of(own(r.mode)) != 0 {
        r.mode = it_next(r.mode)
    }
}

pub(super) fn whole_psr(r: &mut Regs, v: u64) {
    set_apsr(r, v);
    set_it(r, v);
    set_ctrl(r, v)
}

fn set_ctrl(r: &mut Regs, v: u64) {
    r.sys[CTRL] = v & CTRL_BITS & !31 | r.sys[CTRL] & 31;
    change_mode(r, v);
    let m = r.sys[CTRL] & 31;
    mode_bits(r, v & !31 | m)
}

fn back(r: &mut Regs, at: u64, v: u64) {
    whole_psr(r, v);
    r.r[NEXT as usize] = if v >> 5 & 1 == 1 { at | 1 } else { at & !3 }
}

pub(super) unsafe fn ret_do(c: &mut Cpu, o: &Op) -> bool {
    if o.c != ZERO && reg!(c, o.c) == 0 {
        reg!(c, NEXT) = o.imm as u64;
        step_it(&mut c.regs);
        return false;
    }
    let (at, bank, before) = (reg!(c, o.a), bank_of(c.regs.sys[CTRL]), rights(&c.regs));
    let v = c.regs.sys[BANK + 4 * bank + 2];
    back(&mut c.regs, at, v);
    crossed(c, before);
    false
}

pub(super) unsafe fn rfe_do(c: &mut Cpu, o: &Op) -> bool {
    if o.c != ZERO && reg!(c, o.c) == 0 {
        reg!(c, NEXT) = (o.imm >> 8) as u64;
        step_it(&mut c.regs);
        return false;
    }
    let (at, new) = two_words(o.imm, reg!(c, o.a));
    let big = c.regs.big();
    let get = |c: &mut Cpu, at: u64| c.read_u32(at as u32 as u64).map(|v| if big { v.swap_bytes() } else { v } as u64);
    let (pc, v) = match (get(c, at), get(c, at.wrapping_add(4))) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(f), _) | (_, Err(f)) => return bad(c, f),
    };
    if o.imm & 1 == 1 {
        reg!(c, o.a) = new
    }
    let before = rights(&c.regs);
    back(&mut c.regs, pc, v);
    crossed(c, before);
    false
}

fn two_words(imm: i64, a: u64) -> (u64, u64) {
    let (up, before) = (imm & 2 != 0, imm & 4 != 0);
    let new = if up { a.wrapping_add(8) } else { a.wrapping_sub(8) };
    let at = match (up, before) {
        (true, false) => a,
        (true, true) => a.wrapping_add(4),
        (false, false) => a.wrapping_sub(4),
        (false, true) => new,
    };
    (at as u32 as u64, new as u32 as u64)
}

pub(super) unsafe fn srs_do(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let bank = bank_of(o.imm as u64 >> 8);
    let (at, new) = two_words(o.imm, banked(&c.regs, bank, 0));
    let old = bank_of(c.regs.sys[CTRL]);
    let (lr, v) = (c.regs.r[14] as u32, c.regs.sys[BANK + 4 * old + 2] as u32);
    let x = if c.regs.big() { v.swap_bytes() as u64 | (lr.swap_bytes() as u64) } else { lr as u64 | (v as u64) << 32 };
    let x = if c.regs.big() { lr.swap_bytes() as u64 | (v.swap_bytes() as u64) << 32 } else { x };
    if let Err(f) = c.write_u64(at, x) {
        return bad(c, f);
    }
    if o.imm & 1 == 1 {
        set_bank(&mut c.regs, bank, 0, new)
    }
    false
}

fn user_reg(r: &mut Regs, i: usize) -> &mut u64 {
    let bank = bank_of(r.sys[CTRL]);
    match i {
        8..=12 if bank == 5 => &mut r.sys[FIQ + i - 8],
        13 | 14 if bank != 0 => &mut r.sys[BANK + i - 13],
        _ => &mut r.r[i],
    }
}

/// LDM and STM of the user mode registers. a: base, b: r15 as an operand, imm: register list, bit 16
/// increment, bit 17 before.
unsafe fn user_multi(c: &mut Cpu, o: &Op, load: bool) -> bool {
    only!(c, o);
    let n = (o.imm as u16).count_ones() as u64;
    let a = reg!(c, o.a);
    let at = match (o.imm >> 16 & 1 == 1, o.imm >> 17 & 1 == 1) {
        (true, false) => a,
        (true, true) => a.wrapping_add(4),
        (false, false) => a.wrapping_sub(4 * n).wrapping_add(4),
        (false, true) => a.wrapping_sub(4 * n),
    } as u32 as u64;
    let big = c.regs.big();
    let turn = |v: u32| if big { v.swap_bytes() } else { v };
    let all = (0..16usize).filter(|i| o.imm >> i & 1 == 1);
    let mut b = [0; 64];
    if load {
        if let Err(f) = c.read(at, &mut b[..4 * n as usize]) {
            return bad(c, f);
        }
        for (k, i) in all.enumerate() {
            *user_reg(&mut c.regs, i) = turn(u32::from_le_bytes(b[4 * k..4 * k + 4].try_into().unwrap())) as u64
        }
        return false;
    }
    for (k, i) in all.enumerate() {
        let v = if i == 15 { reg!(c, o.b) } else { *user_reg(&mut c.regs, i) };
        b[4 * k..4 * k + 4].copy_from_slice(&turn(v as u32).to_le_bytes())
    }
    match c.write(at, &b[..4 * n as usize]) {
        Ok(()) => false,
        Err(f) => bad(c, f),
    }
}

pub(super) unsafe fn ldm_user(c: &mut Cpu, o: &Op) -> bool {
    user_multi(c, o, true)
}

pub(super) unsafe fn stm_user(c: &mut Cpu, o: &Op) -> bool {
    user_multi(c, o, false)
}

pub(super) unsafe fn psr_low(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = c.regs.sys[CTRL] | o.imm as u64;
    false
}

pub(super) unsafe fn spsr_read(c: &mut Cpu, o: &Op) -> bool {
    reg!(c, o.d) = c.regs.sys[BANK + 4 * bank_of(c.regs.sys[CTRL]) + 2];
    false
}

fn mask_of(m: u32) -> u64 {
    (0..4).fold(0, |v, i| v | if m >> i & 1 == 1 { 255 << (8 * i) } else { 0 })
}

pub(super) unsafe fn spsr_write(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    // bits 21 and 23 were added after ARMv8.0, the IT state with ARMv7
    let less = if o.imm >> 4 & 1 == 1 { 0x0600_fc00 } else { 0 };
    let (m, v) = (mask_of(o.imm as u32) & !(5 << 21 | less), reg!(c, o.a));
    let i = BANK + 4 * bank_of(c.regs.sys[CTRL]) + 2;
    c.regs.sys[i] = c.regs.sys[i] & !m | v & m;
    false
}

pub(super) unsafe fn psr_write(c: &mut Cpu, o: &Op) -> bool {
    let before = rights(&c.regs);
    if o.c == ZERO || reg!(c, o.c) != 0 {
        let v = reg!(c, o.a);
        let r = &mut c.regs;
        let own = r.mode & mode::KERNEL != 0;
        let m = mask_of(o.imm as u32) & if own { 0x0040_03df } else { 0x200 };
        let now = r.sys[CTRL] | ((r.mode & mode::BIG) as u64) << 9;
        set_ctrl(r, now & !m | v & m)
    }
    crossed(c, before);
    step_it(&mut c.regs);
    false
}

pub(super) unsafe fn cps_do(c: &mut Cpu, o: &Op) -> bool {
    let before = rights(&c.regs);
    if o.c == ZERO || reg!(c, o.c) != 0 {
        let r = &mut c.regs;
        let m = (o.imm as u64 >> 3 & 7) << 6;
        match o.imm & 3 {
            2 => r.sys[CTRL] &= !m,
            3 => r.sys[CTRL] |= m,
            _ => {}
        }
        if o.imm & 4 != 0 {
            change_mode(r, o.imm as u64 >> 8)
        }
        let v = r.sys[CTRL] | ((r.mode & mode::BIG) as u64) << 9;
        mode_bits(r, v)
    }
    crossed(c, before);
    step_it(&mut c.regs);
    false
}

/// MRS and MSR of banked registers. imm: SYSm, bit 5 SPSR, bit 6 write.
pub(super) unsafe fn psr_bank(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let (n, write) = (o.imm as usize & 31, o.imm >> 6 & 1 == 1);
    let r = &mut c.regs;
    let saved = o.imm >> 5 & 1 == 1;
    let bank = match n {
        0..=6 => 0,
        8..=14 => 5,
        16 | 17 => 4,
        18 | 19 => 1,
        20 | 21 => 2,
        22 | 23 => 3,
        28 | 29 => 6,
        _ => 7,
    };
    let mut v = r.r[o.a as usize];
    if saved {
        let s = &mut r.sys[BANK + 4 * bank + 2];
        if write {
            *s = v
        } else {
            v = *s
        }
    } else if n < 5 || (8..13).contains(&n) {
        let live = (bank == 5) == (bank_of(r.sys[CTRL]) == 5);
        let s = if live { &mut r.r[8 + n % 8] } else { &mut r.sys[FIQ + n % 8] };
        if write {
            *s = v
        } else {
            v = *s
        }
    } else if n == 30 {
        if write {
            r.sys[ELR_HYP] = v
        } else {
            v = r.sys[ELR_HYP]
        }
    } else {
        // 5 and 13 are stack pointers, 6 and 14 link registers, and the order is reversed from 16 on
        let what = if n < 16 { n % 8 - 5 } else { 1 - n % 2 };
        if write {
            set_bank(r, bank, what, v)
        } else {
            v = banked(r, bank, what)
        }
    }
    if !write {
        r.r[o.d as usize] = v
    }
    false
}

impl Cx<'_> {
    pub fn mrs(&mut self, d: u32, saved: bool) -> Done {
        if d == 15 || saved && !self.kernel() {
            return self.undef();
        }
        let how = arg::of(arg::R, arg::NO, arg::NO, arg::NO);
        if saved {
            self.l.call(F::spsr_read.number(), how, TR, ZERO, ZERO, 0);
            return self.put(d, TR);
        }
        let big = (self.l.mode & mode::BIG) as i64;
        self.l.call(F::psr_low.number(), how, TR, ZERO, ZERO, big << 9);
        for (r, n) in [(FN, 31), (FZ, 30), (FC, 29), (FV, 28), (QF, 27), (GE, 16)] {
            self.l.opi(K::Shl, 4, T0, r, n);
            self.l.op(K::Or, 4, TR, TR, T0);
        }
        self.put(d, TR)
    }

    pub fn msr(&mut self, v: u8, mask: u32, saved: bool) -> Done {
        if saved {
            if !self.kernel() {
                return self.undef();
            }
            let less = (self.l.feat & feat::NO_V7 != 0) as i64;
            self.fun(
                F::spsr_write,
                arg::of(arg::NO, arg::R, arg::NO, arg::NO),
                ZERO,
                v,
                ZERO,
                mask as i64 & 15 | less << 4,
            );
            return Done::Next;
        }
        let low = mask & if self.kernel() { 7 } else { 2 };
        if mask & 8 != 0 {
            self.flags_from(v);
            self.l.opi(K::Shr, 4, T1, v, 27);
            self.l.opi(K::And, 4, T1, T1, 1);
            self.put_own(QF, T1)
        }
        if mask & 4 != 0 {
            self.l.opi(K::Shr, 4, T1, v, 16);
            self.l.opi(K::And, 4, T1, T1, 15);
            self.put_own(GE, T1)
        }
        if low == 0 {
            return Done::Next;
        }
        self.big(F::psr_write, ZERO, v, ZERO, low as i64).im = true;
        Done::Alone
    }

    pub fn banked(&mut self, which: u32, saved: bool, to: Option<u32>, from: u32) -> Done {
        let known =
            if saved { matches!(which, 14 | 16 | 18 | 20 | 22 | 28 | 30) } else { !matches!(which, 7 | 15 | 24..=27) };
        if !self.kernel() || !known || to == Some(15) || to.is_none() && from == 15 {
            return self.undef();
        }
        self.big(
            F::psr_bank,
            to.unwrap_or(0) as u8,
            from as u8,
            ZERO,
            (which | (saved as u32) << 5 | (to.is_none() as u32) << 6) as i64,
        );
        Done::Next
    }

    pub fn cps(&mut self, what: u32, change: bool, masks: u32, m: u32) -> Done {
        if self.is_m() {
            if !self.kernel() {
                return Done::Next;
            }
            self.big(F::m_cps, ZERO, ZERO, ZERO, (what | masks << 3) as i64).im = true;
            return Done::Alone;
        }
        if !self.kernel() {
            return Done::Next;
        }
        self.big(F::cps_do, ZERO, ZERO, ZERO, (what | (change as u32) << 2 | masks << 3 | m << 8) as i64).im = true;
        Done::Alone
    }

    pub fn setend(&mut self, big: bool) -> Done {
        let m = self.l.mode & !mode::BIG | if big { mode::BIG } else { 0 };
        self.read_as(m);
        Done::Next
    }

    pub fn eret(&mut self) -> Done {
        if !self.kernel() || self.is_m() {
            return self.undef();
        }
        if !self.first {
            return Done::Alone;
        }
        self.ret_from(14)
    }

    pub fn rfe(&mut self, n: u32, wb: bool, up: bool, before: bool) -> Done {
        if !self.kernel() || n == 15 {
            return self.undef();
        }
        if !self.first {
            return Done::Alone;
        }
        let next = self.next() as i64;
        self.big(F::rfe_do, ZERO, n as u8, ZERO, wb as i64 | (up as i64) << 1 | (before as i64) << 2 | next << 8).im =
            true;
        self.l.mode = self.before;
        Done::End(Term::Reg(NEXT), Flow::Ret)
    }

    pub fn srs(&mut self, m: u32, wb: bool, up: bool, before: bool) -> Done {
        if !self.kernel() {
            return self.undef();
        }
        self.big(F::srs_do, ZERO, ZERO, ZERO, wb as i64 | (up as i64) << 1 | (before as i64) << 2 | (m as i64) << 8);
        Done::Next
    }
}

pub(super) const PRIMASK: usize = 0;
pub(super) const BASEPRI: usize = 1;
pub(super) const FAULTMASK: usize = 2;
pub(super) const CONTROL: usize = 3;
pub(super) const MSPLIM: usize = 4;
const NS: usize = 8;
const WORLD: usize = 6;

pub(super) fn on_psp(r: &Regs) -> bool {
    r.sys[IPSR] == 0 && r.sys[M_REG + CONTROL] & 2 != 0
}

pub(super) fn m_change(r: &mut Regs, f: impl FnOnce(&mut Regs)) {
    let old = on_psp(r) as usize;
    f(r);
    let new = on_psp(r) as usize;
    if old != new {
        r.sys[M_SP + old] = r.r[13];
        r.r[13] = r.sys[M_SP + new]
    }
    let user = r.sys[IPSR] == 0 && r.sys[M_REG + CONTROL] & 1 != 0;
    r.mode = r.mode & !mode::KERNEL | if user { 0 } else { mode::KERNEL }
}

/// M profile: selects whether an exception return jumps to the special address, handled by
/// [`super::back_m`], or is reported as a trap.
pub fn returns(r: &mut Regs, on: bool) {
    r.sys[M_OWN] = on as u64
}

pub fn set_ipsr(r: &mut Regs, v: u64) {
    m_change(r, |r| r.sys[IPSR] = v)
}

fn leave_world(r: &mut Regs) {
    let own = M_SP + on_psp(r) as usize;
    r.sys[own] = r.r[13];
    let pairs = [(M_SP, M_REG + NS + 6), (M_SP + 1, M_REG + NS + 7)];
    for (a, b) in (0..6).map(|i| (M_REG + i, M_REG + NS + i)).chain(pairs) {
        (r.sys[a], r.sys[b]) = (r.sys[b], r.sys[a])
    }
    r.sys[WORLD] = 1;
    r.r[13] = r.sys[M_SP + on_psp(r) as usize];
    let user = r.sys[IPSR] == 0 && r.sys[M_REG + CONTROL] & 1 != 0;
    r.mode = r.mode & !mode::KERNEL | if user { 0 } else { mode::KERNEL }
}

pub(super) unsafe fn m_bxns(c: &mut Cpu, o: &Op) -> bool {
    let next = o.imm as u32 as u64;
    if o.c != ZERO && reg!(c, o.c) == 0 {
        reg!(c, NEXT) = next;
        step_it(&mut c.regs);
        return false;
    }
    if c.regs.sys[WORLD] == 1 {
        return bad(c, crate::cpu::Fault::Invalid);
    }
    let (at, link) = (reg!(c, o.a), o.imm >> 32 & 1 == 1);
    if at & 1 == 1 {
        if link {
            c.regs.r[14] = next
        }
    } else {
        if link {
            let sp = c.regs.r[13].wrapping_sub(8) as u32 as u64;
            let state = c.regs.sys[IPSR];
            if let Err(f) = c.write_u64(sp, next | state << 32) {
                return bad(c, f);
            }
            (c.regs.r[13], c.regs.r[14]) = (sp, 0xfeff_ffff);
            if state != 0 {
                c.regs.sys[IPSR] = 1
            }
        }
        leave_world(&mut c.regs)
    }
    reg!(c, NEXT) = at | 1;
    step_it(&mut c.regs);
    false
}

pub(super) fn m_sp(r: &mut Regs, which: usize) -> &mut u64 {
    if on_psp(r) as usize == which {
        &mut r.r[13]
    } else {
        &mut r.sys[M_SP + which]
    }
}

fn m_place(n: u16) -> Option<(usize, u64)> {
    let ns = if n & 0x80 != 0 { NS } else { 0 };
    Some(match n & 0x7f {
        8 | 9 if ns != 0 => (M_REG + NS + 6 + (n & 1) as usize, 0xffff_fffc),
        10 | 11 => (M_REG + ns + MSPLIM + (n & 1) as usize, 0xffff_fff8),
        16 => (M_REG + ns + PRIMASK, 1),
        17 | 18 => (M_REG + ns + BASEPRI, 255),
        19 => (M_REG + ns + FAULTMASK, 1),
        20 => (M_REG + ns + CONTROL, 15),
        _ => return None,
    })
}

fn m_get(r: &Regs, n: u16) -> u64 {
    match n {
        0..=7 => {
            let v = psr(r);
            let mut m = if n & 4 == 0 { 0xf80f_0000 } else { 0 };
            if n & 1 != 0 {
                m |= 0x1ff
            }
            v & m
        }
        8 | 9 if on_psp(r) == (n == 9) => r.r[13],
        8 | 9 => r.sys[M_SP + (n & 1) as usize],
        _ => m_place(n).map_or(0, |p| r.sys[p.0]),
    }
}

fn m_set(r: &mut Regs, n: u16, v: u64) {
    match n {
        0..=3 => set_apsr(r, v),
        5..=7 => {}
        8 | 9 => *m_sp(r, (n & 1) as usize) = v & 0xffff_fffc,
        18 | 0x92 => {
            let i = m_place(n).unwrap().0;
            let old = r.sys[i];
            if v & 255 != 0 && (old == 0 || v & 255 < old) {
                r.sys[i] = v & 255
            }
        }
        20 => m_change(r, |r| r.sys[M_REG + CONTROL] = v & 15),
        _ => {
            if let Some((i, m)) = m_place(n) {
                r.sys[i] = v & m
            }
        }
    }
}

pub(super) unsafe fn m_read(c: &mut Cpu, o: &Op) -> bool {
    only!(c, o);
    let n = o.imm as u16 & 255;
    reg!(c, o.d) = if o.imm >> 8 & 1 == 1 && n > 7 && n != 20 { 0 } else { m_get(&c.regs, n) };
    false
}

pub(super) unsafe fn m_write(c: &mut Cpu, o: &Op) -> bool {
    if o.c == ZERO || reg!(c, o.c) != 0 {
        let (n, v) = (o.imm as u16 & 255, reg!(c, o.a));
        let r = &mut c.regs;
        if n < 4 {
            let old = psr(r);
            let m =
                if o.imm >> 11 & 1 == 1 { 0xf800_0000 } else { 0 } | if o.imm >> 10 & 1 == 1 { 0xf_0000 } else { 0 };
            set_apsr(r, old & !m | v & m)
        } else if o.imm >> 8 & 1 == 0 {
            m_set(r, n, v);
            c.looks()
        }
    }
    step_it(&mut c.regs);
    false
}

pub(super) unsafe fn m_cps(c: &mut Cpu, o: &Op) -> bool {
    if o.c == ZERO || reg!(c, o.c) != 0 {
        let on = o.imm as u64 & 1;
        if o.imm >> 3 & 1 == 1 {
            c.regs.sys[M_REG + FAULTMASK] = on
        }
        if o.imm >> 3 & 2 == 2 {
            c.regs.sys[M_REG + PRIMASK] = on
        }
        c.looks()
    }
    step_it(&mut c.regs);
    false
}

impl Cx<'_> {
    pub fn m_mrs(&mut self, n: u32, d: u32) -> Done {
        if d == 15 || d == 13 {
            return self.undef();
        }
        let user = (!self.kernel() as i64) << 8;
        self.big(F::m_read, d as u8, ZERO, ZERO, n as i64 | user);
        Done::Next
    }

    pub fn m_msr(&mut self, n: u32, from: u32, mask: u32) -> Done {
        if from == 15 || from == 13 {
            return self.undef();
        }
        let user = (!self.kernel() as i64) << 8;
        self.big(F::m_write, ZERO, from as u8, ZERO, n as i64 | user | (mask as i64) << 10).im = true;
        Done::Alone
    }

    pub fn sg(&mut self) -> Done {
        Done::Next
    }

    /// There is no protection unit, so TT reports every address as readable and writable.
    pub fn tt(&mut self, d: u32, n: u32, _how: u32) -> Done {
        if d == 15 || d == 13 || n == 15 {
            return self.undef();
        }
        self.l.movi(TR, 0x004c_0000);
        self.put(d, TR)
    }

    pub fn bxns(&mut self, m: u32, link: bool) -> Done {
        if !self.first {
            return Done::Alone;
        }
        let m = self.r(m);
        if !link {
            self.check_ret(m)
        }
        let next = self.next() as i64;
        self.big(F::m_bxns, ZERO, m, ZERO, next | (link as i64) << 32).im = true;
        self.l.mode = self.before;
        Done::End(Term::Reg(NEXT), if link { Flow::Call } else { Flow::Jump })
    }
}

pub fn special(r: &Regs, n: u16) -> u64 {
    match n {
        sp::FPSCR => fpscr(r),
        sp::APSR => psr(r) & 0xf80f_0000,
        sp::APSR_NZCV => psr(r) & 0xf000_0000,
        sp::APSR_NZCVQ => psr(r) & 0xf800_0000,
        sp::APSR_G => psr(r) & 0xf_0000,
        sp::SPSR => r.sys[BANK + 4 * bank_of(r.sys[CTRL]) + 2],
        sp::ITSTATE => it_of(own(r.mode)) as u64,
        sp::MODE => r.sys[CTRL] & 31,
        sp::FPSCR_NZCV => r.r[FPF as usize] << 28,
        sp::FPSID => cp_get(r, FPSID, 0) as u64,
        sp::VTOR => r.sys[M_TABLE],
        sp::MVFR0..=12 => cp_get(r, MVFR + n - sp::MVFR0, 0) as u64,
        sp::BANK..=0x5f => banked(r, (n - sp::BANK) as usize / 4, n as usize % 4),
        sp::M..=0x1ff => m_get(r, n - sp::M),
        _ if n >= sp::CP => cp_get(r, n - sp::CP, 0) as u64,
        _ => 0,
    }
}

pub fn set_special(r: &mut Regs, n: u16, v: u64) {
    let v = v as u32 as u64;
    let part = |r: &mut Regs, m: u64| {
        let old = psr(r);
        set_apsr(r, old & !m | v & m)
    };
    match n {
        sp::FPSCR => {
            set_fpscr(r, v);
        }
        sp::APSR => part(r, 0xf80f_0000),
        sp::APSR_NZCV => part(r, 0xf000_0000),
        sp::APSR_NZCVQ => part(r, 0xf800_0000),
        sp::APSR_G => part(r, 0xf_0000),
        sp::SPSR => {
            let i = BANK + 4 * bank_of(r.sys[CTRL]) + 2;
            r.sys[i] = v
        }
        sp::ITSTATE => set_it(r, (v & 0xfc) << 8 | (v & 3) << 25),
        sp::MODE => {
            change_mode(r, v);
            let v = r.sys[CTRL] | ((r.mode & mode::BIG) as u64) << 9;
            mode_bits(r, v)
        }
        sp::FPSCR_NZCV => r.r[FPF as usize] = v >> 28,
        sp::VTOR => r.sys[M_TABLE] = v & !127,
        sp::BANK..=0x5f => set_bank(r, (n - sp::BANK) as usize / 4, n as usize % 4, v),
        sp::M..=0x1ff => m_set(r, n - sp::M, v),
        _ => {
            let k = match n {
                sp::FPSID => FPSID,
                sp::MVFR0..=12 => MVFR + n - sp::MVFR0,
                _ if n >= sp::CP => n - sp::CP,
                _ => return,
            };
            match place(k) {
                Some((i, _)) => r.sys[i] = v,
                None => cp_set(r, k, v as u32, 0),
            }
            paging(r)
        }
    }
}

pub fn reset(r: &mut Regs) {
    for (i, k) in CP.iter().enumerate() {
        r.sys[CP_AT + i] = k.2 as u64
    }
    r.r[RES as usize] = !0;
    r.r[FZ as usize] = 1;
    r.sys[FPEXC] = 1 << 30;
    let own = r.mode & mode::KERNEL != 0;
    if r.mode & kind::M != 0 {
        r.sys[M_REG + CONTROL] = !own as u64;
        r.pc |= 1
    } else {
        r.sys[CTRL] = if own { 0x1d3 } else { 0x10 }
    }
}

pub fn fp_is_on(r: &Regs) -> bool {
    if r.mode & kind::M != 0 {
        return true;
    }
    let who = r.sys[place(CPACR).unwrap().0] >> 20 & 3;
    r.sys[FPEXC] >> 30 & 1 == 1 && (who == 3 || who != 0 && r.mode & mode::KERNEL != 0)
}

pub fn fp_first(r: &mut Regs) -> bool {
    let i = M_REG + CONTROL;
    if r.sys[i] & 4 != 0 {
        return false;
    }
    r.sys[i] |= 4;
    (r.fcr, r.fpe) = (0, 0);
    true
}

pub fn fp_id(n: u32) -> Option<i64> {
    Some(match n {
        0 => FPSID,
        5 => MVFR + 2,
        6 => MVFR + 1,
        7 => MVFR,
        _ => return None,
    } as i64)
}

const _: () = assert!(CP_AT + CP.len() <= super::regions::NUMBER);
