//! Interrupt delivery, after "Power ISA" 3.0 C Book III, the "Programming Environments Manual for
//! 32-Bit Implementations of the PowerPC Architecture" and the manuals listed in `tables.rs` and
//! `entries.rs`.

use super::tables::*;
use super::*;
use crate::arch::handler::{reason, word_at, What};
use crate::mem::X;

const EE: u64 = 1 << 15;
const ME: u64 = 1 << 12;
const DE: u64 = 1 << 9;
const IP: u64 = 1 << 6;
const ILE: u64 = 1 << 16;
const CE: u64 = 1 << 17;
/// The TLB miss handler of a 603 has its own copies of r0 to r3.
const TGPR: u64 = 1 << 17;
const HV: u64 = 1 << 60;

const fn bit(n: u32) -> u64 {
    1 << (31 - n)
}

fn small(c: &Cpu) -> bool {
    matches!(unit(c), feat::ZONES | feat::E440 | feat::E500 | feat::NONE)
}

fn closed(c: &mut Cpu) -> bool {
    let mode = c.regs.mode;
    c.regs.mode |= mode::KERNEL;
    let one = c.make_block(c.regs.pc, 1);
    c.regs.mode = mode;
    mode & mode::KERNEL == 0
        && one.is_ok_and(|b| !b.steps.iter().any(|s| s.op.k == K::Help && s.op.v == Help::Raise as u16))
}

/// The interrupt vector, which is an address in the first pages, and the cause bits for DSISR, SRR1
/// or ESR.
fn number(c: &mut Cpu, what: What) -> Option<(u64, u64)> {
    let small = small(c);
    Some(match what {
        What::Line(0) => (0x500, 0),
        What::Line(1) => (if unit(c) == feat::ZONES { 0x1000 } else { 0x900 }, 0),
        What::Line(2) if small => (0x100, 0),
        What::Line(_) | What::Break => return None,
        What::Call => {
            let from = c.sys_old[0];
            let w = word_at(c, from);
            if c.regs.bits == 64 && if c.regs.big() { w.swap_bytes() } else { w } & 2 == 0 {
                return None;
            }
            (0xc00, 0)
        }
        What::Fault(Fault::Page { at, access, .. }) => {
            let n = reason(c, at, access, RIGHTS);
            let run = (access == Access::Run) as u64 * 0x100;
            let store = access == Access::Write;
            let why = if n & 63 == NO_BIT { 0 } else { bit(n as u32 & 63) };
            let why = why | if store { bit(if small { 8 } else { 6 }) } else { 0 };
            match n & !63 {
                STORAGE => (0x300 + run, why),
                SEGMENT => (0x380 + run, why),
                MISS => ([0x1100, 0x1200, 0x1000][access as usize], 0),
                _ => (0x1100 + run, why),
            }
        }
        What::Fault(Fault::Align) => (0x600, if small && c.odd_access().access == Access::Write { bit(8) } else { 0 }),
        What::Fault(Fault::Invalid) => {
            (0x700, if closed(c) { bit(if small { 5 } else { 13 }) } else { bit(if small { 4 } else { 12 }) })
        }
        What::Fault(Fault::Trap(n)) if n & !1 == 0x700 => (
            0x700,
            bit(match (small, n & 1) {
                (true, 0) => 6,
                (true, _) => 7,
                (_, 0) => 14,
                _ => 11,
            }),
        ),
        What::Fault(Fault::Trap(n)) => (n as u64 & !15, 0),
        What::Fault(_) => return None,
    })
}

fn place_of(c: &Cpu, n: u64) -> Option<u64> {
    let r = &c.regs;
    Some(match unit(c) {
        feat::NONE if r.bits == 64 => return None,
        feat::ZONES | feat::NONE => own(r, 982) & 0xffff_0000 | n,
        feat::E440 | feat::E500 => {
            let i = match n {
                0x100 => 0,
                0x300..=0x800 => (n >> 8) - 1,
                0xc00 => 8,
                0x900 => 10,
                0x1100 => 13,
                0x1200 => 14,
                _ => return None,
            };
            own(r, 63) & 0xffff_0000 | own(r, 400 + i as u16) & 0xfff0
        }
        _ if r.bits == 64 => n + if stays(r) { 0xc000_0000_0000_4000 } else { 0 },
        _ => n + if r.sys[MSR_AT] & IP != 0 { 0xfff0_0000 } else { 0 },
    })
}

fn stays(r: &Regs) -> bool {
    r.bits == 64 && own(r, 318) >> 23 & 3 == 3 && r.sys[MSR_AT] & (IR | DR) == IR | DR
}

fn inside(c: &Cpu, n: u64) -> u64 {
    let (old, r) = (msr(&c.regs), &c.regs);
    if r.bits == 64 {
        return 1 << 63 | old & (HV | ME | LE) | if stays(r) { IR | DR } else { 0 };
    }
    if small(c) {
        return old & if n == 0x100 { ME | DE } else { ME | DE | CE };
    }
    old & (ME | IP | ILE)
        | old >> 16 & LE
        | if unit(c) == feat::SOFT && (0x1000..=0x1200).contains(&n) { TGPR } else { 0 }
}

pub fn own_four(c: &mut Cpu, before: u64) {
    if unit(c) == feat::SOFT && (before ^ c.regs.sys[MSR_AT]) & TGPR != 0 {
        let r = &mut c.regs;
        (0..4).for_each(|i| std::mem::swap(&mut r.r[i], &mut r.sys[FOUR + i]))
    }
}

pub fn ready(c: &mut Cpu, what: What) -> bool {
    if c.regs.sys[MACHINE] == 0 {
        return false;
    }
    let Some(to) = number(c, what).and_then(|(n, _)| place_of(c, n)) else { return false };
    let (old, mode) = (c.regs.sys[MSR_AT], c.regs.mode);
    c.regs.sys[MSR_AT] = if stays(&c.regs) { old } else { old & !(IR | DR) };
    c.regs.mode |= mode::KERNEL;
    let found = walk(c, to, Some(Access::Run)).is_ok_and(|f| c.mem.prot(f.real).is_some_and(|p| p & X != 0));
    (c.regs.sys[MSR_AT], c.regs.mode) = (old, mode);
    found
}

pub fn listens(r: &Regs, line: u32) -> bool {
    line < 3 && r.sys[MSR_AT] & if line == 2 { CE } else { EE } != 0
}

fn told(w: u32) -> u64 {
    let part = |from: u32, n: u32| (w >> (31 - from) & ((1 << n) - 1)) as u64;
    let how = if w >> 26 == 31 {
        part(30, 2) << 15 | part(25, 1) << 14 | part(24, 4) << 10
    } else {
        part(5, 1) << 14 | part(4, 4) << 10
    };
    how | part(15, 10)
}

pub fn handle(c: &mut Cpu, what: What, from: u64) -> Result<(), Fault> {
    let (n, why) = number(c, what).ok_or(Fault::Invalid)?;
    let to = place_of(c, n).ok_or(Fault::Invalid)?;
    let (small, unit, new, old) = (small(c), unit(c), inside(c, n), msr(&c.regs));
    let at = match what {
        What::Fault(Fault::Page { at, .. }) => Some(at),
        What::Fault(Fault::Align) => Some(c.odd_access().at),
        _ => None,
    };
    let word = word_at(c, from);
    let r = &mut c.regs;
    let word = if r.big() { word.swap_bytes() } else { word };
    let (back, run) = (r.pc, at == Some(r.pc) && n != 0x600);
    let (srr0, srr1) = match (n, unit) {
        (0x100, feat::ZONES | feat::NONE) => (990, 991),
        (0x100, _) => (58, 59),
        _ => (26, 27),
    };
    put(r, srr0, back);
    let mut status = old;
    if small {
        let (dear, esr) = if unit == feat::ZONES || unit == feat::NONE { (981, 980) } else { (61, 62) };
        if matches!(n, 0x300 | 0x400 | 0x600 | 0x700 | 0x1100) {
            put(r, esr, why)
        }
        if let Some(at) = at.filter(|_| !run) {
            put(r, dear, at)
        }
        if let (feat::E500, Some(at), 0x1100 | 0x1200) = (unit, at, n) {
            entries::missed(c, at, old >> if run { 5 } else { 4 } & 1)
        }
    } else {
        let told_there =
            if r.bits == 64 { 0x783f_0000 } else { 0x783f_0000 | if unit == feat::SOFT { TGPR } else { 0 } };
        status = old & !told_there;
        match n {
            0x400 | 0x700 => status |= why,
            0x300 => put(r, 18, why),
            0x600 if r.bits == 32 => put(r, 18, told(word)),
            _ => {}
        }
        if let Some(at) = at.filter(|_| matches!(n, 0x300 | 0x380 | 0x600)) {
            put(r, 19, at)
        }
        if let (0x1000..=0x1200, Some(at)) = (n, at) {
            status |= asks(c, at, n)
        }
    }
    put(&mut c.regs, srr1, status);
    change(c, |c| set_msr(&mut c.regs, new));
    own_four(c, old);
    c.regs.sys[RES] = !0;
    (FAMILY.enter)(&mut c.regs, to);
    Ok(())
}

fn asks(c: &mut Cpu, at: u64, n: u64) -> u64 {
    let (run, way) = (n == 0x1000, victim(c, at, n == 0x1000));
    let (groups, first) = groups(&c.regs, at);
    let r = &c.regs;
    let field = (r.r[cr(0) as usize] & 15) << 28;
    let segment = r.sys[SEGS + (at >> 28) as usize];
    let key = segment >> if r.mode & mode::KERNEL == 0 { 29 } else { 30 } & 1;
    if unit(c) == feat::SOFT {
        let r = &mut c.regs;
        let (miss, cmp) = if run { (980, 981) } else { (976, 977) };
        for (n, v) in [(miss, at), (cmp, first), (978, groups[0]), (979, groups[1])] {
            put(r, n, v)
        }
        return field | key << 19 | (run as u64) << 18 | way << 17 | ((n == 0x1200) as u64) << 16;
    }
    let r = &mut c.regs;
    put(r, 980, at & !1 | way);
    put(r, 981, first & !bit(0));
    field | key << 19 | (run as u64) << 18 | ((n == 0x1200) as u64) << 16
}
