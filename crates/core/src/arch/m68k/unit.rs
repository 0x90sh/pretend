//! Memory management unit of the 68040 and 68060, after their user's manuals: three table levels, 4
//! or 8 KB pages and four transparent translation registers. Translations are not cached, so PFLUSH
//! only signals that the tables changed.

use super::*;
use crate::arch::tables::{entry, Bad, Found, Walk, Who};
use crate::cpu::Access;
use crate::mem::Why;

const TC: usize = control_at(3);
const ITT0: usize = control_at(4);
const DTT0: usize = control_at(6);
const MMUSR: usize = control_at(0x805);
const URP: usize = control_at(0x806);
const SRP: usize = control_at(0x807);
pub(super) const SFC: usize = control_at(0);
pub(super) const DFC: usize = control_at(1);
const RESIDENT: u32 = 1;
const WRITE_PROTECT: u32 = 4;
const USED: u32 = 8;
const MODIFIED: u32 = 0x10;
const SYSTEM: u32 = 0x80;

/// Fault bits as in the fault status long word of the 68060.
pub(super) mod wrong {
    pub const FLAT: u8 = 3;
    pub const WRITE: u8 = 7;
    pub const SYSTEM: u8 = 8;
    pub const PAGE: u8 = 9;
    pub const INDIRECT: u8 = 10;
    pub const POINTER: u8 = 11;
    pub const ROOT: u8 = 12;
}

pub(super) fn sync(r: &mut Regs) {
    let on = r.sys[TC] >> 15 & 1 == 1 || (ITT0..ITT0 + 4).any(|i| r.sys[i] & 0x8004 == 0x8004);
    r.mode = r.mode & !mode::PAGED | if on { mode::PAGED } else { 0 }
}

pub(super) fn entered(c: &mut Cpu) {
    let before = c.paged();
    sync(&mut c.regs);
    if before || c.paged() {
        c.flush()
    }
}

fn flat(r: &Regs, at: u32, run: bool, system: bool) -> Option<u32> {
    let first = if run { ITT0 } else { DTT0 };
    [r.sys[first] as u32, r.sys[first + 1] as u32].into_iter().find(|t| {
        let whose = t >> 14 & 1 == 1 || (t >> 13 & 1 == 1) == system;
        t >> 15 & 1 == 1 && whose && (at ^ t) >> 24 & !(t >> 16) & 0xff == 0
    })
}

type Marks = [(u64, u32); 4];

fn steps(c: &Cpu, at: u32, access: Option<Access>, system: bool, marks: &mut Marks) -> Walk {
    let (r, f) = (&c.regs, c.profile.feat);
    let same = Ok(Found { real: at as u64, entry: 0, mark: None });
    if f != 0 && f & feat::M40 == 0 {
        return same;
    }
    if let Some(t) = flat(r, at, access == Some(Access::Run), system) {
        let refused = access == Some(Access::Write) && t & WRITE_PROTECT != 0;
        return if refused { Err(Bad(Why::Refused, wrong::FLAT)) } else { same };
    }
    if r.sys[TC] >> 15 & 1 == 0 {
        return same;
    }
    tables(c, at, access, system, marks)
}

fn tables(c: &Cpu, at: u32, access: Option<Access>, system: bool, marks: &mut Marks) -> Walk {
    let (r, write) = (&c.regs, access == Some(Access::Write));
    let tc = r.sys[TC] as u32;
    let big = tc >> 14 & 1;
    let mut table = r.sys[if system { SRP } else { URP }] as u32 & !0x1ff;
    let mut all = 0;
    for (i, (shift, bits, more)) in
        [(25, 7, 0x1ff), (18, 7, 0xff >> big), (12 + big, 6 - big, 0)].into_iter().enumerate()
    {
        let mut place = table + (at >> shift & ((1 << bits) - 1)) * 4;
        let mut e = entry(c, place as u64, 4, true) as u32;
        if i < 2 {
            if e & 2 == 0 {
                return Err(Bad(Why::Missing, [wrong::ROOT, wrong::POINTER][i]));
            }
            marks[i] = (place as u64, USED & !e);
            all |= e;
            table = e & !more;
            continue;
        }
        let mut missing = wrong::PAGE;
        if e & 3 == 2 {
            place = e & !3;
            e = entry(c, place as u64, 4, true) as u32;
            missing = wrong::INDIRECT
        }
        if e & RESIDENT == 0 {
            return Err(Bad(Why::Missing, missing));
        }
        all |= e;
        let e = e & !WRITE_PROTECT | all & WRITE_PROTECT;
        let why = if access.is_none() {
            None
        } else if e & SYSTEM != 0 && !system {
            Some(wrong::SYSTEM)
        } else if write && e & WRITE_PROTECT != 0 {
            Some(wrong::WRITE)
        } else {
            None
        };
        let changed = if write { MODIFIED } else { 0 };
        if !write || e & WRITE_PROTECT == 0 {
            marks[2] = (place as u64, (USED | changed) & !e)
        }
        if let Some(n) = why {
            return Err(Bad(Why::Refused, n));
        }
        let low = (1 << shift) - 1;
        return Ok(Found { real: (e & !low | at & low) as u64, entry: (e | USED | changed) as u64, mark: None });
    }
    unreachable!()
}

fn system(r: &Regs, who: Who) -> bool {
    match who {
        Who::Now => r.mode & mode::KERNEL != 0,
        Who::User => false,
        Who::System => true,
    }
}

pub fn walk(c: &Cpu, at: u64, access: Option<Access>, who: Who) -> Walk {
    steps(c, at as u32, access, system(&c.regs, who), &mut Default::default())
}

pub fn used(c: &mut Cpu, at: u64, access: Access, who: Who) -> Walk {
    let mut marks = Marks::default();
    let w = steps(c, at as u32, Some(access), system(&c.regs, who), &mut marks);
    leave(c, marks);
    w
}

fn leave(c: &mut Cpu, marks: Marks) {
    for (place, bits) in marks {
        if bits != 0 {
            crate::x86sys::set_bits(c, place + 3, 1, bits as u64)
        }
    }
}

pub(super) unsafe fn moves(c: &mut Cpu, o: &Op) -> bool {
    if c.regs.sys[if o.imm == 0 { SFC } else { DFC }] & 4 == 0 {
        return crate::arch::tables::as_user(c, o);
    }
    false
}

fn meant(c: &Cpu) -> (Who, bool) {
    let n = c.regs.sys[DFC];
    (if n & 4 != 0 { Who::System } else { Who::User }, n & 3 == 2)
}

pub(super) unsafe fn ptest(c: &mut Cpu, o: &Op) -> bool {
    let at = c.regs.r[o.a as usize] as u32;
    let (who, run) = meant(c);
    let system = system(&c.regs, who);
    c.regs.sys[MMUSR] = if flat(&c.regs, at, run, system).is_some() {
        3
    } else {
        let mut marks = Marks::default();
        let _ = tables(c, at, Some(if o.imm == 1 { Access::Write } else { Access::Read }), system, &mut marks);
        leave(c, marks);
        let page = !0xfff << (c.regs.sys[TC] >> 14 & 1);
        tables(c, at, None, system, &mut marks).map_or(0, |w| w.real & page | w.entry & 0x7f4 | 1)
    };
    false
}

pub(super) unsafe fn plpa(c: &mut Cpu, o: &Op) -> bool {
    let at = c.regs.r[o.a as usize];
    let (who, run) = meant(c);
    let access = if o.imm == 1 {
        Access::Write
    } else if run {
        Access::Run
    } else {
        Access::Read
    };
    match used(c, at, access, who) {
        Ok(w) => c.regs.r[o.d as usize] = w.real,
        Err(Bad(why, _)) => c.fault = Some(Fault::Page { at, access, why }),
    }
    c.fault.is_some()
}
