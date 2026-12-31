//! Page tables, "The AArch64 Virtual Memory System Architecture" in chapter D of the manual, with 4,
//! 16 and 64 KB granules and addresses of up to 48 bits.

use super::sys::*;
use crate::arch::tables::{long, Bad, Found, Long, Walk, Who, NOTHING, RIGHTS};
use crate::cpu::{Access, Cpu};
use crate::mem::Why;

pub fn walk(c: &Cpu, at: u64, access: Option<Access>, who: Who) -> Walk {
    let r = &c.regs;
    let (control, all) = (get(r, SCTLR_EL1), get(r, TCR_EL1));
    let high = at >> 55 & 1 == 1;
    let half = if high { all >> 16 } else { all };
    let tagged = all >> if high { 38 } else { 37 } & 1 == 1;
    let page = match (high, half >> 14 & 3) {
        (false, 1) | (true, 3) => 16,
        (false, 2) | (true, 1) => 14,
        _ => 12,
    };
    let bits = 64 - (half & 63).clamp(16, 39) as u32;
    let whole = if tagged { (at << 8) as i64 >> 8 } else { at as i64 };
    if whole >> bits != -(high as i64) || half >> 7 & 1 == 1 {
        return Err(Bad(Why::Missing, NOTHING));
    }
    let out = [32, 36, 40, 42, 44, 48][(all >> 32 & 7).min(5) as usize];
    let table = get(r, if high { TTBR1_EL1 } else { TTBR0_EL1 });
    let l = long(c, Long { at, bits, page, table, out, big: control & EE != 0 })?;
    let found = Found { real: l.real, entry: l.entry, mark: None };
    let Some(a) = access else { return Ok(found) };

    let (e, t) = (l.entry, l.tables);
    let write = (e >> 7 | t >> 62) & 1 == 0;
    let open = e >> 6 & 1 == 1 && t >> 61 & 1 == 0;
    let (no_user, no_kernel) = ((e >> 54 | t >> 60) & 1 == 1, (e >> 53 | t >> 59) & 1 == 1);
    let state = r.sys[STATE];
    let user = who == Who::User || state & 0xc == 0;
    let shut = who != Who::System && open && state >> 22 & 1 == 1;
    let split = control >> 19 & 1 == 1 && write;
    let ok = match a {
        Access::Read if user => open,
        Access::Write if user => open && write,
        Access::Run if user => !no_user && !(split && open),
        Access::Read => !shut,
        Access::Write => write && !shut,
        Access::Run => !no_kernel && !(write && open) && !split,
    };
    if ok {
        Ok(found)
    } else {
        Err(Bad(Why::Refused, RIGHTS | l.level))
    }
}

/// AT: the PAR_EL1 value for an address. `how`: op2, plus bit 3 if PAN applies.
pub fn ask(c: &Cpu, at: u64, how: u64) -> u64 {
    const ONE: u64 = 1 << 11;
    if !c.paged() {
        return at & 0x000f_ffff_ffff_f000 | ONE;
    }
    let who = if how & 2 != 0 {
        Who::User
    } else if how & 8 != 0 {
        Who::Now
    } else {
        Who::System
    };
    match walk(c, at, Some(if how & 1 == 1 { Access::Write } else { Access::Read }), who) {
        Ok(w) => {
            let kind = get(&c.regs, MAIR_EL1) >> (8 * (w.entry >> 2 & 7)) & 255;
            w.real & 0x0000_ffff_ffff_f000 | kind << 56 | (w.entry >> 8 & 3) << 7 | ONE
        }
        Err(Bad(_, n)) => (n as u64) << 1 | ONE | 1,
    }
}
