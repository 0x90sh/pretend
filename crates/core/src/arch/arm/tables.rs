//! Page tables, "Virtual Memory System Architecture" in chapters B3 and G5 of the manuals: the long
//! LPAE descriptors, the short ones since ARMv6 and the older format.

use super::sys::*;
use super::{feat, regions};
use crate::arch::tables::{entry, long, Bad, Found, Long, Walk, Who, NOTHING, RIGHTS};
use crate::cpu::{Access, Cpu};
use crate::mem::Why;

struct Rights {
    kernel: (bool, bool),
    user: (bool, bool),
    no_kernel: bool,
    no_user: bool,
}

type Page = (Found, Option<Rights>, u8);

pub fn walk(c: &Cpu, at: u64, access: Option<Access>, who: Who) -> Walk {
    if c.profile.feat & feat::REGIONS != 0 {
        return regions::walk(c, at, access, who);
    }
    let r = &c.regs;
    let (at, control) = (at as u32 as u64, word(r, SCTLR_AT));
    let (found, rights, bad) =
        if word(r, TTBCR_AT) >> 31 == 1 { wide(c, at, control)? } else { narrow(c, at, control)? };
    let (Some(a), Some(p)) = (access, rights) else { return Ok(found) };
    let user = who == Who::User || r.sys[CTRL] & 31 == 0x10;
    let shut = who != Who::System && p.user.0 && r.sys[CTRL] >> 22 & 1 == 1;
    // WXN: writable pages never execute. UWXN: pages writable by user code do not execute in the
    // kernel
    let (split, apart) = (control >> 19 & 1 == 1, control >> 20 & 1 == 1);
    let ok = match a {
        Access::Read if user => p.user.0,
        Access::Write if user => p.user.1,
        Access::Run if user => p.user.0 && !p.no_user && !(split && p.user.1),
        Access::Read => p.kernel.0 && !shut,
        Access::Write => p.kernel.1 && !shut,
        Access::Run => p.kernel.0 && !p.no_kernel && !(split && p.kernel.1) && !(apart && p.user.1),
    };
    if ok {
        Ok(found)
    } else {
        Err(Bad(Why::Refused, bad))
    }
}

pub fn uneven(c: &Cpu, at: u64) -> bool {
    c.profile.feat & feat::REGIONS != 0 && regions::uneven(&c.regs, at)
}

fn wide(c: &Cpu, at: u64, control: u64) -> Result<Page, Bad> {
    let all = word(&c.regs, TTBCR_AT);
    let (low, high) = (all as u32 & 7, all as u32 >> 16 & 7);
    let (zeros, ones) = (at >> (32 - low) == 0, at >> (32 - high) == (1 << high) - 1);
    let first = if low == 0 && high > 0 { !ones } else { zeros };
    let (i, bits, off) = if first { (TTBR0_AT, 32 - low, 7) } else { (TTBR1_AT, 32 - high, 23) };
    if !first && !ones || all >> off & 1 == 1 {
        return Err(Bad(Why::Missing, NOTHING | 1));
    }
    let l =
        long(c, Long { at, bits, page: 12, table: c.regs.sys[i] & 0xff_ffff_ffff, out: 40, big: control & EE != 0 })?;
    let (e, t) = (l.entry, l.tables);
    let write = (e >> 7 | t >> 62) & 1 == 0;
    let open = e >> 6 & 1 == 1 && t >> 61 & 1 == 0;
    let never = (e >> 54 | t >> 60) & 1 == 1;
    let rights = Rights {
        kernel: (true, write),
        user: (open, open && write),
        no_kernel: never || (e >> 53 | t >> 59) & 1 == 1,
        no_user: never,
    };
    Ok((Found { real: l.real, entry: e, mark: None }, Some(rights), RIGHTS | l.level))
}

fn narrow(c: &Cpu, at: u64, control: u64) -> Result<Page, Bad> {
    let (r, big) = (&c.regs, control & EE != 0);
    let all = word(r, TTBCR_AT);
    let n = all as u32 & 7;
    let first = at >> (32 - n) == 0;
    if all >> if first { 4 } else { 5 } & 1 == 1 {
        return Err(Bad(Why::Missing, 5));
    }
    let n = if first { n } else { 0 };
    let table = word(r, if first { TTBR0_AT } else { TTBR1_AT }) & !((1 << (14 - n)) - 1);
    let e = entry(c, table + (at >> 20 & ((1 << (12 - n)) - 1)) * 4, 4, big);
    let old = before_v6(c, control);
    if e & 3 == 0 || old && e & 3 == 3 {
        return Err(Bad(Why::Missing, 5));
    }
    let within = |e: u64, bits: u32| e >> bits << bits | at & ((1 << bits) - 1);
    let three = |e: u64, from: u32, last: u32| e >> from & 3 | (e >> last & 1) << 2;
    let mut domain = e >> 5 & 15;
    // supersections have extra address bits in the entry and no domain
    let large = !old && e & 2 != 0 && e >> 18 & 1 == 1;
    if large {
        domain = 0
    }
    let (real, last, ap, never, no_kernel, level) = if e & 3 == 1 {
        let e2 = entry(c, (e & !0x3ff) + (at >> 12 & 255) * 4, 4, big);
        let real = within(e2, if e2 & 3 == 1 { 16 } else { 12 });
        let (ap, never) = match (e2 & 3, old) {
            (0, _) => return Err(Bad(Why::Missing, 7)),
            // before ARMv6 every quarter of a page has its own rights
            (1, true) => (e2 >> (4 + 2 * (at >> 14 & 3)) & 3, false),
            (2, true) => (e2 >> (4 + 2 * (at >> 10 & 3)) & 3, false),
            (_, true) => (e2 >> 4 & 3, false),
            (1, _) => (three(e2, 4, 9), e2 >> 15 & 1 == 1),
            _ => (three(e2, 4, 9), e2 & 1 == 1),
        };
        (real, e2, ap, never, !old && e >> 2 & 1 == 1, 2)
    } else if old {
        (within(e, 20), e, e >> 10 & 3, false, false, 1)
    } else {
        let real = if large { within(e, 24) | (e >> 20 & 15) << 32 | (e >> 5 & 15) << 36 } else { within(e, 20) };
        (real, e, three(e, 10, 15), e >> 4 & 1 == 1, e & 1 == 1, 1)
    };
    let found = Found { real, entry: last | (large as u64) << 32, mark: None };
    let kind = |n: u8| if level == 1 { n } else { n + 2 };
    match word(r, DACR_AT) >> (2 * domain) & 3 {
        1 => {}
        3 => return Ok((found, None, 0)),
        _ => return Err(Bad(Why::Refused, kind(9))),
    }
    // with the access flag enabled, AP[0] marks a page as used
    let marks = !old && control >> 29 & 1 == 1;
    if marks && ap & 1 == 0 {
        return Err(Bad(Why::Missing, if level == 1 { 3 } else { 6 }));
    }
    let (kernel, user) = match ap {
        0 if old => ((control >> 8 & 3 != 0, false), (control >> 9 & 1 == 1, false)),
        1 => ((true, true), (false, false)),
        2 => ((true, true), (true, false)),
        3 => ((true, true), (true, true)),
        5 => ((true, false), (false, false)),
        6 | 7 => ((true, false), (true, false)),
        _ => ((false, false), (false, false)),
    };
    Ok((found, Some(Rights { kernel, user, no_kernel: never || no_kernel, no_user: never }), kind(13)))
}

fn before_v6(c: &Cpu, control: u64) -> bool {
    match word(&c.regs, MIDR_AT) >> 16 & 15 {
        0..=6 => true,
        _ => c.profile.feat & feat::NO_V7 != 0 && control >> 23 & 1 == 0,
    }
}

/// The PAR value for an address. `how`: bit 0 write, bit 1 unprivileged.
pub fn ask(c: &Cpu, at: u64, how: u64) -> u64 {
    if !c.paged() {
        return at & !0xfff;
    }
    let long = word(&c.regs, TTBCR_AT) >> 31 == 1;
    let who = if how & 2 != 0 { Who::User } else { Who::System };
    match walk(c, at, Some(if how & 1 == 1 { Access::Write } else { Access::Read }), who) {
        Ok(w) if long => w.real & 0xff_ffff_f000 | 1 << 11 | 1 << 9 | (w.entry >> 8 & 3) << 7,
        Ok(w) if w.entry >> 32 != 0 => w.real & 0xff00_0000 | (w.real >> 32) << 16 | 2,
        Ok(w) => w.real & 0xffff_f000,
        Err(Bad(_, n)) if long => (n as u64) << 1 | 1 << 11 | 1,
        Err(Bad(_, n)) => (n as u64) << 1 | 1,
    }
}
