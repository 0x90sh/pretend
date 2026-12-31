//! Trap entry, chapter 7 of "The SPARC Architecture Manual" Version 8 and Version 9, with the global
//! registers of "UltraSPARC Architecture 2005". Interrupts have the levels 1 to 15.

use super::state::{v9, *};
use super::*;
use crate::arch::handler::What;
use crate::x86sys::SHUTDOWN;

fn number(r: &Regs, what: What) -> u32 {
    let of = |old: u32, new: u32| if v9(r) { new } else { old };
    match what {
        What::Line(n) => of(0x10, 0x40) + n,
        What::Fault(Fault::Trap(n)) => n,
        What::Fault(Fault::Page { access: Access::Run, .. }) => of(1, 8),
        What::Fault(Fault::Page { .. }) => of(9, 0x30),
        What::Fault(Fault::Align) => of(7, 0x34),
        What::Fault(Fault::Protection) => of(3, 0x11),
        What::Fault(Fault::Divide) => of(0x2a, 0x28),
        _ => of(2, 0x10),
    }
}

pub fn ready(r: &Regs) -> bool {
    if v9(r) {
        r.sys[TBA] != 0
    } else {
        r.sys[TBR] >> 12 != 0
    }
}

pub fn listens(r: &Regs, line: u32) -> bool {
    let s = &r.sys;
    let (on, least) = if v9(r) { (s[PSTATE] & ps::IE != 0, s[PIL]) } else { (s[PSR] & psr::ET != 0, s[PSR] >> 8 & 15) };
    on && (1..16).contains(&line) && (line as u64 > least || line == 15 && !v9(r))
}

pub fn handle(c: &mut Cpu, what: What) -> Result<(), Fault> {
    let sun4v = c.profile.feat & feat::SUN4V != 0;
    let r = &mut c.regs;
    let (n, before) = (number(r, what), r.mode);
    let (pc, npc, now) = (r.pc & !3, special(r, NPC), r.sys[CWP] as usize);
    if v9(r) {
        // the last trap level is reserved for resets, as are the trap numbers below 8
        let up = r.sys[TL];
        if up >= 4 || n < 8 {
            return Err(Fault::Trap(SHUTDOWN));
        }
        let p = r.sys[PSTATE];
        let gl = r.sys[GL];
        let status = (if sun4v { gl << 40 } else { 0 }) | flags(r) << 32 | r.sys[ASI] << 24 | p << 8 | now as u64;
        r.sys[TL] += 1;
        let l = level(r);
        (r.sys[l], r.sys[l + 1], r.sys[l + 2], r.sys[l + 3]) = (pc, npc, status, n as u64);
        let order = if p & ps::TLE != 0 { ps::TLE | ps::CLE } else { 0 };
        set_pstate(r, order | ps::PEF | ps::PRIV | if sun4v { 0 } else { ps::AG }, sun4v);
        if sun4v {
            set_special(r, F_GL, gl + 1)
        }
        // window trap handlers run in the window that the trap is about
        let to = match n {
            0x24 => 1,
            0x80..=0xbf => r.sys[CANSAVE] as isize + 2,
            0xc0..=0xff => -1,
            _ => 0,
        };
        switch(r, ahead(r, now, to));
        r.pc = r.sys[TBA] | ((up > 0) as u64) << 14 | (n as u64) << 5
    } else {
        let p = r.sys[PSR];
        if p & psr::ET == 0 {
            return Err(Fault::Trap(SHUTDOWN));
        }
        switch(r, ahead(r, now, 1));
        (r.r[gpr(17) as usize], r.r[gpr(18) as usize]) = (pc, npc);
        r.sys[PSR] = p & !(psr::ET | psr::PS) | psr::S | if p & psr::S != 0 { psr::PS } else { 0 };
        r.sys[TBR] = r.sys[TBR] & 0xffff_f000 | (n as u64) << 4;
        r.pc = r.sys[TBR];
        sync(r)
    }
    unit::other_rights(c, before);
    Ok(())
}
