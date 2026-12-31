//! Exception entry and return, chapter B1 of the ARMv7 manuals: a banked mode with its own stack for
//! A and R, a frame on the current stack for M.

use super::sys::*;
use super::{fpscr, kind, psr, set_apsr, set_fpscr, set_it};
use crate::arch::handler::{reason, word_at, What};
use crate::arch::Slot;
use crate::cpu::{Access, Cpu, Fault, Regs, V};

fn base(r: &Regs) -> u64 {
    if word(r, SCTLR_AT) >> 13 & 1 == 1 {
        0xffff_0000
    } else {
        word(r, VBAR_AT)
    }
}

pub fn ready(r: &Regs) -> bool {
    base(r) != 0
}

pub fn listens(r: &Regs, line: u32) -> bool {
    if r.mode & kind::M != 0 {
        // priorities are not implemented, so handlers do not interrupt each other
        return (14..512).contains(&line) && r.sys[IPSR] == 0 && !masked(r);
    }
    line < 2 && r.sys[CTRL] >> (7 - line) & 1 == 0
}

pub fn handle(c: &mut Cpu, what: What, from: u64) -> Result<(), Fault> {
    const ABORT: u64 = 0x17;
    let small = if thumb(&c.regs) { 2 } else { 4 };
    let long = word(&c.regs, TTBCR_AT) >> 31 == 1;
    let next = c.regs.arch.code_at(c.regs.pc);
    let mut way = match what {
        What::Call => (8, 0x13, next),
        What::Line(0) => (0x18, 0x12, next + 4),
        What::Line(_) => (0x1c, 0x11, next + 4),
        What::Break => (0xc, ABORT, from + 4),
        What::Fault(_) => (4, 0x1b, from + small),
    };
    let why = match what {
        What::Break => Some((from, Access::Run, if long { 0x22 } else { 2 })),
        What::Fault(Fault::Page { at, access, .. }) => {
            Some((at, access, reason(c, at, access, if long { 15 } else { 13 })))
        }
        What::Fault(Fault::Align) => {
            let o = c.odd_access();
            Some((o.at, o.access, if long { 0x21 } else { 1 }))
        }
        _ => None,
    };
    if let Some((at, access, n)) = why {
        let n = n as u64;
        let mut status = if long { n | 1 << 9 } else { n & 15 | (n >> 4 & 1) << 10 };
        let (i, k) = if access == Access::Run { (IFSR_AT, IFAR_AT) } else { (DFSR_AT, DFAR_AT) };
        if access == Access::Write {
            status |= 1 << 11
        }
        way = if access == Access::Run { (0xc, ABORT, from + 4) } else { (0x10, ABORT, from + 8) };
        (c.regs.sys[i], c.regs.sys[k]) = (status, at)
    }
    let (to, m, back) = way;
    let (before, old, control) = (rights(&c.regs), psr(&c.regs), word(&c.regs, SCTLR_AT));
    let mut new = old & !(0x0700_fc00 | 1 << 9 | 1 << 5 | 31) | m | 1 << 7;
    new |= (control >> 25 & 1) << 9 | (control >> 30 & 1) << 5;
    new |= if to >= 0xc { 1 << 8 } else { 0 } | if to == 0x1c { 1 << 6 } else { 0 };
    if control >> 23 & 1 == 0 && c.profile.feat & super::feat::NO_V7 == 0 {
        new |= 1 << 22
    }
    let r = &mut c.regs;
    whole_psr(r, new);
    set_saved(r, old);
    r.r[14] = back as u32 as u64;
    let to = base(r).wrapping_add(to) as u32 as u64;
    r.write_slot(Slot::Pc, (to | control >> 30 & 1) as u128);
    crossed(c, before);
    Ok(())
}

fn thumb(r: &Regs) -> bool {
    r.pc & 1 == 1
}

// System registers at fixed addresses. The program may have mapped plain memory there.
const VTOR: u64 = 0xe000_ed08;
const SHCSR: u64 = 0xe000_ed24;
const CFSR: u64 = 0xe000_ed28;
const HFSR: u64 = 0xe000_ed2c;

fn masked(r: &Regs) -> bool {
    (r.sys[M_REG + PRIMASK] | r.sys[M_REG + FAULTMASK]) & 1 == 1
}

fn table(c: &mut Cpu) -> u64 {
    match word_at(c, VTOR) {
        0 => c.regs.sys[M_TABLE],
        v => v as u64 & !127,
    }
}

pub fn why(what: What) -> u32 {
    match what {
        What::Fault(Fault::Align) => 1 << 24,
        What::Fault(Fault::Divide) => 1 << 25,
        What::Fault(_) => 1 << 16,
        _ => 0,
    }
}

fn number(c: &mut Cpu, what: What) -> u64 {
    match what {
        What::Call => return 11,
        What::Line(n) => return n as u64,
        What::Break => return 3,
        What::Fault(_) => {}
    }
    // a usage fault escalates to a hard fault unless it is enabled in SHCSR
    let on = word_at(c, SHCSR) >> 18 & 1 == 1 && !masked(&c.regs);
    if on {
        6
    } else {
        3
    }
}

pub fn address(c: &mut Cpu, n: u64) -> u64 {
    let at = table(c) + 4 * n;
    let v = word_at(c, at);
    let v = if c.regs.big() { v.swap_bytes() } else { v };
    if v & 1 == 1 && v != !0 {
        v as u64
    } else {
        0
    }
}

pub fn way_m(c: &mut Cpu, what: What) -> Option<u64> {
    let n = number(c, what);
    Some(address(c, n)).filter(|a| *a != 0 && !(n == 3 && c.regs.sys[IPSR] == 3))
}

pub fn handle_m(c: &mut Cpu, what: What, from: u64) -> Result<(), Fault> {
    let (n, why) = (number(c, what), why(what));
    let to = address(c, n);
    let back = if matches!(what, What::Call | What::Line(_)) { c.regs.arch.code_at(c.regs.pc) } else { from };
    frame(c, n, to, back)?;
    let mut note = |at: u64, v: u32| {
        let v = v | word_at(c, at);
        c.poke(at, &v.to_le_bytes());
    };
    if why != 0 {
        note(CFSR, why)
    }
    if n == 3 {
        note(HFSR, 1 << 30)
    }
    Ok(())
}

pub fn frame(c: &mut Cpu, n: u64, to: u64, back: u64) -> Result<(), Fault> {
    let r = &c.regs;
    let (state, floats) = (psr(r), r.sys[M_REG + CONTROL] & 4 != 0);
    let size = if floats { 0x68 } else { 0x20 };
    // the frame is 8-byte aligned, and the stacked xPSR records whether padding was added
    let free = r.r[13] >> 2 & 1;
    let sp = (r.r[13].wrapping_sub(size) as u32 & !7) as u64;
    let psp = on_psp(r);
    if sp < r.sys[M_REG + MSPLIM + psp as usize] {
        return Err(Fault::Page { at: sp, access: Access::Write, why: crate::mem::Why::Refused });
    }
    let mut frame: Vec<u32> = [0, 1, 2, 3, 12, 14].into_iter().map(|i| r.r[i] as u32).collect();
    frame.extend([back as u32, (state & !(1 << 9) | free << 9) as u32]);
    if floats {
        frame.extend((0..16).map(|i| (r.v[i / 4].0[i % 4 / 2] >> (32 * (i % 2))) as u32).chain([fpscr(r) as u32, 0]))
    }
    let big = r.big();
    let bytes: Vec<u8> = frame.iter().flat_map(|v| if big { v.to_be_bytes() } else { v.to_le_bytes() }).collect();
    c.write(sp, &bytes)?;
    let r = &mut c.regs;
    let link = 0xffff_ffe1 | (!floats as u64) << 4 | ((r.sys[IPSR] == 0) as u64) << 3 | (psp as u64) << 2;
    r.r[13] = sp;
    m_change(r, |r| {
        r.sys[IPSR] = n;
        r.sys[M_REG + CONTROL] &= !6
    });
    r.r[14] = link;
    set_it(r, 0);
    r.write_slot(Slot::Pc, to as u128);
    Ok(())
}

pub fn is_back(r: &Regs, at: u64) -> bool {
    r.mode & kind::M != 0 && r.sys[M_OWN] != 0 && at >> 5 == 0x7ff_ffff
}

pub fn back_m(c: &mut Cpu) -> Result<(), Fault> {
    let (link, r) = (c.regs.pc, &c.regs);
    let (floats, thread, psp) = (link >> 4 & 1 == 0, link >> 3 & 1 == 1, link >> 2 & 1 == 1);
    if r.sys[IPSR] == 0 || !thread && psp {
        return Err(Fault::Invalid);
    }
    let sp = if psp { r.sys[M_SP + 1] } else { r.r[13] };
    let size = if floats { 0x68 } else { 0x20 };
    let mut b = [0; 0x68];
    c.read(sp, &mut b[..size])?;
    let big = c.regs.big();
    let word = |i: usize| {
        let b = b[4 * i..4 * i + 4].try_into().unwrap();
        (if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }) as u64
    };
    let (pc, state) = (word(6), word(7));
    if thread != (state & 0x1ff == 0) {
        return Err(Fault::Invalid);
    }
    let r = &mut c.regs;
    for (k, i) in [0, 1, 2, 3, 12, 14].into_iter().enumerate() {
        r.r[i] = word(k)
    }
    if floats {
        for i in 0..16 {
            let (V(v), s) = (&mut r.v[i / 4], 32 * (i % 2));
            v[i % 4 / 2] = v[i % 4 / 2] & !(0xffff_ffff << s) | word(8 + i) << s
        }
        set_fpscr(r, word(24));
    }
    *m_sp(r, psp as usize) = sp + size as u64 + (state >> 9 & 1) * 4;
    m_change(r, |r| {
        r.sys[IPSR] = state & 0x1ff;
        let control = &mut r.sys[M_REG + CONTROL];
        *control = *control & !6 | (psp as u64) << 1 | (floats as u64) << 2
    });
    r.sys[M_REG + FAULTMASK] = 0;
    set_apsr(r, state);
    r.r[super::RES as usize] = !0;
    r.write_slot(Slot::Pc, (pc | 1) as u128);
    set_it(r, state);
    Ok(())
}
