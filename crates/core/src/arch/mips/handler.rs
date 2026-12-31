//! Exception entry, "Interrupts and Exceptions" in volume III of the manual.

use super::cp0::*;
use super::tables::{change, size, writable, REFILL};
use super::*;
use crate::arch::handler::{reason, word_at, What};
use crate::arch::SET_MODE;
use crate::mem::X;

const BD: u64 = 1 << 31;

fn code(c: &mut Cpu, what: What) -> (u8, Option<u64>) {
    match what {
        What::Line(_) => (0, None),
        What::Call => (8, None),
        What::Break => (9, None),
        What::Fault(Fault::Page { at, access, .. }) => (reason(c, at, access, 4), Some(at)),
        What::Fault(Fault::Align) => {
            let o = c.odd_access();
            (4 + (o.access == Access::Write) as u8, Some(o.at))
        }
        What::Fault(Fault::Overflow) => (12, None),
        What::Fault(Fault::Trap(n)) => (n as u8 & 31, None),
        What::Fault(_) => (10, None),
    }
}

fn place(r: &Regs, what: What, code: u8, at: Option<u64>) -> u64 {
    let (status, cause, control) = (r.sys[STATUS], r.sys[CAUSE], r.sys[INT_CTL]);
    let start = status >> 22 & 1 == 1;
    let far = match what {
        What::Line(n) if cause >> 23 & 1 == 1 => 0x200 + if start { 0 } else { n as u64 * (control & 0x3e0) },
        _ if code & REFILL == 0 || status & st::EXL != 0 => 0x180,
        _ => at.filter(|at| r.bits == 64 && status >> [5, 6, 7, 7][(at >> 62) as usize] & 1 == 1).map_or(0, |_| 0x80),
    };
    let base = if start { 0xbfc0_0200 } else { r.sys[EBASE] as u32 & !0xfff } as i32 as i64 as u64;
    out(r, base + far)
}

pub fn ready(c: &mut Cpu, what: What) -> bool {
    let (n, at) = code(c, what);
    let to = place(&c.regs, what, n, at);
    let status = c.regs.sys[STATUS];
    c.regs.sys[STATUS] |= st::EXL;
    let found = c.regs.sys[MACHINE] != 0
        && walk(c, to, Some(Access::Run)).is_ok_and(|f| c.mem.prot(f.real).is_some_and(|p| p & X != 0));
    c.regs.sys[STATUS] = status;
    found
}

pub fn listens(r: &Regs, line: u32) -> bool {
    let s = r.sys[STATUS];
    line < 8 && s & (st::IE | st::EXL | st::ERL) == st::IE && s >> (8 + line) & 1 == 1
}

/// The microMIPS or MIPS16e jump whose delay slot is at `at`. It can be 2 or 4 bytes long, so there
/// may be two candidates.
fn jump_before(c: &mut Cpu, at: u64) -> Option<u64> {
    let mode = c.regs.mode;
    c.regs.mode &= !(mode::DELAY | own::FORBID);
    let mut one = |n: u64| {
        let from = at.wrapping_sub(n);
        let b = c.make_block(from, 1).ok()?;
        let waits = b.steps.last().is_some_and(|s| s.op.v == SET_MODE && s.op.imm as u16 & mode::DELAY != 0);
        (waits && b.len as u64 == n).then_some(from)
    };
    let both = (one(2), one(4));
    c.regs.mode = mode;
    match both {
        (a, None) | (None, a) => a,
        _ => None,
    }
}

pub fn handle(c: &mut Cpu, what: What, from: u64) -> Result<(), Fault> {
    let (n, at) = code(c, what);
    let to = place(&c.regs, what, n, at);
    let pc = c.regs.pc;
    let here = if matches!(what, What::Call | What::Break) { from } else { pc };
    let slot = if here & 1 == 0 { here & 2 != 0 } else { c.regs.mode & mode::DELAY != 0 };
    let back = match (slot, here & 1) {
        (false, _) => here,
        (true, 0) => (here & !2).wrapping_sub(4),
        _ => jump_before(c, here).ok_or(Fault::Invalid)?,
    };
    let word = word_at(c, back);
    let r = &mut c.regs;
    let (s, mut cause) = (r.sys[STATUS], r.sys[CAUSE] & !(3 << 28 | 0x7c) | (n as u64 & 31) << 2);
    if s & st::EXL == 0 {
        cause = cause & !BD | if slot { BD } else { 0 };
        r.sys[EPC] = out(r, back)
    }
    if n == 11 && r.mode & own::NO_FP != 0 {
        let word = if r.big() { word.swap_bytes() } else { word };
        let system = r.mode & mode::KERNEL == 0 && if back & 1 == 0 { word >> 26 == 0x10 } else { word >> 26 == 0 };
        cause |= (!system as u64) << 28
    }
    if let What::Line(n) = what {
        cause = cause & !0xfc00 | 1 << (8 + n)
    }
    r.sys[CAUSE] = cause;
    if let Some(at) = at {
        r.sys[BAD_ADDRESS] = out(r, at);
        if !matches!(n, 4 | 5) {
            let bits = size(c.profile.feat & feat::R6 != 0);
            let (page, wide) = (at >> 13, bits - 13);
            let r = &mut c.regs;
            r.sys[CONTEXT] = r.sys[CONTEXT] & !0x7f_ffff | (page & 0x7_ffff) << 4;
            r.sys[X_CONTEXT] =
                r.sys[X_CONTEXT] & !((64u64 << wide) - 1) | (at >> 62) << (wide + 4) | (page & (1 << wide) - 1) << 4;
        }
    }
    let new = writable(c.profile.feat & feat::R6 != 0);
    change(c, |r, _| {
        if let Some(at) = at.filter(|_| !matches!(n, 4 | 5)) {
            r.sys[ENTRY_HI] = r.sys[ENTRY_HI] & 0xff | at & new & !0x1fff
        }
        r.sys[STATUS] |= st::EXL;
        sync(r)
    });
    (FAMILY.enter)(&mut c.regs, to);
    Ok(())
}
