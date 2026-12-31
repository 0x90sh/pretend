//! Exception entry to EL1, "AArch64 Exceptions" in chapter D of the manual.

use super::sys::*;
use crate::arch::handler::{reason, word_at, What};
use crate::arch::tables::RIGHTS;
use crate::cpu::{Access, Cpu, Fault, Regs};

pub fn ready(r: &Regs) -> bool {
    get(r, VBAR_EL1) != 0
}

/// 0 IRQ, 1 FIQ, 2 SError.
pub fn listens(r: &Regs, line: u32) -> bool {
    line < 3 && r.sys[STATE] >> [7, 6, 8][line as usize] & 1 == 0
}

pub fn handle(c: &mut Cpu, what: What, from: u64) -> Result<(), Fault> {
    let level = (c.regs.sys[STATE] >> 2 & 3).min(1) as u32;
    let word = word_at(c, from);
    let mut far = None;
    let (class, more) = match what {
        What::Call => (0x15, word >> 5 & 0xffff),
        What::Break => (0x3c, word >> 5 & 0xffff),
        What::Line(_) => (0, 0),
        What::Fault(f) => match f {
            Fault::Page { at, access, .. } => {
                far = Some(at);
                let n = reason(c, at, access, RIGHTS | 3) as u32;
                (if access == Access::Run { 0x20 } else { 0x24 } + level, n | ((access == Access::Write) as u32) << 6)
            }
            Fault::Align => {
                let o = c.odd_access();
                far = Some(o.at);
                if o.access == Access::Run {
                    (0x22, 0)
                } else {
                    (0x24 + level, 0x21 | ((o.access == Access::Write) as u32) << 6)
                }
            }
            _ => (0, 0),
        },
    };
    let back = if matches!(what, What::Call | What::Line(_)) { c.regs.pc } else { from };
    let r = &mut c.regs;
    let kind = if let What::Line(n) = what {
        0x80 * (n as u64 + 1)
    } else {
        keep(r, ESR_EL1, (class << 26 | 1 << 25 | more) as u64);
        0
    };
    if let Some(at) = far {
        keep(r, FAR_EL1, at)
    }
    let state = super::flags(r) | r.sys[STATE];
    keep(r, SPSR_EL1, state);
    keep(r, ELR_EL1, back);
    let side = if level == 0 { 0x400 } else { (state & 1) * 0x200 };
    let control = get(r, SCTLR_EL1);
    let pan = if control >> 23 & 1 == 0 { 1 << 22 } else { state & 1 << 22 };
    let new = 0x3c5 | pan | state & 1 << 24 | (control >> 44 & 1) << 12;
    r.pc = (get(r, VBAR_EL1) & !0x7ff) + side + kind;
    go_to(c, new);
    Ok(())
}
