//! Interruptions, chapter 6 of "z/Architecture Principles of Operation" (SA22-7832): supervisor
//! calls, program interruptions and external interruptions by code. I/O interruptions are not
//! implemented.

use super::unit::{changed, number_at, put, view};
use super::*;
use crate::arch::handler::What;
use crate::arch::tables::entry;
use crate::x86sys::SHUTDOWN;

/// Address of the old PSW for each kind. The new one is 80h after it.
const EXTERNAL: u64 = 0x130;
const CALLS: u64 = 0x140;
const PROGRAM: u64 = 0x150;

fn new(c: &Cpu, class: u64) -> (u64, u64) {
    let at = c.regs.sys[PREFIX] + class + 0x80;
    (entry(c, at, 8, true), entry(c, at + 8, 8, true))
}

pub fn ready(c: &Cpu, what: What) -> bool {
    let class = match what {
        What::Call => CALLS,
        What::Line(_) => EXTERNAL,
        _ => PROGRAM,
    };
    new(c, class) != (0, 0)
}

pub fn listens(r: &Regs, line: u32) -> bool {
    let bit = match line {
        0x40 => 0x40,
        0x1004 => 0x800,
        0x1005 => 0x400,
        0x1200 => 0x8000,
        0x1201 => 0x4000,
        0x1202 => 0x2000,
        0x1406 => 0x10,
        0x2401 | 0x2603 => 0x200,
        _ => 0,
    };
    r.sys[PSW] >> 56 & 1 == 1 && r.sys[0] & bit == bit
}

fn code(c: &Cpu, at: u64) -> Option<[u8; 6]> {
    let mut b = [0; 6];
    for i in 0..3 {
        match c.runs_at(at + 2 * i as u64) {
            Some(real) => _ = c.mem.peek(real, &mut b[2 * i..2 * i + 2]),
            None if i == 0 => return None,
            None => {}
        }
    }
    Some(b)
}

pub fn handle(c: &mut Cpu, what: What, from: u64) -> Result<(), Fault> {
    let (before, old, mut to) = (view(&c.regs), psw(&c.regs), c.regs.pc);
    let b = code(c, from);
    let len = b.map_or(2, |b| [2, 4, 4, 6][b[0] as usize >> 6]);
    let mut ok = true;
    let class = match what {
        What::Call => {
            ok &= put(c, 0x88, len << 16 | c.regs.r[SVC as usize] & 255, 4);
            CALLS
        }
        What::Line(n) => {
            ok &= put(c, 0x80, n as u64, 8);
            EXTERNAL
        }
        What::Break | What::Fault(_) => {
            let n = match what {
                What::Fault(Fault::Trap(n)) => n,
                What::Fault(Fault::Page { at, access, .. }) => number_at(c, at, access).0,
                What::Fault(Fault::Protection) => 2,
                What::Fault(Fault::Align) => 6,
                What::Fault(Fault::Overflow) => 8,
                What::Fault(Fault::Divide) => 9,
                _ => 1,
            };
            let (n, more) = (n & 255, n as u64 >> 8);
            to = if matches!(n, 0x10 | 0x11 | 0x38..=0x3b) { from } else { from.wrapping_add(len) & mask_of(c) };
            ok &= put(c, 0x8c, len << 16 | n as u64, 4);
            if matches!(n, 7 | 0x1b) {
                ok &= put(c, 0x90, more, 4)
            }
            if let (0x40, Some(b)) = (n, b) {
                let (base, d) = (b[2] >> 4, number(&b[2..4]) & 0xfff);
                ok &= put(c, 0x94, b[1] as u64, 2);
                ok &= put(c, 0xb0, if base == 0 { d } else { place(c, base, d as i64) }, 8)
            }
            PROGRAM
        }
    };
    ok &= put(c, class, old, 8);
    ok &= put(c, class + 8, to, 8);
    let (w, at) = new(c, class);
    if !ok || !sound(w, at) {
        // an invalid new PSW would cause the same interruption again without end
        return Err(Fault::Trap(SHUTDOWN));
    }
    set_psw(&mut c.regs, w);
    c.regs.pc = at;
    changed(c, before);
    Ok(())
}
