//! Exception entry, after "Exception Processing" in the user's manuals of the 68000, 68030, 68040
//! and 68060 and the "ColdFire Family Programr's Reference Manual".
//!
//! A faulting instruction restarts after RTE, so the frames of the 68010 to the 68040 report no
//! pending writes.

use super::unit::{walk, wrong};
use super::*;
use crate::arch::handler::{length_at, reason, What};
use crate::arch::tables::{entry, Who};
use crate::cpu::Access;

const VBR: usize = control_at(0x801);

fn number(c: &Cpu, what: What, from: u64) -> u32 {
    match what {
        What::Call => 32,
        What::Break => {
            let mut b = [0; 2];
            c.peek(from, &mut b);
            32 + (b[1] & 15) as u32
        }
        What::Line(n) => 24 + n,
        What::Fault(f) => match f {
            Fault::Page { .. } => 2,
            Fault::Align => 3,
            Fault::Divide => 5,
            Fault::Protection => 8,
            Fault::Trap(n) => n,
            _ => 4,
        },
    }
}

fn target(c: &Cpu, n: u32) -> u64 {
    let at = c.regs.sys[VBR] + 4 * n as u64;
    walk(c, at, None, Who::System).map_or(0, |w| entry(c, w.real, 4, true))
}

pub fn ready(c: &Cpu, what: What) -> bool {
    let from = c.regs.pc.wrapping_sub(if what == What::Break { 2 } else { 0 });
    target(c, number(c, what, from)) != 0
}

pub fn listens(r: &Regs, line: u32) -> bool {
    (1..8).contains(&line) && (line == 7 || line as u64 > r.sys[SR] >> 8 & 7)
}

fn size(c: &mut Cpu, from: u64, write: bool) -> u16 {
    let kinds = if write { [K::Store, K::StoreIf] } else { [K::Load, K::LoadIf] };
    let sz = c.make_block(from, 1).ok().and_then(|b| b.steps.iter().find(|s| kinds.contains(&s.op.k)).map(|s| s.op.sz));
    sz.unwrap_or(4) as u16
}

pub fn handle(c: &mut Cpu, what: What, from: u64) -> Result<(), Fault> {
    let (n, f) = (number(c, what, from), c.profile.feat);
    let (cold, m10) = (f != 0 && f & feat::M68 == 0, f == 0 || f & feat::M10 != 0);
    let (m20, m60) = (f == 0 || f & feat::M20 != 0, f & feat::M60 != 0);
    let old = get_sr(&c.regs);
    let user = old & 0x2000 == 0;
    let line = matches!(what, What::Line(_));
    let mut pc = if matches!(what, What::Fault(_)) { from } else { c.regs.pc };
    let mut more = vec![];
    let mut format = 0;
    let bad = match what {
        What::Fault(Fault::Page { at, access, .. }) => Some((at, access)),
        What::Fault(Fault::Align) => {
            let o = c.odd_access();
            Some((o.at, o.access))
        }
        _ => None,
    };
    let mut put = |v: &[u16]| more.extend(v.iter().flat_map(|v| v.to_be_bytes()));
    if let Some((at, access)) = bad {
        let write = access == Access::Write;
        let run = access == Access::Run;
        let (high, low) = ((at >> 16) as u16, at as u16);
        let space = if user { 1 } else { 5 } + run as u16;
        let bytes = if run { 2 } else { size(c, from, write) };
        // the size code 0 means a long, except on the 68060
        let sz = if m60 { bytes.trailing_zeros() as u16 } else { bytes & 3 };
        if n == 3 && m20 {
            format = 2;
            put(&[high, low])
        } else if m60 {
            format = 4;
            let why = reason(c, at, access, wrong::PAGE);
            let why = 1 << why | if why == wrong::FLAT { 1 << wrong::WRITE } else { 0 };
            let way = 1 << if write { 7 } else { 8 };
            put(&[high, low, way | sz << 5 | space, why])
        } else if f == 0 || f & feat::M40 != 0 {
            format = 7;
            let status = 0x400 | (!write as u16) << 8 | sz << 5 | space;
            put(&[high, low, status, 0, 0, 0, high, low]);
            put(&[0; 18])
        } else if m20 {
            format = 11;
            let status = if run { 0x5000 | space } else { 0x100 | (!write as u16) << 6 | sz << 4 | space };
            put(&[0, status, 0, 0, high, low]);
            put(&[0; 8]);
            put(&if run { [high, low] } else { [0, 0] });
            put(&[0; 26])
        } else if m10 {
            format = 8;
            put(&[
                (run as u16) << 13
                    | (!(write || run) as u16) << 12
                    | ((sz == 1) as u16) << 9
                    | (!write as u16) << 8
                    | space,
                high,
                low,
            ]);
            put(&[0; 22])
        } else {
            // the 68000 pushes these words before status and address
            let mut b = [0; 2];
            c.peek(from, &mut b);
            put(&[(!write as u16) << 4 | space, high, low, u16::from_be_bytes(b)])
        }
    } else if matches!(n, 5..=7) && !cold {
        pc = from + length_at(c, from) as u64;
        if m20 {
            format = 2;
            put(&[(from >> 16) as u16, from as u16])
        }
    }
    one_stack(c);
    let to = target(c, n);
    let mut new = old & sr_bits(f) & 0x1fff | 0x2000;
    if let What::Line(n) = what {
        new = new & !0x1700 | (n as u16) << 8
    }
    let master = line && old & 0x1000 != 0 && c.regs.sys[ONE_STACK] == 0;
    let push = |c: &mut Cpu, sr: u16, old: u16, format: u16, more: &[u8]| -> Result<(), Fault> {
        set_sr(&mut c.regs, sr);
        c.empty();
        let mut sp = c.regs.r[A7 as usize];
        let mut b = vec![];
        let half = |b: &mut Vec<u8>, v: u16| b.extend(v.to_be_bytes());
        if cold {
            half(&mut b, (4 + (sp as u16 & 3)) << 12 | (n as u16) << 2);
            sp &= !3
        }
        half(&mut b, old);
        half(&mut b, (pc >> 16) as u16);
        half(&mut b, pc as u16);
        if m10 && !cold {
            half(&mut b, format << 12 | (n as u16) << 2)
        }
        let b = if m10 || cold { [&b[..], more].concat() } else { [more, &b[..]].concat() };
        let sp = (sp as u32).wrapping_sub(b.len() as u32) as u64;
        c.write(sp, &b)?;
        c.regs.r[A7 as usize] = sp;
        Ok(())
    };
    if master {
        // with the master stack active, an interrupt also pushes a throwaway frame on the interrupt
        // stack
        push(c, new | 0x1000, old, format, &more)?;
        push(c, new, old | 0x2000, 1, &[])?
    } else {
        push(c, new, old, format, &more)?
    }
    c.regs.pc = to;
    Ok(())
}
