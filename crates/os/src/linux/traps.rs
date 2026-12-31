//! Faults on processors other than x86: which signal they raise, and the few cases the kernel
//! handles itself without telling the program.

use super::abi::slot;
use super::order::Words;
use super::signal::Info;
use super::Trap;
use crate::machine::Machine;
use pretend_core::arch::Arch;
use pretend_core::cpu::{Access, Fault};
use pretend_core::mem::Why;

/// `si_code` of SIGFPE: invalid, division, overflow, underflow, inexact.
const POINT: [i32; 5] = [7, 3, 4, 5, 6];

pub fn trap_of(m: &mut Machine, f: Fault) -> Trap {
    let pc = m.cpu.regs.at();
    let arch = m.cpu.regs.arch;
    let (sig, code, addr) = match f {
        Fault::Page { at, why, .. } => {
            // s390x only reports the page
            let at = if arch == Arch::S390x { at & !4095 } else { at };
            match why {
                Why::PastEnd => (7, 2, at),
                Why::Denied | Why::Guard => (11, 2, at),
                _ => (11, 1, at),
            }
        }
        Fault::Divide => (8, 1, pc),
        Fault::Overflow => (8, 2, pc),
        Fault::X87 | Fault::Simd => (8, 0, pc),
        Fault::Align => (7, 1, pc),
        Fault::Trap(n) => asked(m, n, pc),
        Fault::Outside(_) => (5, 1, pc),
        Fault::Protection if arch == Arch::Ppc => (4, 5, pc),
        Fault::Invalid | Fault::Protection | Fault::Bound => (4, 1, pc),
    };
    let no = match f {
        _ if arch != Arch::Ppc => 0,
        Fault::Page { access: Access::Run, .. } => 0x400,
        Fault::Page { .. } => 0x300,
        Fault::Align => 0x600,
        _ => 0x700,
    };
    Trap { sig, code, addr, trap: [no, 0, addr] }
}

fn asked(m: &mut Machine, n: u32, pc: u64) -> (u32, i32, u64) {
    let read = |m: &Machine, name: &str| m.cpu.regs.read_slot(slot(&m.cpu.regs, name)) as u64;
    let point = |v: u64, bits: [u32; 5]| (8, bits.iter().position(|b| v >> b & 1 != 0).map_or(14, |i| POINT[i]), pc);
    match (m.cpu.regs.arch, n) {
        (Arch::Mips, 13) => {
            let w = m.cpu.get_u32(pc).unwrap_or(0);
            match if w & 0xfc00_003f == 0xd { w >> 16 & 0x3ff } else { w >> 6 & 0x3ff } {
                7 => (8, 1, pc),
                6 => (8, 2, pc),
                _ => (5, super::KERNEL, 0),
            }
        }
        (Arch::Mips, 15) => point(read(m, "fcsr"), [16, 15, 14, 13, 12]),
        (Arch::Ppc, 0x701) => {
            let v = read(m, "fpscr");
            point(v >> 25 & v >> 3 & 0x1f, [4, 1, 3, 2, 0])
        }
        (Arch::S390x, _) => match (n & 0xff, n >> 8) {
            (7, 0) => (4, 2, pc),
            (7, x) if x & 3 != 0 => (8, 0, pc),
            (7, x) => point(x as u64, [7, 6, 5, 4, 3]),
            (0x1b, x) => (8, POINT.get((x & 15).wrapping_sub(1) as usize).copied().unwrap_or(0), pc),
            (9 | 11 | 15, _) => (8, 1, pc),
            (8, _) => (8, 2, pc),
            _ => (4, 2, pc),
        },
        _ => (5, 1, pc),
    }
}

pub fn helped(m: &mut Machine, f: Fault) -> bool {
    let pc = m.cpu.regs.at();
    if m.cpu.regs.arch != Arch::Ppc || f != Fault::Invalid {
        return false;
    }
    let Some(w) = m.cpu.get_u32(pc).ok().filter(|w| w & 0xfc1f_ffff == 0x7c1f_42a6) else { return false };
    let r = &mut m.cpu.regs;
    let v = r.read_slot(slot(r, "pvr"));
    r.write_slot(slot(r, &format!("r{}", w >> 21 & 31)), v);
    r.pc = pc + 4;
    true
}

pub fn settle(m: &mut Machine, info: &Info) {
    let at = m.cpu.regs.at();
    match m.cpu.regs.arch {
        // a fault in a delay slot repeats the branch as well
        Arch::Mips if m.cpu.regs.pc & 3 == 2 => m.cpu.regs.pc = at - 4,
        Arch::S390x if matches!(info.sig, 4 | 8) && info.code > 0 && info.value == at => {
            let mut b = [0];
            m.cpu.peek(at, &mut b);
            m.cpu.regs.pc = at + [2, 4, 4, 6][b[0] as usize >> 6]
        }
        _ => {}
    }
}
