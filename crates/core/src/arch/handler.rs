//! Delivery of exceptions to the handlers of the program itself, as used by kernels and firmware.
//! x86 has its own in [`crate::x86sys`].

use super::{arm, arm64, m68k, mips, ppc, riscv, s390x, sparc, Arch};
use crate::cpu::{Access, Cpu, Fault, Regs};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum What {
    Call,
    Break,
    Fault(Fault),
    Line(u32),
}

pub fn ready(c: &mut Cpu, what: What) -> bool {
    match c.regs.arch {
        Arch::Arm64 => arm64::ready(&c.regs),
        Arch::Arm if c.regs.mode & arm::kind::M != 0 => arm::way_m(c, what).is_some(),
        Arch::Arm => arm::ready(&c.regs),
        Arch::Riscv => riscv::ready(&c.regs),
        Arch::M68k => m68k::ready(c, what),
        Arch::Sparc => sparc::ready(&c.regs),
        Arch::S390x => s390x::ready(c, what),
        Arch::Mips => mips::ready(c, what),
        Arch::Ppc => ppc::ready(c, what),
        _ => false,
    }
}

pub fn listens(r: &Regs, line: u32) -> bool {
    match r.arch {
        Arch::Arm64 => arm64::listens(r, line),
        Arch::Arm => arm::listens(r, line),
        Arch::Riscv => riscv::listens(r, line),
        Arch::M68k => m68k::listens(r, line),
        Arch::Sparc => sparc::listens(r, line),
        Arch::S390x => s390x::listens(r, line),
        Arch::Mips => mips::listens(r, line),
        Arch::Ppc => ppc::listens(r, line),
        _ => false,
    }
}

/// Enters the handler for the instruction at `from`, with `regs.pc` already at the next one. The
/// state is unchanged on failure.
pub fn enter(c: &mut Cpu, what: What, from: u64) -> Result<(), Fault> {
    let old = c.regs.clone();
    let done = match c.regs.arch {
        Arch::Arm64 => arm64::handle(c, what, from),
        Arch::Arm if c.regs.mode & arm::kind::M != 0 => arm::handle_m(c, what, from),
        Arch::Arm => arm::handle(c, what, from),
        Arch::Riscv => riscv::handle(c, what, from),
        Arch::M68k => m68k::handle(c, what, from),
        Arch::Sparc => sparc::handle(c, what),
        Arch::S390x => s390x::handle(c, what, from),
        Arch::Mips => mips::handle(c, what, from),
        Arch::Ppc => ppc::handle(c, what, from),
        _ => Err(Fault::Invalid),
    };
    if done.is_err() {
        c.regs = old;
        if c.paged() {
            c.empty()
        }
    }
    done
}

pub fn reason(c: &Cpu, at: u64, access: Access, rights: u8) -> u8 {
    use super::tables::{walk, Bad, Who};
    let one = |who| walk(c, at, Some(access), who).err().map(|Bad(_, n)| n);
    one(Who::Now).or_else(|| one(Who::User)).unwrap_or(rights)
}

pub(super) fn length_at(c: &mut Cpu, at: u64) -> u32 {
    c.make_block(at, 1).ok().and_then(|b| b.marks.first().map(|m| (m.len - b.extra) as u32)).unwrap_or(0)
}

pub(super) fn word_at(c: &mut Cpu, at: u64) -> u32 {
    let mut b = [0; 4];
    c.peek(at, &mut b);
    u32::from_le_bytes(b)
}
