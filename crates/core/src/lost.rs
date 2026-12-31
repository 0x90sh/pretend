//! Examines an instruction again after a fault, so that these checks cost nothing on the normal
//! path.

use crate::arch::Arch;
use crate::cpu::{reg, Access, Cpu, Exit, Fault};
use crate::mem::Why;
use iced_x86::{Decoder, Instruction, Mnemonic as M, OpKind, Register};

fn look(c: &Cpu, pc: u64) -> Instruction {
    let mut b = [0; 15];
    let n = c.peek(pc, &mut b);
    Decoder::with_ip(c.regs.bits, &b[..n], pc, 0).decode()
}

/// Whether the instruction at `regs.pc` accesses `at` through the stack segment, where a
/// non-canonical address raises a different exception.
pub fn uses_stack(c: &Cpu, at: u64) -> bool {
    let i = look(c, c.regs.pc);
    let base = matches!(i.memory_base(), Register::RSP | Register::ESP | Register::RBP | Register::EBP);
    let stack = if c.regs.bits == 64 {
        base && !matches!(i.memory_segment(), Register::FS | Register::GS)
    } else {
        i.memory_segment() == Register::SS
    };
    let near = at.wrapping_sub(c.regs.r[reg::RSP as usize]).wrapping_add(0x1_0100) < 0x2_0200
        || matches!(i.mnemonic(), M::Leave | M::Enter);
    near && matches!(i.mnemonic(), M::Push | M::Pop | M::Call | M::Ret | M::Leave | M::Enter | M::Pushfq | M::Popfq)
        || i.op_kinds().any(|k| k == OpKind::Memory) && stack
}

/// Whether the instruction loads SS. The processor then holds back the single-step trap for one
/// instruction, so that SS and the stack pointer can change together.
pub fn holds_step(c: &Cpu, pc: u64) -> bool {
    if c.regs.arch != Arch::X86 {
        return false;
    }
    let i = look(c, pc);
    if matches!(i.mnemonic(), M::Sysret | M::Sysretq) {
        return true;
    }
    matches!(i.mnemonic(), M::Mov | M::Pop)
        && i.op_count() > 0
        && i.op0_kind() == OpKind::Register
        && i.op0_register() == Register::SS
}

impl Cpu {
    /// What ends a run at a used-up budget or without code at `regs.pc`. A jump to a non-canonical
    /// address faults at the jump itself, which then has not happened.
    #[cold]
    pub(crate) fn nowhere(&mut self, f: Option<Fault>) -> Exit {
        let to = self.regs.pc;
        let from = std::mem::take(&mut self.from);
        let bad = self.regs.arch == Arch::X86 && self.regs.bits == 64 && !crate::x86sys::canonical(&self.regs, to);
        if from != 0 && bad && self.take_back(from, to) {
            return Exit::Fault(Fault::Page { at: to, access: Access::Run, why: Why::NonCanonical });
        }
        match f {
            Some(_) if self.icount < self.limit && self.point_at(to) => Exit::Fault(Fault::Trap(1)),
            Some(_) if self.code.breaks.contains(&self.regs.arch.code_at(to)) => Exit::Break,
            Some(f) if self.icount < self.limit => Exit::Fault(f),
            _ => Exit::Limit,
        }
    }

    fn take_back(&mut self, from: u64, to: u64) -> bool {
        let i = look(self, from);
        let sp = self.regs.r[reg::RSP as usize];
        let old = match i.mnemonic() {
            M::Ret => sp.wrapping_sub(8 + if i.op_count() == 1 { i.immediate16() as u64 } else { 0 }),
            M::Jmp if i.is_jmp_near_indirect() => sp,
            _ => return false,
        };
        let r = &self.regs;
        let place = match i.mnemonic() {
            M::Ret => Some(old),
            _ if i.op0_kind() == OpKind::Memory => i.virtual_address(0, 0, |x, _, _| {
                Some(match x {
                    Register::FS => r.r[reg::FSB as usize],
                    Register::GS => r.r[reg::GSB as usize],
                    x if x.is_segment_register() => 0,
                    Register::RSP => old,
                    x => {
                        let v = r.r[x.full_register() as usize - Register::RAX as usize];
                        if x.size() == 4 {
                            v as u32 as u64
                        } else {
                            v
                        }
                    }
                })
            }),
            _ => None,
        };
        let had = match place {
            Some(p) => {
                let mut b = [0; 8];
                self.peek(p, &mut b);
                u64::from_le_bytes(b)
            }
            None if i.op0_register() == Register::RSP => old,
            None => r.r[i.op0_register().full_register() as usize - Register::RAX as usize],
        };
        if had != to || self.icount == 0 {
            return false;
        }
        self.regs.r[reg::RSP as usize] = old;
        self.regs.pc = from;
        self.icount -= 1;
        true
    }
}
