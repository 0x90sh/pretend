//! Every x87 instruction is a single [`Help::X87`] numbered by its opcode, because nearly all of
//! them change the register stack and the status word together.

use super::{Done, Lifter};
use crate::cpu::reg::*;
use crate::ir::Help;
use crate::x87::{NOTES, WAITS};
use iced_x86::{Instruction, MemorySize, Mnemonic as M, OpKind, Register};

fn opcode(b: &[u8], bits: u32) -> Option<(u8, u8)> {
    let i = b.iter().position(|v| {
        !(matches!(v, 0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3) || bits == 64 && v & 0xf0 == 0x40)
    })?;
    match b[i] {
        0x9b => Some((0x9b, 0)),
        0xd8..=0xdf if i < 14 => Some((b[i], b[i + 1])),
        _ => None,
    }
}

pub fn lift(l: &mut Lifter, i: &Instruction, next: u64) -> Option<Done> {
    let (first, second) = opcode(&l.raw, l.bits)?;
    let m = i.mnemonic();
    // these do not check for a pending exception
    let quiet = matches!(
        m,
        M::Fnstcw | M::Fnstsw | M::Fnstenv | M::Fnsave | M::Fnclex | M::Fninit | M::Fneni | M::Fndisi | M::Fnsetpm
    );
    let control = quiet || matches!(m, M::Wait | M::Fldcw | M::Fldenv | M::Frstor);
    let pc = next.wrapping_sub(i.len() as u64);
    let pc = if l.bits == 64 { pc } else { pc as u32 as u64 };
    let mut imm = (pc as i64) << 16;
    if first != 0x9b {
        imm |= (first as i64 & 7) << 8 | second as i64
    }
    imm |= if quiet { 0 } else { WAITS } | if control { 0 } else { NOTES };
    let (mut at, mut seg, mut sz) = (ZERO, ZERO, 0);
    if (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory) {
        at = l.addr_reg(i);
        seg = l.seg(i.memory_segment());
        sz = match i.memory_size() {
            MemorySize::FpuEnv14 | MemorySize::FpuState94 => 2,
            MemorySize::FpuEnv28 | MemorySize::FpuState108 => 4,
            _ => 0,
        };
    }
    let d = if m == M::Fnstsw && at == ZERO { RAX } else { ZERO };
    let locked =
        l.bits == 32 && l.mode & crate::arch::mode::KERNEL == 0 && at != ZERO && i.memory_segment() == Register::CS;
    l.help(Help::X87, sz, d, at, seg, imm).c = locked as u8;
    Some(Done::Next)
}
