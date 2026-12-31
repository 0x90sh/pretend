//! Infineon TriCore 1.3, 1.6 and 1.6.2, 32 bit little-endian. Depletion of the free context list
//! (trap 0x301) is raised before the call, where a processor raises it afterwards.

mod fpu;
mod lift;
mod load;
mod more;
mod regs;
#[cfg(test)]
mod tests;

use super::{mode, Arch, Family};
pub(super) use more::{context_regs, moves};
pub use more::{enter, leave};
use regs::*;
use {fpu::*, more::*};
pub(super) const LINK: u8 = a(11);
pub(super) const FLAGS: [u8; 5] = [crate::cpu::reg::FC, crate::cpu::reg::FV, SV, AV, SAV];
pub(super) use regs::PSW;
#[cfg(test)]
pub(super) use regs::{FCX, PCXI};

/// Instruction set features, bits of [`crate::cpu::Profile::feat`]; 0 enables all of them.
pub mod feat {
    pub const V13: u64 = 1;
    pub const V131: u64 = 1 << 1;
    pub const V16: u64 = 1 << 2;
    pub const V161: u64 = 1 << 3;
    pub const V162: u64 = 1 << 4;
    pub const MMU: u64 = 1 << 5;

    pub const TC1796: u64 = V13;
    pub const TC1797: u64 = V13 | V131;
    pub const TC1791: u64 = TC1797 | V16;
    pub const TC27X: u64 = TC1791 | V161;
    pub const TC37X: u64 = TC27X | V162;
}

pub const MODELS: &[(&str, u64)] = &[
    ("tc1796", feat::TC1796),
    ("tc1797", feat::TC1797),
    ("tc1791", feat::TC1791),
    ("tc27x", feat::TC27X),
    ("tc37x", feat::TC37X),
    ("any", 0),
];

pub const HERE: Option<&'static Family> = Some(&FAMILY);
pub static FAMILY: Family = Family {
    arch: Arch::Tricore,
    name64: "",
    name32: "tricore",
    regs: REGS,
    more: MORE,
    sp: a(10),
    ret: 2,
    link: a(11),
    args: &[4, 5, 6, 7],
    insn: (2, 4),
    flags: |r| psw(r) as u64,
    set_flags: |r, v| set_psw(r, v as u32),
    special,
    set_special,
    enter: |r, at| r.pc = at as u32 as u64 & !1,
    reset: |r| {
        let io = if r.mode & mode::KERNEL != 0 { 2 << 10 } else { 0 };
        set_psw(r, io | 0x380)
    },
    one: lift::one,
    funs: FUNS,
};

functions!(Arch::Tricore;
    sh sha shas sh_h sha_h lead lead_h parity popcnt bmerge bsplit shuffle crc32 turned pack unpack
    div_step div_adjust best packed extract insert divide mac
    call ret save_lower restore_lower context core_get core_set enable float float_flags);
