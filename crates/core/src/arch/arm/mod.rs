//! 32-bit ARM: A32, T32 and T16 up to ARMv8, VFP, Advanced SIMD and cryptography, after the "ARM
//! Architecture Reference Manual" (DDI 0406, DDI 0487) and the "Armv8-M Architecture Reference
//! Manual" (DDI 0553).
//!
//! r15 is never stored in the register file: reads of it become constants, and bit 0 of the engine's
//! pc is the T bit.

mod a32;
mod emit;
mod fp;
mod handler;
mod neon;
mod regions;
mod regs;
mod simd;
mod sys;
pub mod system;
mod tables;
pub use handler::{address, back_m, frame, handle, handle_m, is_back, listens, ready, way_m, why};
pub use sys::{numbered, returns, IPSR};
pub const VTOR: u16 = sys::sp::VTOR;
pub use tables::{uneven, walk};
mod t32;
#[cfg(test)]
mod test;

use super::tables::{as_before, as_user};
use super::{mode, Arch, Family, Slot};
use crate::cpu::{reg::*, Regs};
use crate::ir::*;
use crate::lift::{Done, Lifter};

/// Missing features, as bits of [`crate::cpu::Profile::feat`]. 0 is everything up to ARMv8.
pub mod feat {
    pub const NO_V5: u64 = 1;
    pub const NO_V7: u64 = 2;
    pub const NO_FP: u64 = 4;
    pub const REGIONS: u64 = 8;
}

/// Bits of `Regs::mode` that describe the machine. They never change while it runs, so they may be
/// above the bits that decoded code is looked up by.
pub mod kind {
    pub const M: u16 = 1 << 12;
    /// Instructions are big-endian too, as before ARMv6 (BE32).
    pub const BE32: u16 = 1 << 13;
}

/// Address of the last exclusive load and the value read. All bits set means no reservation.
const RES: u8 = X0;
const RES_V: u8 = X0 + 1;
const GE: u8 = X0 + 2;
const FPF: u8 = X0 + 3;
const TLS: u8 = X0 + 4;
const QF: u8 = X0 + 5;

const TB: u8 = T0 + 14;
const TC: u8 = T0 + 13;

const SHORT: u8 = 241;

/// Decodes the IT state from the private bits of the mode into the format of the program status
/// register. 0 is outside of a block, 1 to 240 are the eight condition pairs times the 30 possible
/// masks, and [`SHORT`] and above are for short vectors.
fn it_of(own: u8) -> u8 {
    match own {
        0 | SHORT => 0,
        1..=240 => {
            let (pair, end) = ((own - 1) / 30, (own - 1) % 30);
            pair << 5 | (end / 15) << 4 | (end % 15 + 1)
        }
        _ => (own - SHORT - 1) << 4 | 8,
    }
}

fn own_of(it: u8, short: bool) -> Option<u8> {
    Some(match (it & 15, short) {
        (0, false) => 0,
        (0, true) => SHORT,
        (n, false) => 1 + (it >> 5) * 30 + (it >> 4 & 1) * 15 + n - 1,
        (8, true) if it >> 4 < 14 => SHORT + 1 + (it >> 4),
        _ => return None,
    })
}

fn own(m: u16) -> u8 {
    (m / mode::OWN) as u8
}

fn with_own(m: u16, own: u8) -> u16 {
    m & !(255 * mode::OWN) | own as u16 * mode::OWN
}

fn is_short(m: u16) -> bool {
    own(m) >= SHORT
}

fn it_next(m: u16) -> u16 {
    let it = it_of(own(m));
    let next = if it & 7 == 0 { 0 } else { it & 0xe0 | it << 1 & 0x1f };
    with_own(m, own_of(next, is_short(m)).unwrap())
}

pub const HERE: Option<&'static Family> = Some(&FAMILY);
pub static FAMILY: Family = Family {
    arch: Arch::Arm,
    name64: "",
    name32: "arm",
    regs: regs::REGS,
    more: regs::MORE,
    sp: 13,
    ret: 0,
    link: 14,
    args: &[0, 1, 2, 3],
    insn: (2, 4),
    flags: psr,
    set_flags: set_psr,
    special: sys::special,
    set_special: sys::set_special,
    enter: |r, at| {
        r.pc = at as u32 as u64 | (r.mode & kind::M != 0) as u64;
        r.mode = with_own(r.mode, if is_short(r.mode) { SHORT } else { 0 })
    },
    reset: sys::reset,
    one,
    funs: FUNS,
};

fn psr(r: &Regs) -> u64 {
    let g = |i: u8| r.r[i as usize];
    let it = it_of(own(r.mode)) as u64;
    let v = g(FN) << 31
        | g(FZ) << 30
        | g(FC) << 29
        | g(FV) << 28
        | g(QF) << 27
        | (it & 3) << 25
        | g(GE) << 16
        | (it >> 2) << 10;
    if r.mode & kind::M != 0 {
        return v | (r.pc & 1) << 24 | r.sys[sys::IPSR];
    }
    v | ((r.mode & mode::BIG) as u64) << 9 | (r.pc & 1) << 5 | r.sys[sys::CTRL]
}

fn set_apsr(r: &mut Regs, v: u64) {
    for (i, f) in [FV, FC, FZ, FN].into_iter().enumerate() {
        r.r[f as usize] = v >> (28 + i) & 1
    }
    r.r[QF as usize] = v >> 27 & 1;
    r.r[GE as usize] = v >> 16 & 15;
}

fn set_psr(r: &mut Regs, v: u64) {
    set_apsr(r, v);
    set_it(r, v);
    if r.mode & kind::M != 0 {
        sys::set_ipsr(r, v & 0x1ff);
        return;
    }
    r.pc = r.pc & !1 | v >> 5 & 1;
    r.sys[sys::CTRL] = v & sys::CTRL_BITS;
    sys::mode_bits(r, v);
}

fn set_it(r: &mut Regs, v: u64) {
    let it = (v >> 10 << 2 & 0xfc | v >> 25 & 3) as u8;
    let s = is_short(r.mode);
    r.mode = with_own(r.mode, own_of(it, s).or(own_of(it, false)).unwrap())
}

use emit::*;
use fp::*;
use simd::*;
use sys::*;
functions!(Arch::Arm;
    rbit sat_reg dsat par sel usad8 sxtb16 crc
    exc_ret cp_read cp_write cp_system cp_time as_user as_before cp_wide psr_low psr_write psr_bank spsr_read spsr_write cps_do ret_do rfe_do srs_do
    ldm_user stm_user m_read m_write m_cps m_bxns
    fp_on fpscr_read fpscr_write fp_sys f_two f_short f_cmp f_rint f_to_int f_from_int f_js f_change f_fill v_multi
    n_three n_long n_narrow n_one n_mix n_table n_floats n_float n_change n_dot n_complex n_halves n_hash n_mem);

struct Cx<'a> {
    l: &'a mut Lifter,
    at: u64,
    t: u64,
    len: u64,
    cond: u8,
    c: u8,
    it: bool,
    first: bool,
    before: u16,
}

impl Cx<'_> {
    fn read_as(&mut self, m: u16) {
        self.l.mode = m;
        self.l.movi(T0, 0)
    }
}

fn one(l: &mut Lifter, at: u64, n: usize) -> (u8, Done) {
    let (t, big, before) = (at & 1, l.mode & kind::BE32 != 0, l.mode);
    let half = |b: &[u8]| if big { u16::from_be_bytes([b[0], b[1]]) } else { u16::from_le_bytes([b[0], b[1]]) } as u32;
    if before & kind::M != 0 && t == 0 {
        l.raise(1);
        return (2, Done::Break);
    }
    let (h, h2) = (half(&l.raw), half(&l.raw[2..]));
    let first = l.ops.is_empty();
    let mut x = Cx { l, at: at & !1, t, len: 4, cond: 14, c: ZERO, it: false, first, before };
    let wide = t == 0 || h >= 0xe800;
    if wide && n < 4 {
        return (4, Done::NoRule);
    }
    if t == 0 {
        return (4, x.a32(if big { h << 16 | h2 } else { h2 << 16 | h }));
    }
    x.len = if wide { 4 } else { 2 };
    let it = it_of(own(before));
    if it != 0 {
        x.it = true;
        x.read_as(it_next(before));
        // BKPT is unconditional even inside an IT block
        if h >> 8 != 0xbe {
            x.when(it >> 4)
        }
    }
    let done = if wide { x.t32(h << 16 | h2) } else { x.t16(h) };
    if matches!(done, Done::Alone) {
        x.l.mode = before
    }
    (x.len as u8, done)
}
