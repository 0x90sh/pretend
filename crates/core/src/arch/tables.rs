//! Page table walks: the parts shared by all architectures. x86 has its own in [`crate::x86sys`].

use super::{arm, arm64, m68k, mips, ppc, riscv, s390x, sparc, Arch};
use crate::cpu::{Access, Cpu, Fault};
use crate::ir::Op;
use crate::mem::Why;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Who {
    Now,
    User,
    System,
}

pub struct Found {
    pub real: u64,
    pub entry: u64,
    /// Bits the processor sets in the entry: address, size in bytes, mask.
    pub mark: Option<(u64, u8, u64)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bad(pub Why, pub u8);
pub type Walk = Result<Found, Bad>;

pub fn walk(c: &Cpu, at: u64, access: Option<Access>, who: Who) -> Walk {
    match c.regs.arch {
        Arch::Arm64 => arm64::walk(c, at, access, who),
        Arch::Arm => arm::walk(c, at, access, who),
        Arch::Riscv => riscv::walk(c, at, access),
        Arch::M68k => m68k::walk(c, at, access, who),
        Arch::Sparc => sparc::walk(c, at, access, who),
        Arch::S390x => s390x::walk(c, at, access, who),
        Arch::Mips => mips::walk(c, at, access),
        Arch::Ppc => ppc::walk(c, at, access),
        _ => Ok(Found { real: at, entry: 0, mark: None }),
    }
}

pub fn place(c: &mut Cpu, at: u64, access: Access) -> Result<u64, Fault> {
    let who = if c.outside.as_user.is_some() && access != Access::Run { Who::User } else { Who::Now };
    let w = match c.regs.arch {
        Arch::M68k => m68k::used(c, at, access, who),
        _ => walk(c, at, Some(access), who),
    };
    match w {
        Ok(w) => {
            if let Some((at, n, bits)) = w.mark {
                crate::x86sys::set_bits(c, at, n, bits)
            }
            Ok(w.real)
        }
        Err(Bad(why, _)) => {
            if c.outside.as_user.is_none() {
                c.outside.space = 0
            }
            without(c);
            Err(Fault::Page { at, access, why })
        }
    }
}

pub fn noted(c: &mut Cpu, at: u64, access: Access) {
    match c.regs.arch {
        Arch::Sparc => sparc::noted(c, at, access, c.outside.space),
        Arch::S390x => s390x::noted(c, at, access),
        _ => {}
    }
}

pub const PART: u64 = 32;
pub fn uneven(c: &Cpu, at: u64) -> bool {
    match c.regs.arch {
        Arch::Arm => arm::uneven(c, at),
        Arch::S390x => s390x::uneven(&c.regs, at),
        _ => false,
    }
}

pub fn goes_on(c: &mut Cpu, at: u64, access: Access) -> bool {
    c.regs.arch == Arch::Sparc && sparc::goes_on(c, at, access)
}

pub fn entry(c: &Cpu, at: u64, n: usize, big: bool) -> u64 {
    let mut b = [0; 8];
    c.mem.peek(at, &mut b[..n]);
    let v = u64::from_le_bytes(b);
    if big {
        v.swap_bytes() >> (64 - 8 * n)
    } else {
        v
    }
}

pub struct Long {
    pub at: u64,
    pub bits: u32,
    pub page: u32,
    pub table: u64,
    pub out: u32,
    pub big: bool,
}

pub struct Leaf {
    pub real: u64,
    pub entry: u64,
    /// Attributes of all table levels combined; a right removed at one level stays removed.
    pub tables: u64,
    pub level: u8,
}

const ADDR: u64 = 0x0000_ffff_ffff_f000;
pub const SIZE: u8 = 0;
pub const NOTHING: u8 = 4;
pub const UNUSED: u8 = 8;
pub const RIGHTS: u8 = 12;

pub fn long(c: &Cpu, l: Long) -> Result<Leaf, Bad> {
    let step = l.page - 3;
    let levels = (l.bits - l.page).div_ceil(step);
    let v = l.at & (u64::MAX >> (64 - l.bits));
    let first = l.bits - l.page - step * (levels - 1);
    let mut table = l.table & (ADDR | 0xffe) & !((8u64 << first) - 1);
    let (mut tables, mut level) = (0, 4 - levels);
    loop {
        let shift = l.page + step * (3 - level);
        let e = entry(c, table + (v >> shift & ((1 << step) - 1)) * 8, 8, l.big);
        let bad = |kind| Err(Bad(Why::Missing, kind | level as u8));
        let leaf = if level == 3 { e & 3 == 3 } else { e & 3 == 1 && (level == 2 || level == 1 && l.page == 12) };
        if !leaf && (e & 3 != 3 || level == 3) {
            return bad(NOTHING);
        }
        if (e & ADDR) >> l.out != 0 {
            return bad(SIZE);
        }
        if !leaf {
            tables |= e;
            table = e & ADDR & !((1 << l.page) - 1);
            level += 1;
            continue;
        }
        if e >> 10 & 1 == 0 {
            return bad(UNUSED);
        }
        let low = (1u64 << shift) - 1;
        return Ok(Leaf { real: e & ADDR & !low | v & low, entry: e, tables, level: level as u8 });
    }
}

pub unsafe fn as_user(c: &mut Cpu, o: &Op) -> bool {
    with_rights(c, c.regs.r[o.a as usize]);
    false
}

pub unsafe fn as_before(c: &mut Cpu, _: &Op) -> bool {
    without(c);
    false
}

pub fn with_rights(c: &mut Cpu, at: u64) {
    if c.paged() {
        c.outside.as_user = Some(at);
        c.forget_page(at);
        c.forget_page(at.wrapping_add(16))
    }
}

pub fn without(c: &mut Cpu) {
    if let Some(at) = c.outside.as_user.take() {
        c.forget_page(at);
        c.forget_page(at.wrapping_add(16))
    }
}

pub unsafe fn forget(c: &mut Cpu, _: &Op) -> bool {
    if c.paged() {
        c.flush()
    }
    false
}
