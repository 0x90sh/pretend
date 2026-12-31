//! 64-bit address translation: the segment lookaside buffer with the hashed page table, and the
//! radix trees, after "Power ISA" 3.0 C Book III, chapter 5. The machine is its own hypervisor and
//! only uses the tables of partition 0.

use super::tables::*;
use super::*;
use crate::arch::tables::{entry, forget, Bad, Found, Walk};
use crate::mem::Why;

const UPRT: u64 = 1 << 22;
const HR: u64 = 1 << 20;
const CONFIG: u8 = 12;
const R: u64 = 1 << 8;
const C: u64 = 1 << 7;
const V: u64 = 1 << 27;

fn mask(bits: u32) -> u64 {
    (1 << bits) - 1
}

fn missing(n: u8) -> Walk {
    Err(Bad(Why::Missing, n))
}

pub fn walk(c: &Cpu, at: u64, access: Option<Access>) -> Walk {
    let r = &c.regs;
    if unit(c) == feat::HASHED {
        return hashed(c, at, access, own(r, 25), false);
    }
    let table = own(r, 464) & 0x0fff_ffff_ffff_f000;
    let (first, second) = (entry(c, table, 8, true), entry(c, table + 8, 8, true));
    let how = own(r, 318);
    if first >> 63 != how >> 20 & 1 {
        return refused(CONFIG);
    }
    match how & (HR | UPRT) {
        0 => hashed(c, at, access, first, true),
        UPRT => Err(Bad(Why::Unmapped, 0)),
        _ => tree(c, at, access, second),
    }
}

fn tree(c: &Cpu, at: u64, access: Option<Access>, processes: u64) -> Walk {
    // the two highest bits select the quadrant, of which the middle two belong to the guest in
    // LPIDR, which can be this machine itself
    let (which, id) = (at >> 62, own(&c.regs, 48) & 0xf_ffff);
    if matches!(which, 1 | 2) && own(&c.regs, 319) != 0 {
        return Err(Bad(Why::Unmapped, 0));
    }
    let id = if which < 2 { id } else { 0 };
    if id >> (8 + (processes & 31)) != 0 {
        return refused(CONFIG);
    }
    let mut e = entry(c, (processes & 0x0fff_ffff_ffff_f000) + id * 16, 8, true);
    let mut left = 31 + ((e >> 61 & 3) << 3 | e >> 5 & 7) as u32;
    if left > 62 || at << 2 >> 2 >> left != 0 {
        return missing(SEGMENT | NO_BIT);
    }
    let mut place;
    loop {
        let bits = e as u32 & 31;
        if bits < 5 || bits + 12 > left {
            return refused(CONFIG);
        }
        left -= bits;
        place = (e & 0x0fff_ffff_ffff_ff00) + (at >> left & mask(bits)) * 8;
        e = entry(c, place, 8, true);
        match e >> 62 {
            0 | 1 => return missing(NOTHING),
            2 => {}
            _ => break,
        }
    }
    let inside = mask(left);
    let real = e & 0x01ff_ffff_ffff_f000 & !inside | at & inside;
    let need = match access {
        None => return super::tables::real(real),
        Some(Access::Read) => 6,
        Some(Access::Write) => 2,
        Some(Access::Run) => 1,
    };
    if e >> 3 & 1 == 1 && c.regs.mode & mode::KERNEL == 0 {
        return refused(RIGHTS);
    }
    if e & need == 0 || need == 1 && e >> 4 & 3 == 2 {
        return refused(if need == 1 { NO_CODE } else { RIGHTS });
    }
    found(real, e, place, access)
}

fn found(real: u64, e: u64, place: u64, access: Option<Access>) -> Walk {
    let new = R | if access == Some(Access::Write) { C } else { 0 };
    Ok(Found { real, entry: e, mark: (e & new != new).then_some((place, 8, new.swap_bytes())) })
}

fn inside(s: u64) -> u32 {
    if s >> 62 & 1 == 1 {
        40
    } else {
        28
    }
}

fn segment(c: &Cpu, at: u64) -> Option<usize> {
    c.regs.maps.all().iter().position(|e| e[0] & V != 0 && (e[0] ^ at) >> inside(e[1]) == 0)
}

fn size(base: u32, hi: u64, lo: u64) -> Option<u32> {
    let how = lo >> 12 & 0xff;
    match base {
        12 if hi & 4 == 0 => Some(12),
        _ if hi & 4 == 0 => None,
        12 if how & 15 == 7 => Some(16),
        12 if how == 0x38 => Some(24),
        16 if how & 15 == 1 => Some(16),
        16 if how == 8 => Some(24),
        24 if how == 0 => Some(24),
        34 if how == 3 => Some(34),
        _ => None,
    }
}

fn hashed(c: &Cpu, at: u64, access: Option<Access>, table: u64, new: bool) -> Walk {
    let Some(i) = segment(c, at) else { return missing(SEGMENT | NO_BIT) };
    let s = c.regs.maps.get(i)[1];
    let (run, user) = (access == Some(Access::Run), c.regs.mode & mode::KERNEL == 0);
    if run && s >> 9 & 1 == 1 {
        return refused(NO_CODE);
    }
    let base = match (s >> 8 & 1, s >> 4 & 3) {
        (0, _) => 12,
        (_, 0) => 24,
        (_, 1) => 16,
        (_, 3) => 34,
        _ => return refused(CONFIG),
    };
    let (bits, id, inner) = (inside(s), s >> 12 & mask(50), at & mask(inside(s)));
    let long = (id & !mask(bits - 28)) << 5 | inner >> 23;
    let hash = if bits == 28 { id } else { id >> 12 ^ id >> 12 << 25 } ^ inner >> base;
    let few = if base > 23 { mask(base - 23) } else { 0 };
    for (hash, second) in [(hash, 0), (!hash, 2)] {
        let group = (table & 0x0fff_ffff_fffc_0000) + ((hash & mask(39) & mask(11 + (table as u32 & 31))) << 7);
        for i in 0..8 {
            let (place, hi) = (group + 16 * i, entry(c, group + 16 * i, 8, true));
            if hi & 3 != second | 1 || (hi >> 7 & mask(55) ^ long) & !few != 0 {
                continue;
            }
            let lo = entry(c, place + 8, 8, true);
            // version 3.0 moved the segment size to the lower word
            if (if new { lo >> 58 } else { hi >> 62 }) & 3 != s >> 62 {
                continue;
            }
            let Some(page) = size(base, hi, lo) else { continue };
            let real =
                lo & if new { 0x01ff_ffff_ffff_f000 } else { 0x0fff_ffff_ffff_f000 } & !mask(page) | at & mask(page);
            let Some(what) = access else { return super::tables::real(real) };
            let key = s >> if user { 10 } else { 11 } & 1 == 1;
            let may = match (key, lo >> 63 << 2 | lo & 3) {
                (true, 0 | 6) => false,
                (_, 3 | 6) | (true, 1) => what != Access::Write,
                (_, 0..=2) => true,
                _ => false,
            };
            if !may {
                return refused(RIGHTS);
            }
            if run && lo & 12 != 0 {
                return refused(NO_CODE);
            }
            return found(real, lo, place + 8, access);
        }
    }
    missing(NOTHING)
}

pub unsafe fn slb(c: &mut Cpu, o: &Op) -> bool {
    let (at, i) = (reg!(c, o.a), (reg!(c, o.a) & 0xfff) as usize);
    let many = if unit(c) == feat::HASHED { 64 } else { 32 };
    match o.imm & 0xffff {
        402 if i < many => {
            let e = [at & !mask(27), reg!(c, o.b), 0, 0];
            c.regs.maps.set(i, e)
        }
        434 | 466 => {
            if let Some(i) = segment(c, at) {
                empty(c, i)
            }
        }
        498 => {
            for i in 0..c.regs.maps.all().len() {
                let class = c.regs.maps.get(i)[1] >> 7 & 1 == 1;
                let gone = match o.imm >> 16 {
                    3 => class,
                    4 => true,
                    7 => false,
                    _ => i != 0,
                };
                if gone {
                    empty(c, i)
                }
            }
        }
        what @ (915 | 851) => {
            reg!(c, o.d) = if i < many { c.regs.maps.get(i)[(what == 851) as usize] } else { 0 };
            return false;
        }
        979 => {
            let e = segment(c, at).map(|i| c.regs.maps.get(i)[1]);
            reg!(c, o.d) = e.unwrap_or(0);
            c.regs.r[T0 as usize] = e.is_some() as u64;
            return false;
        }
        _ => {}
    }
    forget(c, o)
}

fn empty(c: &mut Cpu, i: usize) {
    let mut e = c.regs.maps.get(i);
    e[0] &= !V;
    c.regs.maps.set(i, e)
}
