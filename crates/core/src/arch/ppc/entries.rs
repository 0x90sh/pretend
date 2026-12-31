//! Software-managed TLBs of the 403, 405, 440, 460, e500 and e500mc, after their core manuals.
//!
//! The 440 and e500 always translate and start with an entry for their boot page. Here addresses
//! stay untranslated until an entry covers the running code, or until a context synchronizing
//! instruction follows a valid entry.

use super::tables::*;
use super::*;
use crate::arch::tables::{forget, Bad, Walk};
use crate::mem::Why;

const BIG: usize = 512;
const MAS: [u16; 8] = [624, 625, 626, 627, 628, 0, 630, 944];

struct Entry {
    valid: bool,
    at: u64,
    real: u64,
    inside: u64,
    space: bool,
    pid: u64,
    little: bool,
    rights: [u64; 2],
}

fn read(c: &Cpu, e: [u64; 4]) -> Entry {
    let size = |n: u64| (1u64 << (10 + 2 * n)) - 1;
    match unit(c) {
        feat::E440 => Entry {
            valid: e[0] >> 9 & 1 == 1,
            at: e[0] & 0xffff_fc00,
            real: (e[1] & 15) << 32 | e[1] & 0xffff_fc00,
            inside: size(e[0] >> 4 & 15),
            space: e[0] >> 8 & 1 == 1,
            pid: e[3],
            little: e[2] >> 7 & 1 == 1,
            rights: [e[2] >> 3 & 7, e[2] & 7],
        },
        feat::E500 => {
            let bits = |x: u64, w: u64, r: u64| (e[2] >> x & 1) << 2 | (e[2] >> w & 1) << 1 | e[2] >> r & 1;
            Entry {
                valid: e[0] >> 31 == 1,
                at: e[1] & 0xffff_f000,
                real: (e[3] & 15) << 32 | e[2] & 0xffff_f000,
                inside: size(e[0] >> 8 & 15),
                space: e[0] >> 12 & 1 == 1,
                pid: e[0] >> 16 & 0xfff,
                little: e[1] & 1 == 1,
                rights: [bits(5, 3, 1), bits(4, 2, 0)],
            }
        }
        _ => Entry {
            valid: e[0] >> 6 & 1 == 1,
            at: e[0] & 0xffff_fc00,
            real: e[1] & 0xffff_fc00,
            inside: size(e[0] >> 7 & 7),
            space: false,
            pid: e[2],
            little: e[0] >> 5 & 1 == 1,
            rights: [1 | (e[1] >> 9 & 1) << 2 | (e[1] >> 8 & 1) << 1; 2],
        },
    }
}

impl Entry {
    fn has(&self, at: u64, space: bool, pids: &[u64]) -> bool {
        self.valid
            && (self.at ^ at) & 0xffff_ffff & !self.inside == 0
            && self.space == space
            && (self.pid == 0 || pids.contains(&self.pid))
    }

    fn found(&self, c: &Cpu, at: u64) -> Walk {
        if self.inside < 0xfff || self.little == c.regs.big() {
            return Err(Bad(Why::Unmapped, 0));
        }
        real(self.real & !self.inside | at & self.inside)
    }
}

/// The entry that matches an address. The manuals leave multiple matches undefined, here the first
/// one wins.
fn find(c: &Cpu, at: u64, space: bool, pids: &[u64]) -> Option<(usize, Entry)> {
    let all = c.regs.maps.all();
    let small = if unit(c) == feat::E500 { (at as usize >> 12 & 127) * 4 } else { 0 };
    let numbers = if unit(c) == feat::E500 {
        (small..small + 4).chain(BIG..all.len().max(BIG))
    } else {
        (0..all.len()).chain(0..0)
    };
    numbers.filter(|i| *i < all.len()).map(|i| (i, read(c, all[i]))).find(|(_, e)| e.has(at, space, pids))
}

fn pids(c: &Cpu) -> [u64; 3] {
    let r = &c.regs;
    match unit(c) {
        feat::E440 => [own(r, 48) & 0xff; 3],
        feat::E500 => [48, 633, 634].map(|n| own(r, n) & 0xfff),
        _ => [own(r, 945) & 0xff; 3],
    }
}

pub fn walk(c: &Cpu, at: u64, access: Option<Access>, space: bool) -> Walk {
    let Some((_, e)) = find(c, at, space, &pids(c)) else { return Err(Bad(Why::Missing, NO_ENTRY | NO_BIT)) };
    let has = e.rights[(c.regs.mode & mode::KERNEL != 0) as usize];
    if needs(access) & !has != 0 {
        refused(STORAGE | NO_BIT)
    } else {
        e.found(c, at)
    }
}

fn needs(access: Option<Access>) -> u64 {
    match access {
        None => 0,
        Some(Access::Read) => 1,
        Some(Access::Write) => 2,
        Some(Access::Run) => 4,
    }
}

pub fn zones(c: &Cpu, at: u64, access: Option<Access>) -> Walk {
    let Some((i, e)) = find(c, at, false, &pids(c)) else { return Err(Bad(Why::Missing, NO_ENTRY | NO_BIT)) };
    let user = c.regs.mode & mode::KERNEL == 0;
    let zone = own(&c.regs, 944) >> (30 - 2 * (c.regs.maps.get(i)[1] >> 4 & 15)) & 3;
    if zone == 0 && user && access.is_some() {
        return refused(STORAGE | 9);
    }
    let free = zone == 3 || zone == 2 && !user;
    if !free && needs(access) & !e.rights[0] != 0 {
        refused(STORAGE | NO_BIT)
    } else {
        e.found(c, at)
    }
}

pub fn begin(c: &mut Cpu, sure: bool) {
    if !matches!(unit(c), feat::E440 | feat::E500) || c.regs.sys[ON] != 0 || c.regs.sys[MACHINE] == 0 {
        return;
    }
    let runs = |c: &Cpu| {
        walk(c, c.regs.pc, Some(Access::Run), c.regs.sys[MSR_AT] & IR != 0)
            .is_ok_and(|f| f.real as u32 == c.regs.pc as u32)
    };
    let due = if sure { c.regs.maps.all().iter().any(|e| read(c, *e).valid) } else { runs(c) };
    if due {
        c.regs.sys[ON] = 1;
        c.regs.mode |= mode::PAGED;
        c.flush()
    }
}

pub unsafe fn settle(c: &mut Cpu, _: &Op) -> bool {
    begin(c, true);
    false
}

pub unsafe fn tlb_get(c: &mut Cpu, o: &Op) -> bool {
    let e = c.regs.maps.get(reg!(c, o.a) as usize & 63);
    let small = unit(c) == feat::ZONES;
    if o.imm == 0 {
        let (n, pid) = if small { (945, e[2]) } else { (946, own(&c.regs, 946) & !0xff | e[3]) };
        put(&mut c.regs, n, pid);
        if small {
            forget(c, o);
        }
    }
    reg!(c, o.d) = e[o.imm as usize & 3];
    false
}

pub unsafe fn tlb_put(c: &mut Cpu, o: &Op) -> bool {
    let (i, v) = (reg!(c, o.a) as usize & 63, reg!(c, o.b));
    let mut e = c.regs.maps.get(i);
    let small = unit(c) == feat::ZONES;
    match (small, o.imm) {
        (true, 0) => (e[0], e[2]) = (v & 0xffff_fff0, own(&c.regs, 945) & 0xff),
        (false, 0) => (e[0], e[3]) = (v & 0xffff_fff0, own(&c.regs, 946) & 0xff),
        (true, _) => e[1] = v & 0xffff_ffff,
        (false, 1) => e[1] = v & 0xffff_fc0f,
        (false, _) => e[2] = v & 0xffbf,
    }
    c.regs.maps.set(i, e);
    begin(c, false);
    forget(c, o)
}

pub unsafe fn tlb_find(c: &mut Cpu, o: &Op) -> bool {
    let (at, by) = (reg!(c, o.a), own(&c.regs, 946));
    let found = if unit(c) == feat::ZONES {
        find(c, at, false, &pids(c))
    } else {
        find(c, at, by >> 16 & 1 == 1, &[by & 0xff])
    };
    reg!(c, o.d) = found.map_or(0xffff_ffff, |(i, _)| 1 << 32 | i as u64);
    false
}

pub unsafe fn tlb_none(c: &mut Cpu, o: &Op) -> bool {
    for i in 0..c.regs.maps.all().len() {
        let mut e = c.regs.maps.get(i);
        e[0] &= !(1 << 6);
        c.regs.maps.set(i, e)
    }
    forget(c, o)
}

fn shape(r: &Regs) -> (u64, u64) {
    match own(r, 287) >> 16 {
        0x8020 => (2, 16),
        0x8023 => (4, 64),
        _ => (4, 16),
    }
}

pub fn config(pvr: u64) -> [u64; 2] {
    match pvr >> 16 {
        0x8020 => [0x0211_0100, 0x1019_c010],
        0x8021 => [0x0411_0200, 0x101c_c010],
        0x8023 => [0x0411_0200, 0x401c_c040],
        _ => [0; 2],
    }
}

fn named(r: &Regs) -> usize {
    let (what, (ways, big)) = (own(r, 624), shape(r));
    let i = what >> 16 & 0xfff;
    if what >> 28 & 3 == 0 {
        ((own(r, 626) >> 12 & 127) * 4 + i % ways) as usize
    } else {
        BIG + (i % big) as usize
    }
}

fn fresh(c: &mut Cpu, at: u64, valid: bool, pid: u64, space: u64) {
    let ways = shape(&c.regs).0;
    let r = &mut c.regs;
    let (all, next) = (own(r, 628), r.sys[VICTIM] % ways);
    let which = all & 3 << 28 | if all >> 28 & 3 == 0 { next << 16 | (next + 1) % ways } else { 0 };
    put(r, 624, which);
    put(r, 625, (valid as u64) << 31 | pid << 16 | space << 12 | all & 0xf00);
    put(r, 626, at & 0xffff_f000 | all & 0x7f);
    put(r, 627, 0);
    put(r, 944, 0)
}

pub fn missed(c: &mut Cpu, at: u64, space: u64) {
    let r = &c.regs;
    let pid = match own(r, 628) >> 16 & 3 {
        0 => own(r, 48),
        1 => own(r, 633),
        2 => own(r, 634),
        _ => 0,
    } & 0xfff;
    let first = own(r, 48) & 0xfff;
    fresh(c, at, true, pid, space);
    put(&mut c.regs, 630, first << 16 | space)
}

pub unsafe fn mas(c: &mut Cpu, o: &Op) -> bool {
    let (at, i) = (reg!(c, o.a) & 0xffff_ffff, named(&c.regs));
    let words = [1, 2, 3, 7].map(|n| MAS[n]);
    let by = own(&c.regs, 630);
    let (pid, space) = (by >> 16 & 0xfff, by & 1);
    match o.imm & 0xff {
        0 => {
            let mut e = words.map(|n| own(&c.regs, n));
            if shape(&c.regs).0 == 2 {
                e[3] = 0
            }
            if i < BIG {
                e[0] = e[0] & !(1 << 30 | 0xf80) | 0x100;
                c.regs.sys[VICTIM] = own(&c.regs, 624) & 0xfff
            }
            c.regs.maps.set(i, e);
            begin(c, false)
        }
        1 => {
            let e = c.regs.maps.get(i);
            (0..4).for_each(|k| put(&mut c.regs, words[k], e[k]));
            return false;
        }
        2 => {
            if let Some((i, _)) = find(c, at, space == 1, &[pid]) {
                let e = c.regs.maps.get(i);
                (0..4).for_each(|k| put(&mut c.regs, words[k], e[k]));
                let which = if i < BIG { (i as u64 & 3) << 16 } else { 1 << 28 | ((i - BIG) as u64) << 16 };
                let next = c.regs.sys[VICTIM];
                put(&mut c.regs, 624, which | next)
            } else {
                fresh(c, 0, false, pid, space)
            }
            return false;
        }
        3 => {
            let big = at >> 3 & 1 == 1;
            remove(c, |i, e| (i >= BIG) == big && (at >> 2 & 1 == 1 || (e.at ^ at) & 0xffff_f000 & !e.inside == 0))
        }
        _ => {
            let how = o.imm >> 8;
            remove(c, |_, e| {
                how == 0 || (how == 1 || (e.at ^ at) & !e.inside == 0 && e.space == (space == 1)) && e.pid == pid
            })
        }
    }
    forget(c, o)
}

fn remove(c: &mut Cpu, which: impl Fn(usize, &Entry) -> bool) {
    for i in 0..c.regs.maps.all().len() {
        let mut e = c.regs.maps.get(i);
        if e[0] >> 30 == 2 && which(i, &read(c, e)) {
            e[0] &= !(1 << 31);
            c.regs.maps.set(i, e)
        }
    }
}

pub fn clear(c: &mut Cpu) {
    let v = own(&c.regs, 1012);
    remove(c, |i, _| v >> if i < BIG { 2 } else { 1 } & 1 == 1);
    put(&mut c.regs, 1012, 0)
}
