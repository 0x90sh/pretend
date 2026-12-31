//! SPARC state outside the current register window: the other windows, the V8 and V9 state
//! registers, trap entry and return.

use super::*;

pub const PSTATE: usize = 0;
pub const TL: usize = 1;
pub const TBA: usize = 2;
pub const PIL: usize = 3;
pub const CWP: usize = 4;
pub const CANSAVE: usize = 5;
pub const CANRESTORE: usize = 6;
pub const CLEANWIN: usize = 7;
pub const OTHERWIN: usize = 8;
pub const WSTATE: usize = 9;
pub const GL: usize = 10;
pub const VER: usize = 11;
pub const ASI: usize = 12;
pub const FPRS: usize = 13;
pub const GSR: usize = 14;
/// Value written to the tick counter minus the ticks counted at that point.
pub const TICK: usize = 15;
pub const PSR: usize = 16;
pub const WIM: usize = 17;
pub const TBR: usize = 18;
/// Four registers per trap level: TPC, TNPC, TSTATE, TT.
pub const LEVELS: usize = 32;
pub const GLOBALS: usize = 64;
pub const ASR: usize = 96;
/// 8 local and 8 in registers per window; the slots of the current window are stale.
const STORE: usize = 128;

pub const WINDOWS: usize = 8;

pub mod ps {
    pub const AG: u64 = 1;
    pub const IE: u64 = 2;
    pub const PRIV: u64 = 4;
    pub const AM: u64 = 8;
    pub const PEF: u64 = 0x10;
    pub const TLE: u64 = 0x100;
    pub const CLE: u64 = 0x200;
    pub const MG: u64 = 0x400;
    pub const IG: u64 = 0x800;
}

const FEF: u64 = 4;
pub mod psr {
    pub const ET: u64 = 0x20;
    pub const PS: u64 = 0x40;
    pub const S: u64 = 0x80;
    pub const EF: u64 = 0x1000;
    pub const PLAIN: u64 = 0x1fe0;
}

pub const NPC: u16 = 0;
pub const CCR: u16 = 1;
pub const ICC: u16 = 2;
pub const XCC: u16 = 3;
pub const FSR: u16 = 4;
pub const PSR_ALL: u16 = 5;
pub const FCC: u16 = 8;
pub const LEVEL: u16 = 12;
pub const F_PSTATE: u16 = 16;
pub const F_FPRS: u16 = 17;
pub const F_CWP: u16 = 18;
pub const F_GL: u16 = 19;
pub const MMU: u16 = 20;
pub const F: u16 = 64;

pub fn v9(r: &Regs) -> bool {
    r.bits == 64
}

pub fn sync(r: &mut Regs) {
    let mut m = r.mode & !(mode::KERNEL | mode::PAGED | own::NO_FP | own::AM);
    if v9(r) {
        let p = r.sys[PSTATE];
        m = m & !mode::BIG | if p & ps::CLE == 0 { mode::BIG } else { 0 };
        for (on, bit) in [
            (p & ps::PRIV != 0, mode::KERNEL),
            (p & ps::AM != 0, own::AM),
            (p & ps::PEF == 0 || r.sys[FPRS] & FEF == 0, own::NO_FP),
        ] {
            if on {
                m |= bit
            }
        }
    } else {
        m |= if r.sys[PSR] & psr::S != 0 { mode::KERNEL } else { 0 }
            | if r.sys[PSR] & psr::EF == 0 { own::NO_FP } else { 0 };
        m |= if r.sys[unit::CONTROL] & unit::ON != 0 { mode::PAGED } else { 0 }
    }
    r.mode = m
}

pub fn reset(r: &mut Regs) {
    let own_machine = r.mode & mode::KERNEL != 0;
    r.mode |= mode::BIG;
    r.sys[CANSAVE] = WINDOWS as u64 - 2;
    r.sys[CLEANWIN] = WINDOWS as u64 - 1;
    if v9(r) {
        r.sys[PSTATE] =
            ps::PEF | if own_machine { ps::PRIV } else { ps::IE } | if r.mode & own::AM != 0 { ps::AM } else { 0 };
        r.sys[FPRS] = FEF;
        r.sys[ASI] = 0x80;
        r.sys[ASR + 26] = 1;
        r.sys[VER] = 0x0017_0011_2000_0507;
    } else {
        r.sys[PSR] = 0x0400_0000 | psr::EF | if own_machine { psr::S | psr::PS } else { psr::ET };
        r.sys[WIM] = if own_machine { 0 } else { 2 };
        r.sys[ASR + 17] = 0x100 | (WINDOWS as u64 - 1);
        r.fcr = 4 << 17;
    }
    sync(r)
}

pub fn ahead(r: &Regs, w: usize, n: isize) -> usize {
    (w as isize + if v9(r) { n } else { -n }).rem_euclid(WINDOWS as isize) as usize
}

fn place(w: usize) -> usize {
    STORE + 16 * w
}

pub fn switch(r: &mut Regs, to: usize) {
    let (outs, own) = (gpr(8) as usize, gpr(16) as usize);
    let now = r.sys[CWP] as usize % WINDOWS;
    let next = place(ahead(r, now, 1)) + 8;
    let after = place(ahead(r, to, 1)) + 8;
    let (s, r) = (r.sys.all_mut(), &mut r.r);
    s[place(now)..][..16].copy_from_slice(&r[own..][..16]);
    s[next..][..8].copy_from_slice(&r[outs..][..8]);
    r[own..][..16].copy_from_slice(&s[place(to)..][..16]);
    r[outs..][..8].copy_from_slice(&s[after..][..8]);
    s[CWP] = to as u64;
}

/// An odd stack pointer marks a 64 bit frame, which starts at a bias of 2047 bytes.
fn frame(r: &Regs, sp: u64) -> (u64, usize) {
    if v9(r) && sp & 1 != 0 {
        (sp.wrapping_add(2047), 8)
    } else {
        (sp as u32 as u64, 4)
    }
}

fn spill(c: &mut Cpu, w: usize) -> Result<(), Fault> {
    let r = &c.regs;
    let next = ahead(r, w, 1);
    let sp = if next == r.sys[CWP] as usize { r.r[gpr(30) as usize] } else { r.sys[place(next) + 14] };
    let (at, n) = frame(r, sp);
    if at & (n as u64 - 1) != 0 {
        return Err(c.not_aligned(at, 16 * n as u64, Access::Write));
    }
    let mut b = [0; 128];
    for i in 0..16 {
        b[i * n..][..n].copy_from_slice(&r.sys[place(w) + i].to_be_bytes()[8 - n..]);
    }
    c.write(at, &b[..16 * n])
}

fn fill(c: &mut Cpu, w: usize) -> Result<(), Fault> {
    let (at, n) = frame(&c.regs, c.regs.r[gpr(30) as usize]);
    if at & (n as u64 - 1) != 0 {
        return Err(c.not_aligned(at, 16 * n as u64, Access::Read));
    }
    let mut b = [0; 128];
    c.read(at, &mut b[..16 * n])?;
    for i in 0..16 {
        c.regs.sys[place(w) + i] = b[i * n..][..n].iter().fold(0, |v, x| v << 8 | *x as u64);
    }
    Ok(())
}

fn window_trap(r: &Regs, base: u32) -> Fault {
    let w = r.sys[WSTATE] as u32;
    Fault::Trap(if r.sys[OTHERWIN] != 0 { base + 0x20 + (w >> 3 & 7) * 4 } else { base + (w & 7) * 4 })
}

fn system(r: &Regs) -> bool {
    r.mode & mode::KERNEL != 0 || handler::ready(r)
}

fn save(c: &mut Cpu) -> Result<(), Fault> {
    let kernel = system(&c.regs);
    let now = c.regs.sys[CWP] as usize;
    let (new, last) = (ahead(&c.regs, now, 1), ahead(&c.regs, now, 2));
    if v9(&c.regs) {
        if c.regs.sys[CANSAVE] == 0 {
            if kernel {
                return Err(window_trap(&c.regs, 0x80));
            }
            spill(c, last)?;
            c.regs.sys[CANSAVE] = 1;
            c.regs.sys[CANRESTORE] = c.regs.sys[CANRESTORE].saturating_sub(1);
        }
        let r = &mut c.regs;
        if kernel && r.sys[CLEANWIN] == r.sys[CANRESTORE] {
            return Err(Fault::Trap(0x24));
        }
        r.sys[CANSAVE] -= 1;
        r.sys[CANRESTORE] += 1;
    } else if c.regs.sys[WIM] >> new & 1 != 0 {
        if kernel {
            return Err(Fault::Trap(5));
        }
        spill(c, last)?;
        c.regs.sys[WIM] = 1 << last;
    }
    switch(&mut c.regs, new);
    Ok(())
}

fn back(c: &mut Cpu) -> Result<(), Fault> {
    let kernel = system(&c.regs);
    let now = c.regs.sys[CWP] as usize;
    let new = ahead(&c.regs, now, -1);
    if v9(&c.regs) {
        if c.regs.sys[CANRESTORE] == 0 {
            if kernel {
                return Err(window_trap(&c.regs, 0xc0));
            }
            fill(c, new)?;
        } else {
            c.regs.sys[CANRESTORE] -= 1;
            c.regs.sys[CANSAVE] += 1;
        }
    } else if c.regs.sys[WIM] >> new & 1 != 0 {
        if kernel {
            return Err(Fault::Trap(6));
        }
        fill(c, new)?;
        c.regs.sys[WIM] = 1 << ahead(&c.regs, now, -2);
    }
    switch(&mut c.regs, new);
    Ok(())
}

pub fn flush(c: &mut Cpu) -> Result<(), Fault> {
    let now = c.regs.sys[CWP] as usize;
    if v9(&c.regs) {
        let n = c.regs.sys[CANRESTORE];
        if c.regs.sys[CANSAVE] == WINDOWS as u64 - 2 {
            return Ok(());
        }
        if system(&c.regs) {
            return Err(window_trap(&c.regs, 0x80));
        }
        for i in 1..=n as isize {
            spill(c, ahead(&c.regs, now, -i))?
        }
        c.regs.sys[CANRESTORE] = 0;
        c.regs.sys[CANSAVE] = WINDOWS as u64 - 2;
        return Ok(());
    }
    for i in 1..WINDOWS as isize - 1 {
        let w = ahead(&c.regs, now, -i);
        if c.regs.sys[WIM] >> w & 1 != 0 {
            break;
        }
        spill(c, w)?
    }
    c.regs.sys[WIM] = 1 << ahead(&c.regs, now, -1);
    Ok(())
}

pub unsafe fn window(c: &mut Cpu, o: &Op) -> bool {
    let r = match o.imm {
        0 => save(c),
        1 => back(c),
        3 if reg!(c, o.c) == 0 => Ok(()),
        // RETURN: the window trap takes precedence over a trap for its address
        4 if system(&c.regs) && c.regs.sys[CANRESTORE] == 0 => back(c),
        4 if reg!(c, o.a) & 3 != 0 => {
            let to = reg!(c, o.a);
            Err(c.not_aligned(to, 0, Access::Run))
        }
        4 => back(c),
        _ => flush(c),
    };
    fail(c, r)
}

pub fn moves(o: &Op, old: &Regs, seen: &[crate::cpu::Seen]) -> Vec<uses::Move> {
    use uses::{mem, one, r, sys, How};
    let now = old.sys[CWP] as usize;
    let mut l = vec![];
    let mut at: Vec<(u64, u32)> = vec![];
    for s in seen {
        match at.last_mut() {
            Some((at, n)) if *at + *n as u64 == s.at && *n < 128 => *n += s.len as u32,
            _ => at.push((s.at, s.len as u32)),
        }
    }
    let mut at = at.into_iter();
    let mut frame = |w: usize, (at, all): (u64, u32), load: bool| {
        let n = all / 16;
        for i in 0..16 {
            let (m, s) = (mem(at + (i as u32 * n) as u64, n), sys(place(w) + i, n));
            l.push(if load { one(m, s, How::Turned) } else { one(s, m, How::Turned) });
            if load && n == 4 {
                l.push(one(uses::part(r(ZERO), 4, 4), uses::part(sys(place(w) + i, 8), 4, 4), How::Same))
            }
        }
    };
    let to = match o.imm {
        0 | 1 | 4 if uses::who(o).1 == "window" => {
            let up = o.imm == 0;
            let to = ahead(old, now, if up { 1 } else { -1 });
            if let Some(at) = at.next() {
                frame(if up { ahead(old, now, 2) } else { to }, at, !up)
            }
            to
        }
        _ => {
            at.enumerate().for_each(|(k, at)| frame(ahead(old, now, -1 - k as isize), at, false));
            return l;
        }
    };
    let (next, after) = (place(ahead(old, now, 1)) + 8, place(ahead(old, to, 1)) + 8);
    l.extend((0..16).map(|i| one(r(gpr(16 + i)), sys(place(now) + i as usize, 8), How::Same)));
    l.extend((0..8).map(|i| one(r(gpr(8 + i)), sys(next + i as usize, 8), How::Same)));
    l.extend((0..16).map(|i| one(sys(place(to) + i as usize, 8), r(gpr(16 + i)), How::Same)));
    l.extend((0..8).map(|i| one(sys(after + i as usize, 8), r(gpr(8 + i)), How::Same)));
    l
}

pub fn fail(c: &mut Cpu, r: Result<(), Fault>) -> bool {
    match r {
        Ok(()) => false,
        Err(f) => {
            c.fault = Some(f);
            true
        }
    }
}

pub fn kept(r: &Regs, sp: u64) -> Option<(u64, u64)> {
    let now = r.sys[CWP] as usize;
    let mut at = r.r[gpr(14) as usize];
    let mut own = (r.r[gpr(30) as usize], r.r[gpr(31) as usize]);
    for i in 1..WINDOWS as isize {
        if at == sp {
            return Some(own);
        }
        let w = ahead(r, now, -i);
        if if v9(r) { i as u64 > r.sys[CANRESTORE] } else { r.sys[WIM] >> w & 1 != 0 } {
            break;
        }
        at = own.0;
        own = (r.sys[place(w) + 14], r.sys[place(w) + 15]);
    }
    None
}

pub fn serve(c: &mut Cpu, trap: u32) -> bool {
    let now = c.regs.sys[CWP] as usize;
    if !v9(&c.regs) {
        let (last, new) = (ahead(&c.regs, now, 2), ahead(&c.regs, now, -1));
        let (done, invalid) = match trap {
            5 => (spill(c, last), last),
            6 => (fill(c, new), ahead(&c.regs, now, -2)),
            _ => return false,
        };
        c.regs.sys[WIM] = 1 << invalid;
        return done.is_ok();
    }
    let done = match trap {
        0x24 => Ok(()),
        0x80..=0xbf => spill(c, ahead(&c.regs, now, c.regs.sys[CANSAVE] as isize + 2)),
        0xc0..=0xff => fill(c, ahead(&c.regs, now, -(c.regs.sys[CANRESTORE] as isize) - 1)),
        _ => return false,
    };
    if done.is_ok() {
        match trap {
            0x24 => c.regs.sys[CLEANWIN] += 1,
            n => told(&mut c.regs, n >= 0xc0),
        }
    }
    done.is_ok()
}

pub unsafe fn moved(c: &mut Cpu, o: &Op) -> bool {
    told(&mut c.regs, o.imm != 0);
    false
}

fn told(r: &mut Regs, back: bool) {
    let s = &mut r.sys;
    let all = WINDOWS as u64 - 1;
    let (up, down) = if back { (CANRESTORE, CANSAVE) } else { (CANSAVE, CANRESTORE) };
    s[up] = s[up] + 1 & all;
    let down = if s[OTHERWIN] == 0 { down } else { OTHERWIN };
    s[down] = s[down].wrapping_sub(1) & all;
    if back && s[CLEANWIN] < all {
        s[CLEANWIN] += 1
    }
}

fn set_of(r: &Regs, sun4v: bool) -> usize {
    let p = r.sys[PSTATE];
    if sun4v {
        r.sys[GL] as usize & 3
    } else {
        match p & (ps::AG | ps::MG | ps::IG) {
            ps::AG => 1,
            ps::MG => 2,
            ps::IG => 3,
            _ => 0,
        }
    }
}

fn most_gl(v: u64) -> u64 {
    (v & 15).min(2)
}

fn globals(r: &mut Regs, from: usize, to: usize) {
    if from != to {
        let s = r.sys.all_mut();
        s[GLOBALS + 8 * from..][..8].copy_from_slice(&r.r[..8]);
        r.r[..8].copy_from_slice(&s[GLOBALS + 8 * to..][..8]);
    }
}

pub fn set_pstate(r: &mut Regs, v: u64, sun4v: bool) {
    let from = set_of(r, sun4v);
    r.sys[PSTATE] = v & if sun4v { 0x31e } else { 0xfff };
    let to = set_of(r, sun4v);
    globals(r, from, to);
    sync(r)
}

pub fn icc(r: &Regs) -> u64 {
    super::ICC.iter().fold(0, |v, f| v << 1 | r.r[*f as usize] & 1)
}

pub fn xcc(r: &Regs) -> u64 {
    super::XCC.iter().fold(0, |v, f| v << 1 | r.r[*f as usize] & 1)
}

fn set_cc(r: &mut Regs, to: [u8; 4], v: u64) {
    for (i, f) in to.iter().enumerate() {
        r.r[*f as usize] = v >> (3 - i) & 1
    }
}

pub fn flags(r: &Regs) -> u64 {
    if v9(r) {
        xcc(r) << 4 | icc(r)
    } else {
        icc(r)
    }
}

pub fn set_flags(r: &mut Regs, v: u64) {
    set_cc(r, super::ICC, v);
    if v9(r) {
        set_cc(r, super::XCC, v >> 4)
    }
}

fn psr_all(r: &Regs) -> u64 {
    r.sys[PSR] | icc(r) << 20 | r.sys[CWP]
}

pub fn set_control(r: &mut Regs, v: u64) {
    r.sys[unit::CONTROL] = v & 0xff_ffff;
    sync(r)
}

pub fn known_as(r: &mut Regs, number: u64) {
    r.sys[PSR] = r.sys[PSR] & 0xff_ffff | number & 0xff00_0000
}

fn set_psr(r: &mut Regs, v: u64) {
    set_cc(r, super::ICC, v >> 20);
    r.sys[PSR] = r.sys[PSR] & !psr::PLAIN | v & psr::PLAIN;
    switch(r, v as usize & (WINDOWS - 1));
    sync(r)
}

pub fn level(r: &Regs) -> usize {
    LEVELS + 4 * (r.sys[TL] as usize & 7)
}

pub fn special(r: &Regs, n: u16) -> u64 {
    match n {
        NPC => {
            if r.pc & 2 != 0 {
                r.r[NEXT as usize]
            } else {
                if v9(r) {
                    r.pc.wrapping_add(4)
                } else {
                    r.pc.wrapping_add(4) as u32 as u64
                }
            }
        }
        CCR => flags(r),
        ICC => icc(r),
        XCC => xcc(r),
        FSR => fpu::fsr(r),
        PSR_ALL => psr_all(r),
        FCC => r.r[FCC0 as usize] & 3,
        9..=11 => r.r[FCCS as usize] >> (2 * (n - 9)) & 3,
        LEVEL..=15 => r.sys[level(r) + (n - LEVEL) as usize],
        F_PSTATE => r.sys[PSTATE],
        F_FPRS => r.sys[FPRS],
        F_CWP => r.sys[CWP],
        F_GL => r.sys[GL],
        MMU => r.sys[unit::CONTROL],
        F..=95 => r.v[vr((n - F) as u8 / 2) as usize].0[0] >> (32 * (!n & 1)) & 0xffff_ffff,
        96..=127 => r.v[vr((n - F) as u8 / 2) as usize].0[0],
        _ => 0,
    }
}

pub fn set_special(r: &mut Regs, n: u16, v: u64) {
    match n {
        NPC => {
            r.pc = r.pc & !3 | if v == r.pc.wrapping_add(4) & !3 { 0 } else { 2 };
            r.r[NEXT as usize] = v
        }
        CCR => set_flags(r, v),
        ICC => set_cc(r, super::ICC, v),
        XCC => set_cc(r, super::XCC, v),
        FSR => fpu::set_fsr(r, v),
        PSR_ALL => set_psr(r, v),
        FCC => r.r[FCC0 as usize] = v & 3,
        9..=11 => {
            let s = 2 * (n - 9);
            r.r[FCCS as usize] = r.r[FCCS as usize] & !(3 << s) | (v & 3) << s
        }
        LEVEL..=15 => {
            let at = level(r) + (n - LEVEL) as usize;
            r.sys[at] = v
        }
        F_PSTATE => set_pstate(r, v, false),
        F_FPRS => {
            r.sys[FPRS] = v & 7;
            sync(r)
        }
        F_CWP => switch(r, v as usize & (WINDOWS - 1)),
        F_GL => {
            globals(r, r.sys[GL] as usize & 3, most_gl(v) as usize);
            r.sys[GL] = most_gl(v)
        }
        MMU => set_control(r, v),
        F..=95 => {
            let (d, s) = (&mut r.v[vr((n - F) as u8 / 2) as usize].0[0], 32 * (!n & 1));
            *d = *d & !(0xffff_ffff << s) | (v & 0xffff_ffff) << s
        }
        96..=127 => r.v[vr((n - F) as u8 / 2) as usize].0[0] = v,
        _ => {}
    }
}

fn ticks(c: &Cpu) -> u64 {
    c.regs.sys[TICK].wrapping_add(c.icount) & !(1 << 63)
}

pub unsafe fn rdasr(c: &mut Cpu, o: &Op) -> bool {
    let v = match o.imm {
        n if !v9(&c.regs) => c.regs.sys[ASR + n as usize],
        3 => c.regs.sys[ASI],
        4 | 24 => ticks(c),
        6 => c.regs.sys[FPRS] | 3,
        19 => c.regs.sys[GSR],
        n => c.regs.sys[ASR + n as usize],
    };
    reg!(c, o.d) = v;
    false
}

pub unsafe fn wrasr(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a);
    let new = v9(&c.regs);
    let s = &mut c.regs.sys;
    match o.imm {
        17 if !new => {}
        n if !new => s[ASR + n as usize] = v as u32 as u64,
        3 => s[ASI] = v & 0xff,
        4 | 24 => s[TICK] = v.wrapping_sub(c.icount),
        6 => {
            s[FPRS] = v & 7;
            sync(&mut c.regs)
        }
        19 => s[GSR] = v & 0xffff_ffff_0e00_00ff,
        20 => s[ASR + 22] |= v & 0x1_ffff,
        21 => s[ASR + 22] &= !v,
        22 => s[ASR + 22] = v & 0x1_ffff,
        n => s[ASR + n as usize] = v,
    }
    false
}

pub unsafe fn rdpr(c: &mut Cpu, o: &Op) -> bool {
    let r = &c.regs;
    let v = match o.imm {
        0..=3 if r.sys[TL] == 0 => {
            c.fault = Some(Fault::Invalid);
            return true;
        }
        n @ 0..=3 => r.sys[level(r) + n as usize],
        4 => ticks(c),
        5 => r.sys[TBA],
        6 => r.sys[PSTATE],
        7 => r.sys[TL],
        8 => r.sys[PIL],
        9 => r.sys[CWP],
        10 => r.sys[CANSAVE],
        11 => r.sys[CANRESTORE],
        12 => r.sys[CLEANWIN],
        13 => r.sys[OTHERWIN],
        14 => r.sys[WSTATE],
        16 => r.sys[GL],
        31 => r.sys[VER],
        _ => 0,
    };
    reg!(c, o.d) = v;
    false
}

pub unsafe fn wrpr(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a);
    let sun4v = c.profile.feat & feat::SUN4V != 0;
    let now = c.icount;
    let r = &mut c.regs;
    let few = v & (WINDOWS as u64 - 1);
    match o.imm {
        n @ 0..=3 => {
            if r.sys[TL] == 0 {
                c.fault = Some(Fault::Invalid);
                return true;
            }
            let at = level(r) + n as usize;
            r.sys[at] = match n {
                0 | 1 => v & !3,
                2 => v & 0xff_ffff_ffff,
                _ => v & 0x1ff,
            }
        }
        4 => r.sys[TICK] = v.wrapping_sub(now),
        5 => r.sys[TBA] = v & !0x7fff,
        6 => set_pstate(r, v, sun4v),
        7 => r.sys[TL] = (v & 7).min(5),
        8 => r.sys[PIL] = v & 15,
        9 => switch(r, few as usize),
        10 => r.sys[CANSAVE] = few,
        11 => r.sys[CANRESTORE] = few,
        12 => r.sys[CLEANWIN] = few,
        13 => r.sys[OTHERWIN] = few,
        14 => r.sys[WSTATE] = v & 0x3f,
        _ => {
            globals(r, r.sys[GL] as usize & 3, most_gl(v) as usize);
            r.sys[GL] = most_gl(v)
        }
    }
    false
}

pub unsafe fn done(c: &mut Cpu, o: &Op) -> bool {
    let sun4v = c.profile.feat & feat::SUN4V != 0;
    let r = &mut c.regs;
    if r.sys[TL] == 0 {
        c.fault = Some(Fault::Invalid);
        return true;
    }
    let l = level(r);
    let (pc, npc, s) = (r.sys[l], r.sys[l + 1], r.sys[l + 2]);
    if sun4v {
        globals(r, r.sys[GL] as usize & 3, most_gl(s >> 40) as usize);
        r.sys[GL] = most_gl(s >> 40)
    }
    set_flags(r, s >> 32 & 0xff);
    r.sys[ASI] = s >> 24 & 0xff;
    set_pstate(r, s >> 8 & 0xfff, sun4v);
    switch(r, s as usize & (WINDOWS - 1));
    r.sys[TL] -= 1;
    let (at, next) = if o.imm == 0 { (npc, npc.wrapping_add(4)) } else { (pc | 2, npc) };
    let cut = |v: u64| if r.mode & own::AM != 0 { v as u32 as u64 } else { v };
    (r.r[COND as usize], r.r[NEXT as usize]) = (cut(at), cut(next));
    false
}

pub unsafe fn rdpsr(c: &mut Cpu, o: &Op) -> bool {
    let r = &c.regs;
    let v = match o.imm {
        0 => psr_all(r),
        1 => r.sys[WIM],
        _ => r.sys[TBR],
    };
    reg!(c, o.d) = v;
    false
}

pub unsafe fn wrpsr(c: &mut Cpu, o: &Op) -> bool {
    let v = reg!(c, o.a);
    let r = &mut c.regs;
    let before = r.mode;
    match o.imm {
        0 if v as usize & 31 >= WINDOWS => {
            c.fault = Some(Fault::Invalid);
            return true;
        }
        0 => set_psr(r, v),
        1 => r.sys[WIM] = v & ((1 << WINDOWS) - 1),
        _ => r.sys[TBR] = r.sys[TBR] & 0xff0 | v & 0xffff_f000,
    }
    unit::other_rights(c, before);
    false
}

pub unsafe fn rett(c: &mut Cpu, _: &Op) -> bool {
    let r = &mut c.regs;
    if r.sys[PSR] & psr::ET != 0 {
        c.fault = Some(Fault::Invalid);
        return true;
    }
    let new = ahead(r, r.sys[CWP] as usize, -1);
    if r.sys[WIM] >> new & 1 != 0 {
        c.fault = Some(Fault::Trap(6));
        return true;
    }
    switch(r, new);
    let (p, before) = (r.sys[PSR], r.mode);
    r.sys[PSR] = p & !psr::S | psr::ET | if p & psr::PS != 0 { psr::S } else { 0 };
    sync(r);
    unit::other_rights(c, before);
    false
}

pub unsafe fn mac(c: &mut Cpu, o: &Op) -> bool {
    let (a, b) = (reg!(c, o.a), reg!(c, o.b));
    let p = if o.imm != 0 { (a as i16 as i64 * b as i16 as i64) as u64 } else { (a & 0xffff) * (b & 0xffff) };
    let y = reg!(c, Y);
    let s = ((y & 0xff) << 32 | c.regs.sys[ASR + 18] & 0xffff_ffff).wrapping_add(p);
    reg!(c, Y) = y & !0xff & 0xffff_ffff | s >> 32 & 0xff;
    c.regs.sys[ASR + 18] = s as u32 as u64;
    reg!(c, o.d) = s as u32 as u64;
    false
}
