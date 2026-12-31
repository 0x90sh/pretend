//! System registers and privileged instructions (coprocessor 0). Address translation is in
//! [`super::tables`].

use super::*;

// slots in `Regs::sys`: 8 per register number, with internal state in slots that the manual leaves
// unassigned
const fn at(r: usize, s: usize) -> usize {
    r * 8 + s
}

pub const INDEX: usize = 0;
const RANDOM: usize = at(1, 0);
pub const ENTRY_LO: usize = at(2, 0);
pub const PAGE_MASK: usize = at(5, 0);
pub const PAGE_GRAIN: usize = at(5, 1);
pub const WIRED: usize = at(6, 0);
pub const ENTRY_HI: usize = at(10, 0);
pub const STATUS: usize = at(12, 0);
pub const CONTEXT: usize = at(4, 0);
pub const BAD_ADDRESS: usize = at(8, 0);
pub const INT_CTL: usize = at(12, 1);
pub const CAUSE: usize = at(13, 0);
pub const EPC: usize = at(14, 0);
pub const EBASE: usize = at(15, 1);
pub const X_CONTEXT: usize = at(20, 0);
const ERROR_EPC: usize = at(30, 0);
const CONFIG: usize = at(16, 0);
const CONFIG5: usize = at(16, 5);
const HWRENA: usize = at(7, 0);
const COUNT: usize = at(9, 0);
const USER_LOCAL: usize = at(4, 2);
const DEBUG: usize = at(23, 0);
pub const AC: usize = at(21, 0);
pub const DSPC: usize = at(21, 6);
pub const MSACSR: usize = at(21, 7);
pub const DDR: usize = at(22, 0);
/// Whether the program controls address translation itself, as a kernel does. Otherwise it is
/// translated outside.
pub const MACHINE: usize = at(22, 1);

pub const F: u16 = 256;
pub const FCSR: u16 = 300;
pub const FIR: u16 = 301;
pub const ACC: u16 = 302;

pub mod st {
    pub const IE: u64 = 1;
    pub const EXL: u64 = 2;
    pub const ERL: u64 = 4;
    pub const KSU: u64 = 3 << 3;
    pub const MX: u64 = 1 << 24;
    pub const FR: u64 = 1 << 26;
    pub const CU0: u64 = 1 << 28;
    pub const CU1: u64 = 1 << 29;
}

const MSA_ON: u64 = 1 << 27;

pub fn sync(r: &mut Regs) {
    let s = r.sys[STATUS];
    let kernel = s & (st::EXL | st::ERL) != 0 || s & st::KSU == 0 || s & st::CU0 != 0 || r.sys[DDR] != 0;
    let level = if r.sys[MACHINE] == 0 { 0 } else { tables::level(r) };
    let mut m = r.mode & !(mode::KERNEL | own::FR | own::NO_FP | own::DSP | own::MSA | own::USER | own::SUPER);
    for (on, bit) in [
        (kernel, mode::KERNEL),
        (s & st::FR != 0, own::FR),
        (s & st::CU1 == 0, own::NO_FP),
        (s & st::MX != 0, own::DSP),
        (r.sys[CONFIG5] & MSA_ON != 0, own::MSA),
        (level > 1, own::USER),
        (level == 1, own::SUPER),
        (r.sys[MACHINE] != 0 && s & st::ERL == 0, mode::PAGED),
    ] {
        if on {
            m |= bit
        }
    }
    r.mode = m
}

/// With `KERNEL` the reset state, but with floating point enabled. Otherwise the state of a user
/// program with all units enabled.
pub fn reset(r: &mut Regs) {
    let own_machine = r.mode & mode::KERNEL != 0;
    let fr = if r.mode & own::FR != 0 || !own_machine && r.bits == 64 { st::FR } else { 0 };
    r.r[LL as usize] = !0;
    r.sys[MACHINE] = own_machine as u64;
    r.sys[STATUS] = fr
        | st::CU1
        | if own_machine {
            st::ERL | 1 << 22
        } else {
            2 << 3 | st::IE | st::MX | if r.bits == 64 { 0x80_0020 } else { 0 }
        };
    r.sys[at(16, 0)] = if r.bits == 64 { 0x8000_c482 } else { 0x8000_8482 };
    r.sys[at(16, 1)] = 0xfea3_519b;
    r.sys[at(16, 2)] = 0x8000_0000;
    r.sys[at(16, 3)] = 0x9000_7c20;
    r.sys[at(16, 4)] = 0xc01c_0000;
    r.sys[CONFIG5] = 0x38 | if own_machine { 0 } else { MSA_ON };
    r.sys[at(15, 0)] = 0x1a800;
    r.sys[at(15, 1)] = 0x8000_03ff;
    r.sys[at(12, 1)] = 0xe000_0000;
    r.sys[DEBUG] = 0x200_8000;
    if !own_machine {
        r.sys[HWRENA] = 0x2000_000f
    }
    sync(r)
}

fn narrow(n: usize) -> bool {
    !matches!(n >> 3, 2..=5 | 8 | 10 | 14 | 17 | 18 | 20 | 24 | 30 | 31)
        || n == at(5, 0)
        || n == at(5, 1)
        || n == at(3, 1)
}

fn read(r: &Regs, n: usize, now: u64) -> u64 {
    let v = match n {
        COUNT => r.sys[COUNT].wrapping_add(now >> 1),
        RANDOM => random(r, now),
        _ => r.sys[n],
    };
    if narrow(n) {
        v as u32 as i32 as i64 as u64
    } else {
        v
    }
}

/// The entry that tlbwr replaces. It counts down from the highest entry to the wired ones.
pub fn random(r: &Regs, now: u64) -> u64 {
    let last = tables::COUNT as u64 - 1;
    last - now % (last + 1 - r.sys[WIRED].min(last))
}

fn writes(n: usize, grain: u64, new: bool) -> u64 {
    const ALL: u64 = !0;
    match (n >> 3, n & 7) {
        (0, 0) => 0x3f,
        (1, 0) => 0,
        (2 | 3, 0) => 0x3fff_ffff | grain >> 30 << 62,
        (3, 1) => 0,
        (4, 0) => !0x7f_ffff,
        (5, 0) => 0x1fff_e000,
        (5, 1) => 0xe800_0000,
        (5, 2 | 3) => 0xfe7f_fe7f,
        (5, 4) => 0xfc7f_fc7f,
        (6, 0) => 0x3f,
        (7, 0) => 0x2000_002f,
        (8, _) => 0,
        (10, 0) => tables::writable(new),
        (12, 0) => 0x3fff_ffff,
        (12, 1) => 0x3e0,
        (12, 2) => 0xf3c0,
        (13, 0) => 0x8c0_0300,
        (15, 0) => 0,
        (15, 1) => 0x3fff_f000,
        (16, 0) => 7,
        (16, 1..=4 | 6 | 7) => 0,
        (16, 5) => 0x7800_0f04,
        (17, 0) => 0,
        (18, _) => !7,
        (19, _) => 0x40ff_0ff8,
        (20, 0) => !0x1_ffff_ffff,
        (23, 0) => 0x5130_0000,
        (25, 0 | 2 | 4 | 6) => 0x7ff,
        (26, 0) => 0x3000_0000,
        (28, 0 | 2 | 4 | 6) => !0x309,
        _ => ALL,
    }
}

fn write(r: &mut Regs, n: usize, v: u64, now: u64, m: u64) {
    let new = r.sys[n] & !m | v & m;
    r.sys[n] = match n {
        COUNT => v.wrapping_sub(now >> 1) as u32 as u64,
        88 => {
            r.sys[CAUSE] &= !(1 << 30 | 1 << 15);
            v as u32 as u64
        }
        _ if narrow(n) => new as u32 as u64,
        _ => new,
    };
    if n == STATUS || n == CONFIG5 {
        sync(r)
    }
}

fn short(n: usize, v: u64) -> u64 {
    if matches!(n, 16 | 24) {
        v & 0x3fff_ffff | v >> 62 << 30
    } else {
        v
    }
}

fn long(n: usize, v: u64) -> u64 {
    if matches!(n, 16 | 24) {
        v & 0x3fff_ffff | (v >> 30 & 3) << 62
    } else {
        v
    }
}

pub fn special(r: &Regs, n: u16) -> u64 {
    match n {
        0..=255 if r.bits == 32 => short(n as usize, read(r, n as usize, 0)) as u32 as u64,
        0..=255 => read(r, n as usize, 0),
        F..=287 => {
            let i = (n - F) as u8;
            if r.mode & own::FR != 0 {
                r.v[vr(i) as usize].0[0]
            } else {
                r.v[vr(i & !1) as usize].0[0] >> (32 * (i & 1)) & 0xffff_ffff
            }
        }
        FCSR => fpu::fcsr(r),
        FIR => fpu::FIR,
        ACC..=305 => {
            let (h, l) = acc(r, (n - ACC) as usize);
            h << 32 | l as u32 as u64
        }
        _ => 0,
    }
}

pub fn set_special(r: &mut Regs, n: u16, v: u64) {
    match n {
        0..=255 => {
            let v = if r.bits == 32 { long(n as usize, v) } else { v };
            r.sys[n as usize] = if narrow(n as usize) { v as u32 as u64 } else { v };
            if n as usize == STATUS || n as usize == CONFIG5 {
                sync(r)
            }
        }
        F..=287 => {
            let i = (n - F) as u8;
            if r.mode & own::FR != 0 {
                r.v[vr(i) as usize].0[0] = v
            } else {
                let (d, s) = (&mut r.v[vr(i & !1) as usize].0[0], 32 * (i & 1));
                *d = *d & !(0xffff_ffff << s) | (v & 0xffff_ffff) << s
            }
        }
        FCSR => fpu::set_fcsr(r, v),
        ACC..=305 => {
            set_acc(r, (n - ACC) as usize, (v >> 32) as u32 as i32 as i64 as u64, v as u32 as i32 as i64 as u64)
        }
        _ => {}
    }
}

pub fn acc(r: &Regs, n: usize) -> (u64, u64) {
    if n == 0 {
        (r.r[HI as usize], r.r[LO as usize])
    } else {
        (r.sys[AC + n - 1], r.sys[AC + n + 2])
    }
}

pub fn set_acc(r: &mut Regs, n: usize, h: u64, l: u64) {
    let (h, l) = if r.bits == 32 { (h as u32 as u64, l as u32 as u64) } else { (h, l) };
    if n == 0 {
        (r.r[HI as usize], r.r[LO as usize]) = (h, l)
    } else {
        (r.sys[AC + n - 1], r.sys[AC + n + 2]) = (h, l)
    }
}

pub fn out(r: &Regs, v: u64) -> u64 {
    if r.bits == 32 {
        v as u32 as u64
    } else {
        v
    }
}

pub unsafe fn mfc0(c: &mut Cpu, o: &Op) -> bool {
    let n = o.imm as usize & 255;
    let v = if n == PAGE_GRAIN {
        tables::grain(c) as u32 as i32 as i64 as u64
    } else if n == CONFIG && c.profile.feat & feat::FIXED != 0 {
        read(&c.regs, n, 0) & !0x380 | 0x180
    } else if exists(n) {
        read(&c.regs, n, c.icount)
    } else if c.profile.feat & feat::R6 != 0 {
        0
    } else {
        !0
    };
    let v = match o.imm >> 8 & 3 {
        0 => short(n, v) as u32 as i32 as i64 as u64,
        1 => v,
        _ => match n >> 3 {
            2 | 3 | 5 => (v >> 32) as u32 as u64,
            _ => 0,
        },
    };
    reg!(c, o.d) = out(&c.regs, v);
    false
}

pub unsafe fn mtc0(c: &mut Cpu, o: &Op) -> bool {
    let n = o.imm as usize & 255;
    let v = reg!(c, o.a);
    if !exists(n) {
        return false;
    }
    let m = writes(n, tables::grain(c), c.profile.feat & feat::R6 != 0);
    tables::change(c, |r, now| match o.imm >> 8 & 3 {
        0 => {
            let v = v as u32 as i32 as i64 as u64;
            let v = if matches!(n, 16 | 24) { long(n, v) } else { out(r, v) };
            write(r, n, v, now, m)
        }
        1 => write(r, n, v, now, m),
        _ => {
            if matches!(n >> 3, 2 | 3 | 5) {
                r.sys[n] = r.sys[n] as u32 as u64 | v << 32
            }
        }
    });
    false
}

fn exists(n: usize) -> bool {
    let s = n & 7;
    match n >> 3 {
        0 | 1 | 2 | 9 | 10 | 11 | 24 | 27 | 30 => s == 0,
        3 | 6 => s < 2,
        4 => s == 0 || s == 2,
        5 | 7 => n >> 3 == 5 && s < 5 || s == 0,
        8 | 17 => s < 3,
        12 => s < 4,
        13 | 14 | 20 | 23 | 26 => s == 0,
        15 => s < 2,
        16 => s < 6,
        18 | 19 | 28 | 29 => true,
        25 => s < 8,
        31 => s == 0 || s > 1 && s < 5,
        _ => false,
    }
}

pub unsafe fn eret(c: &mut Cpu, o: &Op) -> bool {
    let s = c.regs.sys[STATUS];
    let to = c.regs.sys[if o.imm == 1 {
        at(24, 0)
    } else if s & st::ERL != 0 {
        ERROR_EPC
    } else {
        EPC
    }];
    tables::change(c, |r, _| {
        match s & st::ERL {
            _ if o.imm == 1 => r.sys[DDR] = 0,
            0 => r.sys[STATUS] = s & !st::EXL,
            _ => r.sys[STATUS] = s & !st::ERL,
        }
        sync(r)
    });
    let r = &mut c.regs;
    r.r[LL as usize] = !0;
    if to & 3 == 2 {
        c.fault = Some(c.not_aligned(to, 0, Access::Run));
        return true;
    }
    r.r[NEXT as usize] = out(r, to);
    false
}

/// Changes one bit of a system register and returns the old value. imm: register, bit number from
/// bit 8 on, new value from bit 16 on.
pub unsafe fn toggle(c: &mut Cpu, o: &Op) -> bool {
    let (n, b) = (o.imm as usize & 255, o.imm >> 8 & 63);
    let old = c.regs.sys[n];
    c.regs.sys[n] = old & !(1 << b) | (o.imm as u64 >> 16 & 1) << b;
    reg!(c, o.d) = out(&c.regs, old as u32 as i32 as i64 as u64);
    false
}

pub unsafe fn rdhwr(c: &mut Cpu, o: &Op) -> bool {
    let n = o.imm & 31;
    if o.imm & 32 != 0 && c.regs.sys[HWRENA] >> n & 1 == 0 {
        c.fault = Some(Fault::Invalid);
        return true;
    }
    let v = match n {
        0 => c.regs.sys[at(15, 1)] & 0x3ff,
        1 => 32,
        2 => read(&c.regs, COUNT, c.icount),
        3 => 2,
        29 => c.regs.sys[USER_LOCAL],
        _ => 0,
    };
    let v = if n == 0 { v & 0x3ff & if v == 0x3ff { 0 } else { !0 } } else { v };
    reg!(c, o.d) = out(&c.regs, if n == 2 { v as u32 as i32 as i64 as u64 } else { v });
    false
}

pub fn cache(l: &mut Lifter) -> Done {
    if !privileged(l) {
        return Done::Break;
    }
    Done::Next
}

pub fn hardware(l: &mut Lifter, w: u32) -> Done {
    let (t, n) = (w >> 16 & 31, w >> 11 & 31);
    if !matches!(n, 0..=3 | 29) && !(r6(l) && matches!(n, 4 | 5)) {
        return invalid(l);
    }
    let ask = if l.mode & mode::KERNEL == 0 { 32 } else { 0 };
    if n == 2 {
        l.call_big(F::rdhwr.number(), wr(t), ZERO, ZERO, n as i64 | ask);
        return Done::Alone;
    }
    l.call(F::rdhwr.number(), arg::of(arg::R, arg::NO, arg::NO, arg::NO), wr(t), ZERO, ZERO, n as i64 | ask).im = true;
    Done::Next
}

pub fn cop0(l: &mut Lifter, p: &Place, w: u32) -> Done {
    let (s, t, d, sel) = (w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w & 7);
    let wide = l.word() == 8;
    if !privileged(l) {
        return Done::Break;
    }
    let n = (d * 8 + sel) as i64;
    match s {
        0 | 1 | 2 => {
            if s == 1 && !wide {
                return invalid(l);
            }
            l.call_big(F::mfc0.number(), wr(t), ZERO, ZERO, n | (s as i64) << 8);
            if matches!(d, 1 | 9) {
                Done::Alone
            } else {
                Done::Next
            }
        }
        4..=6 => {
            if s == 5 && !wide {
                return invalid(l);
            }
            l.call_big(F::mtc0.number(), ZERO, rd(t), ZERO, n | (s as i64 - 4) << 8).im = true;
            if matches!(d, 9) {
                Done::Alone
            } else {
                Done::Break
            }
        }
        0xb => {
            let bit = match w & 0xffdf {
                0x6000 => STATUS,
                1 => 1,
                0xbc1 => 9 | 15 << 8,
                _ => return invalid(l),
            };
            l.call_big(F::toggle.number(), wr(t), ZERO, ZERO, bit as i64 | (w as i64 >> 5 & 1) << 16);
            Done::Break
        }
        0xa | 0xe => {
            l.op(K::Mov, 8, wr(d), rd(t), ZERO);
            Done::Next
        }
        0x10..=0x1f => system(l, p, w & 63),
        8 | 12 => other_thread(l, w),
        _ => invalid(l),
    }
}

fn other_thread(l: &mut Lifter, w: u32) -> Done {
    let to = w >> 21 & 31 == 12;
    let (t, d) = (w >> 16 & 31, w >> 11 & 31);
    let (own, that) = if to { (t, d) } else { (d, t) };
    let (n, high) = ((that * 8 + (w & 7)) as i64, w as i64 >> 4 & 1);
    match (w >> 5 & 1, w & 7) {
        (0, _) if to => l.call_big(F::mtc0.number(), ZERO, rd(own), ZERO, n | high << 9).im = true,
        (0, _) => _ = l.call_big(F::mfc0.number(), wr(own), ZERO, ZERO, n | high << 9),
        (1, 0) if to => w32(l, wr(that), rd(own)),
        (1, 0) => w32(l, wr(own), rd(that)),
        (1, 1) if that == 16 || that < 16 && that & 3 < 2 => return dsp::other_thread(l, to, own, that),
        (1, 2) => {
            return fpu::cop1(
                l,
                &Place::default(),
                0x11 << 26 | (if to { 4 } else { 0 } | high as u32 * 3) << 21 | own << 16 | that << 11,
                false,
            )
        }
        (1, 3) => {
            return fpu::cop1(
                l,
                &Place::default(),
                0x11 << 26 | if to { 6 } else { 2 } << 21 | own << 16 | that << 11,
                false,
            )
        }
        _ => return Done::NoRule,
    }
    if to {
        Done::Break
    } else {
        Done::Next
    }
}

pub fn system(l: &mut Lifter, p: &Place, f: u32) -> Done {
    match f {
        1..=4 | 6 | 8 if l.feat & feat::FIXED == 0 => {
            l.call_big(F::tlb.number(), ZERO, ZERO, ZERO, f as i64);
            Done::Break
        }
        0x18 | 0x1f => {
            if l.slot {
                return invalid(l);
            }
            l.call_big(F::eret.number(), ZERO, ZERO, ZERO, (f == 0x1f) as i64).im = true;
            Done::End(Term::Reg(NEXT), Flow::Ret)
        }
        0x20 => Done::End(Term::Out(Out::Halt, p.next), Flow::Jump),
        _ => invalid(l),
    }
}
