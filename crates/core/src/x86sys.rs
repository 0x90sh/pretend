//! System level x86 for machines without a guest system: descriptors, control registers and MSRs,
//! page tables, privilege changes and interrupts. Limits and types of segments are not checked on
//! ordinary accesses.

use crate::arch::mode;
use crate::cpu::*;
use crate::ir::Op;
use crate::mem::{split_pages, Why};
use crate::outside::Wish;
use crate::points::{GUARD, STEP};

type Res<T = ()> = Result<T, Fault>;

pub const SEGS: u16 = mode::OWN;
pub const SP16: u16 = mode::OWN << 1;
pub const CODE16: u16 = mode::OWN << 2;
pub const NOFPU: u16 = mode::OWN << 3;
pub const USER: u16 = mode::OWN << 4;
/// The system has not enabled the AVX state.
pub const NOAVX: u16 = mode::OWN << 5;
/// CR4 restricts one of the instructions that [`need`] is about, so they check it.
pub const LIMITED: u16 = mode::OWN << 6;

/// What [`Sy::Allowed`] checks.
pub mod need {
    pub const CLOCK: u8 = 0;
    pub const XSAVE: u8 = 1;
    pub const BASES: u8 = 2;
}

pub const ESB: u8 = reg::G16;
pub const CSB: u8 = reg::G16 + 1;
pub const SSB: u8 = reg::G16 + 2;
pub const DSB: u8 = reg::G16 + 3;
pub const BASE: [u8; 6] = [ESB, CSB, SSB, DSB, reg::FSB, reg::GSB];

pub mod at {
    pub const CR0: usize = 0;
    pub const CR2: usize = 1;
    pub const CR3: usize = 2;
    pub const CR4: usize = 3;
    pub const CR8: usize = 4;
    pub const XCR0: usize = 5;
    pub const DR: usize = 6;
    pub const EFER: usize = 14;
    pub const GDT: usize = 15;
    pub const GDT_LIMIT: usize = 16;
    pub const IDT: usize = 17;
    pub const IDT_LIMIT: usize = 18;
    /// Selector, base, limit, attributes.
    pub const LDT: usize = 19;
    pub const TR: usize = 23;
    pub const STAR: usize = 27;
    pub const LSTAR: usize = 28;
    pub const CSTAR: usize = 29;
    pub const FMASK: usize = 30;
    pub const KERNEL_GS: usize = 31;
    pub const SYSENTER_CS: usize = 32;
    pub const SYSENTER_ESP: usize = 33;
    pub const SYSENTER_EIP: usize = 34;
    pub const APIC: usize = 35;
    pub const PAT: usize = 36;
    /// Not 0 when the host plays the rest of a kernel: page tables are only shown and not used, and
    /// address space changes, unknown MSRs and a lowered priority are reported.
    pub const HOSTED: usize = 37;
    /// What the program added to the time stamp counter by writing it.
    pub const TSC_ADJUST: usize = 38;
    /// ES, CS, SS, DS, FS, GS.
    pub const LIMIT: usize = 40;
    /// The two middle bytes of the descriptor: type and rights in bits 0 to 7, L in 13, D in 14.
    pub const ATTR: usize = 46;
    /// MSRs without a meaning here: number + 1 and value, 32 pairs.
    pub const OTHERS: usize = 100;
}
use at::*;

const PE: u64 = 1;
const EM: u64 = 4;
const TS: u64 = 8;
const WP: u64 = 1 << 16;
const PG: u64 = 1 << 31;
const NW: u64 = 1 << 29;
const CD: u64 = 1 << 30;
const TSD: u64 = 1 << 2;
const DE: u64 = 1 << 3;
const PSE: u64 = 1 << 4;
const PAE: u64 = 1 << 5;
const PCE: u64 = 1 << 8;
const UMIP: u64 = 1 << 11;
const LA57: u64 = 1 << 12;
const FSGSBASE: u64 = 1 << 16;
pub(crate) const OSXSAVE: u64 = 1 << 18;
const SMEP: u64 = 1 << 20;
const SMAP: u64 = 1 << 21;
const LME: u64 = 1 << 8;
const LMA: u64 = 1 << 10;
const NXE: u64 = 1 << 11;
const IF: u64 = 0x200;
const NT: u64 = 0x4000;
const VM: u64 = 1 << 17;
const AC: u64 = 1 << 18;

const D: u64 = 1 << 14;
const L: u64 = 1 << 13;
const PRESENT: u64 = 0x80;
const GUARDED: u64 = 1 << 13;

/// [`Fault::Trap`] number of a triple fault.
pub const SHUTDOWN: u32 = 0xfe;

macro_rules! reg {
    ($c:expr, $i:expr) => {
        $c.regs.r[$i as usize]
    };
}

mod task;
#[cfg(test)]
mod tests;
use task::By;

fn trap<T>(n: u32, code: u16) -> Res<T> {
    Err(if n == 13 && code == 0 { Fault::Protection } else { Fault::Trap(n | (code as u32) << 16) })
}

fn gp<T>(code: u16) -> Res<T> {
    trap(13, code & !3)
}

pub fn vector(c: &Cpu, f: Fault) -> Option<(u8, Option<u16>)> {
    Some(match f {
        Fault::Divide => (0, None),
        Fault::Overflow => (4, None),
        Fault::Bound => (5, None),
        Fault::Invalid => (6, None),
        Fault::Protection => (13, Some(0)),
        Fault::Page { why: Why::Unmapped, .. } => return None,
        Fault::Page { why: Why::NonCanonical, .. } => (13, Some(0)),
        Fault::Page { access, why, .. } => {
            let there = why != Why::Missing;
            let user = !c.by_kernel;
            let run = access == Access::Run && (c.regs.sys[EFER] & NXE != 0 || c.regs.sys[CR4] & SMEP != 0);
            (14, Some(there as u16 | (access == Access::Write) as u16 * 2 | user as u16 * 4 | run as u16 * 16))
        }
        Fault::X87 => (16, None),
        Fault::Align => (17, Some(0)),
        Fault::Simd => (19, None),
        Fault::Trap(SHUTDOWN) | Fault::Outside(_) => return None,
        Fault::Trap(n) => (n as u8, matches!(n as u8, 8 | 10..=14 | 17 | 21).then_some((n >> 16) as u16)),
    })
}

fn protected(r: &Regs) -> bool {
    r.sys[CR0] & PE != 0
}

fn virtual86(r: &Regs) -> bool {
    r.fx & VM != 0 && protected(r)
}

fn real(r: &Regs) -> bool {
    !protected(r) || r.fx & VM != 0
}

fn long(r: &Regs) -> bool {
    r.sys[EFER] & LMA != 0
}

pub fn cpl(r: &Regs) -> u8 {
    if !protected(r) {
        0
    } else if r.fx & VM != 0 {
        3
    } else {
        r.seg[1] as u8 & 3
    }
}

pub(crate) fn canonical(r: &Regs, at: u64) -> bool {
    let top = if r.sys[CR4] & LA57 != 0 { 7 } else { 16 };
    (at << top) as i64 >> top == at as i64
}

fn iopl(r: &Regs) -> u8 {
    (r.fx >> 12 & 3) as u8
}

pub fn reset(r: &mut Regs) {
    r.sys = Sys::default();
    let (code, data) = match r.bits {
        64 => (0xa09b, 0xc093),
        32 => (0xc09b, 0xc093),
        _ => (0x009b, 0x0093),
    };
    let narrow = r.bits == 16;
    for i in 0..6 {
        r.sys[ATTR + i] = if i == 1 { code } else { data };
        r.sys[LIMIT + i] = if narrow { 0xffff } else { 0xffff_ffff };
        r.r[BASE[i] as usize] = 0;
        r.seg[i] = 0
    }
    r.sys[CR0] = if narrow { 0x10 } else { 0x11 };
    r.sys[CR4] = if narrow { 0 } else { 0x5_0200 };
    r.sys[EFER] = if r.bits == 64 { LME | LMA } else { 0 };
    (r.sys[DR + 6], r.sys[DR + 7]) = (0xffff_0ff0, 0x400);
    r.sys[XCR0] = 7;
    r.sys[PAT] = 0x0007_0406_0007_0406;
    r.sys[IDT_LIMIT] = if narrow { 0x3ff } else { 0 };
    r.sys[TR + 3] = 0x8b;
    r.fx = 2;
    r.mode = mode::KERNEL;
    refresh_regs(r)
}

/// Derives the decode mode from the system registers. Must be called after each change of them.
pub fn refresh(c: &mut Cpu) {
    refresh_regs(&mut c.regs)
}

pub fn refresh_regs(r: &mut Regs) {
    let (cs, ss) = (r.sys[ATTR + 1], r.sys[ATTR + 2]);
    r.bits = if long(r) && cs & L != 0 && !real(r) {
        64
    } else if cs & D != 0 {
        32
    } else {
        16
    };
    let mut m = r.mode & mode::KERNEL;
    if r.bits != 64 {
        if [ESB, CSB, SSB, DSB].iter().any(|b| r.r[*b as usize] != 0) {
            m |= SEGS
        }
        if ss & D == 0 {
            m |= SP16
        }
        if r.bits == 16 {
            m |= CODE16
        }
    }
    if r.sys[CR0] & (EM | TS) != 0 {
        m |= NOFPU
    }
    if r.sys[CR4] & OSXSAVE == 0 || r.sys[XCR0] & 6 != 6 {
        m |= NOAVX
    }
    if r.sys[CR4] & (TSD | FSGSBASE | OSXSAVE) != FSGSBASE | OSXSAVE {
        m |= LIMITED
    }
    if r.sys[CR0] & PG != 0 && r.sys[HOSTED] == 0 {
        m |= mode::PAGED;
        if cpl(r) == 3 {
            m |= USER
        }
    }
    r.mode = m
}

pub fn reload(c: &mut Cpu) {
    refresh(c);
    c.mem.wide |= long(&c.regs);
    c.flush()
}

pub fn settle(r: &mut Regs) {
    if real(r) {
        for i in 0..6 {
            r.r[BASE[i] as usize] = (r.seg[i] as u64) << 4
        }
    }
    refresh_regs(r)
}

pub fn ip(r: &Regs) -> u64 {
    if r.bits == 64 {
        r.pc
    } else {
        r.pc.wrapping_sub(r.r[CSB as usize]) as u32 as u64
    }
}

pub fn set_ip(r: &mut Regs, ip: u64) {
    r.pc = if r.bits == 64 { ip } else { ip.wrapping_add(r.r[CSB as usize]) as u32 as u64 }
}

pub struct Walk {
    pub real: u64,
    marks: [(u64, u8, u64); 5],
}

const ADDR: u64 = 0x000f_ffff_ffff_f000;

fn entry(c: &Cpu, at: u64, n: u8) -> u64 {
    let mut b = [0; 8];
    c.mem.peek(at, &mut b[..n as usize]);
    u64::from_le_bytes(b)
}

pub fn walk(c: &Cpu, at: u64, access: Option<Access>, system: bool) -> Res<Walk> {
    let r = &c.regs;
    let (cr0, cr3, cr4, efer) = (r.sys[CR0], r.sys[CR3], r.sys[CR4], r.sys[EFER]);
    let long = efer & LMA != 0;
    let fail = |why| Err(Fault::Page { at, access: access.unwrap_or(Access::Read), why });
    let (levels, size) = match () {
        _ if long => (if cr4 & LA57 != 0 { 5 } else { 4 }, 8u8),
        _ if cr4 & PAE != 0 => (3, 8),
        _ => (2, 4),
    };
    if long {
        if !canonical(r, at) {
            return fail(Why::NonCanonical);
        }
    }
    let v = if long { at } else { at as u32 as u64 };
    let mut table = cr3
        & if long {
            ADDR
        } else if size == 8 {
            0xffff_ffe0
        } else {
            0xffff_f000
        };
    let (mut write, mut user, mut run) = (true, true, true);
    let mut w = Walk { real: 0, marks: [(0, 0, 0); 5] };
    for level in (0..levels).rev() {
        let (i, shift) = match size {
            8 => (v >> (12 + 9 * level) & 511, 12 + 9 * level),
            _ => (v >> (12 + 10 * level) & 1023, 12 + 10 * level),
        };
        let place = table + i * size as u64;
        let e = entry(c, place, size);
        if e & 1 == 0 {
            return fail(Why::Missing);
        }
        if size == 8 && e >> 63 != 0 && efer & NXE == 0 {
            return fail(Why::Refused);
        }
        // the four top level entries of PAE paging have no access rights
        if long || size == 4 || level < 2 {
            write &= e & 2 != 0;
            user &= e & 4 != 0;
            run &= size == 4 || e >> 63 == 0;
            w.marks[level as usize] = (place, size, if e & 0x20 == 0 { 0x20 } else { 0 });
        }
        let large =
            level > 0 && e & 0x80 != 0 && if size == 4 { cr4 & PSE != 0 } else { level == 1 || level == 2 && long };
        if level > 0 && !large {
            table = if size == 8 { e & ADDR } else { e & 0xffff_f000 };
            continue;
        }
        let low = (1u64 << shift) - 1;
        let base = if size == 4 && large {
            e & 0xffc0_0000 | (e >> 13 & 0xff) << 32
        } else {
            e & if size == 8 { ADDR } else { 0xffff_f000 } & !low
        };
        w.real = base | v & low;
        if access == Some(Access::Write) && e & 0x40 == 0 {
            w.marks[level as usize].2 |= 0x40
        }
        break;
    }
    let Some(a) = access else { return Ok(w) };
    let asks_user = !system && cpl(r) == 3;
    let ok = if asks_user {
        user && (a != Access::Write || write) && (a != Access::Run || run)
    } else {
        match a {
            Access::Run => run && !(user && cr4 & SMEP != 0),
            _ => {
                (a == Access::Read || write || cr0 & WP == 0)
                    && !(user && cr4 & SMAP != 0 && (system || r.fx & AC == 0))
            }
        }
    };
    if !ok {
        return fail(Why::Refused);
    }
    Ok(w)
}

pub fn place(c: &mut Cpu, at: u64, access: Access) -> Res<u64> {
    c.by_kernel = cpl(&c.regs) != 3;
    let w = walk(c, at, Some(access), false)?;
    mark(c, &w);
    Ok(w.real)
}

fn mark(c: &mut Cpu, w: &Walk) {
    for (at, n, bits) in w.marks {
        if bits != 0 {
            set_bits(c, at, n, bits)
        }
    }
}

pub(crate) fn set_bits(c: &mut Cpu, at: u64, n: u8, bits: u64) {
    let v = entry(c, at, n) | bits;
    if let Ok(p) = c.mem.page_w(at >> 12, true) {
        unsafe { std::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(at as usize & 4095), n as usize) }
    }
    c.follow_pages()
}

fn sys_read(c: &mut Cpu, at: u64, buf: &mut [u8]) -> Res {
    if c.regs.mode & mode::PAGED == 0 || cpl(&c.regs) != 3 {
        return c.read(at, buf);
    }
    c.by_kernel = true;
    for (a, n) in split_pages(at, buf.len()) {
        let w = walk(c, a, Some(Access::Read), true)?;
        mark(c, &w);
        let from = a.wrapping_sub(at) as usize;
        if c.mem.peek(w.real, &mut buf[from..from + n]) < n {
            return Err(Fault::Page { at: a, access: Access::Read, why: Why::Unmapped });
        }
    }
    Ok(())
}

fn sys_write(c: &mut Cpu, at: u64, buf: &[u8]) -> Res {
    if c.regs.mode & mode::PAGED == 0 || cpl(&c.regs) != 3 {
        return c.write(at, buf);
    }
    c.by_kernel = true;
    for (a, _) in split_pages(at, buf.len()) {
        let w = walk(c, a, Some(Access::Write), true)?;
        mark(c, &w)
    }
    c.poke(at, buf);
    Ok(())
}

/// Tells and checks a write without doing it. Instructions with several writes do this for all of
/// them first, so that a fault leaves memory unchanged.
fn will_write(c: &mut Cpu, at: u64, v: u64, n: usize) -> Res {
    if c.outside.telling {
        c.tell(at, n, Some(&v.to_le_bytes()[..n]))?
    }
    c.probe_write(at, n)
}

/// Does the writes that [`will_write`] has told and checked.
fn untold(c: &mut Cpu, f: impl FnOnce(&mut Cpu) -> Res) -> Res {
    let telling = std::mem::take(&mut c.outside.telling);
    let r = f(c);
    c.outside.telling = telling;
    r
}

fn word(c: &mut Cpu, at: u64, n: usize) -> Res<u64> {
    let at = if long(&c.regs) { at } else { at as u32 as u64 };
    let mut b = [0; 8];
    sys_read(c, at, &mut b[..n])?;
    Ok(u64::from_le_bytes(b))
}

struct Desc {
    at: u64,
    base: u64,
    limit: u64,
    attr: u64,
    low: u64,
    high: u64,
}

impl Desc {
    fn new(at: u64, low: u64, high: u64) -> Desc {
        let limit = low & 0xffff | low >> 32 & 0xf_0000;
        let attr = low >> 40 & 0xf0ff;
        Desc {
            at,
            base: low >> 16 & 0xff_ffff | low >> 32 & 0xff00_0000 | high << 32,
            limit: if attr >> 15 != 0 { limit << 12 | 0xfff } else { limit },
            attr,
            low,
            high,
        }
    }

    fn kind(&self) -> u8 {
        self.attr as u8 & 0x1f
    }

    fn plain(&self) -> bool {
        self.attr & 0x10 != 0
    }

    fn code(&self) -> bool {
        self.attr & 0x18 == 0x18
    }

    fn conforming(&self) -> bool {
        self.attr & 0x1c == 0x1c
    }

    fn dpl(&self) -> u8 {
        self.attr as u8 >> 5 & 3
    }

    fn present(&self) -> bool {
        self.attr & PRESENT != 0
    }
}

fn descriptor(c: &mut Cpu, s: u16, wide: bool) -> Res<Desc> {
    let (base, limit) = if s & 4 != 0 {
        if c.regs.sys[LDT] & !3 == 0 {
            return gp(s);
        }
        (c.regs.sys[LDT + 1], c.regs.sys[LDT + 2])
    } else {
        (c.regs.sys[GDT], c.regs.sys[GDT_LIMIT])
    };
    let i = (s & !7) as u64;
    if i + 7 > limit {
        return gp(s);
    }
    let at = base.wrapping_add(i);
    let low = word(c, at, 8)?;
    let d = Desc::new(at, low, 0);
    if wide && !d.plain() {
        if i + 15 > limit {
            return gp(s);
        }
        let high = word(c, at.wrapping_add(8), 8)?;
        return Ok(Desc::new(at, low, high & 0xffff_ffff));
    }
    Ok(d)
}

fn accessed(c: &mut Cpu, d: &mut Desc) -> Res {
    if d.attr & 1 == 0 {
        d.attr |= 1;
        sys_write(c, d.at + 5, &[d.attr as u8])?
    }
    Ok(())
}

fn put_seg(c: &mut Cpu, s: usize, sel: u16, base: u64, limit: u64, attr: u64) {
    let before = cpl(&c.regs);
    c.regs.seg[s] = sel;
    reg!(c, BASE[s]) = base;
    (c.regs.sys[LIMIT + s], c.regs.sys[ATTR + s]) = (limit, attr);
    if s == 1 && c.regs.mode & mode::PAGED != 0 && cpl(&c.regs) != before {
        c.empty()
    }
}

fn put_real(c: &mut Cpu, s: usize, sel: u16) {
    let (limit, attr) = if virtual86(&c.regs) {
        (0xffff, if s == 1 { 0xfb } else { 0xf3 })
    } else {
        (c.regs.sys[LIMIT + s], c.regs.sys[ATTR + s])
    };
    put_seg(c, s, sel, (sel as u64) << 4, limit, attr)
}

pub fn load_seg(c: &mut Cpu, s: usize, sel: u16) -> Res {
    if real(&c.regs) {
        put_real(c, s, sel);
        refresh(c);
        return Ok(());
    }
    let cpl = cpl(&c.regs);
    if sel & !3 == 0 {
        if s == 2 && !(c.regs.bits == 64 && cpl != 3 && sel as u8 & 3 == cpl) {
            return gp(0);
        }
        let attr = if s == 2 { D } else { 0 };
        put_seg(c, s, sel, 0, 0, attr);
        refresh(c);
        return Ok(());
    }
    let mut d = descriptor(c, sel, false)?;
    let rpl = sel as u8 & 3;
    let ok = if s == 2 {
        d.attr & 0x1a == 0x12 && rpl == cpl && d.dpl() == cpl
    } else {
        d.plain() && d.attr & 0xa != 8 && (d.conforming() || rpl.max(cpl) <= d.dpl())
    };
    if !ok {
        return gp(sel);
    }
    if !d.present() {
        return trap(if s == 2 { 12 } else { 11 }, sel & !3);
    }
    accessed(c, &mut d)?;
    put_seg(c, s, sel, d.base, d.limit, d.attr);
    refresh(c);
    Ok(())
}

pub fn select(c: &mut Cpu, s: usize, sel: u16) -> Res {
    if real(&c.regs) {
        put_real(c, s, sel)
    } else if sel & !3 == 0 || c.regs.sys[GDT_LIMIT] == 0 {
        c.regs.seg[s] = sel
    } else {
        let d = descriptor(c, sel, false)?;
        if !d.present() || !d.plain() {
            return trap(if d.present() { 13 } else { 11 }, sel & !3);
        }
        put_seg(c, s, sel, d.base, d.limit, d.attr)
    }
    refresh(c);
    Ok(())
}

#[derive(Clone, Copy)]
struct Stack {
    base: u64,
    mask: u64,
    sp: u64,
    wide: bool,
}

impl Stack {
    fn now(c: &Cpu) -> Stack {
        let r = &c.regs;
        let wide = r.bits == 64;
        let mask = if wide {
            !0
        } else if r.sys[ATTR + 2] & D != 0 {
            0xffff_ffff
        } else {
            0xffff
        };
        Stack { base: if wide { 0 } else { r.r[SSB as usize] }, mask, sp: r.r[4], wide }
    }

    fn widen(&mut self, yes: bool) {
        if yes {
            (self.base, self.mask, self.wide) = (0, !0, true)
        }
    }

    fn at(&self, off: u64) -> u64 {
        let a = self.base.wrapping_add(self.sp.wrapping_add(off) & self.mask);
        if self.wide {
            a
        } else {
            a as u32 as u64
        }
    }

    fn room(&mut self, c: &Cpu, n: u64) -> Res {
        self.sp = self.sp.wrapping_sub(n) & self.mask | self.sp & !self.mask;
        let (from, attr, limit) = (self.sp & self.mask, c.regs.sys[ATTR + 2], c.regs.sys[LIMIT + 2]);
        // an expand-down segment has its limit at the lower end
        let down = !real(&c.regs) && attr & 0xc == 4;
        let out = match self.wide {
            true => !canonical(&c.regs, from) || !canonical(&c.regs, from.wrapping_add(n - 1)),
            false => {
                if down {
                    from <= limit
                } else {
                    from + n - 1 > limit
                }
            }
        };
        if out {
            trap(12, 0)
        } else {
            Ok(())
        }
    }

    fn push(&mut self, c: &mut Cpu, v: u64, n: u64) -> Res {
        self.room(c, n)?;
        c.write(self.at(0), &v.to_le_bytes()[..n as usize])
    }

    fn will_push(mut self, c: &mut Cpu, all: &[u64], n: u64) -> Res {
        for v in all {
            self.room(c, n)?;
            will_write(c, self.at(0), *v, n as usize)?
        }
        Ok(())
    }

    /// Does what [`Stack::will_push`] has told and checked.
    fn push_all(&mut self, c: &mut Cpu, all: &[u64], n: u64) -> Res {
        untold(c, |c| all.iter().try_for_each(|v| self.push(c, *v, n)))?;
        self.keep(c);
        Ok(())
    }

    fn pop(&mut self, c: &mut Cpu, n: u64) -> Res<u64> {
        let v = c.read_n(self.at(0), n as usize)?;
        self.drop(n);
        Ok(v)
    }

    fn drop(&mut self, n: u64) {
        self.sp = self.sp.wrapping_add(n) & self.mask | self.sp & !self.mask
    }

    fn keep(&self, c: &mut Cpu) {
        reg!(c, 4) = self.sp
    }
}

fn to(c: &Cpu, ip: u64) -> Res<u64> {
    if c.regs.bits == 64 {
        return if canonical(&c.regs, ip) { Ok(ip) } else { gp(0) };
    }
    if ip > c.regs.sys[LIMIT + 1] {
        return gp(0);
    }
    Ok(ip.wrapping_add(reg!(c, CSB)) as u32 as u64)
}

fn enter_code(c: &mut Cpu, sel: u16, rpl: u8, mut d: Desc) -> Res {
    if !d.present() {
        return trap(11, sel & !3);
    }
    accessed(c, &mut d)?;
    put_seg(c, 1, sel & !3 | rpl as u16, d.base, d.limit, d.attr);
    refresh(c);
    Ok(())
}

fn far(c: &mut Cpu, sel: u16, off: u64, sz: u64, next: u64, call: bool) -> Res<u64> {
    let mut s = Stack::now(c);
    let back = [c.regs.seg[1] as u64, next];
    if real(&c.regs) {
        if call {
            s.will_push(c, &back, sz)?
        }
        put_real(c, 1, sel);
        refresh(c);
        let at = to(c, off)?;
        if call {
            s.push_all(c, &back, sz)?
        }
        return Ok(at);
    }
    if sel & !3 == 0 {
        return gp(0);
    }
    let cpl = cpl(&c.regs);
    let l = long(&c.regs);
    let mut d = descriptor(c, sel, l)?;
    if d.plain() {
        let ok = d.code() && if d.conforming() { d.dpl() <= cpl } else { sel as u8 & 3 <= cpl && d.dpl() == cpl };
        if !ok || l && d.attr & (L | D) == L | D {
            return gp(sel);
        }
        if !d.present() {
            return trap(11, sel & !3);
        }
        if call {
            s.widen(l && d.attr & L != 0);
            let mut t = s;
            t.room(c, sz)?;
            t.room(c, sz)?;
            accessed(c, &mut d)?;
            s.will_push(c, &back, sz)?
        }
        enter_code(c, sel, cpl, d)?;
        let at = to(c, off)?;
        if call {
            s.push_all(c, &back, sz)?
        }
        return Ok(at);
    }
    if d.dpl() < cpl || d.dpl() < sel as u8 & 3 {
        return gp(sel);
    }
    match d.kind() {
        0x4 | 0xc if !(l && d.kind() == 4) => {}
        1 | 5 | 9 if !l => {}
        _ => return gp(sel),
    }
    if !d.present() {
        return trap(11, sel & !3);
    }
    if d.kind() & 7 != 4 {
        let by = if call { By::Call } else { By::Jump };
        let sel = if d.kind() == 5 { (d.low >> 16) as u16 } else { sel };
        let d = task::find(c, sel, by, 0)?;
        return task::switch(c, sel, d, by, next, None, 0);
    }
    let (n, words) = (
        if l {
            8
        } else if d.kind() == 0xc {
            4
        } else {
            2
        },
        d.low >> 32 & 31,
    );
    let code = (d.low >> 16) as u16;
    let mut off = d.low & 0xffff;
    if n >= 4 {
        off |= d.low >> 32 & 0xffff_0000
    }
    if l {
        off |= d.high << 32
    }
    if code & !3 == 0 {
        return gp(0);
    }
    let t = descriptor(c, code, l)?;
    if !t.code() || t.dpl() > cpl || l && t.attr & (L | D) != L || !call && !t.conforming() && t.dpl() != cpl {
        return gp(code);
    }
    if !t.present() {
        return trap(11, code & !3);
    }
    if !call {
        enter_code(c, code, cpl, t)?;
        return to(c, off);
    }
    if t.conforming() || t.dpl() == cpl {
        s.widen(l);
        s.will_push(c, &back, n)?;
        enter_code(c, code, cpl, t)?;
        let at = to(c, off)?;
        s.push_all(c, &back, n)?;
        return Ok(at);
    }
    let mut args = vec![];
    if !l {
        for i in (0..words).rev() {
            args.push(c.read_n(s.at(i * n), n as usize)?)
        }
    }
    let (ss, sp) = (c.regs.seg[2] as u64, reg!(c, 4));
    let dpl = t.dpl();
    let mut s = inner_stack(c, dpl, 0)?;
    enter_code(c, code, dpl, t)?;
    let all = [&[ss, sp][..], &args, &back].concat();
    s.will_push(c, &all, n)?;
    let at = to(c, off)?;
    s.push_all(c, &all, n)?;
    Ok(at)
}

fn inner_stack(c: &mut Cpu, dpl: u8, ist: u8) -> Res<Stack> {
    let tss = c.regs.sys[TR + 1];
    let limit = c.regs.sys[TR + 2];
    let sel = c.regs.sys[TR] as u16;
    if long(&c.regs) {
        let off = if ist > 0 { 28 + 8 * ist as u64 } else { 4 + 8 * dpl as u64 };
        if off + 7 > limit {
            return trap(10, sel & !3);
        }
        let sp = word(c, tss.wrapping_add(off), 8)?;
        if dpl != cpl(&c.regs) {
            put_seg(c, 2, dpl as u16, 0, 0, D)
        }
        return Ok(Stack { base: 0, mask: !0, sp, wide: true });
    }
    let wide = c.regs.sys[TR + 3] & 8 != 0;
    let off = if wide { 4 + 8 * dpl as u64 } else { 2 + 4 * dpl as u64 };
    let n = if wide { 4 } else { 2 };
    if off + n + 1 > limit {
        return trap(10, sel & !3);
    }
    let sp = word(c, tss.wrapping_add(off), n as usize)?;
    let ss = word(c, tss.wrapping_add(off + n), 2)? as u16;
    if ss & !3 == 0 {
        return trap(10, 0);
    }
    let mut d = descriptor(c, ss, false)?;
    if ss as u8 & 3 != dpl || d.dpl() != dpl || d.attr & 0x1a != 0x12 {
        return trap(10, ss & !3);
    }
    if !d.present() {
        return trap(12, ss & !3);
    }
    accessed(c, &mut d)?;
    put_seg(c, 2, ss, d.base, d.limit, d.attr);
    let (mask, sp) = if d.attr & D != 0 { (0xffff_ffff, sp) } else { (0xffff, reg!(c, 4) & 0xffff_0000 | sp & 0xffff) };
    Ok(Stack { base: d.base, mask, sp, wide: false })
}

fn drop_segs(c: &mut Cpu) {
    let cpl = cpl(&c.regs);
    for s in [0, 3, 4, 5] {
        let a = c.regs.sys[ATTR + s];
        let conforming = a & 0x1c == 0x1c;
        if !conforming && (a as u8 >> 5 & 3) < cpl {
            put_seg(c, s, 0, 0, 0, 0)
        }
    }
}

fn back_to(c: &mut Cpu, mut s: Stack, sel: u16, off: u64, n: u64, more: u64, iret: bool) -> Res<u64> {
    let l = long(&c.regs);
    let cpl = cpl(&c.regs);
    if sel & !3 == 0 {
        return gp(0);
    }
    let mut d = descriptor(c, sel, false)?;
    let rpl = sel as u8 & 3;
    if !d.code()
        || rpl < cpl
        || (if d.conforming() { d.dpl() > rpl } else { d.dpl() != rpl })
        || l && d.attr & (L | D) == L | D
    {
        return gp(sel);
    }
    if !d.present() {
        return trap(11, sel & !3);
    }
    accessed(c, &mut d)?;
    let from64 = c.regs.bits == 64;
    if rpl == cpl && !(iret && from64) {
        s.widen(l && d.attr & L != 0);
        enter_code(c, sel, rpl, d)?;
        s.drop(more);
        s.keep(c);
        return to(c, off);
    }
    s.drop(more);
    if !iret {
        c.read_n(s.at(n), n as usize)?;
    }
    let sp = s.pop(c, n)?;
    let ss = s.pop(c, n)? as u16;
    let to64 = l && d.attr & L != 0;
    let (base, limit, attr) = if ss & !3 == 0 {
        if !to64 || rpl == 3 || ss as u8 & 3 != rpl {
            return gp(0);
        }
        (0, 0, D)
    } else {
        let mut e = descriptor(c, ss, false)?;
        if ss as u8 & 3 != rpl || e.attr & 0x1a != 0x12 || e.dpl() != rpl {
            return gp(ss);
        }
        if !e.present() {
            return trap(12, ss & !3);
        }
        accessed(c, &mut e)?;
        (e.base, e.limit, e.attr)
    };
    enter_code(c, sel, rpl, d)?;
    put_seg(c, 2, ss, base, limit, attr);
    refresh(c);
    let mask = if c.regs.bits == 64 {
        !0
    } else if attr & D != 0 {
        0xffff_ffff
    } else {
        0xffff
    };
    reg!(c, 4) = if mask == 0xffff { reg!(c, 4) & !mask | sp & mask } else { sp & mask };
    if !iret {
        let mut t = Stack::now(c);
        t.drop(more);
        t.keep(c)
    }
    if rpl > cpl {
        drop_segs(c)
    }
    to(c, off)
}

/// EFLAGS from the stack. What may change depends on the privilege level; only `iret` from a
/// protected mode kernel sets VIF and VIP.
fn flags_from(c: &mut Cpu, v: u64, sz: u64, cpl: u8, iret: bool) {
    let mut may = ALL | TF | DF | NT | AC | 0x20_0000 | RF;
    if cpl == 0 {
        may |= 0x3000;
        if iret && !real(&c.regs) {
            may |= 0x18_0000
        }
    }
    if cpl <= iopl(&c.regs) {
        may |= IF
    }
    if sz == 2 {
        may &= 0xffff
    }
    let old = c.regs.eflags();
    c.regs.set_eflags((old & !may | v & may) & !if iret { 0 } else { RF });
    if (old ^ v) & may & AC != 0 && c.regs.sys[CR4] & SMAP != 0 && c.regs.mode & mode::PAGED != 0 {
        c.empty()
    }
}

/// Delivers a fault of the instruction at `regs.pc`: a double fault if the handler cannot be
/// reached, and [`SHUTDOWN`] if that fails too.
pub fn raise(c: &mut Cpu, f: Fault) -> Res {
    c.points.hits = 0;
    raise_one(c, f)?;
    own_hits(c)
}

fn own_hits(c: &mut Cpu) -> Res {
    for _ in 0..1000 {
        let hits = std::mem::take(&mut c.points.hits);
        if hits == 0 {
            break;
        }
        c.trapped = hits | c.point_bits(c.regs.pc);
        raise_one(c, Fault::Trap(1))?
    }
    Ok(())
}

pub(crate) fn is_prefix(b: u8) -> bool {
    matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3)
}

/// The address behind the `into` at `regs.pc`. Memory can hold other bytes than the ones that ran,
/// because the program may have changed its page tables since.
fn behind_into(c: &Cpu) -> u64 {
    let mut b = [0; 15];
    let n = c.peek(c.regs.pc, &mut b);
    let prefixes = b[..n].iter().take_while(|b| is_prefix(**b)).count();
    let len = if b[..n].get(prefixes) == Some(&0xce) { prefixes + 1 } else { 1 };
    let to = c.regs.pc.wrapping_add(len as u64);
    if c.regs.bits == 64 {
        to
    } else {
        to as u32 as u64
    }
}

fn raise_one(c: &mut Cpu, f: Fault) -> Res {
    let mut f = f;
    let (mut v, mut code) = vector(c, f).ok_or(f)?;
    let class = |v: u8| match v {
        0 | 10..=13 => 1,
        14 => 2,
        _ => 0,
    };
    if let Fault::Page { why: Why::NonCanonical, access: Access::Read | Access::Write, at } = f {
        if crate::lost::uses_stack(c, at) {
            v = 12
        }
    }
    let mut start = c.regs.pc;
    // tasks whose first instruction faults can start each other forever
    for _ in 0..1000 {
        if let (Fault::Page { at, .. }, 14) = (f, v) {
            c.regs.sys[CR2] = at
        }
        if v == 1 {
            c.regs.sys[DR + 6] = c.regs.sys[DR + 6] & !15 | c.trapped;
            c.regs.sys[DR + 7] &= !GUARDED
        }
        if f == Fault::Overflow {
            c.regs.pc = behind_into(c)
        }
        let old = c.regs.fx;
        if !matches!(v, 1 | 3 | 4) {
            c.regs.fx |= RF
        }
        let done = deliver_one(c, v, code, f == Fault::Overflow);
        let Err(g) = done else {
            let Some(g) = c.late.take() else { return Ok(()) };
            (f, start) = (g, c.regs.pc);
            (v, code) = vector(c, f).ok_or(f)?;
            continue;
        };
        (c.regs.fx, c.regs.pc) = (old, start);
        if matches!(g, Fault::Page { why, .. } if !matches!(why, Why::Missing | Why::Refused | Why::NonCanonical)) {
            return Err(g);
        }
        let (w, wcode) = vector(c, g).ok_or(g)?;
        if v == 8 && class(w) > 0 {
            return Err(Fault::Trap(SHUTDOWN));
        }
        let both = class(v) == 1 && class(w) == 1 || class(v) == 2 && class(w) > 0;
        if let (true, Fault::Page { at, .. }, 14) = (both, g, w) {
            c.regs.sys[CR2] = at
        }
        (f, v, code) = if both { (Fault::Trap(8), 8, Some(0)) } else { (g, w, wcode) }
    }
    Err(Fault::Trap(SHUTDOWN))
}

pub fn step(c: &mut Cpu) -> Res {
    if std::mem::take(&mut c.midway) {
        c.regs.fx |= RF
    }
    raise(c, Fault::Trap(1))
}

pub fn interrupt(c: &mut Cpu, n: u8, from: u64) -> Res {
    let next = std::mem::replace(&mut c.regs.pc, from);
    // in virtual 8086 mode only `int n` depends on IOPL
    let mut b = [0];
    if virtual86(&c.regs)
        && iopl(&c.regs) < 3
        && c.peek(next.wrapping_sub(2), &mut b) == 1
        && b[0] == 0xcd
        && next.wrapping_sub(from) > 1
    {
        return raise(c, Fault::Protection);
    }
    let back = std::mem::replace(&mut c.regs.pc, next);
    match deliver(c, n, None, n != 1) {
        Ok(()) => Ok(()),
        Err(f) => {
            c.regs.pc = back;
            raise(c, f)
        }
    }
}

pub fn deliver(c: &mut Cpu, v: u8, code: Option<u16>, soft: bool) -> Res {
    c.points.hits = 0;
    deliver_one(c, v, code, soft)?;
    if let Some(f) = c.late.take() {
        raise_one(c, f)?
    }
    own_hits(c)
}

fn deliver_one(c: &mut Cpu, v: u8, code: Option<u16>, soft: bool) -> Res {
    let old = c.regs.clone();
    let done = enter(c, v, code, soft);
    if done.is_err() {
        c.regs = old
    }
    done
}

fn enter(c: &mut Cpu, v: u8, code: Option<u16>, soft: bool) -> Res {
    let back = ip(&c.regs);
    let flags = c.regs.eflags();
    let (idt, limit) = (c.regs.sys[IDT], c.regs.sys[IDT_LIMIT]);
    let (cs, ss, sp) = (c.regs.seg[1] as u64, c.regs.seg[2] as u64, reg!(c, 4));
    if !protected(&c.regs) {
        if v as u64 * 4 + 3 > limit {
            return Err(Fault::Protection);
        }
        let e = word(c, idt.wrapping_add(v as u64 * 4), 4)?;
        let mut s = Stack::now(c);
        s.push(c, flags, 2)?;
        s.push(c, cs, 2)?;
        s.push(c, back, 2)?;
        s.keep(c);
        c.regs.fx &= !(IF | TF | AC | RF);
        put_real(c, 1, (e >> 16) as u16);
        refresh(c);
        c.regs.pc = to(c, e & 0xffff)?;
        return Ok(());
    }
    let l = long(&c.regs);
    let size = if l { 16 } else { 8 };
    let ext = !soft as u16;
    let own = v as u16 * 8 | 2 | ext;
    if v as u64 * size + size - 1 > limit {
        return trap(13, own);
    }
    let at = idt.wrapping_add(v as u64 * size);
    let low = word(c, at, 8)?;
    let high = if l { word(c, at.wrapping_add(8), 8)? } else { 0 };
    let kind = (low >> 40) as u8 & 0x1f;
    let cpl = cpl(&c.regs);
    let n = match kind {
        0xe | 0xf => {
            if l {
                8
            } else {
                4
            }
        }
        6 | 7 if !l => 2,
        5 if !l => 0,
        _ => return trap(13, own),
    };
    if soft && (low >> 45) as u8 & 3 < cpl {
        return trap(13, own);
    }
    if low >> 47 & 1 == 0 {
        return trap(11, own);
    }
    let sel = (low >> 16) as u16;
    if n == 0 {
        let d = task::find(c, sel, By::Interrupt, ext)?;
        c.regs.pc = task::switch(c, sel, d, By::Interrupt, back, code, ext)?;
        return Ok(());
    }
    let mut off = low & 0xffff;
    if n > 2 {
        off |= low >> 32 & 0xffff_0000
    }
    off |= high << 32;
    if sel & !3 == 0 {
        return trap(13, ext);
    }
    let out = |f| match f {
        Fault::Trap(x) => Fault::Trap(x | (ext as u32) << 16),
        f => f,
    };
    let d = descriptor(c, sel, false).map_err(out)?;
    if !d.code() || d.dpl() > cpl || l && d.attr & (L | D) != L {
        return trap(13, sel & !3 | ext);
    }
    if !d.present() {
        return trap(11, sel & !3 | ext);
    }
    let vm = virtual86(&c.regs);
    let ist = if l { (low >> 32) as u8 & 7 } else { 0 };
    let inner = !d.conforming() && d.dpl() < cpl;
    if vm && (d.dpl() != 0 || d.conforming()) {
        return trap(13, sel & !3 | ext);
    }
    let rpl = if inner { d.dpl() } else { cpl };
    let segs = c.regs.seg;
    let mut s = if inner || ist > 0 { inner_stack(c, rpl, ist).map_err(out)? } else { Stack::now(c) };
    if vm {
        c.regs.fx &= !VM;
        c.regs.seg[1] = 0
    }
    enter_code(c, sel, rpl, d)?;
    if l {
        s = Stack { base: 0, mask: !0, sp: s.sp & !15, wide: true }
    }
    if vm {
        for i in [5, 4, 3, 0] {
            s.push(c, segs[i] as u64, n).map_err(out)?;
            put_seg(c, i, 0, 0, 0, 0)
        }
    }
    if inner || l {
        s.push(c, ss, n).map_err(out)?;
        s.push(c, sp, n).map_err(out)?;
    }
    s.push(c, flags, n).map_err(out)?;
    s.push(c, cs, n).map_err(out)?;
    s.push(c, back, n).map_err(out)?;
    if let Some(e) = code {
        s.push(c, e as u64, n).map_err(out)?
    }
    s.keep(c);
    c.regs.fx &= !(TF | NT | RF | VM | if kind & 1 == 0 { IF } else { 0 });
    refresh(c);
    c.regs.pc = to(c, off)?;
    Ok(())
}

fn iret(c: &mut Cpu, n: u64, next: u64) -> Res<u64> {
    let mut s = Stack::now(c);
    if real(&c.regs) {
        if virtual86(&c.regs) && iopl(&c.regs) < 3 {
            return gp(0);
        }
        c.read_n(s.at(2 * n), n as usize)?;
        let ip = s.pop(c, n)?;
        let sel = s.pop(c, n)? as u16;
        let f = s.pop(c, n)?;
        s.keep(c);
        put_real(c, 1, sel);
        let cpl = cpl(&c.regs);
        flags_from(c, f, n, cpl, true);
        refresh(c);
        return to(c, ip);
    }
    if c.regs.fx & NT != 0 {
        if long(&c.regs) {
            return gp(0);
        }
        let link = word(c, c.regs.sys[TR + 1], 2)? as u16;
        let d = task::find(c, link, By::Back, 0)?;
        return task::switch(c, link, d, By::Back, next, None, 0);
    }
    c.read_n(s.at(2 * n), n as usize)?;
    let ip = s.pop(c, n)?;
    let sel = s.pop(c, n)? as u16;
    let f = s.pop(c, n)?;
    let cpl = cpl(&c.regs);
    if n == 4 && f & VM != 0 && cpl == 0 && !long(&c.regs) {
        let mut v = [0; 6];
        for x in &mut v {
            *x = s.pop(c, 4)?
        }
        flags_from(c, f, 4, 0, true);
        c.regs.fx |= VM;
        for (i, x) in [(1, sel as u64), (2, v[1]), (0, v[2]), (3, v[3]), (4, v[4]), (5, v[5])] {
            put_real(c, i, x as u16)
        }
        reg!(c, 4) = v[0];
        refresh(c);
        c.empty();
        return to(c, ip & 0xffff);
    }
    let at = back_to(c, s, sel, ip, n, 0, true)?;
    flags_from(c, f, n, cpl, true);
    Ok(at)
}

pub fn enter_syscall(c: &mut Cpu) -> Res {
    if c.regs.sys[EFER] & 1 == 0 || c.regs.bits != 64 {
        return Err(Fault::Invalid);
    }
    let steps = c.regs.fx & TF != 0;
    c.regs.pc = c.regs.sys[LSTAR];
    let f = c.regs.eflags() & !c.regs.sys[FMASK] & !RF;
    c.regs.set_eflags(f);
    let s = (c.regs.sys[STAR] >> 32) as u16 & !3;
    put_seg(c, 1, s, 0, 0xffff_ffff, 0xa09b);
    put_seg(c, 2, s.wrapping_add(8), 0, 0xffff_ffff, 0xc093);
    refresh(c);
    c.trapped = STEP;
    if steps && c.regs.fx & TF != 0 {
        step(c)
    } else {
        Ok(())
    }
}

pub fn enter_sysenter(c: &mut Cpu) -> Res {
    let s = c.regs.sys[SYSENTER_CS] as u16;
    if s & !3 == 0 || !protected(&c.regs) {
        return gp(0);
    }
    c.regs.fx &= !(IF | VM | RF);
    let l = long(&c.regs);
    put_seg(c, 1, s & !3, 0, 0xffff_ffff, if l { 0xa09b } else { 0xc09b });
    put_seg(c, 2, (s & !3).wrapping_add(8), 0, 0xffff_ffff, 0xc093);
    refresh(c);
    reg!(c, 4) = c.regs.sys[SYSENTER_ESP];
    c.regs.pc = c.regs.sys[SYSENTER_EIP];
    c.trapped = STEP;
    if c.regs.fx & TF != 0 {
        step(c)
    } else {
        Ok(())
    }
}

fn other_tables(c: &mut Cpu) {
    if c.paged() {
        c.flush()
    }
}

pub fn set_cr(c: &mut Cpu, n: u8, v: u64) -> Res {
    match n {
        0 => {
            let old = c.regs.sys[CR0];
            if v & PG != 0 && v & PE == 0 || v >> 32 != 0 || v & (NW | CD) == NW {
                return gp(0);
            }
            if v & PG == 0 && c.regs.bits == 64 {
                return gp(0);
            }
            if (v ^ old) & PG != 0 {
                let efer = c.regs.sys[EFER];
                if v & PG == 0 {
                    c.regs.sys[EFER] = efer & !LMA
                } else if efer & LME != 0 {
                    if c.regs.sys[CR4] & PAE == 0 || c.regs.sys[ATTR + 1] & L != 0 && efer & LMA == 0 {
                        return gp(0);
                    }
                    c.regs.sys[EFER] = efer | LMA
                }
            }
            c.regs.sys[CR0] = v | 0x10;
            refresh(c);
            c.mem.wide |= long(&c.regs);
            if (v ^ old) & (PG | PE | WP) != 0 {
                c.flush()
            }
        }
        2 => c.regs.sys[CR2] = v,
        3 => {
            c.regs.sys[CR3] = v & !(1 << 63);
            other_tables(c)
        }
        4 => {
            if long(&c.regs) && c.regs.sys[CR0] & PG != 0 && v & PAE == 0 {
                return gp(0);
            }
            c.regs.sys[CR4] = v;
            refresh(c);
            other_tables(c)
        }
        8 => c.regs.sys[CR8] = v & 15,
        _ => return Err(Fault::Invalid),
    }
    Ok(())
}

fn msr_place(n: u32) -> Option<usize> {
    Some(match n {
        0x1b => APIC,
        0x3b => TSC_ADJUST,
        0x174 => SYSENTER_CS,
        0x175 => SYSENTER_ESP,
        0x176 => SYSENTER_EIP,
        0x277 => PAT,
        0xc000_0080 => EFER,
        0xc000_0081 => STAR,
        0xc000_0082 => LSTAR,
        0xc000_0083 => CSTAR,
        0xc000_0084 => FMASK,
        0xc000_0102 => KERNEL_GS,
        _ => return None,
    })
}

pub fn msr_known(c: &Cpu, n: u32) -> bool {
    matches!(n, 0x10 | 0xc000_0100..=0xc000_0103)
        // one that was never written is left to the host, which then shows that a driver asks for it
        || msr_place(n).is_some_and(|i| i != TSC_ADJUST || c.regs.sys[i] != 0)
        || (0..32).any(|i| c.regs.sys[OTHERS + 2 * i] == n as u64 + 1)
}

pub fn msr(c: &Cpu, n: u32) -> u64 {
    match n {
        0x10 => c.time_stamp(),
        0xc000_0100 => reg!(c, reg::FSB),
        0xc000_0101 => reg!(c, reg::GSB),
        0xc000_0103 => c.profile.tsc_aux as u64,
        _ => match msr_place(n) {
            Some(i) => c.regs.sys[i],
            None => (0..32)
                .map(|i| OTHERS + 2 * i)
                .find(|i| c.regs.sys[*i] == n as u64 + 1)
                .map_or(0, |i| c.regs.sys[i + 1]),
        },
    }
}

pub fn set_msr(c: &mut Cpu, n: u32, v: u64) {
    // with architectural LBRs, DEBUGCTL.LBR has no effect and reads as 0
    let v = if n == 0x1d9 && crate::model::cpuid(c, 7, 0)[3] >> 19 & 1 != 0 { v & !1 } else { v };
    match n {
        0x10 => {
            let more = v.wrapping_sub(c.time_stamp());
            c.regs.sys[TSC_ADJUST] = c.regs.sys[TSC_ADJUST].wrapping_add(more)
        }
        0xc000_0100 => reg!(c, reg::FSB) = v,
        0xc000_0101 => reg!(c, reg::GSB) = v,
        0xc000_0103 => c.profile.tsc_aux = v as u32,
        0xc000_0080 => {
            c.regs.sys[EFER] = v & !LMA | c.regs.sys[EFER] & LMA;
            refresh(c);
            other_tables(c)
        }
        _ => match msr_place(n) {
            Some(i) => c.regs.sys[i] = v,
            None => {
                let mut free = (0..32).map(|i| OTHERS + 2 * i);
                let i = free.find(|i| c.regs.sys[*i] == n as u64 + 1 || c.regs.sys[*i] == 0).unwrap_or(OTHERS + 62);
                (c.regs.sys[i], c.regs.sys[i + 1]) = (n as u64 + 1, v)
            }
        },
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Sy {
    Kernel,
    Protected,
    GetCr,
    SetCr,
    GetDr,
    SetDr,
    SetSeg,
    Jump,
    Call,
    Retf,
    Iret,
    Pusha,
    Popa,
    Enter,
    Popf,
    Intr,
    Pushf,
    Lgdt,
    Lidt,
    Lldt,
    Ltr,
    Lmsw,
    Clts,
    Invlpg,
    Rdmsr,
    Wrmsr,
    Xsetbv,
    Swapgs,
    Sysret,
    Sysexit,
    Ac,
    In,
    Out,
    Ins,
    Outs,
    Off,
    Arpl,
    Wait,
    Vex,
    ArplMem,
    Allowed,
    Rdpmc,
    Nothing,
}

pub unsafe fn run(c: &mut Cpu, o: &Op) -> bool {
    let what: Sy = std::mem::transmute((o.imm as u8).min(Sy::Nothing as u8));
    let old = matches!(what, Sy::Jump | Sy::Call | Sy::Retf | Sy::Iret | Sy::Popa | Sy::SetSeg).then(|| c.regs.clone());
    let done = one(c, o, what);
    if let (Err(_), Some(old)) = (&done, old) {
        c.regs = old
    }
    if c.asks.is_some() && done.is_ok() {
        c.asked_kernel(o, what)
    }
    match done {
        Ok(()) => c.again || c.code_hit || c.noted,
        Err(f) => {
            c.fault = Some(f);
            true
        }
    }
}

fn kernel(c: &Cpu) -> Res {
    if cpl(&c.regs) != 0 {
        gp(0)
    } else {
        Ok(())
    }
}

fn allowed(c: &Cpu, what: u8) -> Res {
    let cr4 = c.regs.sys[CR4];
    let there = match what {
        need::CLOCK if cr4 & TSD != 0 => return kernel(c),
        need::CLOCK => true,
        need::XSAVE => cr4 & OSXSAVE != 0,
        _ => cr4 & FSGSBASE != 0,
    };
    if there {
        Ok(())
    } else {
        Err(Fault::Invalid)
    }
}

fn port(c: &mut Cpu, p: u16, n: u8) -> Res {
    if !protected(&c.regs) || cpl(&c.regs) <= iopl(&c.regs) && !virtual86(&c.regs) {
        return Ok(());
    }
    let (tss, limit) = (c.regs.sys[TR + 1], c.regs.sys[TR + 2]);
    if c.regs.sys[TR + 3] & 8 == 0 || limit < 103 {
        return gp(0);
    }
    let map = word(c, tss.wrapping_add(102), 2)? + p as u64 / 8;
    if map + 1 > limit {
        return gp(0);
    }
    let bits = word(c, tss.wrapping_add(map), 2)? >> (p % 8);
    if bits & ((1 << n) - 1) != 0 {
        gp(0)
    } else {
        Ok(())
    }
}

fn one(c: &mut Cpu, o: &Op, what: Sy) -> Res {
    let (a, b) = (reg!(c, o.a), reg!(c, o.b));
    let n = o.sz as u64;
    match what {
        Sy::Kernel => kernel(c)?,
        Sy::Protected => {
            if real(&c.regs) {
                return Err(Fault::Invalid);
            }
        }
        Sy::GetCr => {
            kernel(c)?;
            let i = match o.c {
                0 => CR0,
                2 => CR2,
                3 => CR3,
                4 => CR4,
                8 => CR8,
                _ => return Err(Fault::Invalid),
            };
            reg!(c, o.d) = c.regs.sys[i]
        }
        Sy::SetCr => {
            kernel(c)?;
            let v = a & mask(o.sz);
            if c.regs.sys[HOSTED] != 0 {
                match o.c {
                    3 => _ = c.wish(Wish::Space { table: v })?,
                    8 if v >> 4 != 0 => return gp(0),
                    8 if v < c.regs.sys[CR8] => c.looks(),
                    _ => {}
                }
            }
            set_cr(c, o.c, v)?
        }
        Sy::GetDr | Sy::SetDr => {
            // DR4 and DR5 are aliases of DR6 and DR7. With debugging extensions they are missing like DR8
            let alias = matches!(o.c, 4 | 5);
            let there = o.c <= 7 && !(alias && c.regs.sys[CR4] & DE != 0);
            // the GD check comes before the privilege check
            if there && c.regs.sys[DR + 7] & GUARDED != 0 {
                c.trapped = GUARD;
                return Err(Fault::Trap(1));
            }
            kernel(c)?;
            if !there {
                return Err(Fault::Invalid);
            }
            let i = DR + if alias { o.c + 2 } else { o.c } as usize;
            if what == Sy::GetDr {
                reg!(c, o.d) = c.regs.sys[i]
            } else {
                if o.c >= 4 && (a & mask(o.sz)) >> 32 != 0 {
                    return gp(0);
                }
                c.regs.sys[i] = match o.c {
                    6 | 4 => a & 0x1_e00f | 0xffff_0ff0,
                    7 | 5 => a & 0xffff_2bff | 0x400,
                    _ => a & mask(o.sz),
                };
                c.load_points();
                c.code_hit = true
            }
        }
        Sy::SetSeg => load_seg(c, o.c as usize, a as u16)?,
        Sy::Jump | Sy::Call => {
            let next = reg!(c, o.d);
            reg!(c, o.d) = far(c, b as u16, a & mask(o.sz), n, next, what == Sy::Call)?
        }
        Sy::Retf => {
            let mut s = Stack::now(c);
            c.read_n(s.at(n), n as usize)?;
            let ip = s.pop(c, n)?;
            let sel = s.pop(c, n)? as u16;
            let more = o.imm as u64 >> 8 & 0xffff;
            reg!(c, o.d) = if real(&c.regs) {
                s.drop(more);
                s.keep(c);
                put_real(c, 1, sel);
                refresh(c);
                to(c, ip)?
            } else {
                back_to(c, s, sel, ip, n, more, false)?
            }
        }
        Sy::Iret => reg!(c, o.d) = iret(c, n, a)?,
        Sy::Pusha => {
            let mut s = Stack::now(c);
            let all: [u64; 8] = std::array::from_fn(|i| reg!(c, i));
            s.will_push(c, &all, n)?;
            s.push_all(c, &all, n)?
        }
        Sy::Popa => {
            let mut s = Stack::now(c);
            let mut v = [0; 8];
            for i in (0..8).rev() {
                v[i] = s.pop(c, n)?
            }
            s.keep(c);
            for (i, x) in v.iter().enumerate().filter(|x| x.0 != 4) {
                reg!(c, i) = if n == 2 { reg!(c, i) & !0xffff } else { 0 } | x
            }
        }
        Sy::Enter => {
            let (size, level) = (o.imm as u64 >> 8 & 0xffff, o.imm as u64 >> 24 & 31);
            let mut s = Stack::now(c);
            let bp = Stack { sp: reg!(c, reg::RBP), ..s };
            let mut frame = 0;
            let mut all: Vec<(u64, u64)> = vec![];
            for i in 0..=level {
                let v = if i == 0 {
                    bp.sp
                } else if i == level {
                    frame
                } else {
                    let from = bp.at((i * n).wrapping_neg());
                    let mut b = c.read_n(from, n as usize)?.to_le_bytes();
                    // the old frame pointers can be where the instruction itself pushes
                    for (at, b) in (from..).zip(&mut b[..n as usize]) {
                        for (to, v) in &all {
                            if let Some(new) = v.to_le_bytes()[..n as usize].get(at.wrapping_sub(*to) as usize) {
                                *b = *new
                            }
                        }
                    }
                    u64::from_le_bytes(b)
                };
                s.room(c, n)?;
                will_write(c, s.at(0), v, n as usize)?;
                if i == 0 {
                    frame = s.sp
                }
                all.push((s.at(0), v))
            }
            s.drop(size.wrapping_neg());
            c.probe_write(s.at(0), 1)?;
            untold(c, |c| all.iter().try_for_each(|(at, v)| c.write_n(*at, *v, n as usize)))?;
            s.keep(c);
            reg!(c, reg::RBP) = if n == 2 { bp.sp & !0xffff | frame & 0xffff } else { frame & mask(o.sz) }
        }
        Sy::Pushf | Sy::Popf | Sy::Intr => {
            if what == Sy::Popf {
                c.read_n(Stack::now(c).at(0), n as usize)?;
            }
            if virtual86(&c.regs) && iopl(&c.regs) < 3 {
                return gp(0);
            }
            let cpl = cpl(&c.regs);
            match what {
                Sy::Pushf => reg!(c, o.d) = c.regs.eflags() & !(RF | VM),
                Sy::Popf => {
                    let mut s = Stack::now(c);
                    let v = s.pop(c, n)?;
                    s.keep(c);
                    let old = c.regs.fx & VM;
                    flags_from(c, v, n, cpl, false);
                    c.regs.fx = c.regs.fx & !VM | old
                }
                _ if cpl > iopl(&c.regs) => return gp(0),
                _ => c.regs.fx = c.regs.fx & !IF | if o.c != 0 { IF } else { 0 },
            }
            if c.regs.fx & IF != 0 && c.regs.sys[HOSTED] != 0 {
                c.looks()
            }
        }
        Sy::Lgdt | Sy::Lidt => {
            kernel(c)?;
            let limit = c.read_n(a, 2)?;
            let base = c.read_n(a.wrapping_add(2), if n == 8 { 8 } else { 4 })?;
            let i = if what == Sy::Lgdt { GDT } else { IDT };
            if n == 8 && !canonical(&c.regs, base) {
                return gp(0);
            }
            (c.regs.sys[i], c.regs.sys[i + 1]) = (if n == 2 { base & 0xff_ffff } else { base }, limit)
        }
        Sy::Lldt | Sy::Ltr => {
            kernel(c)?;
            if real(&c.regs) {
                return Err(Fault::Invalid);
            }
            let sel = a as u16;
            let i = if what == Sy::Lldt { LDT } else { TR };
            if sel & !3 == 0 {
                if what == Sy::Ltr {
                    return gp(0);
                }
                c.regs.sys[LDT] = sel as u64;
                c.regs.sys[LDT + 3] = 0;
                return Ok(());
            }
            let l = long(&c.regs);
            let mut d = descriptor(c, sel, l)?;
            let good = if what == Sy::Lldt { d.kind() == 2 } else { d.kind() == 9 || d.kind() == 1 && !l };
            if sel & 4 != 0 || !good {
                return gp(sel);
            }
            if !d.present() {
                return trap(11, sel & !3);
            }
            if l && !canonical(&c.regs, d.base) {
                return gp(sel);
            }
            if what == Sy::Ltr {
                d.attr |= 2;
                let at = d.at + 5;
                sys_write(c, at, &[d.attr as u8])?
            }
            for (k, v) in [sel as u64, d.base, d.limit, d.attr].into_iter().enumerate() {
                c.regs.sys[i + k] = v
            }
        }
        Sy::Lmsw => {
            kernel(c)?;
            // LMSW can set PE but not clear it
            let v = c.regs.sys[CR0];
            set_cr(c, 0, v & !0xe | a & 0xf)?
        }
        Sy::Clts => {
            kernel(c)?;
            c.regs.sys[CR0] &= !TS;
            refresh(c)
        }
        Sy::Invlpg => {
            kernel(c)?;
            other_tables(c)
        }
        Sy::Rdmsr => {
            kernel(c)?;
            let n = reg!(c, reg::RCX) as u32;
            let v = match c.regs.sys[HOSTED] != 0 && (c.outside.msrs || !msr_known(c, n)) {
                true => c.wish(Wish::Msr { nr: n, write: None })?,
                false => msr(c, n),
            };
            (reg!(c, reg::RAX), reg!(c, reg::RDX)) = (v as u32 as u64, v >> 32)
        }
        Sy::Wrmsr => {
            kernel(c)?;
            let v = reg!(c, reg::RAX) as u32 as u64 | reg!(c, reg::RDX) << 32;
            let n = reg!(c, reg::RCX) as u32;
            let refused = match n {
                0x175 | 0x176 | 0xc000_0082 | 0xc000_0083 | 0xc000_0100..=0xc000_0102 => !canonical(&c.regs, v),
                0xc000_0084 => v >> 32 != 0,
                0xc000_0080 => {
                    v & !(1 | LME | LMA | NXE) != 0 || c.regs.sys[CR0] & PG != 0 && (v ^ c.regs.sys[EFER]) & LME != 0
                }
                _ => false,
            };
            if refused {
                return gp(0);
            }
            if c.regs.sys[HOSTED] != 0 && (c.outside.msrs || !msr_known(c, n)) {
                c.wish(Wish::Msr { nr: n, write: Some(v) })?;
                return Ok(());
            }
            set_msr(c, n, if n == 0x174 { v as u32 as u64 } else { v })
        }
        Sy::Xsetbv => {
            kernel(c)?;
            let v = reg!(c, reg::RAX) as u32 as u64 | reg!(c, reg::RDX) << 32;
            let known = crate::help::supported(&c.profile) as u64;
            let partly = !matches!(v & 0xe0, 0 | 0xe0) || v & 0xe0 != 0 && v & 4 == 0;
            if reg!(c, reg::RCX) as u32 != 0 || v & 1 == 0 || v & 6 == 4 || v & !known != 0 || partly {
                return gp(0);
            }
            c.regs.sys[XCR0] = v;
            refresh(c)
        }
        Sy::Swapgs => {
            kernel(c)?;
            let v = c.regs.sys[KERNEL_GS];
            c.regs.sys[KERNEL_GS] = std::mem::replace(&mut reg!(c, reg::GSB), v)
        }
        Sy::Sysret => {
            // Intel supports SYSCALL only in 64 bit code
            if c.regs.sys[EFER] & 1 == 0 || c.regs.bits != 64 {
                return Err(Fault::Invalid);
            }
            kernel(c)?;
            if n == 8 && !canonical(&c.regs, reg!(c, reg::RCX)) {
                return gp(0);
            }
            let s = (c.regs.sys[STAR] >> 48) as u16;
            let l = long(&c.regs);
            if l {
                let f = reg!(c, 11) & 0x3c_7fd7;
                c.regs.set_eflags(f)
            } else {
                c.regs.fx |= IF
            }
            let (cs, attr) = if n == 8 { (s.wrapping_add(16) | 3, 0xa0fb) } else { (s | 3, 0xc0fb) };
            put_seg(c, 1, cs, 0, 0xffff_ffff, attr);
            put_seg(c, 2, s.wrapping_add(8) | 3, 0, 0xffff_ffff, 0xc0f3);
            refresh(c);
            reg!(c, o.d) = if n == 8 { reg!(c, reg::RCX) } else { reg!(c, reg::RCX) as u32 as u64 }
        }
        Sy::Sysexit => {
            kernel(c)?;
            let s = c.regs.sys[SYSENTER_CS] as u16;
            if s & !3 == 0 || !protected(&c.regs) {
                return gp(0);
            }
            if n == 8 && !(canonical(&c.regs, reg!(c, reg::RCX)) && canonical(&c.regs, reg!(c, reg::RDX))) {
                return gp(0);
            }
            let (more, attr) = if n == 8 { (32, 0xa0fb) } else { (16, 0xc0fb) };
            put_seg(c, 1, s.wrapping_add(more) | 3, 0, 0xffff_ffff, attr);
            put_seg(c, 2, s.wrapping_add(more + 8) | 3, 0, 0xffff_ffff, 0xc0f3);
            refresh(c);
            reg!(c, 4) = reg!(c, reg::RCX) & mask(o.sz);
            reg!(c, o.d) = reg!(c, reg::RDX) & mask(o.sz)
        }
        Sy::Ac => {
            if c.regs.sys[CR4] & SMAP == 0 {
                return Err(Fault::Invalid);
            }
            kernel(c)?;
            c.regs.fx = c.regs.fx & !AC | if o.c != 0 { AC } else { 0 };
            if c.paged() {
                c.empty()
            }
        }
        Sy::In => {
            port(c, a as u16, o.sz)?;
            let v = c.wish(Wish::In { port: a as u16, len: o.sz })?;
            reg!(c, o.d) = v & mask(o.sz)
        }
        Sy::Out => {
            port(c, a as u16, o.sz)?;
            c.wish(Wish::Out { port: a as u16, len: o.sz, value: (b & mask(o.sz)) as u32 })?;
        }
        Sy::Ins | Sy::Outs => {
            let am = mask((o.imm >> 8) as u8 / 8);
            let rep = o.imm >> 16 & 1 != 0;
            let left = reg!(c, reg::RCX) & am;
            let p = reg!(c, reg::RDX) as u16;
            port(c, p, o.sz)?;
            if rep && left == 0 {
                return Ok(());
            }
            let r = if what == Sy::Ins { reg::RDI } else { reg::RSI };
            let i = reg!(c, r) & am;
            let at = b.wrapping_add(i);
            let at = if c.regs.bits == 64 { at } else { at as u32 as u64 };
            if what == Sy::Ins {
                c.probe_write(at, o.sz as usize)?;
                let v = c.wish(Wish::In { port: p, len: o.sz })?;
                c.write_n(at, v, o.sz as usize)?
            } else {
                let v = c.read_n(at, o.sz as usize)?;
                c.wish(Wish::Out { port: p, len: o.sz, value: v as u32 })?;
            }
            let put =
                |c: &mut Cpu, r: u8, v: u64| reg!(c, r) = if am == 0xffff { reg!(c, r) & !am | v & am } else { v & am };
            put(c, r, if c.regs.fx & DF != 0 { i.wrapping_sub(n) } else { i.wrapping_add(n) });
            if rep {
                put(c, reg::RCX, left - 1);
                c.again = left > 1
            }
        }
        Sy::Wait => {
            if c.regs.sys[CR0] & (TS | 2) == TS | 2 {
                return Err(Fault::Trap(7));
            }
        }
        Sy::Vex => {
            if real(&c.regs) {
                return Err(Fault::Invalid);
            }
        }
        Sy::Off => return Err(if o.c == 1 && c.regs.sys[CR0] & EM != 0 { Fault::Invalid } else { Fault::Trap(7) }),
        Sy::Arpl => {
            let less = a & 3 < b & 3;
            reg!(c, o.d) = if less { a & !3 | b & 3 } else { a };
            reg!(c, o.c) = (less as u64) << 6
        }
        Sy::ArplMem => {
            let v = c.read_n(a, 2)?;
            let less = v & 3 < b & 3;
            if less {
                c.write(a, &((v & !3 | b & 3) as u16).to_le_bytes())?
            }
            reg!(c, o.c) = (less as u64) << 6
        }
        Sy::Allowed => allowed(c, o.c)?,
        Sy::Rdpmc => {
            if c.regs.sys[CR4] & PCE == 0 {
                kernel(c)?
            }
        }
        Sy::Nothing => {}
    }
    Ok(())
}

pub(crate) fn tables(c: &mut Cpu, o: &Op) -> Res {
    let a = reg!(c, o.a);
    let low = o.imm & !8;
    if o.imm < 16 {
        if c.regs.sys[CR4] & UMIP != 0 {
            kernel(c)?
        }
        let v = match low {
            0 | 1 => {
                let i = if low == 0 { GDT } else { IDT };
                let (limit, base) = (c.regs.sys[i + 1], c.regs.sys[i]);
                let wide = c.regs.bits == 64;
                let to = a.wrapping_add(2);
                let (to, n) = if wide { (to, 8) } else { (to as u32 as u64, 4) };
                will_write(c, a, limit, 2)?;
                will_write(c, to, base, n)?;
                return untold(c, |c| c.write_n(a, limit, 2).and_then(|_| c.write_n(to, base, n)));
            }
            _ if low < 4 && real(&c.regs) => return Err(Fault::Invalid),
            2 => c.regs.sys[LDT],
            3 => c.regs.sys[TR],
            _ => c.regs.sys[CR0],
        };
        if o.imm & 8 != 0 {
            return c.write_n(a, v, 2);
        }
        reg!(c, o.d) = v;
        return Ok(());
    }
    if real(&c.regs) {
        return Err(Fault::Invalid);
    }
    (reg!(c, o.d), reg!(c, reg::T2)) = (0, 0);
    let sel = a as u16;
    if sel & !3 == 0 {
        return Ok(());
    }
    let l = long(&c.regs);
    let d = match descriptor(c, sel, l) {
        Ok(d) => d,
        Err(Fault::Page { at, access, why }) => return Err(Fault::Page { at, access, why }),
        Err(_) => return Ok(()),
    };
    let reach = d.conforming() || d.dpl() >= cpl(&c.regs).max(sel as u8 & 3);
    let kind = d.kind();
    let good = match o.imm {
        16 => d.plain() || matches!(kind, 2 | 9 | 0xb) || !l && matches!(kind, 1 | 3),
        17 => d.plain() || matches!(kind, 2 | 9 | 0xb | 0xc) || !l && matches!(kind, 1 | 3 | 4 | 5),
        18 => d.plain() && d.attr & 0xa != 8,
        _ => d.plain() && d.attr & 0xa == 2,
    };
    if good && reach {
        reg!(c, reg::T2) = 1;
        reg!(c, o.d) = match o.imm {
            16 => d.limit,
            17 => d.low >> 32 & 0x00ff_ff00,
            _ => 0,
        }
    }
    Ok(())
}
