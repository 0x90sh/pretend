//! Compares system level x86 with a real processor through the Windows Hypervisor Platform. Every
//! case is a machine with random tables and one instruction, whose handlers are all `hlt`, so the
//! final address tells which one was called.

use crate::gen::Rng;
use crate::whp::{name, Stop, Vm};
use iced_x86::*;
use pretend_core::cpu::{Cpu, Exit, Fault, Regs};
use pretend_core::mem::{Mem, Why, R, W, X};
use pretend_core::outside::Wish;
use pretend_core::x86sys::{self, at, BASE};
use std::collections::BTreeMap;

const RAM: usize = 0x11_0000;
const GDT: usize = 0x1000;
const LDT: usize = 0x1800;
const IDT: usize = 0x2000;
const TSS: usize = 0x3000;
const HAND: u64 = 0x9000;
const TABLES: usize = 0xa000;
const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const STACK: u64 = 0x4_0000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Real,
    V86,
    P16,
    P32,
    Long,
    Compat,
}

const MODES: [Mode; 6] = [Mode::Real, Mode::V86, Mode::P16, Mode::P32, Mode::Long, Mode::Compat];

#[derive(Clone, Copy, PartialEq, Default)]
struct Seg {
    sel: u16,
    base: u64,
    limit: u32,
    attr: u16,
}

impl std::fmt::Debug for Seg {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{:x} base {:x} limit {:x} attr {:x}", self.sel, self.base, self.limit, self.attr)
    }
}

#[derive(Clone, PartialEq, Debug)]
struct State {
    r: [u64; 16],
    ip: u64,
    fl: u64,
    seg: [Seg; 8],
    gdt: (u64, u64),
    idt: (u64, u64),
    cr: [u64; 4],
    efer: u64,
    /// KERNEL_GS_BASE, SYSENTER_CS, EIP and ESP, STAR, LSTAR, CSTAR, FMASK.
    msr: [u64; 8],
    dr: [u64; 2],
    points: [u64; 4],
    x: [u128; 16],
    mxcsr: u64,
}

impl State {
    fn names() -> Vec<u32> {
        let mut v: Vec<u32> = (name::RAX..name::RAX + 16).collect();
        v.extend([name::RIP, name::RFLAGS]);
        v.extend(name::ES..name::ES + 8);
        v.extend([name::GDTR, name::IDTR, name::CR0, name::CR2, name::CR3, name::CR4, name::EFER]);
        v.extend([
            name::KERNEL_GS,
            name::SYSENTER_CS,
            name::SYSENTER_EIP,
            name::SYSENTER_ESP,
            name::STAR,
            name::LSTAR,
            name::CSTAR,
            name::SFMASK,
        ]);
        v.extend(name::DR0..name::DR0 + 4);
        v.extend([name::DR6, name::DR7]);
        v.extend(name::XMM0..name::XMM0 + 16);
        v.extend([
            name::FPCS,
            name::XMMCS,
            name::PENDING,
            name::SHADOW,
            name::PENDING_EVENT,
            name::PENDING_DEBUG,
            name::CR8,
        ]);
        v
    }

    fn to_vm(&self) -> Vec<u128> {
        let w = |x: u64| x as u128;
        let mut v: Vec<u128> = self.r.iter().map(|x| w(*x)).collect();
        v.extend([w(self.ip), w(self.fl)]);
        v.extend(
            self.seg
                .iter()
                .map(|s| w(s.base) | (s.limit as u128) << 64 | (s.sel as u128) << 96 | (s.attr as u128) << 112),
        );
        v.extend([self.gdt, self.idt].map(|t| (t.1 as u128) << 48 | (t.0 as u128) << 64));
        v.extend(self.cr.map(w));
        v.push(w(self.efer));
        v.extend(self.msr.map(w));
        v.extend(self.points.map(w));
        v.extend(self.dr.map(w));
        v.extend(self.x);
        v.extend([0x37f, (self.mxcsr as u128) << 64 | 0xffffu128 << 96, 0, 0, 0, 0, 0]);
        v
    }

    fn from_vm(v: &[u128]) -> State {
        let q = |i: usize| v[i] as u64;
        State {
            r: std::array::from_fn(q),
            ip: q(16),
            fl: q(17),
            seg: std::array::from_fn(|i| {
                let s = v[18 + i];
                Seg { base: s as u64, limit: (s >> 64) as u32, sel: (s >> 96) as u16, attr: (s >> 112) as u16 }
            }),
            gdt: ((v[26] >> 64) as u64, (v[26] >> 48) as u64 & 0xffff),
            idt: ((v[27] >> 64) as u64, (v[27] >> 48) as u64 & 0xffff),
            cr: std::array::from_fn(|i| q(28 + i)),
            efer: q(32),
            msr: std::array::from_fn(|i| q(33 + i)),
            dr: [q(45), q(46)],
            points: std::array::from_fn(|i| q(41 + i)),
            x: std::array::from_fn(|i| v[47 + i]),
            mxcsr: (v[64] >> 64) as u32 as u64,
        }
    }

    fn to_cpu(&self, c: &mut Cpu) {
        let mut r = Regs { bits: 64, ..Default::default() };
        x86sys::reset(&mut r);
        r.r[..16].copy_from_slice(&self.r);
        for i in 0..6 {
            let s = self.seg[i];
            r.seg[i] = s.sel;
            r.r[BASE[i] as usize] = s.base;
            (r.sys[at::LIMIT + i], r.sys[at::ATTR + i]) = (s.limit as u64, s.attr as u64)
        }
        for (i, k) in [(6, at::LDT), (7, at::TR)] {
            let s = self.seg[i];
            (r.sys[k], r.sys[k + 1], r.sys[k + 2], r.sys[k + 3]) = (s.sel as u64, s.base, s.limit as u64, s.attr as u64)
        }
        (r.sys[at::GDT], r.sys[at::GDT_LIMIT]) = self.gdt;
        (r.sys[at::IDT], r.sys[at::IDT_LIMIT]) = self.idt;
        for (k, v) in [at::CR0, at::CR2, at::CR3, at::CR4].iter().zip(self.cr) {
            r.sys[*k] = v
        }
        r.sys[at::EFER] = self.efer;
        for (k, v) in MSRS.iter().zip(self.msr) {
            r.sys[*k] = v
        }
        (r.sys[at::DR + 6], r.sys[at::DR + 7]) = (self.dr[0], self.dr[1]);
        (0..4).for_each(|i| r.sys[at::DR + i] = self.points[i]);
        for (v, x) in r.v.iter_mut().zip(self.x) {
            (v.0[0], v.0[1]) = (x as u64, (x >> 64) as u64)
        }
        r.mxcsr = self.mxcsr as u32;
        r.set_eflags(self.fl);
        c.regs = r;
        x86sys::reload(c);
        x86sys::set_ip(&mut c.regs, self.ip)
    }

    fn from_cpu(c: &Cpu) -> State {
        let r = &c.regs;
        let row = |k: usize| Seg {
            sel: r.sys[k] as u16,
            base: r.sys[k + 1],
            limit: r.sys[k + 2] as u32,
            attr: r.sys[k + 3] as u16,
        };
        State {
            r: std::array::from_fn(|i| r.r[i]),
            ip: x86sys::ip(r),
            fl: r.eflags(),
            seg: std::array::from_fn(|i| match i {
                6 => row(at::LDT),
                7 => row(at::TR),
                _ => Seg {
                    sel: r.seg[i],
                    base: r.r[BASE[i] as usize],
                    limit: r.sys[at::LIMIT + i] as u32,
                    attr: r.sys[at::ATTR + i] as u16,
                },
            }),
            gdt: (r.sys[at::GDT], r.sys[at::GDT_LIMIT]),
            idt: (r.sys[at::IDT], r.sys[at::IDT_LIMIT]),
            cr: [at::CR0, at::CR2, at::CR3, at::CR4].map(|k| r.sys[k]),
            efer: r.sys[at::EFER],
            msr: MSRS.map(|k| r.sys[k]),
            dr: [r.sys[at::DR + 6], r.sys[at::DR + 7]],
            points: std::array::from_fn(|i| r.sys[at::DR + i]),
            x: std::array::from_fn(|i| r.v[i].0[0] as u128 | (r.v[i].0[1] as u128) << 64),
            mxcsr: r.mxcsr as u64,
        }
    }
}

const MSRS: [usize; 8] =
    [at::KERNEL_GS, at::SYSENTER_CS, at::SYSENTER_EIP, at::SYSENTER_ESP, at::STAR, at::LSTAR, at::CSTAR, at::FMASK];

fn desc(base: u64, limit: u64, attr: u64) -> u64 {
    let limit = if attr >> 15 != 0 { limit >> 12 } else { limit };
    limit & 0xffff | (base & 0xff_ffff) << 16 | attr << 40 | (limit >> 16 & 15) << 48 | (base >> 24 & 0xff) << 56
}

fn gate(sel: u16, off: u64, kind: u64, words: u64) -> [u64; 2] {
    [off & 0xffff | (sel as u64) << 16 | words << 32 | kind << 40 | (off >> 16 & 0xffff) << 48, off >> 32]
}

struct Case {
    hyper: bool,
    bits: u32,
    s: State,
    ram: Vec<u8>,
    code: Vec<u8>,
    ins: Instruction,
}

fn plain(rng: &mut Rng) -> Vec<u8> {
    let mut m = vec![0u8; RAM];
    m[0x9000..0xa000].fill(0xf4);
    m[CODE as usize..DATA as usize].fill(0xf4);
    for b in m[DATA as usize..].chunks_exact_mut(8) {
        let v = rng.gpr();
        b.copy_from_slice(&v.to_le_bytes())
    }
    m
}

mod slot {
    pub const CODE0: u16 = 1;
    pub const DATA0: u16 = 2;
    pub const CODE3: u16 = 3;
    pub const DATA3: u16 = 4;
    pub const CODE16: u16 = 5;
    pub const DATA16: u16 = 6;
    pub const TSS: u16 = 13;
    pub const LDT: u16 = 15;
    pub const GATE: u16 = 17;
    pub const GATE2: u16 = 19;
    pub const FREE_TSS: u16 = 22;
    pub const COUNT: u16 = 40;
}

fn build(rng: &mut Rng, mode: Mode, base: &[u8], only: &str) -> Option<Case> {
    let mut ram = base.to_vec();
    let long = matches!(mode, Mode::Long | Mode::Compat);
    let user = mode == Mode::V86 || mode != Mode::Real && rng.below(2) == 0;
    let bits = match mode {
        Mode::Real | Mode::V86 | Mode::P16 => 16,
        Mode::P32 => 32,
        Mode::Long => 64,
        Mode::Compat => [32, 32, 16][rng.below(3) as usize],
    };
    let put = |ram: &mut [u8], at: usize, v: u64, n: usize| ram[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);

    let l0 = if long { 0xa09b } else { 0xc09b };
    let flat = 0xffff_ffff;
    let odd = |rng: &mut Rng, a: u64| if rng.below(3) == 0 { a & !1 } else { a };
    let mut g = [0u64; slot::COUNT as usize];
    use slot::*;
    g[CODE0 as usize] = desc(0, flat, odd(rng, l0));
    g[DATA0 as usize] = desc(0, flat, odd(rng, 0xc093));
    g[CODE3 as usize] = desc(0, flat, odd(rng, if long { 0xa0fb } else { 0xc0fb }));
    g[DATA3 as usize] = desc(0, flat, odd(rng, 0xc0f3));
    g[CODE16 as usize] = desc(CODE, 0xffff, odd(rng, 0x009b));
    g[DATA16 as usize] = desc(DATA, 0xffff, odd(rng, 0x0093));
    g[7] = desc(0, flat, 0xc09b);
    g[8] = desc(0, flat, 0xc0fb);
    g[9] = desc(0, flat, l0 | 4);
    g[10] = desc(DATA, 0xffff, 0x40f1);
    g[11] = desc(0, flat, 0xc073);
    g[12] = desc(0, flat, 0xc07b);
    let busy = if long || rng.below(4) != 0 { 0x8b } else { 0x83 };
    g[TSS as usize] = desc(self::TSS as u64, 0x2100, busy);
    g[LDT as usize] = desc(self::LDT as u64, 0x3f, 0x82);
    let kind = 0x80 | rng.below(4) << 5 | if long || rng.below(3) != 0 { 0xc } else { 4 };
    let to = [CODE0, 9, CODE16, 7][if long { rng.below(2) } else { rng.below(4) } as usize] * 8;
    let w = gate(to, HAND + 0x40 + rng.below(0x20), kind, if long { 0 } else { rng.below(5) });
    g[GATE as usize..GATE as usize + 2].copy_from_slice(&w);
    let w = gate(CODE0 * 8, HAND + 0x60, 0xe0 | rng.below(16), 0);
    g[GATE2 as usize..GATE2 as usize + 2].copy_from_slice(&w);
    g[21] = desc(DATA, 0xff, 0x4097);
    g[FREE_TSS as usize] = desc(self::TSS as u64, 0x67, 0x89);
    g[24] = desc(0, flat, 0xa0fb);
    g[25] = desc(0, flat, 0xe09b);
    g[26] = desc(DATA, 0xffff, 0x00f3);
    g[27] = desc(CODE, 0xffff, 0x00fb);
    g[28] = desc(0, flat, 0xc0b3);
    g[29] = desc(0, flat, 0xc0bb);
    for x in &mut g[30..] {
        *x = desc(rng.below(0x3000) * 16, flat, rng.next() & 0xf0ff)
    }
    for (i, v) in g.iter().enumerate() {
        put(&mut ram, GDT + 8 * i, *v, 8)
    }
    for (i, v) in [g[4], g[2], g[1], g[3], g[26], g[10], g[11], g[27]].iter().enumerate() {
        put(&mut ram, self::LDT + 8 * i, *v, 8)
    }
    if mode == Mode::Real {
        for i in 0..256 {
            put(&mut ram, 4 * i, i as u64 | 0x900 << 16, 4)
        }
    } else {
        for i in 0..256u64 {
            let (code, hand) = match if i == 13 { 11 } else { rng.below(12) } {
                0 if !long => (CODE16, HAND + i),
                1 => (9, HAND + i),
                2 if !long => (7, HAND + i),
                _ if long && i > 0x30 && rng.below(10) == 0 => (7, HAND + i),
                _ => (CODE0, HAND + i),
            };
            let dpl = if matches!(i, 1 | 3 | 4) || i >= 0x20 && rng.below(3) != 0 { 3 } else { 0 };
            let there = if i >= 0x20 && rng.below(12) == 0 { 0 } else { 0x80 };
            let t = if long || rng.below(4) != 0 { 0xe } else { 6 } | rng.below(2);
            let ist = if long { rng.below(8).saturating_sub(5) } else { 0 };
            let w = gate(code * 8, hand, there | dpl << 5 | t, ist);
            let n = if long { 16 } else { 8 };
            put(&mut ram, IDT + n * i as usize, w[0], 8);
            if long {
                put(&mut ram, IDT + n * i as usize + 8, w[1], 8)
            }
        }
    }
    let t = self::TSS;
    if long {
        for (i, v) in [(4, 0x7000u64), (12, 0x7800), (20, 0x7c00), (36, 0x8000), (44, 0x8800)] {
            put(&mut ram, t + i, v - rng.below(4) * 8 - rng.below(2) * 3, 8)
        }
    } else if busy == 0x8b {
        for (i, sp, ss) in [(4, 0x7000u64, DATA0 * 8), (12, 0x7800, 28 * 8 | 1), (20, 0x7c00, 0)] {
            put(&mut ram, t + i, sp, 4);
            put(&mut ram, t + i + 4, ss as u64, 4)
        }
        if rng.below(12) == 0 {
            put(&mut ram, t + 8, DATA16 as u64 * 8, 4)
        }
    } else {
        for (i, sp, ss) in [(2, 0x7000u64, DATA0 * 8), (6, 0x7800, 28 * 8 | 1), (10, 0x7c00, 0)] {
            put(&mut ram, t + i, sp, 2);
            put(&mut ram, t + i + 2, ss as u64, 2)
        }
    }
    put(&mut ram, t + 102, 0x68, 2);
    for b in &mut ram[t + 0x68..t + 0x2100] {
        *b = if rng.below(4) == 0 { 0xff } else { 0 }
    }
    ram[t + 0x2068] = 0xff;

    let paged = long || mode != Mode::Real && rng.below(2) == 0;
    let mut cr0 = if mode == Mode::Real { 0x30 } else { 0x31 };
    let mut cr4 = 0x600 | rng.below(2) << 7 | rng.below(2) << 3;
    if rng.below(8) == 0 {
        cr0 |= [2, 4, 8, 10][rng.below(4) as usize]
    }
    if paged {
        cr0 |= 0x8000_0000 | rng.below(2) << 16;
        cr4 |= (rng.below(4) & rng.below(4)) << 20
    }
    let wide = long || rng.below(2) == 0;
    if paged {
        let smep = cr4 >> 20 & 1 != 0;
        let mut page = |i: u64| {
            let at = i << 12;
            let system = at < 0x9000 || (0xa000..CODE).contains(&at);
            let hand = at == HAND || at == CODE + HAND;
            let nx = if wide && rng.below(8) == 0 && !hand && !(CODE..DATA).contains(&at) { 1 << 63 } else { 0 };
            let rights = if system {
                3
            } else if hand {
                if smep {
                    3
                } else {
                    7
                }
            } else if (CODE..DATA).contains(&at) {
                if user {
                    7
                } else {
                    3
                }
            } else {
                match rng.below(16) {
                    0 => 0,
                    1 => 5,
                    2 => 3,
                    3 => 1,
                    _ => 7,
                }
            };
            at | rights | nx | if rng.below(2) == 0 { 0x60 } else { 0 }
        };
        let t = TABLES as u64;
        if !wide {
            cr4 |= 0x10;
            put(&mut ram, TABLES, t + 0x1000 | 7, 4);
            put(&mut ram, TABLES + 4, 0x87 | 0x60, 4);
            for i in 0..RAM as u64 >> 12 {
                put(&mut ram, TABLES + 0x1000 + 4 * i as usize, page(i), 4)
            }
        } else {
            cr4 |= 0x20;
            let pd = if long { TABLES + 0x2000 } else { TABLES + 0x1000 };
            if long {
                put(&mut ram, TABLES, t + 0x1000 | 7, 8);
                put(&mut ram, TABLES + 0xff8, t + 0x1000 | 7, 8);
                put(&mut ram, TABLES + 0x1000, pd as u64 | 7, 8)
            } else {
                put(&mut ram, TABLES, pd as u64 | 1, 8)
            }
            put(&mut ram, pd, pd as u64 + 0x1000 | 7, 8);
            put(&mut ram, pd + 8, 0x87 | 0x60, 8);
            for i in 0..RAM as u64 >> 12 {
                put(&mut ram, pd + 0x1000 + 8 * i as usize, page(i), 8)
            }
        }
    }
    let nx = wide && paged;
    let efer = if long { 0x500 } else { 0 } | if nx { 0x800 } else { 0 } | rng.below(2);

    let load = |i: u16, rpl: u16| {
        let d = g[i as usize];
        let limit = d & 0xffff | d >> 32 & 0xf_0000;
        let attr = d >> 40 & 0xf0ff | 1;
        Seg {
            sel: i * 8 | rpl,
            base: d >> 16 & 0xff_ffff | d >> 32 & 0xff00_0000,
            limit: if attr >> 15 != 0 { limit << 12 | 0xfff } else { limit } as u32,
            attr: attr as u16,
        }
    };
    let rpl = if user { 3 } else { 0 };
    let mut seg = [Seg::default(); 8];
    match mode {
        Mode::Real | Mode::V86 => {
            for (i, s) in seg[..6].iter_mut().enumerate() {
                let sel = if i == 1 {
                    CODE >> 4
                } else if i == 2 {
                    STACK >> 4
                } else {
                    (DATA >> 4) + rng.below(0x1000)
                } as u16;
                let attr = if mode == Mode::V86 {
                    0xf3
                } else if i == 1 {
                    0x9b
                } else {
                    0x93
                };
                *s = Seg { sel, base: (sel as u64) << 4, limit: 0xffff, attr };
            }
        }
        _ => {
            let data = if user { DATA3 } else { DATA0 };
            for i in [0, 3, 4, 5] {
                let d = match rng.below(8) {
                    0 if !user => DATA16,
                    1 => 26,
                    2 => 10,
                    _ => data,
                };
                seg[i] = load(d, rpl)
            }
            seg[1] = load(
                match (mode, bits) {
                    (Mode::Long, _) if user => CODE3,
                    (Mode::Long, _) => CODE0,
                    (_, 32) => {
                        if user {
                            8
                        } else {
                            7
                        }
                    }
                    _ => {
                        if user {
                            27
                        } else {
                            CODE16
                        }
                    }
                },
                rpl,
            );
            seg[2] = load(
                if rng.below(4) == 0 && !user && bits != 64 {
                    DATA16
                } else if rng.below(4) == 0 && user && bits != 64 {
                    26
                } else {
                    data
                },
                rpl,
            );
            if bits == 64 && rng.below(2) == 0 {
                (seg[4].base, seg[5].base) = (DATA + rng.below(0x100), DATA + 0x8000 + rng.below(0x100))
            }
        }
    }
    let null = Seg { attr: 0, ..Seg::default() };
    seg[6] = if mode == Mode::Real || rng.below(4) == 0 { null } else { Seg { attr: 0x82, ..load(LDT, 0) } };
    seg[7] = Seg { attr: busy as u16, ..load(TSS, 0) };

    let (code, ins) = instruction(rng, bits, only)?;
    let ip = if bits == 16 { 0x100 + rng.below(0x100) } else { CODE + 0x100 + rng.below(0x100) };
    let start = if bits == 16 { CODE } else { 0 } + ip;
    ram[start as usize..start as usize + code.len()].copy_from_slice(&code);

    let mut s = State {
        r: [0; 16],
        ip,
        fl: 2 | rng.next() & 0x8d5,
        seg,
        gdt: (GDT as u64, COUNT as u64 * 8 - 1),
        idt: if mode == Mode::Real { (0, 0x3ff) } else { (IDT as u64, if long { 0xfff } else { 0x7ff }) },
        cr: [cr0, 0, if paged { TABLES as u64 } else { 0 }, cr4],
        efer,
        msr: [
            DATA + 0x100,
            CODE0 as u64 * 8,
            HAND + 0x80,
            0x7800,
            (CODE0 as u64) << 35 | (CODE3 as u64 - 2) << 51 | 3 << 48,
            HAND + 0x90,
            HAND + 0xa0,
            0x4_7700,
        ],
        dr: [0xffff_0ff0, 0x400],
        points: [0; 4],
        x: std::array::from_fn(|_| rng.next() as u128 | (rng.next() as u128) << 64),
        mxcsr: 0x1f80,
    };
    let narrow = matches!(bits, 16);
    let count = if bits == 64 { 16 } else { 8 };
    for i in 0..count {
        s.r[i] = match rng.below(8) {
            0 => rng.gpr(),
            1 => (rng.below(COUNT as u64) * 8) | rng.below(4) | rng.below(2) << 2,
            2 => rng.below(0x40),
            _ if narrow => rng.below(0x1_0000),
            _ => DATA + rng.below(0x1_0000) & !(if rng.below(2) == 0 { 15 } else { 0 }),
        };
        if bits != 64 {
            s.r[i] &= 0xffff_ffff
        }
        if narrow && rng.below(8) != 0 {
            s.r[i] &= 0xffff
        }
    }
    let far = s.seg[2].base;
    s.r[4] = if bits == 64 || far == 0 { STACK } else { 0 } + 0x8000 + rng.below(0x400) * 2;
    if far != 0 && far != STACK && bits != 64 {
        s.r[4] = 0x9000 + rng.below(0x400) * 2
    }
    if rng.below(2) == 0 {
        s.fl |= 0x200
    }
    if rng.below(4) == 0 {
        s.fl |= 0x400
    }
    if rng.below(3) == 0 {
        s.fl |= 0x3000
    }
    if rng.below(16) == 0 {
        s.fl |= 0x4000
    }
    if rng.below(24) == 0 {
        s.fl |= 0x100
    }
    if mode == Mode::V86 {
        s.fl |= 0x2_0000;
        if rng.below(2) == 0 {
            s.fl |= 0x3000
        }
    }
    use Mnemonic as M;
    let m = ins.mnemonic();
    let hyper = matches!(
        m,
        M::Rdmsr
            | M::Wrmsr
            | M::Lgdt
            | M::Lidt
            | M::Lldt
            | M::Ltr
            | M::Sgdt
            | M::Sidt
            | M::Sldt
            | M::Str
            | M::Clts
            | M::Lmsw
            | M::Invlpg
            | M::Invd
    ) || m == M::Mov
        && (0..2)
            .any(|n| ins.op_kind(n) == OpKind::Register && (ins.op_register(n).is_cr() || ins.op_register(n).is_dr()));
    if hyper {
        s.fl &= !0x100
    }
    let stack = |ram: &mut [u8], v: &[u64], n: usize| {
        let mut p = (far + s.r[4]) as usize;
        for x in v {
            if p + 8 <= RAM {
                put(ram, p, *x, n);
            }
            p += n
        }
    };
    match m {
        M::Iret | M::Iretd | M::Iretq | M::Retf => {
            let n = match ins.code().op_code().operand_size() {
                64 => 8,
                32 => 4,
                16 => 2,
                _ => bits as usize / 8,
            };
            let n = if m == M::Iret {
                2
            } else if m == M::Iretd {
                4
            } else if m == M::Iretq {
                8
            } else {
                n
            };
            let any = |rng: &mut Rng, good: &[u16]| {
                if rng.below(6) == 0 {
                    rng.below(COUNT as u64) as u16 * 8 | rng.below(4) as u16
                } else {
                    good[rng.below(good.len() as u64) as usize]
                }
            };
            let real = matches!(mode, Mode::Real | Mode::V86);
            let cs = if real {
                0x900
            } else {
                any(
                    rng,
                    &[
                        s.seg[1].sel,
                        s.seg[1].sel,
                        CODE3 * 8 | 3,
                        8 * 8 | 3,
                        27 * 8 | 3,
                        9 * 8 | rpl,
                        24 * 8 | 3,
                        CODE0 * 8,
                    ],
                )
            };
            let ss = any(rng, &[DATA3 * 8 | 3, 26 * 8 | 3, s.seg[2].sel, 0, 3]);
            let mut f = 2 | rng.next() & 0x7f_7fd5 & !0x100;
            if rng.below(4) != 0 {
                f &= !0x2_4000
            }
            let ip = if real { rng.below(0x100) } else { HAND + rng.below(0x100) };
            let sp = if rng.below(2) == 0 { 0x8000 + rng.below(0x100) } else { STACK + 0x8800 + rng.below(0x100) };
            let v = if m == M::Retf {
                let more = if ins.op_count() > 0 { ins.immediate16() as u64 & 0xff } else { 0 };
                let mut v = vec![ip, cs as u64];
                if more % n as u64 == 0 {
                    v.extend((0..more / n as u64).map(|i| i))
                }
                v.extend([sp, ss as u64]);
                v
            } else {
                vec![ip, cs as u64, f, sp, ss as u64, 0x2100, 0x2200, 0x2300, 0x2400]
            };
            stack(&mut ram, &v, n)
        }
        M::Sysret | M::Sysretq => s.r[11] &= !0x100,
        M::Popf | M::Popfd | M::Popfq => {
            let v = rng.next() & 0x3f_7fd5 & if rng.below(4) == 0 { !0 } else { !0x100 };
            stack(&mut ram, &[v], 8)
        }
        M::Pop if ins.op0_kind() == OpKind::Register && ins.op0_register().is_segment_register() => {
            let v = rng.below(COUNT as u64) * 8 | rng.below(4) | (rng.below(4) & 1) << 2;
            stack(&mut ram, &[v], 8)
        }
        M::Rdmsr | M::Wrmsr => {
            s.r[1] = [
                0x174,
                0x175,
                0x176,
                0xc000_0080,
                0xc000_0081,
                0xc000_0082,
                0xc000_0083,
                0xc000_0084,
                0xc000_0100,
                0xc000_0101,
                0xc000_0102,
            ][rng.below(11) as usize];
            if s.r[1] == 0xc000_0080 {
                (s.r[2], s.r[0]) =
                    (0, efer ^ rng.below(2) ^ rng.below(2) << 11 ^ (rng.below(4) & rng.below(4) & 1) << 8)
            } else if rng.below(4) != 0 {
                (s.r[2], s.r[0]) = (0, s.r[0] & 0xffff_ffff)
            }
            if s.r[1] == 0xc000_0081 {
                s.r[0] = 0
            }
        }
        M::Mov if ins.op0_kind() == OpKind::Register && ins.op0_register().is_cr() => {
            let r = ins.op1_register() as u32 & 15;
            let _ = r;
            let k = ins.op1_register().full_register() as usize - Register::RAX as usize;
            s.r[k] = match ins.op0_register() {
                Register::CR0 => {
                    let mut v = cr0;
                    for b in [0, 1, 2, 3, 5, 16, 18, 29, 30, 31] {
                        if rng.below(5) == 0 {
                            v ^= 1 << b
                        }
                    }
                    v
                }
                Register::CR4 => {
                    let mut v = cr4;
                    for b in [2, 3, 4, 5, 6, 7, 8, 11, 16, 20, 21] {
                        if rng.below(6) == 0 {
                            v ^= 1 << b
                        }
                    }
                    v
                }
                Register::CR3 => TABLES as u64 | rng.below(4) << 3,
                Register::CR2 => rng.gpr(),
                _ => rng.below(20),
            };
            if bits != 64 {
                s.r[k] &= 0xffff_ffff
            }
        }
        M::Mov if ins.op0_kind() == OpKind::Register && ins.op0_register().is_dr() => {
            let k = ins.op1_register().full_register() as usize - Register::RAX as usize;
            if matches!(ins.op0_register(), Register::DR7 | Register::DR5) {
                s.r[k] &= !0xff & 0xffff_ffff
            }
        }
        _ => {}
    }
    Some(Case { hyper, bits, s, ram, code, ins })
}

const SYSTEM: [&[u8]; 58] = [
    &[0x0f, 0x00],
    &[0x0f, 0x00],
    &[0x0f, 0x01],
    &[0x0f, 0x01],
    &[0x0f, 0x02],
    &[0x0f, 0x03],
    &[0x0f, 0x05],
    &[0x0f, 0x06],
    &[0x0f, 0x07],
    &[0x0f, 0x20],
    &[0x0f, 0x21],
    &[0x0f, 0x22],
    &[0x0f, 0x22],
    &[0x0f, 0x23],
    &[0x0f, 0x30],
    &[0x0f, 0x32],
    &[0x0f, 0x34],
    &[0x0f, 0x35],
    &[0x0f, 0xa0],
    &[0x0f, 0xa1],
    &[0x0f, 0xa8],
    &[0x0f, 0xa9],
    &[0x0f, 0xb2],
    &[0x0f, 0xb4],
    &[0x0f, 0xb5],
    &[0x06],
    &[0x07],
    &[0x16],
    &[0x17],
    &[0x1e],
    &[0x1f],
    &[0x8c],
    &[0x8e],
    &[0x8e],
    &[0x62],
    &[0x63],
    &[0x9a],
    &[0x9c],
    &[0x9d],
    &[0xc4],
    &[0xc5],
    &[0xc8],
    &[0xca],
    &[0xcb],
    &[0xcb],
    &[0xcc],
    &[0xcd],
    &[0xce],
    &[0xcf],
    &[0xcf],
    &[0xea],
    &[0xe4],
    &[0xec],
    &[0xee],
    &[0x6c],
    &[0x6e],
    &[0xfa],
    &[0xfb],
];

fn instruction(rng: &mut Rng, bits: u32, only: &str) -> Option<(Vec<u8>, Instruction)> {
    for _ in 0..if only.is_empty() { 50 } else { 3000 } {
        let mut b = vec![];
        for (p, n) in [
            (0x66, 5),
            (0x67, 12),
            (0x2e, 40),
            (0x36, 40),
            (0x3e, 40),
            (0x26, 40),
            (0x64, 20),
            (0x65, 20),
            (0xf0, 40),
            (0xf2, 24),
            (0xf3, 16),
        ] {
            if rng.below(n) == 0 {
                b.push(p)
            }
        }
        if bits == 64 && rng.below(3) == 0 {
            b.push(0x40 | rng.below(16) as u8)
        }
        match rng.below(10) {
            0..=4 => b.extend(SYSTEM[rng.below(SYSTEM.len() as u64) as usize]),
            5..=7 => b.push(rng.next() as u8),
            8 => b.extend([0x0f, rng.next() as u8]),
            _ => b.extend([0x0f, 0x38 | (rng.below(2) as u8) << 1, rng.next() as u8]),
        }
        let head = b.len();
        if matches!(b[head - 1], 0x9a | 0xea) && head < 4 {
            let wide = (bits == 32) != b.contains(&0x66);
            let at = HAND + rng.below(0x100);
            b.extend(&at.to_le_bytes()[..if wide { 4 } else { 2 }]);
            let s = [
                slot::CODE0 * 8,
                7 * 8,
                8 * 8 | 3,
                slot::CODE16 * 8,
                9 * 8,
                slot::GATE * 8 | 3,
                slot::GATE2 * 8 | 3,
                slot::TSS * 8,
                rng.below(40) as u16 * 8 | rng.below(4) as u16,
                0x900,
            ][rng.below(10) as usize];
            b.extend(s.to_le_bytes())
        } else {
            let modrm = rng.next() as u8;
            b.push(if modrm >> 6 == 2 && rng.below(4) != 0 { modrm & 0x3f } else { modrm });
            let small = rng.below(3) != 0;
            for i in 0..12 {
                b.push(if small && i > 1 { 0 } else { rng.next() as u8 })
            }
        }
        let i = Decoder::with_ip(bits, &b, 0, DecoderOptions::NONE).decode();
        if i.is_invalid() || skip(&i) {
            continue;
        }
        if !only.is_empty() && !format!("{:?}", i.mnemonic()).to_lowercase().starts_with(only) {
            continue;
        }
        b.truncate(i.len());
        return Some((b, i));
    }
    None
}

fn skip(i: &Instruction) -> bool {
    use Mnemonic::*;
    let name = format!("{:?}", i.mnemonic());
    if i.code().encoding() != EncodingKind::Legacy
        || i.code()
            .cpuid_features()
            .iter()
            .any(|f| format!("{f:?}").starts_with("FPU") || matches!(f, CpuidFeature::MMX))
    {
        return true;
    }
    if (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Register && i.op_register(n).is_mm()) {
        return true;
    }
    name.starts_with("Vm")
        || name.starts_with("Xsave")
        || name.starts_with("Xrstor")
        || name.starts_with("Enc")
        || name.starts_with("Rcp")
        || name.starts_with("Rsqrt")
        || name.starts_with("Tdx")
        || name.starts_with("Seam")
        || name.starts_with("Inv") && !matches!(i.mnemonic(), Invlpg)
        || matches!(
            i.mnemonic(),
            Rdtsc
                | Rdtscp
                | Rdrand
                | Rdseed
                | Rdpmc
                | Cpuid
                | Monitor
                | Mwait
                | Monitorx
                | Mwaitx
                | Xgetbv
                | Xsetbv
                | Rsm
                | Getsec
                | Umonitor
                | Umwait
                | Tpause
                | Ptwrite
                | Wrpkru
                | Rdpkru
                | Xbegin
                | Xabort
                | Xend
                | Xtest
                | Movdiri
                | Movdir64b
                | Enqcmd
                | Enqcmds
                | Rdpid
                | Serialize
                | Loadall
                | Smint
                | Wbinvd
                | Wbnoinvd
                | Clui
                | Stui
                | Testui
                | Senduipi
                | Uiret
                | Pconfig
                | Clzero
                | Rdpru
                | Mcommit
                | Incsspd
                | Incsspq
                | Rdsspd
                | Rdsspq
                | Saveprevssp
                | Rstorssp
                | Setssbsy
                | Clrssbsy
                | Wrssd
                | Wrssq
                | Wrussd
                | Wrussq
                | Rdfsbase
                | Rdgsbase
                | Wrfsbase
                | Wrgsbase
                | Swapgs
                | Emms
                | Femms
                | Fxsave
                | Fxsave64
                | Fxrstor
                | Fxrstor64
                | Ldmxcsr
                | Clgi
                | Stgi
                | Skinit
                | Psmash
                | Rmpadjust
                | Rmpupdate
                | Pvalidate
                | Bndmov
                | Bndcl
                | Bndcu
                | Bndmk
                | Bndcn
                | Bndldx
                | Bndstx
                | Hreset
                | Cldemote
                | Ud0
                | Ud1
                | Prefetchit0
                | Prefetchit1
                | Montmul
                | Stac
                | Clac
                | Popcnt
                | Movntss
                | Movntsd
                | Extrq
                | Insertq
        )
}

#[derive(Clone, PartialEq, Debug)]
enum End {
    Halt,
    Memory,
    Port(u16, u8, bool),
    Shutdown,
    Time,
    Other(String),
}

fn engine(c: &mut Cpu, case: &Case) -> End {
    case.s.to_cpu(c);
    c.icount = 0;
    (0..200_000).find_map(|_| one(c, 20_000_000)).unwrap_or(End::Time)
}

fn one(c: &mut Cpu, limit: u64) -> Option<End> {
    let end = {
        c.pass = true;
        let done = match c.run(limit) {
            Exit::Halt => return Some(End::Halt),
            Exit::Limit => return Some(End::Time),
            Exit::Fault(Fault::Outside(Wish::In { port, len })) => return Some(End::Port(port, len, false)),
            Exit::Fault(Fault::Outside(Wish::Out { port, len, .. })) => return Some(End::Port(port, len, true)),
            Exit::Fault(Fault::Page { why: Why::Unmapped, .. }) => return Some(End::Memory),
            Exit::Fault(f) => x86sys::raise(c, f),
            Exit::Int(n) => {
                let from = c.sys_old[0];
                x86sys::interrupt(c, n, from)
            }
            Exit::Step => x86sys::step(c),
            Exit::Syscall => {
                let from = c.sys_old;
                x86sys::enter_syscall(c).or_else(|f| {
                    (c.regs.pc, c.regs.r[1], c.regs.r[11]) = (from[0], from[1], from[2]);
                    x86sys::raise(c, f)
                })
            }
            Exit::Sysenter => {
                let from = c.sys_old[0];
                x86sys::enter_sysenter(c).or_else(|f| {
                    c.regs.pc = from;
                    x86sys::raise(c, f)
                })
            }
            e => return Some(End::Other(format!("{e:?}"))),
        };
        match done {
            Ok(()) => return None,
            Err(Fault::Trap(x86sys::SHUTDOWN)) => End::Shutdown,
            Err(Fault::Page { why: Why::Unmapped, .. }) => End::Memory,
            Err(f) => End::Other(format!("{f:?}")),
        }
    };
    Some(end)
}

/// Whether the instruction exceeds its segments or writes to a read-only one, which the emulator
/// does not check.
fn beyond(c: &Case) -> bool {
    use iced_x86::Mnemonic as M;
    let (s, i) = (&c.s, &c.ins);
    let near = i.is_jmp_short_or_near()
        || i.is_jcc_short_or_near()
        || i.is_call_near()
        || i.is_loop()
        || i.is_loopcc()
        || i.is_jcx_short();
    if c.bits != 64 && near && s.ip.wrapping_add(i.near_branch_target()) as u32 > s.seg[1].limit {
        return true;
    }
    if c.bits != 64 && i.has_rep_prefix() | i.has_repne_prefix() && i.is_string_instruction() {
        if [6, 7]
            .iter()
            .any(|k| s.r[*k] as u32 as u64 + 4 * (s.r[1] & if c.bits == 16 { 0xffff } else { 0xffff_ffff }) > 0xffff)
        {
            return true;
        }
    }
    if c.bits != 64 && i.mnemonic() == M::Pop && i.op0_register() == Register::SS && s.fl & 0x100 != 0 {
        return false;
    }
    let value = |n: u32| {
        (i.op_register(n).full_register() as u32)
            .checked_sub(Register::RAX as u32)
            .and_then(|k| s.r.get(k as usize))
            .copied()
    };
    if c.bits != 64
        && matches!(i.mnemonic(), M::Bt | M::Btc | M::Btr | M::Bts)
        && i.op0_kind() == OpKind::Memory
        && i.op1_kind() == OpKind::Register
    {
        return true;
    }
    if c.bits != 64
        && (i.is_jmp_near_indirect() || i.is_call_near_indirect())
        && s.seg[1].limit <= 0xffff
        && i.code().op_code().operand_size() == 32
    {
        return i.op0_kind() == OpKind::Memory || value(0).is_none_or(|v| v & 0xffff_ffff > 0xffff);
    }
    if c.bits != 64 && i.mnemonic() == M::Ret {
        let p = s.seg[2].base + if s.seg[2].attr & 0x4000 != 0 { s.r[4] } else { s.r[4] & 0xffff };
        let to = c.ram.get(p as usize..p as usize + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
        let wide = i.code().op_code().operand_size() == 32;
        if wide && to > s.seg[1].limit {
            return true;
        }
    }
    let number = |r: Register| (r as u32).wrapping_sub(Register::ES as u32) as usize;
    let mut info = InstructionInfoFactory::new();
    let found = info.info(i).used_memory().iter().any(|m| {
        let g = number(m.segment());
        if g > 5 || c.bits == 64 {
            return false;
        }
        let at = m.virtual_address(0, |r, _, _| {
            if r.is_segment_register() {
                return Some(0);
            }
            let k = (r.full_register() as u32).wrapping_sub(Register::RAX as u32) as usize;
            let v = s.r.get(k).copied()?;
            Some(match r.size() {
                1 if (Register::AH as u32..=Register::BH as u32).contains(&(r as u32)) => v >> 8 & 0xff,
                1 => v & 0xff,
                2 => v & 0xffff,
                4 => v & 0xffff_ffff,
                _ => v,
            })
        });
        let Some(at) = at else { return true };
        let seg = &s.seg[g];
        let n = m.memory_size().size().max(1) as u64;
        let writes =
            matches!(m.access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite);
        let real = s.cr[0] & 1 == 0 || s.fl >> 17 & 1 != 0;
        let around = c.bits != 64 && at < 0x1_0000 && at + n > 0x1_0000;
        around || at + n - 1 > seg.limit as u64 || !real && writes && seg.attr & 0xa != 2
    });
    found
        || c.bits != 64
            && i.mnemonic() == M::Enter
            && i.immediate8_2nd() & 31 > 1
            && s.r[5] & 0xffff < 0x100
            && s.seg[2].limit < 0x1_0000
}

fn strays(c: &mut Cpu, case: &Case, here: &mut [u8]) -> bool {
    c.poke_real(0, &case.ram);
    case.s.to_cpu(c);
    c.icount = 0;
    let mut out = false;
    for _ in 0..200 {
        let pc = c.regs.pc;
        let real = c.look_up(pc).unwrap_or(pc);
        out |= !(HAND..HAND + 0x1000).contains(&real) && !(CODE..DATA).contains(&real) && c.look_up(pc).is_some();
        if out || one(c, c.icount + 1).is_some_and(|e| e != End::Time) {
            break;
        }
    }
    c.peek_real(0, here);
    out
}

fn aim(rng: &mut Rng, c: &mut Case) {
    let s = &c.s;
    let cut = if c.bits == 64 { u64::MAX } else { 0xffff_ffff };
    let pc = s.seg[1].base.wrapping_add(s.ip) & cut;
    let sp =
        s.seg[2].base.wrapping_add(if s.seg[2].attr & 0x4000 != 0 || c.bits == 64 { s.r[4] } else { s.r[4] & 0xffff })
            & cut;
    let mut info = InstructionInfoFactory::new();
    let used: Vec<u64> = info
        .info(&c.ins)
        .used_memory()
        .iter()
        .filter_map(|m| {
            m.virtual_address(0, |r, _, _| {
                if r.is_segment_register() {
                    return Some(s.seg[r as usize - Register::ES as usize].base);
                }
                let v = *s.r.get((r.full_register() as usize).wrapping_sub(Register::RAX as usize))?;
                Some(if r.size() == 8 { v } else { v & ((1 << (8 * r.size())) - 1) })
            })
        })
        .collect();
    let mut dr7 = 0x400;
    for i in 0..4 {
        let run = rng.below(3) == 0;
        let at = match rng.below(6) {
            _ if run => [pc, pc, pc.wrapping_add(c.code.len() as u64), HAND + rng.below(0x20)][rng.below(4) as usize],
            0 => sp.wrapping_sub(rng.below(48)),
            1 => sp.wrapping_add(rng.below(16)),
            _ if used.is_empty() => DATA + rng.below(0x1000),
            n => used[rng.below(used.len() as u64) as usize]
                .wrapping_add([0, 0, rng.below(16), rng.below(40)][n as usize - 2])
                .wrapping_sub(rng.below(3) & 1),
        };
        c.s.points[i] = at & cut;
        let kind = if run { 0 } else { [1, 3][rng.below(2) as usize] | rng.below(4) << 2 };
        dr7 |= kind << (16 + 4 * i) | [0, 1, 2, 3][rng.below(4) as usize] << (2 * i)
    }
    c.s.dr[1] = dr7 | if rng.below(8) == 0 { 0x2000 } else { 0 };
    if rng.below(6) == 0 {
        c.s.fl |= 0x1_0000
    }
}

fn differ(c: &Case, a: &State, b: &State) -> Vec<(String, String)> {
    let mut v = vec![];
    let mut add = |n: String, was: u64, x: u64, y: u64| {
        if x != y {
            v.push((n, format!("was {was:x}, processor {x:x}, engine {y:x}")))
        }
    };

    const N: [&str; 16] =
        ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    let long = a.efer >> 10 & 1 != 0;
    for i in 0..if long { 16 } else { 8 } {
        let m = if long { !0 } else { 0xffff_ffff };
        add(N[i].into(), c.s.r[i], a.r[i] & m, b.r[i] & m)
    }
    add("ip".into(), c.s.ip, a.ip, b.ip);
    add("flags".into(), c.s.fl, a.fl, b.fl);
    for (i, n) in ["es", "cs", "ss", "ds", "fs", "gs", "ldtr", "tr"].iter().enumerate() {
        let (o, x, y) = (c.s.seg[i], a.seg[i], b.seg[i]);
        add(n.to_string(), o.sel as u64, x.sel as u64, y.sel as u64);
        if x.attr & 0x80 != 0 || y.attr & 0x80 != 0 {
            add(format!("{n} base"), o.base, x.base, y.base);
            add(format!("{n} limit"), o.limit as u64, x.limit as u64, y.limit as u64);
            add(format!("{n} rights"), o.attr as u64, x.attr as u64, y.attr as u64)
        }
    }
    for (n, o, x, y) in [("gdt", c.s.gdt, a.gdt, b.gdt), ("idt", c.s.idt, a.idt, b.idt)] {
        add(n.into(), o.0, x.0, y.0);
        add(format!("{n} limit"), o.1, x.1, y.1)
    }
    for (i, n) in ["cr0", "cr2", "cr3", "cr4"].iter().enumerate() {
        add(n.to_string(), c.s.cr[i], a.cr[i], b.cr[i])
    }
    add("efer".into(), c.s.efer, a.efer, b.efer);
    for (i, n) in ["kernel gs", "sysenter cs", "sysenter eip", "sysenter esp", "star", "lstar", "cstar", "fmask"]
        .iter()
        .enumerate()
    {
        add(n.to_string(), c.s.msr[i], a.msr[i], b.msr[i])
    }
    add("dr6".into(), c.s.dr[0], a.dr[0], b.dr[0]);
    add("dr7".into(), c.s.dr[1], a.dr[1], b.dr[1]);
    (0..4).for_each(|i| add(format!("dr{i}"), c.s.points[i], a.points[i], b.points[i]));
    add("mxcsr".into(), c.s.mxcsr, a.mxcsr, b.mxcsr);
    for i in 0..if long { 16 } else { 8 } {
        add(format!("xmm{i}"), c.s.x[i] as u64, a.x[i] as u64, b.x[i] as u64);
        add(format!("xmm{i} high"), (c.s.x[i] >> 64) as u64, (a.x[i] >> 64) as u64, (b.x[i] >> 64) as u64)
    }
    v
}

pub fn main(args: &[String]) {
    let opt = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let num = |k: &str, d: u64| opt(k).map_or(d, |v| v.parse().expect("a number"));
    let (count, show) = (num("--count", 30000), num("--show", 1) as usize);
    let only = opt("--only").unwrap_or_default().to_lowercase();
    let which = opt("--mode").unwrap_or_default().to_lowercase();
    let most = num("--most", 40) as usize;
    let mut rng = Rng(num("--seed", 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let base = plain(&mut rng);
    let points = args.iter().any(|a| a == "--points");
    crate::whp::big_cores();
    let mut vm = Vm::new(RAM, State::names());
    let mut m = Mem::new();
    m.map_zero(0, RAM as u64, R | W | X);
    let mut c = Cpu::new(m);
    if args.iter().any(|a| a == "--jit") {
        c.code.jit = pretend_core::jit::Jit::new().ok();
        c.code.hot = 0;
        assert!(c.code.jit.is_some(), "no compiler");
    }
    let mut here = vec![0u8; RAM];
    vm.ram.copy_from_slice(&here);
    let mut regs = vec![0u128; State::names().len()];
    let mut found: BTreeMap<(Mode2, String, String), (u64, Vec<String>)> = BTreeMap::new();
    let mut stats: BTreeMap<Mode2, [u64; 6]> = BTreeMap::new();
    let t = std::time::Instant::now();
    let mut next = vec![0u8; RAM];
    for k in 0..count {
        let mode = MODES[(k % 6) as usize];
        if !which.is_empty() && !format!("{mode:?}").to_lowercase().starts_with(&which) {
            continue;
        }
        let Some(mut case) = build(&mut rng, mode, &base, &only) else { continue };
        if points && case.ins.op0_register() == Register::SS {
            continue;
        }
        if points {
            aim(&mut rng, &mut case)
        }
        for p in (0..RAM).step_by(4096) {
            let new = &case.ram[p..p + 4096];
            if vm.ram[p..p + 4096] != *new {
                vm.ram[p..p + 4096].copy_from_slice(new)
            }
            if here[p..p + 4096] != *new {
                c.poke_real(p as u64, new);
                here[p..p + 4096].copy_from_slice(new)
            }
        }
        if case.s.cr[0] >> 31 != 0 {
            vm.flush()
        }
        let st = stats.entry(Mode2(mode)).or_default();
        if beyond(&case) {
            st[5] += 1;
            continue;
        }
        st[0] += 1;
        if vm.set(&case.s.to_vm()).is_err() {
            st[3] += 1;
            continue;
        }
        let stop = vm.run();
        vm.get(&mut regs);
        let real = State::from_vm(&regs);
        let theirs = match stop {
            Stop::Halt => End::Halt,
            Stop::Memory(_) => End::Memory,
            Stop::Port(p, n, w) => End::Port(p, n, w),
            Stop::Shutdown => End::Shutdown,
            Stop::Time => End::Time,
            Stop::BadState => {
                st[3] += 1;
                continue;
            }
            Stop::Other(n) => End::Other(format!("{n:#x}")),
        };
        let mut ours = engine(&mut c, &case);
        let text = format!("{:?}", case.ins.mnemonic());
        if matches!(theirs, End::Port(..))
            && (text.starts_with("Ins") || text.starts_with("Outs"))
            && !matches!(ours, End::Port(..))
        {
            ours = theirs.clone()
        }
        c.peek_real(0, &mut next);
        let mut what = vec![];
        let mut lines = vec![];
        if ours != theirs {
            what.push(format!("{ours:?}, not {theirs:?}"));
        } else if ours == End::Halt {
            for (n, t) in differ(&case, &real, &State::from_cpu(&c)) {
                what.push(n.clone());
                lines.push(format!("      {n:12} {t}"))
            }
            let mut mem = vec![];
            for p in (0..RAM).step_by(4096) {
                if vm.ram[p..p + 4096] != next[p..p + 4096] {
                    for i in p..p + 4096 {
                        // the processor may also set the accessed bit speculatively
                        let mask = if (TABLES..CODE as usize).contains(&i) { 0xdf } else { 0xff };
                        let forgot = case.hyper && vm.ram[i] ^ next[i] == 1;
                        if !forgot && vm.ram[i] & mask != next[i] & mask {
                            mem.push(i)
                        }
                    }
                }
            }
            if let Some(i) = mem.first() {
                what.push(
                    match i {
                        0x1000..=0x17ff => "memory: descriptors",
                        0xa000..=0xffff => "memory: page tables",
                        _ => "memory",
                    }
                    .into(),
                );
                let t: Vec<String> = mem
                    .iter()
                    .take(12)
                    .map(|i| format!("{i:x}:{:02x}/{:02x}/{:02x}", case.ram[*i], vm.ram[*i], next[*i]))
                    .collect();
                lines.push(format!("      memory (was/processor/engine) {}", t.join(" ")))
            }
        }
        here.copy_from_slice(&next);
        if !what.is_empty() && (ours == End::Other("Trap(255)".into()) || strays(&mut c, &case, &mut here)) {
            st[5] += 1;
            continue;
        }
        if what.is_empty() {
            st[1] += 1;
            if ours != End::Halt {
                st[4] += 1
            }
            continue;
        }
        st[2] += 1;
        let mut s = String::new();
        NasmFormatter::new().format(&case.ins, &mut s);
        let e = found
            .entry((Mode2(mode), format!("{:?}", case.ins.mnemonic()).to_lowercase(), what.join(", ")))
            .or_default();
        e.0 += 1;
        if e.1.len() < show {
            let hex: String = case.code.iter().map(|b| format!("{b:02x}")).collect();
            let l = format!(" at {:x}, engine at {:x}, flags {:x}", real.ip, x86sys::ip(&c.regs), case.s.fl);
            e.1.push(format!(
                "    {hex}  {s}   {} bit, cpl {}, cr0 {:x}, cr4 {:x}, efer {:x}, processor {theirs:?}{l}\n{}",
                case.bits,
                x86cpl(&case.s),
                case.s.cr[0],
                case.s.cr[3],
                case.s.efer,
                lines.join("\n")
            ))
        }
    }
    println!(
        "{:8} {:>8} {:>8} {:>10} {:>12} {:>14} {:>14}",
        "mode", "cases", "right", "different", "not started", "left the VM", "beyond limits"
    );
    let mut bad = 0;
    for (m, s) in &stats {
        println!(
            "{:8} {:>8} {:>8} {:>10} {:>12} {:>14} {:>14}",
            format!("{:?}", m.0),
            s[0],
            s[1],
            s[2],
            s[3],
            s[4],
            s[5]
        );
        bad += s[2]
    }
    println!("{:.1} s", t.elapsed().as_secs_f64());
    let mut all: Vec<_> = found.into_iter().collect();
    all.sort_by_key(|x| std::cmp::Reverse(x.1 .0));
    for ((m, n, w), (k, e)) in all.iter().take(most) {
        println!("  {:?} {n}: {w}, {k} times", m.0);
        e.iter().for_each(|l| println!("{l}"))
    }
    if all.len() > most {
        println!("  and {} more findings", all.len() - most)
    }
    std::process::exit((bad > 0) as i32)
}

fn x86cpl(s: &State) -> u8 {
    if s.fl >> 17 & 1 != 0 {
        3
    } else if s.cr[0] & 1 == 0 {
        0
    } else {
        s.seg[1].sel as u8 & 3
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Mode2(Mode);
impl PartialOrd for Mode2 {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for Mode2 {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (self.0 as u8).cmp(&(o.0 as u8))
    }
}
