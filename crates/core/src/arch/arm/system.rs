//! Core peripherals of a Cortex-M: SysTick, NVIC, system control block and the cycle counter,
//! chapters B1.5 and B3 of the "ARMv7-M Architecture Reference Manual" (DDI 0403). Every instruction
//! counts as one cycle.

use super::sys::*;
use crate::arch::models::chosen;
use crate::cpu::{Cpu, Fault, Regs};
use pretend_keep::Keep;
use std::collections::BTreeSet;

pub const NMI: u32 = 2;
pub const HARD: u32 = 3;
pub const USAGE: u32 = 6;
pub const SVCALL: u32 = 11;
pub const DEBUG: u32 = 12;
pub const PENDSV: u32 = 14;
pub const SYSTICK: u32 = 15;
const ALL: usize = 512;
pub const PAGES: [u64; 3] = [0xe000_0000, 0xe000_1000, 0xe000_e000];

#[derive(Clone, Copy, Default, PartialEq, Debug, Keep)]
pub struct Set([u64; ALL / 64]);
impl Set {
    pub fn has(&self, n: u32) -> bool {
        self.0[n as usize / 64] >> (n % 64) & 1 == 1
    }

    pub fn put(&mut self, n: u32, on: bool) {
        let w = &mut self.0[n as usize / 64];
        *w = *w & !(1 << (n % 64)) | (on as u64) << (n % 64)
    }

    fn iter(self) -> impl Iterator<Item = u32> {
        self.0
            .into_iter()
            .enumerate()
            .flat_map(|(i, w)| (0..64).filter(move |b| w >> b & 1 == 1).map(move |b| i as u32 * 64 + b))
    }

    fn word(&self, i: usize) -> u32 {
        (0..32)
            .filter(|b| self.has((16 + 32 * i as u32 + b).min(ALL as u32 - 1)) && 16 + 32 * i + (*b as usize) < ALL)
            .fold(0, |v, b| v | 1 << b)
    }

    fn put_word(&mut self, i: usize, bits: u32, on: bool) {
        for n in (0..32).filter(|b| bits >> b & 1 == 1).map(|b| 16 + 32 * i as u32 + b).filter(|n| *n < ALL as u32) {
            self.put(n, on)
        }
    }
}

const KEPT: [(u16, u32, u32); 14] = [
    (0x008, !0, 0),
    (0xd10, 0x1e, 0),
    (0xd14, 0x7_031b, 0x200),
    (0xd34, !0, 0),
    (0xd38, !0, 0),
    (0xd3c, !0, 0),
    (0xd84, 15, 0),
    (0xd88, 0x00ff_ffff, 0),
    (0xd94, 7, 0),
    (0xd98, 255, 0),
    (DEMCR, 0x10f_07f1, 0),
    (0xf34, 0xc000_017f, 0xc000_0000),
    (0xf38, !7, 0),
    (0xf3c, 0x7c0_0000, 0),
];

const DEMCR: u16 = 0xdfc;
const SCR: u16 = 0xd10;
/// ID registers of a Cortex-M4 without MPU and caches.
const FACTS: [(u16, u32); 21] = [
    (0x01c, 0xc000_0000),
    (0xd40, 0x30),
    (0xd44, 0x200),
    (0xd48, 0x10_0000),
    (0xd50, 0x10_0030),
    (0xd58, 0x100_0000),
    (0xd60, 0x110_1110),
    (0xd64, 0x211_2000),
    (0xd68, 0x2023_2231),
    (0xd6c, 0x111_1131),
    (0xd70, 0x131_0132),
    (0xd4c, 0),
    (0xd54, 0),
    (0xd5c, 0),
    (0xd78, 0),
    (0xd7c, 0x8000_c000),
    (0xd80, 0),
    (0xd90, 0),
    (0xf40, 0x1011_0021),
    (0xf44, 0x1100_0011),
    (0xf48, 0x40),
];

#[derive(Clone, Debug, Keep)]
pub struct System {
    waits: Set,
    runs: Set,
    on: Set,
    prio: Vec<u8>,
    levels: u8,
    group: u8,
    kept: [u32; KEPT.len()],
    why: [u32; 3],

    tick: u8,
    zero: bool,
    reload: u32,
    left: u32,
    since: u64,
    pub skipped: u64,
    idle: (u32, u32),
    ways: BTreeSet<(u64, Option<u64>)>,
    count: (bool, u64),
    protects: bool,

    pub sent: Set,
    pub plays: Vec<(u64, u64)>,
}

impl System {
    pub fn new(c: &Cpu) -> System {
        let mut on = Set::default();
        [NMI, HARD, SVCALL, PENDSV, SYSTICK].into_iter().for_each(|n| on.put(n, true));
        let small = matches!(id(c) >> 4 & 0xfff, 0xc20 | 0xc60 | 0xc21 | 0xd20);
        System {
            waits: Set::default(),
            runs: Set::default(),
            on,
            prio: vec![0; ALL],
            levels: if small { 0xc0 } else { 0xf0 },
            group: 0,
            kept: KEPT.map(|k| k.2),
            why: [0; 3],
            tick: 0,
            zero: false,
            reload: 0,
            left: 0,
            since: 0,
            skipped: 0,
            idle: (0, 0),
            ways: BTreeSet::new(),
            count: (false, 0),
            protects: false,
            sent: Set::default(),
            plays: vec![],
        }
    }

    fn grouped(&self, p: i32) -> i32 {
        if p < 0 {
            p
        } else {
            p & !((2 << self.group) - 1)
        }
    }

    fn priority(&self, n: u32) -> i32 {
        match n {
            1 => -3,
            NMI => -2,
            HARD => -1,
            _ => self.prio[n as usize] as i32,
        }
    }

    /// The priority of the running code, 256 in thread mode. PRIMASK only counts with `all`, since
    /// it does not keep `wfi` from waking up.
    fn now(&self, r: &Regs, all: bool) -> i32 {
        let state = Some(r.sys[IPSR] as u32).filter(|n| *n > 0 && *n < ALL as u32);
        let mut p = self.runs.iter().chain(state).map(|n| self.grouped(self.priority(n))).min().unwrap_or(256);
        let base = r.sys[M_REG + BASEPRI] as i32;
        if base != 0 {
            p = p.min(self.grouped(base))
        }
        if all && r.sys[M_REG + PRIMASK] & 1 == 1 {
            p = p.min(0)
        }
        if r.sys[M_REG + FAULTMASK] & 1 == 1 {
            p = p.min(-1)
        }
        p
    }

    fn first(&self) -> Option<u32> {
        self.waits.iter().filter(|n| self.on.has(*n)).min_by_key(|n| (self.priority(*n), *n))
    }

    pub fn waits(&self) -> bool {
        (0..ALL / 64).any(|i| self.waits.0[i] & self.on.0[i] != 0)
    }

    pub fn next(&self, r: &Regs, all: bool) -> Option<u32> {
        self.first().filter(|n| self.grouped(self.priority(*n)) < self.now(r, all))
    }

    pub fn becomes(&mut self, r: &Regs, n: u32) -> Option<u32> {
        let now = self.now(r, true);
        let on = match n {
            DEBUG => self.kept(DEMCR) >> 16 & 1 == 1,
            _ => self.on.has(n),
        };
        if on && self.grouped(self.priority(n)) < now {
            return Some(n);
        }
        self.why[1] |= if n == DEBUG { 1 << 31 } else { 1 << 30 };
        (now > -1).then_some(HARD)
    }

    pub fn note(&mut self, bits: u32) {
        self.why[0] |= bits
    }

    fn begins(&mut self, n: u32) {
        self.waits.put(n, false);
        self.runs.put(n, true)
    }

    pub fn enter(&mut self, c: &mut Cpu, n: u32, to: u64, back: u64) -> Result<(), Fault> {
        // the frame reserves space for floating point registers once the unit is enabled; lazy
        // stacking is not modeled
        if self.floats() && self.kept(0xf34) >> 31 == 1 {
            c.regs.sys[M_REG + CONTROL] |= 4
        }
        super::frame(c, n as u64, to, back)?;
        self.begins(n);
        Ok(())
    }

    pub fn ends(&mut self, n: u32) {
        self.runs.put(n, false)
    }

    pub fn send(&mut self, n: u32) -> bool {
        if n >= 16 && self.played(PAGES[2] + 0x100 + (n as u64 - 16) / 32 * 4, 4) {
            self.on.put(n, true)
        }
        self.idle = (0, 0);
        self.waits.put(n, true);
        self.sent.put(n, true);
        self.on.has(n)
    }

    pub fn played(&self, at: u64, len: u64) -> bool {
        self.plays.iter().any(|(a, n)| at < a + n && *a < at + len)
    }

    pub fn listens_to(&self) -> Vec<u32> {
        self.on.iter().filter(|n| *n >= 16).collect()
    }

    pub fn sleeps_on(&self) -> bool {
        self.kept(SCR) & 2 != 0
    }

    pub fn floats(&self) -> bool {
        self.kept(0xd88) >> 20 & 3 != 0
    }

    fn kept(&self, at: u16) -> u32 {
        KEPT.iter().position(|k| k.0 == at).map_or(0, |i| self.kept[i])
    }

    pub fn used(&mut self, at: u64, value: Option<u64>) {
        if self.ways.len() == 4096 {
            self.ways.clear()
        }
        self.idle.1 += 1;
        if self.ways.insert((at, value)) {
            self.idle = (0, 0)
        }
    }

    /// The program sleeps until the next tick, so the clock skips ahead. Returns true from time to
    /// time if nothing new has happened for long.
    pub fn sleeps(&mut self, r: &Regs, count: u64) -> Option<bool> {
        self.skipped = self.tick_at().filter(|_| self.grouped(self.priority(SYSTICK)) < self.now(r, false))? - count;
        self.idle.0 += 1;
        let long = self.idle.0 >= 100_000 || self.idle.0 >= 2000 && self.idle.1 >= 10_000;
        if long {
            self.idle = (0, 0)
        }
        Some(long)
    }

    fn zero_at(&self) -> Option<u64> {
        if self.tick & 1 == 0 {
            return None;
        }
        match (self.left, self.reload) {
            (0, 0) => None,
            (0, r) => Some(self.since + r as u64 + 1),
            (n, _) => Some(self.since + n as u64),
        }
    }

    pub fn tick_at(&self) -> Option<u64> {
        self.zero_at().filter(|_| self.tick & 2 != 0)
    }

    fn cycles(&self, now: u64) -> u32 {
        (if self.count.0 { now.wrapping_sub(self.count.1) } else { self.count.1 }) as u32
    }

    pub fn runs_to(&mut self, now: u64) {
        let Some(first) = self.zero_at().filter(|_| now > self.since) else { return self.since = now };
        if first > now {
            if self.left == 0 {
                self.left = self.reload + 1
            }
            self.left -= (now - self.since) as u32;
            self.since = now;
            return;
        }
        self.zero = true;
        if self.tick & 2 != 0 {
            self.waits.put(SYSTICK, true)
        }
        let round = self.reload as u64 + 1;
        (self.left, self.since) = (0, first + (now - first) / round * round);
        if self.since < now && self.reload > 0 {
            self.left = (round - (now - self.since)) as u32
        }
        self.since = now
    }

    pub fn read(&mut self, c: &Cpu, at: u64, len: u8, now: u64) -> Option<u64> {
        let first = self.word(c, at & !3, now)? as u64;
        let all = first | if len == 8 { (self.word(c, (at & !3) + 4, now)? as u64) << 32 } else { 0 };
        Some(all >> (8 * (at & 3)) & if len == 8 { !0 } else { (1 << (8 * len)) - 1 })
    }

    fn word(&mut self, c: &Cpu, at: u64, now: u64) -> Option<u32> {
        let (page, o) = (at & !4095, at as u16 & 0xfff);
        if page == PAGES[0] {
            return Some((o < 0x100) as u32);
        }
        if page == PAGES[1] {
            return match o {
                0 => Some(self.count.0 as u32),
                4 => Some(self.cycles(now)),
                _ => None,
            };
        }
        let i = (o & 0x7f) as usize / 4;
        let r = &c.regs;
        Some(match o {
            0x004 => 15,
            0x010 => {
                self.runs_to(now);
                self.tick as u32 | (std::mem::take(&mut self.zero) as u32) << 16
            }
            0x014 => self.reload,
            0x018 => {
                self.runs_to(now);
                self.left
            }
            0x100..=0x13f | 0x180..=0x1bf => self.on.word(i),
            0x200..=0x23f | 0x280..=0x2bf => self.waits.word(i),
            0x300..=0x33f => self.runs.word(i),
            0x380..=0x3bf => 0,
            0x400..=0x5ef => self.four((o - 0x400) as usize + 16),
            0xd00 => id(c),
            0xd04 => {
                self.runs_to(now);
                let state = r.sys[IPSR] as u32 & 0x1ff;
                let bit = |n: u32, b: u32| (self.waits.has(n) as u32) << b;
                let next = self.first().unwrap_or(0);
                let one = self.runs.iter().all(|n| n == state) && state > 0;
                let chip = self.waits.iter().any(|n| n >= 16);
                state
                    | (one as u32) << 11
                    | next << 12
                    | (chip as u32) << 22
                    | bit(SYSTICK, 26)
                    | bit(PENDSV, 28)
                    | bit(NMI, 31)
            }
            0xd08 => r.sys[M_TABLE] as u32,
            0xd0c => 0xfa05_0000 | (r.big() as u32) << 15 | (self.group as u32) << 8,
            0xd18 | 0xd1c | 0xd20 => self.four((o - 0xd18) as usize + 4),
            0xd24 => STATES.iter().fold(0, |v, (b, n, k)| v | (self.state(*k).has(*n) as u32) << b),
            0xd28 | 0xd2c | 0xd30 => self.why[(o - 0xd28) as usize / 4],
            0xdf0..=0xdf8 => 0,
            0xd9c..=0xde8 | 0xf50..=0xf78 => 0,
            _ => match KEPT.iter().position(|k| k.0 == o) {
                Some(i) => self.kept[i],
                None => FACTS.iter().find(|f| f.0 == o)?.1,
            },
        })
    }

    fn four(&self, from: usize) -> u32 {
        u32::from_le_bytes(std::array::from_fn(|i| self.prio.get(from + i).copied().unwrap_or(0)))
    }

    fn state(&self, k: u8) -> &Set {
        [&self.runs, &self.waits, &self.on][k as usize]
    }

    pub fn write(&mut self, c: &mut Cpu, at: u64, len: u8, value: u64, now: u64) -> Option<Wrote> {
        if len == 8 {
            self.put(c, at, value as u32, !0, now)?;
            return self.put(c, at + 4, (value >> 32) as u32, !0, now);
        }
        let shift = 8 * (at & 3);
        let mask = (((1u64 << (8 * len)) - 1) << shift) as u32;
        self.put(c, at & !3, (value << shift) as u32 & mask, mask, now)
    }

    fn put(&mut self, c: &mut Cpu, at: u64, v: u32, mask: u32, now: u64) -> Option<Wrote> {
        let (page, o) = (at & !4095, at as u16 & 0xfff);
        if page == PAGES[0] {
            return Some(Wrote::Done);
        }
        if page == PAGES[1] {
            let (on, n) = match o {
                0 => (v & 1 == 1, self.cycles(now)),
                4 => (self.count.0, v),
                _ => return None,
            };
            self.count = (on, if on { now.wrapping_sub(n as u64) } else { n as u64 });
            return Some(Wrote::Done);
        }
        let i = (o & 0x7f) as usize / 4;
        match o {
            0x010 => {
                self.runs_to(now);
                self.tick = v as u8 & 7
            }
            0x014 => {
                self.runs_to(now);
                self.reload = v & 0xff_ffff
            }
            0x018 => {
                self.runs_to(now);
                (self.left, self.zero) = (0, false)
            }
            0x100..=0x13f => self.on.put_word(i, v, true),
            0x180..=0x1bf => self.on.put_word(i, v, false),
            0x200..=0x23f => self.waits.put_word(i, v, true),
            0x280..=0x2bf => self.waits.put_word(i, v, false),
            0x300..=0x33f | 0x380..=0x3bf => {}
            0x400..=0x5ef => self.put_four((o - 0x400) as usize + 16, v, mask),
            0xd04 => {
                for (b, n, on) in [
                    (31, NMI, true),
                    (28, PENDSV, true),
                    (27, PENDSV, false),
                    (26, SYSTICK, true),
                    (25, SYSTICK, false),
                ] {
                    if v >> b & 1 == 1 {
                        self.waits.put(n, on)
                    }
                }
            }
            0xd08 => c.regs.sys[M_TABLE] = v as u64 & !127,
            0xd0c if v >> 16 == 0x5fa => {
                self.group = (v >> 8) as u8 & 7;
                if v & 4 != 0 {
                    return Some(Wrote::Reset);
                }
                if v & 2 != 0 {
                    self.runs = Set::default()
                }
            }
            0xd0c => {}
            0xd18 | 0xd1c | 0xd20 => self.put_four((o - 0xd18) as usize + 4, v, mask),
            0xd24 => {
                for (b, n, k) in STATES.iter().filter(|s| mask >> s.0 & 1 == 1) {
                    [&mut self.runs, &mut self.waits, &mut self.on][*k as usize].put(*n, v >> b & 1 == 1)
                }
            }
            0xd28 | 0xd2c | 0xd30 => self.why[(o - 0xd28) as usize / 4] &= !v,
            0xf00 => self.waits.put((v & 0x1ff) + 16 & 511, true),
            0xd9c..=0xde8 | 0xdf0..=0xdf8 | 0xf50..=0xf78 => {}
            _ => match KEPT.iter().position(|k| k.0 == o) {
                Some(i) => {
                    self.kept[i] = (self.kept[i] & !mask | v) & KEPT[i].1;
                    if o == 0xd94 && v & 1 == 1 && !std::mem::replace(&mut self.protects, true) {
                        return Some(Wrote::Protects);
                    }
                }
                None => _ = FACTS.iter().find(|f| f.0 == o).or((o == 0xd00 || o == 4).then_some(&FACTS[0]))?,
            },
        }
        Some(Wrote::Done)
    }

    fn put_four(&mut self, from: usize, v: u32, mask: u32) {
        for (i, (b, m)) in v.to_le_bytes().into_iter().zip(mask.to_le_bytes()).enumerate() {
            if let Some(p) = self.prio.get_mut(from + i).filter(|_| m != 0) {
                *p = b & self.levels
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Wrote {
    Done,
    Reset,
    Protects,
}

/// SHCSR as bit, exception and state: 0 active, 1 pending, 2 enabled.
const STATES: [(u8, u32, u8); 14] = [
    (0, 4, 0),
    (1, 5, 0),
    (3, USAGE, 0),
    (7, SVCALL, 0),
    (8, DEBUG, 0),
    (10, PENDSV, 0),
    (11, SYSTICK, 0),
    (12, USAGE, 1),
    (13, 4, 1),
    (14, 5, 1),
    (15, SVCALL, 1),
    (16, 4, 2),
    (17, 5, 2),
    (18, USAGE, 2),
];

fn id(c: &Cpu) -> u32 {
    chosen(c).map(|m| m.number as u32).filter(|n| *n != 0).unwrap_or(0x410f_c241)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::Mem;

    fn cpu() -> Box<Cpu> {
        let mut c = Cpu::new(Mem::new());
        crate::arch::kinds::find("cortexm").unwrap().begin(&mut c);
        c
    }

    const CSR: u64 = 0xe000_e010;

    #[test]
    fn the_counter_counts_down() {
        let mut c = cpu();
        let mut s = System::new(&c);
        s.write(&mut c, CSR + 4, 4, 9, 0);
        s.write(&mut c, CSR + 8, 4, 5, 0);
        s.write(&mut c, CSR, 4, 7, 100);
        // the first step loads the counter, so a period has one step more than RELOAD
        assert_eq!(s.tick_at(), Some(110));
        let v: Vec<_> = [101, 105, 109, 110, 111, 120, 1205].map(|t| s.read(&c, CSR + 8, 4, t).unwrap()).into();
        assert_eq!(v, [9, 5, 1, 0, 9, 0, 5]);
        assert_eq!(s.tick_at(), Some(1210));
        assert_eq!([1206, 1207, 1210].map(|t| s.read(&c, CSR, 4, t).unwrap()), [0x1_0007, 7, 0x1_0007]);
        assert_eq!(s.next(&c.regs, true), Some(SYSTICK));
        s.write(&mut c, CSR, 4, 5, 1210);
        assert_eq!(s.tick_at(), None);
        s.write(&mut c, CSR, 4, 0, 1213);
        assert_eq!([1214, 5000].map(|t| s.read(&c, CSR + 8, 4, t).unwrap()), [7, 7]);
    }

    #[test]
    fn the_first_one_comes_first() {
        let mut c = cpu();
        let mut s = System::new(&c);
        s.write(&mut c, 0xe000_e100, 4, 0b10_1000, 0);
        s.write(&mut c, 0xe000_e403, 1, 0x80, 0);
        s.write(&mut c, 0xe000_e405, 1, 0x4f, 0);
        assert_eq!(s.read(&c, 0xe000_e404, 4, 0), Some(0x4000));
        s.write(&mut c, 0xe000_e200, 4, 0xffff_ffff, 0);
        assert_eq!(s.next(&c.regs, true), Some(21));
        s.begins(21);
        assert_eq!(s.next(&c.regs, true), None);
        s.ends(21);
        assert_eq!(s.next(&c.regs, true), Some(19));
        s.begins(19);
        s.send(21);
        assert_eq!(s.next(&c.regs, true), Some(21));
        s.write(&mut c, 0xe000_ed0c, 4, 0x5fa_0700, 0);
        assert_eq!(s.next(&c.regs, true), None);
        s.write(&mut c, 0xe000_ed0c, 4, 0, 0);
        assert_eq!(s.read(&c, 0xe000_ed0c, 4, 0), Some(0xfa05_0700));
        s.ends(19);
        s.write(&mut c, 0xe000_ed0c, 4, 0x5fa_0000, 0);
        for (reg, v, comes, wakes) in
            [(BASEPRI, 0x40, false, false), (BASEPRI, 0x50, true, true), (PRIMASK, 1, false, true)]
        {
            c.regs.sys[M_REG + reg] = v;
            assert_eq!(
                (s.next(&c.regs, true).is_some(), s.next(&c.regs, false).is_some()),
                (comes, wakes),
                "{reg} {v:#x}"
            );
            c.regs.sys[M_REG + reg] = 0
        }
    }

    #[test]
    fn faults_go_up() {
        let mut c = cpu();
        let mut s = System::new(&c);
        assert_eq!((s.becomes(&c.regs, USAGE), s.read(&c, 0xe000_ed2c, 4, 0)), (Some(HARD), Some(1 << 30)));
        s.write(&mut c, 0xe000_ed24, 4, 1 << 18, 0);
        assert_eq!(s.becomes(&c.regs, USAGE), Some(USAGE));
        s.begins(PENDSV);
        assert_eq!(s.becomes(&c.regs, SVCALL), Some(HARD));
        s.begins(HARD);
        assert_eq!(s.becomes(&c.regs, USAGE), None);
        s.write(&mut c, 0xe000_ed2c, 4, 1 << 30, 0);
        assert_eq!(s.read(&c, 0xe000_ed2c, 4, 0), Some(0));
        assert_eq!(s.read(&c, 0xe000_ed24, 4, 0), Some(1 << 18 | 1 << 10));
    }

    #[test]
    fn what_there_is() {
        let mut c = cpu();
        let mut s = System::new(&c);
        assert_eq!(s.read(&c, 0xe000_ed00, 4, 0), Some(0x410f_c241));
        s.write(&mut c, 0xe000_ed08, 4, 0x2000_0201, 0);
        assert_eq!((s.read(&c, 0xe000_ed08, 4, 0), c.regs.sys[M_TABLE]), (Some(0x2000_0200), 0x2000_0200));
        assert_eq!(s.write(&mut c, 0xe000_ed0c, 4, 0x5fa_0004, 0), Some(Wrote::Reset));
        assert_eq!((s.read(&c, 0xe000_e000, 4, 0), s.write(&mut c, 0xe000_efd0, 4, 1, 0)), (None, None));
        s.write(&mut c, 0xe000_1000, 4, 1, 50);
        assert_eq!(s.read(&c, 0xe000_1004, 4, 70), Some(20));
        s.write(&mut c, 0xe000_1004, 4, 0, 70);
        s.write(&mut c, 0xe000_1000, 4, 0, 75);
        assert_eq!(s.read(&c, 0xe000_1004, 4, 90), Some(5));
    }
}
