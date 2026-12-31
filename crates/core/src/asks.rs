//! Records what a program asks the machine without a system call: instructions such as `cpuid`,
//! reads of chosen addresses, and code read as data. Only the affected pages take the slow path.

use crate::code::FxMap;
use crate::cpu::{reg, Cpu, TF};
use crate::ir::{Help, Op};
use crate::mem::{self, PAGE};
use crate::x86sys::Sy;

const MAX_PAGE: u32 = 48;
const MAX_ROWS: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ask {
    /// Name, then leaf and subleaf of `cpuid` or the number of a register or port.
    Insn(&'static str, u32, u32),
    Read(u64, u8),
    Code(u64, u8),
}

#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub ask: Ask,
    pub pc: u64,
    pub first: u64,
    pub last: u64,
    pub times: u64,
    pub value: u64,
    pub latest: u64,
}

#[derive(Default)]
pub struct Asks {
    pub ranges: Vec<(u64, u64)>,
    pub rows: Vec<Row>,
    pub missed: u64,
    by: FxMap<(u64, u64, u64), u32>,
    pages: FxMap<u64, u32>,
    codes: usize,
    pub(crate) place: u64,
    pub(crate) on: bool,
}

impl Asks {
    pub fn new(ranges: Vec<(u64, u64)>) -> Asks {
        Asks { ranges, ..Default::default() }
    }

    pub(crate) fn wants(&self, vpn: u64, code: impl FnOnce() -> bool) -> bool {
        self.ranges.iter().any(|r| r.0 / PAGE <= vpn && r.1 > vpn * PAGE)
            || self.codes < MAX_ROWS && self.pages.get(&vpn).is_none_or(|n| *n < MAX_PAGE) && code()
    }

    /// Adds what a later part of the run asked.
    pub fn join(&mut self, later: Asks) {
        self.missed += later.missed;
        for r in later.rows {
            let key = key(&r.ask, r.pc);
            if let Some(i) = self.by.get(&key) {
                let old = &mut self.rows[*i as usize];
                old.times += r.times;
                (old.last, old.latest) = (r.last, r.latest);
                continue;
            }
            let code = matches!(r.ask, Ask::Code(..));
            if let Ask::Code(at, _) = r.ask {
                let n = self.pages.entry(at / PAGE).or_default();
                if *n >= MAX_PAGE {
                    continue;
                }
                *n += 1
            }
            if if code { self.codes } else { self.rows.len() - self.codes } >= MAX_ROWS {
                self.missed += r.times;
                continue;
            }
            self.codes += code as usize;
            self.by.insert(key, self.rows.len() as u32);
            self.rows.push(r)
        }
    }
}

fn key(ask: &Ask, pc: u64) -> (u64, u64, u64) {
    match *ask {
        Ask::Insn(n, x, y) => (pc, (x as u64) << 32 | y as u64, n.as_ptr() as u64),
        Ask::Read(at, n) | Ask::Code(at, n) => (pc, at, n as u64),
    }
}

impl Cpu {
    fn asked(&mut self, ask: Ask, value: u64) {
        let (now, pc) = (self.icount, self.regs.pc);
        let Some(a) = self.asks.as_mut().filter(|a| a.on) else { return };
        let pc = if a.place != 0 { a.place } else { pc };
        let key = key(&ask, pc);
        if let Some(i) = a.by.get(&key) {
            let r = &mut a.rows[*i as usize];
            r.times += 1;
            (r.last, r.latest) = (now, value);
            return;
        }
        let code = matches!(ask, Ask::Code(..));
        if if code { a.codes } else { a.rows.len() - a.codes } >= MAX_ROWS {
            a.missed += 1;
            return;
        }
        a.codes += code as usize;
        a.by.insert(key, a.rows.len() as u32);
        a.rows.push(Row { ask, pc, first: now, last: now, times: 1, value, latest: value });
        if let Ask::Code(at, _) = ask {
            let n = a.pages.entry(at / PAGE).or_default();
            *n += 1;
            if *n == MAX_PAGE {
                self.tlb[(at / PAGE) as usize & (crate::cpu::TLB - 1)] = crate::cpu::NO
            }
        }
    }

    pub(crate) fn asked_read(&mut self, at: u64, len: usize) {
        for (at, n) in mem::split_pages(at, len) {
            let Some(a) = &self.asks else { return };
            let code = self.look_up(at).and_then(|at| self.mem.prot(at)).is_some_and(|p| p & mem::X != 0);
            if !code && !a.ranges.iter().any(|r| at < r.1 && at.saturating_add(n as u64) > r.0) {
                continue;
            }
            let mut b = [0u8; 8];
            self.peek(at, &mut b[..n.min(8)]);
            let n = n.min(255) as u8;
            self.asked(if code { Ask::Code(at, n) } else { Ask::Read(at, n) }, u64::from_le_bytes(b))
        }
    }

    pub(crate) fn asked_insn(&mut self, o: &Op) {
        let r = &self.regs.r;
        let (leaf, sub) = (r[reg::RAX as usize] as u32, r[reg::RCX as usize] as u32);
        let ask = match o.help() {
            Help::Cpuid => Ask::Insn("cpuid", leaf, if matches!(leaf, 4 | 7 | 0xb | 0xd..=0x1f) { sub } else { 0 }),
            Help::Rdtsc => Ask::Insn("rdtsc", 0, 0),
            Help::Rdtscp => Ask::Insn("rdtscp", 0, 0),
            Help::Rdpid => Ask::Insn("rdpid", 0, 0),
            Help::Rdrand => Ask::Insn("rdrand", 0, 0),
            Help::Rdseed => Ask::Insn("rdseed", 0, 0),
            Help::Xgetbv => Ask::Insn("xgetbv", sub, 0),
            Help::Popf if r[o.a as usize] & TF != 0 => Ask::Insn("popf with the trap flag", 0, 0),
            Help::SysTable => Ask::Insn(
                ["sgdt", "sidt", "sldt", "str", "smsw"].get((o.imm & !8) as usize).unwrap_or(&"lsl, lar or verr"),
                0,
                0,
            ),
            _ => return,
        };
        self.asked(ask, 0)
    }

    pub(crate) fn asked_kernel(&mut self, o: &Op, what: Sy) {
        let r = &self.regs.r;
        let (ax, cx, dx) = (r[reg::RAX as usize], r[reg::RCX as usize], r[reg::RDX as usize]);
        let (ask, value) = match what {
            // CR8 is read constantly and says nothing about the machine
            Sy::GetCr if o.c == 8 => return,
            Sy::GetCr => (Ask::Insn("cr", o.c as u32, 0), r[o.d as usize]),
            Sy::GetDr => (Ask::Insn("dr", o.c as u32, 0), r[o.d as usize]),
            Sy::Rdmsr => (Ask::Insn("msr", cx as u32, 0), ax & 0xffff_ffff | dx << 32),
            Sy::In => (Ask::Insn("port", r[o.a as usize] as u32 & 0xffff, 0), r[o.d as usize]),
            Sy::Ins => (Ask::Insn("ports", dx as u32 & 0xffff, 0), 0),
            _ => return,
        };
        self.asked(ask, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_add_up() {
        let row = |ask, pc, first, last, times, value| Row { ask, pc, first, last, times, value, latest: value + 1 };
        let part = |rows: Vec<Row>| {
            let mut a = Asks::default();
            a.join(Asks { rows, ..Default::default() });
            a
        };
        let time = |first, value| row(Ask::Insn("rdtsc", 0, 0), 7, first, first + 5, 2, value);
        let mut a = part(vec![time(10, 100), row(Ask::Read(0x5000, 4), 8, 11, 11, 1, 1)]);
        a.join(part(vec![time(50, 200), row(Ask::Read(0x5000, 8), 8, 60, 60, 1, 1)]));
        assert_eq!(a.rows.len(), 3);
        assert_eq!((a.rows[0].first, a.rows[0].last, a.rows[0].times), (10, 55, 4));
        assert_eq!((a.rows[0].value, a.rows[0].latest), (100, 201));
        let code = |from: u64| part((from..from + 30).map(|i| row(Ask::Code(0x9000 + i, 1), 9, i, i, 1, 0)).collect());
        let mut a = code(0);
        a.join(code(20));
        assert_eq!((a.rows.len(), a.missed), (MAX_PAGE as usize, 0));
        assert_eq!(a.rows.iter().filter(|r| r.times == 2).count(), 10)
    }

    #[test]
    fn the_end_of_the_address_space_can_be_asked_for() {
        use crate::mem::{Mem, R, W};
        let at = u64::MAX - 7;
        let mut m = Mem::new();
        m.map_zero(0x10000, PAGE, R | W);
        let mut c = Cpu::new(m);
        c.outside.table = Some(Box::new([(at / PAGE, (0x10, R | W))].into_iter().collect()));
        c.asks = Some(Box::new(Asks { on: true, ..Asks::new(vec![(at, u64::MAX)]) }));
        for _ in 0..2 {
            assert_eq!(c.read_u64(at), Ok(0));
            assert_ne!(c.tlb[(at / PAGE) as usize & (crate::cpu::TLB - 1)].r, at & !(PAGE - 1))
        }
        let rows = &c.asks.as_ref().unwrap().rows;
        assert_eq!(rows.iter().map(|r| (r.ask, r.times)).collect::<Vec<_>>(), [(Ask::Read(at, 8), 2)])
    }
}
