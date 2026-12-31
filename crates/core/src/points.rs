//! Breakpoints of the x86 debug registers: up to four addresses where execution, writes or any
//! access raise exception 1. Port breakpoints are not supported, nor is the delay when `mov ss`
//! itself reads a watched address.

use crate::arch::Arch;
use crate::cpu::*;
use crate::x86sys::at::DR;

/// DR6.BS: single step.
pub const STEP: u64 = 0x4000;
/// DR6.BD: access to a debug register while DR7.GD is set.
pub const GUARD: u64 = 0x2000;

#[derive(Default)]
pub(crate) struct Points {
    key: [u64; 5],
    run: Vec<(u64, u64)>,
    data: Vec<Data>,
    pub hits: u64,
}

#[derive(PartialEq)]
struct Data {
    from: u64,
    /// The last byte, because an end would not fit at the end of the address space.
    last: u64,
    read: bool,
    bit: u64,
}

const KEPT: usize = 32;
const OLD: u64 = 20_000_000;

impl Points {
    #[inline(always)]
    pub fn data(&self) -> bool {
        !self.data.is_empty()
    }

    pub fn near(&self, vpn: u64) -> bool {
        self.data.iter().any(|d| d.from >> 12 == vpn)
    }

    pub fn touch(&mut self, at: u64, len: usize, write: bool) {
        let Some(more) = (len as u64).checked_sub(1) else { return };
        for d in &self.data {
            if at <= d.last && at.saturating_add(more) >= d.from && (write || d.read) {
                self.hits |= d.bit
            }
        }
    }
}

impl Cpu {
    pub fn points_on(&self) -> bool {
        self.regs.arch == Arch::X86 && self.regs.sys[DR + 7] & 0xff != 0
    }

    pub(crate) fn load_points(&mut self) {
        let s = &self.regs.sys;
        let key = if self.points_on() { [s[DR], s[DR + 1], s[DR + 2], s[DR + 3], s[DR + 7]] } else { [0; 5] };
        if key != self.points.key {
            let mut p = Points { key, ..Default::default() };
            for i in 0..4 {
                if key[4] >> (2 * i) & 3 == 0 {
                    continue;
                }
                let (kind, len) = (key[4] >> (16 + 4 * i) & 3, [1, 2, 8, 4][(key[4] >> (18 + 4 * i) & 3) as usize]);
                match kind {
                    // execution breakpoints need length 1, any other never triggers
                    0 if len == 1 => p.run.push((key[i], 1 << i)),
                    1 | 3 => {
                        let from = key[i] & !(len - 1);
                        p.data.push(Data { from, last: from | (len - 1), read: kind == 3, bit: 1 << i })
                    }
                    _ => {}
                }
            }
            if p.data != self.points.data {
                self.empty()
            }
            self.points = p
        }
        if self.points.run.iter().any(|(at, _)| !self.code.points.contains(at)) {
            let mut all = self.code.points.clone();
            all.retain(|at| !self.points.run.iter().any(|(x, _)| x == at));
            all.extend(self.points.run.iter().map(|p| p.0));
            let from = all.len().saturating_sub(KEPT);
            self.code.set_points(all.split_off(from))
        }
        if !self.points.run.is_empty() {
            self.code.pointed = self.icount
        } else if !self.code.points.is_empty() && self.icount.wrapping_sub(self.code.pointed) > OLD {
            self.code.set_points(vec![])
        }
    }

    pub(crate) fn point_at(&mut self, pc: u64) -> bool {
        self.trapped = self.point_bits(pc);
        self.trapped != 0
    }

    pub(crate) fn point_bits(&self, pc: u64) -> u64 {
        if self.regs.fx & RF != 0 {
            return 0;
        }
        self.points.run.iter().filter(|p| p.0 == pc).fold(0, |b, p| b | p.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::kinds;
    use crate::mem::Mem;

    #[test]
    fn a_breakpoint_covers_the_last_byte_of_the_address_space() {
        const LAST: u64 = u64::MAX;
        let hits = |address: u64, control: u64, at: u64, len: usize, write: bool| {
            let mut c = Cpu::new(Mem::new());
            kinds::find("x64").unwrap().begin(&mut c);
            (c.regs.sys[DR], c.regs.sys[DR + 7]) = (address, control);
            c.load_points();
            c.points.touch(at, len, write);
            c.points.hits
        };
        // breakpoint 0 for writes to one byte, and for all accesses to eight bytes
        let (one, eight) = (1 | 1 << 16, 1 | 3 << 16 | 2 << 18);
        assert_eq!(hits(LAST, one, LAST, 1, true), 1);
        assert_eq!(hits(LAST, one, LAST - 7, 8, true), 1);
        assert_eq!(hits(LAST, one, LAST, 1, false), 0);
        assert_eq!(hits(LAST, one, LAST - 1, 1, true), 0);
        assert_eq!(hits(LAST, one, LAST, 0, true), 0);
        assert_eq!(hits(LAST - 7, eight, LAST, 1, false), 1);
        assert_eq!(hits(LAST - 7, eight, LAST - 9, 2, false), 0);
        assert_eq!(hits(LAST - 7, eight, LAST - 9, 3, false), 1);
        assert_eq!((hits(0x1000, one, 0x1000, 1, true), hits(0x1000, one, 0x1001, 1, true)), (1, 0))
    }
}
