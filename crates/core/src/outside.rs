//! What an instruction needs from the host: device registers, ports, external page tables and memory
//! hooks. It ends as with a fault and without any effect, and [`Cpu::finish`] runs it again with the
//! answers, in the order of its accesses.

use crate::arch::tables::{self, Who};
use crate::arch::{mips, mode, Arch};
use crate::code::FxMap;
use crate::cpu::{Access, Cpu, Exit, Fault};
use crate::mem::{Key, Why, R, W, X};
use crate::x86sys;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wish {
    Read { at: u64, len: u8 },
    Write { at: u64, len: u8, value: u64 },
    In { port: u16, len: u8 },
    Out { port: u16, len: u8, value: u32 },
    Msr { nr: u32, write: Option<u64> },
    Space { table: u64 },
    Page { at: u64, access: Access },
    Tell { at: u64, len: u32, write: bool, value: u64 },
    Look,
}

#[derive(Clone, Default)]
pub struct Outside {
    pub answers: Vec<u64>,
    pub(crate) used: usize,
    pub telling: bool,
    pub bytes: Vec<u8>,
    pub msrs: bool,
    pub part: u8,
    pub told: u32,
    pub(crate) had: u32,
    /// Watched ranges (from, to), set with [`Cpu::look_at`]. The program runs at full speed until it
    /// touches their pages.
    pub pages: Vec<(u64, u64)>,
    pub close: bool,
    /// A repeated instruction waits in the middle of its work. This does not advance the clock, so
    /// time does not depend on observers.
    pub(crate) paused: bool,
    pub(crate) rounds: u64,
    pub(crate) as_user: Option<u64>,
    pub(crate) space: u8,
    pub(crate) nowhere: Vec<u8>,
    pub table: Option<Box<FxMap<u64, (u64, u8)>>>,
}

impl Outside {
    pub fn held(&self) -> (bool, u64) {
        (self.paused, self.rounds)
    }

    pub fn hold(&mut self, (paused, rounds): (bool, u64)) {
        (self.paused, self.rounds) = (paused, rounds)
    }
}

fn need(a: Access) -> u8 {
    match a {
        Access::Read => R,
        Access::Write => W,
        Access::Run => X,
    }
}

impl Cpu {
    #[inline]
    pub fn paged(&self) -> bool {
        self.regs.mode & mode::PAGED != 0 || self.outside.table.is_some()
    }

    #[cold]
    pub fn place(&mut self, at: u64, access: Access) -> Result<u64, Fault> {
        if let Some(t) = &self.outside.table {
            return match t.get(&(at >> 12)) {
                Some((real, may)) if may & need(access) != 0 => Ok(real << 12 | at & 4095),
                Some(_) => Err(Fault::Page { at, access, why: Why::Refused }),
                None => Err(Fault::Outside(Wish::Page { at, access })),
            };
        }
        match self.regs.arch {
            Arch::X86 => x86sys::place(self, at, access),
            _ => tables::place(self, at, access),
        }
    }

    #[cold]
    pub(crate) fn elsewhere(&mut self, at: u64) -> bool {
        self.regs.arch == Arch::Mips && !self.paged() && mips::elsewhere(self, at)
    }

    pub fn look_up(&self, at: u64) -> Option<u64> {
        if !self.paged() {
            return Some(at);
        }
        match &self.outside.table {
            Some(t) => t.get(&(at >> 12)).map(|(real, _)| real << 12 | at & 4095),
            None if self.regs.arch == Arch::X86 => x86sys::walk(self, at, None, true).ok().map(|w| w.real),
            None => tables::walk(self, at, None, Who::Now).ok().map(|w| w.real),
        }
    }

    pub fn asked_at(&self, at: u64) -> u64 {
        match self.outside.as_user {
            Some(_) if self.outside.table.is_none() => tables::walk(self, at, None, Who::User).map_or(at, |w| w.real),
            _ => self.look_up(at).unwrap_or(at),
        }
    }

    pub(crate) fn runs_at(&self, at: u64) -> Option<u64> {
        match &self.outside.table {
            Some(t) => t.get(&(at >> 12)).filter(|x| x.1 & X != 0).map(|(real, _)| real << 12 | at & 4095),
            None if self.regs.arch == Arch::X86 => {
                x86sys::walk(self, at, Some(Access::Run), false).ok().map(|w| w.real)
            }
            None => tables::walk(self, at, Some(Access::Run), Who::Now).ok().map(|w| w.real),
        }
    }

    pub fn can_read(&self, at: u64, len: u64) -> bool {
        let one = |at: u64| self.look_up(at).is_some_and(|real| self.mem.prot(real).is_some_and(|p| p & R != 0));
        one(at) && (at & 4095 <= 4096 - len.clamp(1, 4096) || one(at.wrapping_add(len - 1)))
    }

    pub(crate) fn key_of(&self, vpn: u64) -> Key {
        if !self.paged() {
            return self.mem.key(vpn);
        }
        self.look_up(vpn << 12).map_or(vpn, |real| self.mem.key(real >> 12))
    }

    pub(crate) fn other_places(&mut self) {
        if self.paged() {
            self.epoch += 1
        }
    }

    pub fn look_at(&mut self, ranges: Vec<(u64, u64)>) {
        if self.outside.pages != ranges {
            self.outside.pages = ranges;
            self.flush()
        }
    }

    pub(crate) fn looked_at(&self, vpn: u64) -> bool {
        self.outside.pages.iter().any(|(from, to)| from >> 12 <= vpn && vpn <= to >> 12)
    }

    pub(crate) fn pause(&mut self, rounds: u64) {
        let o = &mut self.outside;
        o.answers.drain(..o.used);
        o.told -= o.had;
        (o.used, o.had) = (0, 0);
        (o.paused, o.rounds) = (true, rounds)
    }

    pub fn restart(&mut self) {
        (self.outside.used, self.outside.had) = (0, 0)
    }

    fn answer(&mut self) -> Option<u64> {
        let v = self.outside.answers.get(self.outside.used).copied()?;
        self.outside.used += 1;
        Some(v)
    }

    pub fn wish(&mut self, w: Wish) -> Result<u64, Fault> {
        self.answer().ok_or(Fault::Outside(w))
    }

    pub(crate) fn device_read(&mut self, at: u64, buf: &mut [u8]) -> Result<(), Fault> {
        for (i, b) in buf.chunks_mut(8).enumerate() {
            let v = self.wish(Wish::Read { at: at + 8 * i as u64, len: b.len() as u8 })?;
            b.copy_from_slice(&v.to_le_bytes()[..b.len()])
        }
        Ok(())
    }

    /// A page in pieces is written up to 8 bytes at a time, so a piece that is not writable has to
    /// be found before the first write.
    pub(crate) fn pieces_take(&self, at: u64, len: usize) -> Result<(), Fault> {
        match self.mem.no_write(self.look_up(at).unwrap_or(at), len) {
            Some((n, why)) => Err(Fault::Page { at: at + n, access: Access::Write, why }),
            None => Ok(()),
        }
    }

    pub(crate) fn device_write(&mut self, at: u64, buf: &[u8]) -> Result<(), Fault> {
        if buf.len() > 8 {
            self.pieces_take(at, buf.len())?
        }
        for (i, b) in buf.chunks(8).enumerate() {
            let mut v = [0; 8];
            v[..b.len()].copy_from_slice(b);
            self.wish(Wish::Write { at: at + 8 * i as u64, len: b.len() as u8, value: u64::from_le_bytes(v) })?;
        }
        Ok(())
    }

    pub(crate) fn row_of(&mut self, n: usize) {
        if self.outside.telling {
            self.outside.part = n as u8
        }
    }

    #[cold]
    pub(crate) fn tell(&mut self, at: u64, len: usize, write: Option<&[u8]>) -> Result<(), Fault> {
        let o = &mut self.outside;
        if o.had < o.told {
            (o.had, o.part) = (o.had + 1, 0);
            return Ok(());
        }
        let mut v = [0; 8];
        o.bytes.clear();
        if let Some(b) = write {
            let n = b.len().min(8);
            v[..n].copy_from_slice(&b[..n]);
            o.bytes.extend_from_slice(b)
        }
        Err(Fault::Outside(Wish::Tell { at, len: len as u32, write: write.is_some(), value: u64::from_le_bytes(v) }))
    }

    /// Runs the instruction that asked for `first` to its end. If `answer` returns `None`, the
    /// instruction has no effect.
    pub fn finish(&mut self, first: Wish, mut answer: impl FnMut(&mut Cpu, Wish) -> Option<u64>) -> Exit {
        self.outside.answers.clear();
        let mut w = first;
        let pass = std::mem::replace(&mut self.pass, true);
        let e = loop {
            match (answer(self, w), w) {
                (None, _) => break Exit::Fault(Fault::Outside(w)),
                (_, Wish::Tell { .. }) => self.outside.told += 1,
                (_, Wish::Page { .. }) => {}
                (_, Wish::Look) => self.outside.close = true,
                (Some(v), _) => self.outside.answers.push(v),
            }
            match self.run(self.icount + 1) {
                Exit::Fault(Fault::Outside(next)) => w = next,
                e => break e,
            }
        };
        self.outside.answers.clear();
        (self.outside.told, self.outside.close) = (0, false);
        self.pass = pass;
        e
    }
}
