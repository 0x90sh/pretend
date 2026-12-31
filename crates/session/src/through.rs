//! Calls and jumps from the code of a program into the sections of its packer: whether they come back, and which library
//! function they reached. Packers hide the imports of a program behind such code.

use crate::names;
use crate::rebuild::Passed;
use crate::session::{Res, Session};
use crate::timeline::Moment;
use crate::unpack::{sections, share};
use crate::whence::Budget;
use pretend_core::arch::Arch;
use pretend_core::code::Block;
use pretend_core::fresh::{Fresh, Piece};
use pretend_core::interp::Observer;
use pretend_core::Cpu;
use pretend_os::machine::Watcher;
use std::collections::HashMap;

/// Instructions that a detour may take before it counts as protected code.
const FAR: u64 = 200_000;
/// A detour comes back right behind its call, sometimes after a few bytes that are no code.
const BEHIND: u64 = 16;
const MOST: usize = 2_000;
const REACH: u64 = 3_000_000_000;

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Detour {
    pub back: Option<u64>,
    pub to: Option<u64>,
    /// Whether the word on top of the stack in front of the call is gone when the function begins. Nothing if the
    /// function gets something else than the caller passed.
    pub taken: Option<bool>,
}

struct Follow<'a> {
    site: u64,
    packer: &'a [(u64, u64)],
    own: (u64, u64),
    passed: Option<Passed>,
    found: Option<Detour>,
}

impl Follow<'_> {
    fn behind(&self, at: u64) -> bool {
        at > self.site && at - self.site <= BEHIND
    }
}

impl Observer for Follow<'_> {
    const OPS: bool = false;
    fn insn(&mut self, c: &mut Cpu, _: &Block, n: usize) -> bool {
        let pc = c.regs.at();
        if pc == self.site {
            let behind = c.regs.sp().wrapping_sub(c.regs.word() as u64);
            self.passed = Some(Passed::new(c, behind))
        }
        if n > 0 || pc == self.site || self.packer.iter().any(|r| pc >= r.0 && pc < r.1) {
            return false;
        }
        if pc >= self.own.0 && pc < self.own.1 {
            self.found = Some(Detour { back: Some(pc).filter(|a| self.behind(*a)), to: None, taken: None })
        } else if let Some(ret) = crate::expr::return_address(c).filter(|a| self.behind(*a)) {
            let taken = self.passed.as_ref().and_then(|p| p.taken(c));
            self.found = Some(Detour { back: Some(ret), to: Some(pc), taken })
        }
        self.found.is_some()
    }
}

impl Watcher for Follow<'_> {
    const SEES: bool = false;
}

impl Session {
    pub fn packer_section(&mut self, at: u64) -> Option<String> {
        let pid = self.m.pid();
        let (base, from) = self.m.images.iter().filter(|i| share(i.pid, pid, i.base)).find_map(|i| {
            let r = i.packer.iter().find(|r| at >= r.0 && at < r.1)?;
            Some((i.base, r.0))
        })?;
        let x = names::loaded(&self.m).into_iter().find(|x| x.base == base)?;
        let d = self.m.file_whole(x.file)?;
        sections(&d, &x).into_iter().find(|s| s.1 == from).map(|s| s.0)
    }

    fn leaves_to(fresh: &Fresh, p: &Piece, packer: &[(u64, u64)]) -> Option<(u64, u64)> {
        let bits = if p.narrow { 32 } else { 64 };
        let d = iced_x86::Decoder::with_ip(bits, fresh.code(p), p.at, 0);
        let (n, i) = d.into_iter().enumerate().last()?;
        let to = i.near_branch_target();
        (to != 0 && packer.iter().any(|r| to >= r.0 && to < r.1)).then_some((i.ip(), n as u64))
    }

    pub fn detours(&mut self, branch: u32) -> Res<Vec<(u64, Detour)>> {
        let fresh = self.line.branch(branch).fresh.clone();
        let key = (branch, self.program());
        if let Some((_, v)) = self.unpacked.detours.get(&key).filter(|d| d.0 == fresh.list.len()) {
            return Ok(v.clone());
        }
        let found = self.made_code(branch)?;
        let start = found.starts().find(|s| s.pid == key.1 && !s.packer.is_empty());
        let image = start.and_then(|s| Some((s, found.images.iter().find(|i| s.is_in(i))?)));
        let mut out: Vec<(u64, Detour)> = vec![];
        if let Some((start, x)) = image.filter(|_| self.m.cpu.regs.arch == Arch::X86) {
            let old = self.unpacked.detours.get(&key).map_or(vec![], |d| d.1.clone());
            let inside = |a: u64| start.packer.iter().any(|r| a >= r.0 && a < r.1);
            let own = (x.base, x.base + x.size);
            // another process can have code of its own at the same address
            let first = fresh.list.iter().find(|p| (p.when, p.at) == (start.at.at, start.pc));
            let here = |p: &&Piece| first.is_none_or(|f| f.space == p.space) && p.at >= own.0 && p.at < own.1;
            let (back, mut left) = (self.here_now(), Budget(REACH));
            for p in fresh.list.iter().filter(here).filter(|p| !inside(p.at)) {
                let Some((site, n)) = Self::leaves_to(&fresh, p, &start.packer) else { continue };
                if out.iter().any(|o| o.0 == site) {
                    continue;
                }
                if let Some(o) = old.iter().find(|o| o.0 == site) {
                    out.push(*o);
                    continue;
                }
                if out.len() >= MOST {
                    break;
                }
                self.brake.check()?;
                let from = Moment { branch, at: p.when + n };
                if !left.take(self.far(from)) {
                    break;
                }
                let to = Moment { at: (from.at + FAR).min(self.line.branch(branch).end), ..from };
                let mut f = Follow { site, packer: &start.packer, own, passed: None, found: None };
                let end = self.aside(|s| s.follow_own(from, to, &mut f))?;
                // the next place is usually close behind
                self.here = Some(end);
                out.push((site, f.found.unwrap_or(Detour { back: None, to: None, taken: None })))
            }
            self.goto(back)?
        }
        self.unpacked.detours.insert(key, (fresh.list.len(), out.clone()));
        Ok(out)
    }

    /// The library functions that were called through the packer, by the place of the call.
    pub fn reached_through(&mut self, branch: u32) -> Res<HashMap<u64, u64>> {
        Ok(self.detours(branch)?.into_iter().filter_map(|(site, d)| Some((site, d.to?))).collect())
    }

    pub fn detour_at(&mut self, site: u64) -> Option<Detour> {
        let all = self.detours(self.here_now().branch).ok()?;
        all.into_iter().find(|d| d.0 == site).map(|d| d.1)
    }
}
