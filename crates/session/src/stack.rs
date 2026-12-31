//! Unwinds the call stack of a thread. `.eh_frame` and `.pdata` give exact results; code without
//! tables is stepped over by scanning the stack for the next value that follows a call, and such
//! frames are marked as guesses.

use pretend_core::arch::{gpr, sparc::kept, Arch};
use pretend_core::cpu::reg;
use pretend_core::lift::{tell, On};
use pretend_core::mem::X;
use pretend_core::Cpu;
use pretend_os::elf::{number, Elf};
use pretend_os::pe::Pe;
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Call {
    pub ret: u64,
    pub sp: u64,
    pub sure: bool,
}

pub enum Unwind {
    Elf(Cfi),
    Pe { d: Arc<Vec<u8>>, pe: Pe, list: Vec<(u32, u32, u32)> },
    None,
}

#[derive(Clone, Default)]
pub struct Walker {
    pub files: Vec<(u64, u64, u64, Arc<Unwind>)>,
}

const FUEL: u32 = 5_000_000;
const MOST_ROWS: usize = 64;
fn burn(fuel: &Cell<u32>) -> Option<()> {
    fuel.set(fuel.get().checked_sub(1)?);
    Some(())
}

#[derive(Clone, Copy)]
struct State {
    pc: u64,
    r: [Option<u64>; reg::COUNT],
}

const SP: usize = 4;
const BP: usize = 5;

fn numbered(arch: Arch, bits: u32, n: u64) -> Option<usize> {
    const WIDE: [usize; 8] = [0, 2, 1, 3, 6, 7, 5, 4];
    Some(match (arch, n) {
        (Arch::X86, 0..=7) if bits == 64 => WIDE[n as usize],
        (Arch::X86, 8..=15) if bits == 64 => n as usize,
        (Arch::X86, 0..=7) if bits == 32 => n as usize,
        (Arch::X86, _) => return None,
        (Arch::Arm64, 31) => arch.names()?.sp as usize,
        (Arch::Arm | Arch::S390x | Arch::M68k, 0..=15) => n as usize,
        (Arch::Ppc, 65) => arch.names()?.link as usize,
        (Arch::Arm64 | Arch::Riscv | Arch::Mips | Arch::Ppc | Arch::Sparc, 0..=31) => gpr(n as u8) as usize,
        _ => return None,
    })
}

pub fn calls_before(c: &mut Cpu, a: u64) -> Vec<u64> {
    let f = c.regs.family();
    let (arch, feat) = (c.regs.arch, c.profile.feat);
    let (tag, a) = (a & !arch.code_at(a), arch.code_at(a));
    if a < 32 || a % f.insn.0 as u64 != 0 || c.mem.region(a - 1).is_none_or(|r| r.prot & X == 0) {
        return vec![];
    }
    let mut v = vec![];
    let step = f.insn.0 as u64;
    for back in (1..=(f.insn.1 as u64 + 4).min(12) / step).map(|k| k * step) {
        let mut b = [0u8; 16];
        let n = c.peek(a - back, &mut b[..back as usize]);
        if n < back as usize {
            break;
        }
        let Some(t) = tell(&c.regs, feat, (a - back) | tag, &b) else { continue };
        let slot = if t.delayed {
            let l = t.len as usize;
            tell(&c.regs, feat, (a - back + l as u64) | tag, &b[l..]).map_or(0, |s| s.len as u64)
        } else {
            0
        };
        if t.on == On::Call && t.len as u64 + slot == back {
            v.push((a - back) | tag)
        }
    }
    v
}

pub fn behind_call(c: &mut Cpu, a: u64) -> bool {
    if c.regs.arch != Arch::X86 {
        return !calls_before(c, a).is_empty();
    }
    if a < 7 || c.mem.region(a - 1).is_none_or(|r| r.prot & X == 0) {
        return false;
    }
    let mut b = [0u8; 7];
    if c.peek(a - 7, &mut b) < 7 {
        b = [0; 7];
        let n = 5.min((a % 4096) as usize);
        if c.peek(a - n as u64, &mut b[7 - n..]) < n {
            return false;
        }
    }
    let len = |modrm: u8, sib: Option<u8>| {
        let (md, rm) = (modrm >> 6, modrm & 7);
        let s = (md != 3 && rm == 4) as usize;
        2 + s
            + match md {
                0 if rm == 5 || s == 1 && sib.is_some_and(|b| b & 7 == 5) => 4,
                1 => 1,
                2 => 4,
                _ => 0,
            }
    };
    b[2] == 0xe8
        || (2..=7).any(|n| b[7 - n] == 0xff && b[8 - n] >> 3 & 7 == 2 && len(b[8 - n], b.get(9 - n).copied()) == n)
}

fn word(c: &mut Cpu, at: u64, n: usize) -> Option<u64> {
    let mut b = [0u8; 8];
    (c.peek(at, &mut b[..n]) == n).then(|| c.regs.number(&b[..n]))
}

impl Walker {
    pub fn walk(&self, c: &mut Cpu, max: usize, until: impl Fn(u64) -> bool) -> Vec<Call> {
        let w = c.regs.word();
        let mut s = State { pc: c.regs.pc, r: [None; reg::COUNT] };
        if c.regs.arch != Arch::X86 {
            return self.walk_others(c, max, until);
        }
        for i in 0..if w == 8 { 16 } else { 8 } {
            s.r[i] = Some(c.regs.r[i])
        }
        let mut v: Vec<Call> = vec![];
        let mut sure = true;
        let fuel = Cell::new(FUEL);
        while v.len() < max {
            let Some(sp) = s.r[SP] else { break };
            // a return address may already belong to the next function
            let look = if v.is_empty() { s.pc } else { s.pc.wrapping_sub(1) };
            let next = match self.step(c, &s, look, v.is_empty(), &fuel) {
                Some(Ok(n)) => Some(n),
                Some(Err(())) => break,
                None => {
                    sure = false;
                    fuel.set(fuel.get().saturating_sub(100));
                    if fuel.get() == 0 {
                        break;
                    }
                    self.guess(c, &s, sp, w)
                }
            };
            let Some((new, slot)) = next else { break };
            if new.pc == 0 || new.r[SP].is_none_or(|x| x <= sp && !(v.is_empty() && x == sp)) {
                break;
            }
            v.push(Call { ret: new.pc, sp: slot.wrapping_add(w as u64), sure });
            if until(new.pc) {
                break;
            }
            s = new
        }
        v
    }

    fn walk_others(&self, c: &mut Cpu, max: usize, until: impl Fn(u64) -> bool) -> Vec<Call> {
        let (arch, w) = (c.regs.arch, c.regs.word());
        let (sp, link) = (c.regs.sp_reg(), c.regs.link());
        let mut s = State { pc: c.regs.pc, r: [None; reg::COUNT] };
        (0..reg::COUNT).for_each(|i| s.r[i] = Some(c.regs.r[i]));
        let mut v: Vec<Call> = vec![];
        let mut sure = true;
        let fuel = Cell::new(FUEL);
        while v.len() < max {
            let Some(at) = s.r[sp] else { break };
            let code = arch.code_at(s.pc);
            let next =
                match self.step(c, &s, if v.is_empty() { code } else { code.wrapping_sub(1) }, v.is_empty(), &fuel) {
                    Some(Ok(n)) => Some(n),
                    Some(Err(())) => break,
                    None => {
                        sure = false;
                        fuel.set(fuel.get().saturating_sub(500));
                        if fuel.get() == 0 {
                            break;
                        }
                        guess_others(c, &s, v.is_empty(), link, sp, w)
                    }
                };
            let Some((new, slot)) = next else { break };
            let still = v.is_empty();
            let ret = arch.code_at(new.pc);
            if new.pc == 0 || new.r[sp].is_none_or(|x| x < at || x == at && !still) {
                break;
            }
            let sp = if link.is_some() { new.r[sp].unwrap() } else { slot.wrapping_add(w as u64) };
            v.push(Call { ret, sp, sure });
            if until(ret) {
                break;
            }
            s = new
        }
        v
    }

    fn step(
        &self,
        c: &mut Cpu,
        s: &State,
        look: u64,
        first: bool,
        fuel: &Cell<u32>,
    ) -> Option<Result<(State, u64), ()>> {
        let (_, _, bias, u) = self.files.iter().find(|f| look >= f.0 && look - f.0 < f.1)?;
        match &**u {
            Unwind::Elf(t) => t.step(c, s, look.wrapping_sub(*bias), fuel),
            Unwind::Pe { d, pe, list } => {
                pe_step(c, s, look.wrapping_sub(*bias) as u32, *bias, d, pe, list, first).map(Ok)
            }
            Unwind::None => None,
        }
    }

    pub fn extent(&self, at: u64) -> Option<(u64, u64)> {
        let (_, _, bias, u) = self.files.iter().find(|f| at >= f.0 && at - f.0 < f.1)?;
        let a = at.wrapping_sub(*bias);
        let (from, to) = match &**u {
            Unwind::Elf(t) => t.fdes[..t.fdes.partition_point(|f| f.from <= a)].last().map(|f| (f.from, f.to))?,
            Unwind::Pe { d, pe, list } => {
                let i = list.partition_point(|f| f.0 as u64 <= a).checked_sub(1)?;
                let first = first_entry(d, pe, list[i]);
                let (mut from, mut to) = (i, i);
                while from > 0 && list[from - 1].1 == list[from].0 && first_entry(d, pe, list[from - 1]) == first {
                    from -= 1
                }
                while list.get(to + 1).is_some_and(|f| f.0 == list[to].1 && first_entry(d, pe, *f) == first) {
                    to += 1
                }
                (list[from].0 as u64, list[to].1 as u64)
            }
            Unwind::None => return None,
        };
        (a < to).then(|| (from.wrapping_add(*bias), to.wrapping_add(*bias)))
    }

    /// The functions of a module that do something themselves when an exception comes.
    pub fn handlers(&self, base: u64) -> Vec<Handler> {
        let Some((_, _, bias, u)) = self.files.iter().find(|f| f.0 == base) else { return vec![] };
        let mut all: Vec<Handler> = match &**u {
            Unwind::Elf(t) => t.fdes.iter().flat_map(|f| t.own(f)).collect(),
            Unwind::Pe { d, pe, list } => {
                let mut parts: HashMap<u32, Vec<(u64, u64)>> = HashMap::new();
                for f in list {
                    parts.entry(first_entry(d, pe, *f)).or_default().push((f.0 as u64, f.1 as u64))
                }
                let own = list.iter().filter_map(|f| own(pe.slice(d, f.2), f.0 as u64, |a| pe.slice(d, a)));
                own.map(|h| match h.code.is_empty() {
                    true => Handler { code: parts.get(&(h.at as u32)).cloned().unwrap_or_default(), ..h },
                    false => h,
                })
                .collect()
            }
            Unwind::None => vec![],
        };
        let moved = |a: &mut u64| *a = bias.wrapping_add(*a);
        for h in &mut all {
            moved(&mut h.at);
            h.by.iter_mut().for_each(moved);
            h.code.iter_mut().for_each(|x| *x = (bias.wrapping_add(x.0), bias.wrapping_add(x.1)))
        }
        all
    }

    /// The functions of a module with their ends, as its tables have them.
    pub fn functions(&self, base: u64) -> Vec<(u64, u64)> {
        let Some((_, _, bias, u)) = self.files.iter().find(|f| f.0 == base) else { return vec![] };
        let mut v: Vec<(u64, u64)> = vec![];
        match &**u {
            Unwind::Elf(t) => v.extend(t.fdes.iter().map(|f| (f.from.wrapping_add(*bias), f.to.wrapping_add(*bias)))),
            Unwind::Pe { d, pe, list } => {
                for f in list {
                    let (from, to) = (bias.wrapping_add(f.0 as u64), bias.wrapping_add(f.1 as u64));
                    if first_entry(d, pe, *f) == f.0 {
                        v.push((from, to))
                    } else if let Some(l) = v.last_mut().filter(|l| l.1 == from) {
                        l.1 = to
                    }
                }
            }
            Unwind::None => {}
        }
        v
    }

    pub fn others(&self, at: u64) -> Vec<u64> {
        let (Some((from, to)), Some((_, _, bias, u))) =
            (self.extent(at), self.files.iter().find(|f| at >= f.0 && at - f.0 < f.1))
        else {
            return vec![];
        };
        let Unwind::Pe { d, pe, list } = &**u else { return vec![] };
        let Some(first) = list.iter().find(|f| f.0 as u64 == from.wrapping_sub(*bias)).map(|f| first_entry(d, pe, *f))
        else {
            return vec![];
        };
        let (mut v, mut last) = (vec![], 0);
        for f in list.iter().filter(|f| first_entry(d, pe, **f) == first) {
            let a = bias.wrapping_add(f.0 as u64);
            if f.0 != last && !(from..to).contains(&a) {
                v.push(a)
            }
            last = f.1
        }
        v
    }

    fn guess(&self, c: &mut Cpu, s: &State, sp: u64, w: usize) -> Option<(State, u64)> {
        let up = |c: &mut Cpu, slot: u64, bp: Option<u64>| -> Option<(State, u64)> {
            let ret = word(c, slot, w)?;
            behind_call(c, ret).then(|| {
                let mut n = State { pc: ret, r: s.r };
                n.r[SP] = Some(slot.wrapping_add(w as u64));
                n.r[BP] = bp;
                (n, slot)
            })
        };
        if let Some(x) = up(c, sp, s.r[BP]) {
            return Some(x);
        }
        let bp = s.r[BP].filter(|b| *b >= sp && b - sp < 1 << 20 && b % w as u64 == 0);
        if let Some(b) = bp {
            let old = word(c, b, w);
            if let Some(x) = up(c, b.wrapping_add(w as u64), old) {
                return Some(x);
            }
        }
        (1..2048).find_map(|i| up(c, sp.wrapping_add(i * w as u64), s.r[BP]))
    }
}

fn target(c: &mut Cpu, a: u64) -> Option<u64> {
    let mut d = [0u8; 24];
    let n = c.peek(c.regs.arch.code_at(a), &mut d);
    tell(&c.regs, c.profile.feat, a, &d[..n])?.to
}

fn made_here(c: &mut Cpu, pc: u64, ret: u64) -> bool {
    let arch = c.regs.arch;
    let calls = calls_before(c, ret);
    if calls.into_iter().any(|a| target(c, a).is_some_and(|to| arch.code_at(to) == arch.code_at(pc))) {
        return false;
    }
    let (a, b) = (arch.code_at(pc).min(arch.code_at(ret)), arch.code_at(pc).max(arch.code_at(ret)));
    if b - a > 0x4000 {
        return false;
    }
    let tag = pc & !arch.code_at(pc);
    let mut p = a;
    while p < b {
        let mut d = [0u8; 24];
        let n = c.peek(p, &mut d);
        let Some(t) = tell(&c.regs, c.profile.feat, p | tag, &d[..n]) else { return false };
        if t.on == On::Ret || t.on == On::Jump && t.to.is_none_or(|x| x < a || x > b) {
            return false;
        }
        p += t.len as u64
    }
    true
}

fn made_room(c: &mut Cpu, s: &State, link: Option<u8>, ret: Option<u64>, sp: usize, w: usize) -> Option<(State, u64)> {
    let link = link? as usize;
    if c.regs.arch == Arch::Sparc {
        return None;
    }
    let f = crate::frame::frame(c, s.pc)?;
    let cut = |v: u64| if w == 4 { v as u32 as u64 } else { v };
    let was = cut(s.r[f.from.0]?.wrapping_sub(f.from.1 as u64));
    let mut n = State { pc: 0, r: s.r };
    n.r[link] = None;
    let mut slot = ret.map(|_| was);
    for (r, off) in f.kept {
        let at = cut(was.wrapping_add(off as u64));
        n.r[r] = word(c, at, w);
        if r == link {
            slot = Some(at)
        }
    }
    n.pc = match (n.r[link].take(), ret) {
        (Some(kept), Some(ret)) if kept == ret || f.sure => kept,
        (Some(kept), None) => kept,
        (None, Some(ret)) if f.sure => ret,
        _ => return None,
    };
    n.r[sp] = Some(was);
    (was >= s.r[sp]? && behind_call(c, n.pc)).then_some((n, slot?))
}

fn guess_others(c: &mut Cpu, s: &State, first: bool, link: Option<u8>, sp: usize, w: usize) -> Option<(State, u64)> {
    let (arch, bits) = (c.regs.arch, c.regs.bits);
    let at = s.r[sp]?;
    // SPARC keeps the address of the call, not the one behind it
    let more = if arch == Arch::Sparc { 8 } else { 0 };
    let to = |ret: u64, new_sp: u64, fp: Option<(usize, Option<u64>)>| {
        let mut n = State { pc: ret, r: s.r };
        n.r[sp] = Some(new_sp);
        if let Some(l) = link {
            n.r[l as usize] = None
        }
        if let Some((r, v)) = fp {
            n.r[r] = v
        }
        n
    };
    let ret = link
        .filter(|_| first)
        .and_then(|l| s.r[l as usize])
        .map(|r| r.wrapping_add(more))
        .filter(|r| behind_call(c, *r));
    if let Some(x) = made_room(c, s, link, ret, sp, w) {
        return Some(x);
    }
    if let Some(ret) = ret {
        if !made_here(c, s.pc, ret) {
            return Some((to(ret, at, None), at));
        }
        if let Some(x) = made_room(c, s, link, None, sp, w) {
            return Some(x);
        }
    }
    let near = |x: u64| x > at && x - at < 1 << 20 && x % w as u64 == 0;
    match arch {
        Arch::Arm64 => {
            let fp = gpr(29) as usize;
            if let Some(f) = s.r[fp].filter(|f| *f == at || near(*f)) {
                let (old, ret) = (word(c, f, 8), word(c, f + 8, 8)?);
                if behind_call(c, ret) {
                    return Some((to(ret, f + 16, Some((fp, old))), f + 8));
                }
            }
        }
        Arch::Riscv => {
            let fp = 8;
            let w = w as u64;
            if let Some(f) = s.r[fp].filter(|f| near(*f)) {
                let (ret, old) = (word(c, f - w, w as usize)?, word(c, f - 2 * w, w as usize));
                if behind_call(c, ret) {
                    return Some((to(ret, f, Some((fp, old))), f - w));
                }
            }
        }
        Arch::Ppc => {
            let save = if bits == 64 { 16 } else { 4 };
            let old = word(c, at, w)?;
            if near(old) {
                let ret = word(c, old + save, w)?;
                if behind_call(c, ret) {
                    return Some((to(ret, old, None), old + save));
                }
            }
        }
        Arch::Sparc => {
            let bias = if bits == 64 { 2047 } else { 0 };
            let (fp, ret) = match kept(&c.regs, at) {
                Some(x) => x,
                None => (word(c, at + bias + 14 * w as u64, w)?, word(c, at + bias + 15 * w as u64, w)?),
            };
            let ret = ret.wrapping_add(8);
            if fp > at && behind_call(c, ret) {
                return Some((to(ret, fp, None), at + bias + 15 * w as u64));
            }
        }
        _ => {}
    }
    let from = at + if arch == Arch::Sparc && bits == 64 { 2047 } else { 0 };
    let own = c.mem.region(at).map_or(0..0, |r| r.start..r.end);
    (0..2048u64).find_map(|i| {
        let slot = from.wrapping_add(i * w as u64);
        let ret = word(c, slot, w)?.wrapping_add(more);
        (!own.contains(&ret) && behind_call(c, ret))
            .then(|| (to(ret, (slot + w as u64 - from + at).next_multiple_of(w as u64), None), slot))
    })
}

struct Cie {
    code: u64,
    data: i64,
    ra: u64,
    start: (usize, usize),
}

struct Fde {
    from: u64,
    to: u64,
    /// Where in the file its table for exceptions is, a place behind the end if that is not clear.
    table: Option<usize>,
    cie: u32,
    ops: (usize, usize),
}

pub struct Cfi {
    d: Arc<Vec<u8>>,
    bits: u32,
    big: bool,
    cies: Vec<Cie>,
    fdes: Vec<Fde>,
}

struct Read<'a> {
    d: &'a [u8],
    at: usize,
    big: bool,
}

impl Read<'_> {
    fn n(&mut self, n: usize) -> Option<u64> {
        let v = number(self.d, self.big, self.at as u64, n)?;
        self.at += n;
        Some(v)
    }

    fn skip(&mut self, n: u64) -> Option<(usize, usize)> {
        let from = self.at;
        self.at = from.checked_add(n as usize).filter(|e| *e <= self.d.len())?;
        Some((from, self.at))
    }

    fn uleb(&mut self) -> Option<u64> {
        let (mut v, mut s) = (0u64, 0);
        loop {
            let b = self.n(1)?;
            v |= (b & 0x7f).checked_shl(s).unwrap_or(0);
            s += 7;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
    }

    fn sleb(&mut self) -> Option<i64> {
        let (mut v, mut s) = (0i64, 0);
        loop {
            let b = self.n(1)? as i64;
            v |= (b & 0x7f).checked_shl(s).unwrap_or(0);
            s += 7;
            if b & 0x80 == 0 {
                return Some(if b & 0x40 != 0 && s < 64 { v | -1 << s } else { v });
            }
        }
    }

    fn address(&mut self, form: u8, w: usize, here: u64) -> Option<u64> {
        let v = match form & 15 {
            0 => self.n(w)?,
            1 => self.uleb()?,
            2 => self.n(2)?,
            3 => self.n(4)?,
            4 | 12 => self.n(8)?,
            9 => self.sleb()? as u64,
            10 => self.n(2)? as i16 as u64,
            11 => self.n(4)? as i32 as u64,
            _ => return None,
        };
        Some(if form & 0x70 == 0x10 { v.wrapping_add(here) } else { v })
    }
}

impl Cfi {
    fn own(&self, f: &Fde) -> Vec<Handler> {
        let Some(at) = f.table else { return vec![] };
        own_elf(Read { d: &self.d, at, big: self.big }, self.bits as usize / 8, f.from, f.to)
    }

    pub fn read(e: &Elf) -> Option<Cfi> {
        let d = e.data.clone();
        let (at, addr, len) = match e.sections.iter().find(|s| s.name == ".eh_frame" && s.kind != 8) {
            Some(s) => (s.off as usize, s.addr, s.size as usize),
            None => {
                let s = e.segments.iter().find(|s| s.kind == 0x6474_e550)?;
                let mut r = Read { d: &d, at: (s.off as usize).checked_add(4)?, big: e.big };
                let form = *d.get(s.off as usize + 1)?;
                let p = r.address(form & 0x7f, e.bits as usize / 8, s.addr.wrapping_add(4))?;
                (e.file_off(p)? as usize, p, d.len())
            }
        };
        let w = e.bits as usize / 8;
        let mut t = Cfi { d: d.clone(), bits: e.bits, big: e.big, cies: vec![], fdes: vec![] };
        let mut known: HashMap<usize, (u32, Forms)> = HashMap::new();
        let end = at.saturating_add(len).min(d.len());
        let mut p = at;
        while p < end && end - p >= 8 {
            let mut r = Read { d: &d, at: p, big: e.big };
            let n = r.n(4)? as usize;
            if n == 0 {
                break;
            }
            if n >= 0xffff_fff0 {
                break;
            }
            let body = r.at;
            let stop = body + n;
            if stop > end {
                break;
            }
            let id = r.n(4)? as usize;
            if id == 0 {
                if let Some((c, forms)) = cie(Read { d: d.get(..stop)?, at: r.at, big: e.big }, w) {
                    known.insert(p, (t.cies.len() as u32, forms));
                    t.cies.push(c)
                }
            } else if let Some(&(cie, Forms { address: form, table, has })) = known.get(&body.wrapping_sub(id)) {
                let here = |x: usize| addr.wrapping_add((x - at) as u64);
                let h = here(r.at);
                let from = r.address(form, w, h);
                let size = r.address(form & 15, w, 0);
                if let (Some(from), Some(size)) = (from, size) {
                    let from = if w == 4 { from & 0xffff_ffff } else { from };
                    let more = if has { r.uleb().unwrap_or(0) } else { 0 };
                    let mut own = Read { d: &d, at: r.at, big: e.big };
                    if size > 0 && r.skip(more).is_some() && r.at <= stop {
                        let here = here(own.at);
                        // zero says that there is no table, however the address is written
                        let table = table.and_then(|t| {
                            let a = own.address(t & 15, w, 0).filter(|a| *a != 0)?;
                            let a = if t & 0x70 == 0x10 { a.wrapping_add(here) } else { a };
                            let a = if w == 4 { a & 0xffff_ffff } else { a };
                            let known = matches!(t & 0xf0, 0 | 0x10);
                            Some(e.file_off(a).filter(|_| known).map_or(usize::MAX, |a| a as usize))
                        });
                        t.fdes.push(Fde { from, to: from.saturating_add(size), table, cie, ops: (r.at, stop) })
                    }
                }
            }
            p = stop
        }
        t.fdes.sort_by_key(|f| f.from);
        Some(t)
    }

    fn step(&self, c: &mut Cpu, s: &State, look: u64, fuel: &Cell<u32>) -> Option<Result<(State, u64), ()>> {
        let w = self.bits as usize / 8;
        let i = self.fdes.partition_point(|f| f.from <= look);
        let f = self.fdes[..i].last().filter(|f| look < f.to)?;
        let cie = &self.cies[f.cie as usize];
        let mut row = Row { cfa: Cfa::Reg(0, 0), regs: vec![] };
        let run = |ops: (usize, usize), row: &mut Row, first: &Row, to: u64| {
            self.run(ops, cie, row, first, (f.from, to), fuel)
        };
        let empty = Row { cfa: Cfa::Reg(0, 0), regs: vec![] };
        run(cie.start, &mut row, &empty, u64::MAX)?;
        let first = row.clone();
        run(f.ops, &mut row, &first, look)?;
        let (arch, bits, link, sp) = (c.regs.arch, self.bits, c.regs.link(), c.regs.sp_reg());
        let name = |n: u64| numbered(arch, bits, n);
        let get = |n: u64| if n == cie.ra && link.is_none() { Some(s.pc) } else { name(n).and_then(|i| s.r[i]) };
        let cut = |v: u64| if w == 4 { v & 0xffff_ffff } else { v };
        let cfa = cut(match &row.cfa {
            Cfa::Reg(r, off) => get(*r)?.wrapping_add(*off as u64),
            Cfa::Expr(a, b) => self.value(c, (*a, *b), &get, None, fuel)?,
        });
        let mut n = State { pc: 0, r: s.r };
        // on s390x the CFA is 160 bytes above the stack pointer, and a function without a frame
        // leaves it alone
        n.r[sp] = if arch == Arch::S390x { s.r[sp] } else { Some(cfa) };
        let mut slot = None;
        // without a rule the return address is still where the call left it
        if link.is_some() && !row.regs.iter().any(|(r, x)| *r == cie.ra && !matches!(x, Rule::Same)) {
            n.pc = get(cie.ra)?;
            slot = Some(cfa)
        }
        for (r, rule) in &row.regs {
            let at = match rule {
                Rule::Same => continue,
                Rule::Unknown => None,
                Rule::At(off) => Some(cut(cfa.wrapping_add(*off as u64))),
                Rule::ExprAt(a, b) => Some(self.value(c, (*a, *b), &get, Some(cfa), fuel)?),
                Rule::Is(off) => {
                    if let Some(i) = name(*r) {
                        n.r[i] = Some(cut(cfa.wrapping_add(*off as u64)))
                    }
                    continue;
                }
                Rule::ExprIs(a, b) => {
                    let v = self.value(c, (*a, *b), &get, Some(cfa), fuel);
                    if let Some(i) = name(*r) {
                        n.r[i] = v
                    }
                    continue;
                }
                Rule::Reg(x) => {
                    let v = get(*x);
                    if *r == cie.ra {
                        n.pc = v?
                    } else if let Some(i) = name(*r) {
                        n.r[i] = v
                    }
                    continue;
                }
            };
            if *r == cie.ra {
                let Some(at) = at else { return Some(Err(())) };
                n.pc = word(c, at, w)?;
                slot = Some(at)
            } else if let Some(i) = name(*r) {
                n.r[i] = at.and_then(|a| word(c, a, w))
            }
        }
        let slot = slot.unwrap_or(cfa.wrapping_sub(w as u64));
        if n.pc == 0 {
            return Some(Err(()));
        }
        Some(Ok((n, slot)))
    }

    fn run(
        &self,
        ops: (usize, usize),
        cie: &Cie,
        row: &mut Row,
        first: &Row,
        (from, to): (u64, u64),
        fuel: &Cell<u32>,
    ) -> Option<()> {
        let mut r = Read { d: self.d.get(..ops.1)?, at: ops.0, big: self.big };
        let mut pc = from;
        let mut kept: Vec<Row> = vec![];
        while r.at < ops.1 {
            burn(fuel)?;
            if row.regs.len() > MOST_ROWS || kept.len() > MOST_ROWS {
                return None;
            }
            let b = r.n(1)?;
            let (hi, lo) = (b >> 6, b & 63);
            let mut go = |n: u64| {
                pc = pc.wrapping_add(n.wrapping_mul(cie.code));
                pc > to
            };
            match (hi, lo) {
                (1, n) => {
                    if go(n) {
                        return Some(());
                    }
                }
                (2, x) => {
                    let off = (r.uleb()? as i64).wrapping_mul(cie.data);
                    row.set(x, Rule::At(off))
                }
                (3, x) => row.reset(x, first),
                (_, 0) => {}
                (_, 1) => return None,
                (_, 2..=4) => {
                    let n = r.n(1 << (lo - 2))?;
                    if go(n) {
                        return Some(());
                    }
                }
                (_, 5) => {
                    let x = r.uleb()?;
                    let off = (r.uleb()? as i64).wrapping_mul(cie.data);
                    row.set(x, Rule::At(off))
                }
                (_, 6) => {
                    let x = r.uleb()?;
                    row.reset(x, first)
                }
                (_, 7) => {
                    let x = r.uleb()?;
                    row.set(x, Rule::Unknown)
                }
                (_, 8) => {
                    let x = r.uleb()?;
                    row.set(x, Rule::Same)
                }
                (_, 9) => {
                    let x = r.uleb()?;
                    let y = r.uleb()?;
                    row.set(x, Rule::Reg(y))
                }
                (_, 10) => kept.push(row.clone()),
                (_, 11) => *row = kept.pop()?,
                (_, 12) => {
                    let x = r.uleb()?;
                    row.cfa = Cfa::Reg(x, r.uleb()? as i64)
                }
                (_, 13) => {
                    let x = r.uleb()?;
                    let Cfa::Reg(_, off) = row.cfa else { return None };
                    row.cfa = Cfa::Reg(x, off)
                }
                (_, 14) => {
                    let Cfa::Reg(x, _) = row.cfa else { return None };
                    row.cfa = Cfa::Reg(x, r.uleb()? as i64)
                }
                (_, 15) => {
                    let n = r.uleb()?;
                    let e = r.skip(n)?;
                    row.cfa = Cfa::Expr(e.0, e.1)
                }
                (_, 16) | (_, 22) => {
                    let x = r.uleb()?;
                    let n = r.uleb()?;
                    let e = r.skip(n)?;
                    row.set(x, if lo == 16 { Rule::ExprAt(e.0, e.1) } else { Rule::ExprIs(e.0, e.1) })
                }
                (_, 17) => {
                    let x = r.uleb()?;
                    let off = r.sleb()?.wrapping_mul(cie.data);
                    row.set(x, Rule::At(off))
                }
                (_, 18) => {
                    let x = r.uleb()?;
                    row.cfa = Cfa::Reg(x, r.sleb()?.wrapping_mul(cie.data))
                }
                (_, 19) => {
                    let Cfa::Reg(x, _) = row.cfa else { return None };
                    row.cfa = Cfa::Reg(x, r.sleb()?.wrapping_mul(cie.data))
                }
                (_, 20) => {
                    let x = r.uleb()?;
                    let off = (r.uleb()? as i64).wrapping_mul(cie.data);
                    row.set(x, Rule::Is(off))
                }
                (_, 21) => {
                    let x = r.uleb()?;
                    let off = r.sleb()?.wrapping_mul(cie.data);
                    row.set(x, Rule::Is(off))
                }
                (_, 0x2e) => _ = r.uleb()?,
                (_, 0x2f) => {
                    let x = r.uleb()?;
                    let off = (r.uleb()? as i64).wrapping_neg().wrapping_mul(cie.data);
                    row.set(x, Rule::At(off))
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn value(
        &self,
        c: &mut Cpu,
        e: (usize, usize),
        get: &dyn Fn(u64) -> Option<u64>,
        start: Option<u64>,
        fuel: &Cell<u32>,
    ) -> Option<u64> {
        let mut r = Read { d: self.d.get(..e.1)?, at: e.0, big: self.big };
        let w = self.bits as usize / 8;
        let mut s: Vec<u64> = start.into_iter().collect();
        while r.at < e.1 {
            burn(fuel)?;
            let op = r.n(1)?;
            let v = match op {
                0x06 => {
                    let a = s.pop()?;
                    word(c, a, w)?
                }
                0x08 | 0x0a | 0x0c | 0x0e => r.n(1 << ((op - 8) / 2))?,
                0x09 => r.n(1)? as i8 as u64,
                0x0b => r.n(2)? as i16 as u64,
                0x0d => r.n(4)? as i32 as u64,
                0x0f => r.n(8)?,
                0x10 => r.uleb()?,
                0x11 => r.sleb()? as u64,
                0x12 => *s.last()?,
                0x13 => {
                    s.pop()?;
                    continue;
                }
                0x1f => (s.pop()? as i64).wrapping_neg() as u64,
                0x20 => !s.pop()?,
                0x23 => s.pop()?.wrapping_add(r.uleb()?),
                0x1a | 0x1c | 0x1e | 0x21 | 0x22 | 0x24..=0x27 | 0x29..=0x2e => {
                    let (b, a) = (s.pop()?, s.pop()?);
                    let (x, y) = (a as i64, b as i64);
                    match op {
                        0x1a => a & b,
                        0x1c => a.wrapping_sub(b),
                        0x1e => a.wrapping_mul(b),
                        0x21 => a | b,
                        0x22 => a.wrapping_add(b),
                        0x24 => a.checked_shl(b as u32).unwrap_or(0),
                        0x25 => a.checked_shr(b as u32).unwrap_or(0),
                        0x26 => x.checked_shr(b as u32).unwrap_or(x >> 63) as u64,
                        0x27 => a ^ b,
                        0x29 => (x == y) as u64,
                        0x2a => (x >= y) as u64,
                        0x2b => (x > y) as u64,
                        0x2c => (x <= y) as u64,
                        0x2d => (x < y) as u64,
                        _ => (x != y) as u64,
                    }
                }
                0x30..=0x4f => op - 0x30,
                0x50..=0x6f => get(op - 0x50)?,
                0x70..=0x8f => get(op - 0x70)?.wrapping_add(r.sleb()? as u64),
                0x96 => continue,
                _ => return None,
            };
            s.push(v)
        }
        s.pop()
    }
}

#[derive(Clone)]
struct Row {
    cfa: Cfa,
    regs: Vec<(u64, Rule)>,
}

#[derive(Clone)]
enum Cfa {
    Reg(u64, i64),
    Expr(usize, usize),
}

#[derive(Clone, Copy)]
enum Rule {
    Same,
    Unknown,
    At(i64),
    Is(i64),
    Reg(u64),
    ExprAt(usize, usize),
    ExprIs(usize, usize),
}

impl Row {
    fn set(&mut self, r: u64, x: Rule) {
        match self.regs.iter_mut().find(|p| p.0 == r) {
            Some(p) => p.1 = x,
            None => self.regs.push((r, x)),
        }
    }

    fn reset(&mut self, r: u64, first: &Row) {
        match first.regs.iter().find(|p| p.0 == r) {
            Some(p) => self.set(r, p.1),
            None => self.regs.retain(|p| p.0 != r),
        }
    }
}

/// How the entries of functions are written.
#[derive(Clone, Copy)]
struct Forms {
    address: u8,
    /// The address of the table with handlers.
    table: Option<u8>,
    /// Their length stands in front of the rest.
    has: bool,
}

fn cie(mut r: Read, w: usize) -> Option<(Cie, Forms)> {
    let stop = r.d.len();
    let version = r.n(1)?;
    let text = r.d.get(r.at..)?.split(|b| *b == 0).next()?;
    r.skip(text.len() as u64 + 1)?;
    if text.starts_with(b"eh") {
        r.n(w)?;
    }
    if version == 4 {
        r.n(2)?;
    }
    let code = r.uleb()?;
    let data = r.sleb()?;
    let ra = if version == 1 { r.n(1)? } else { r.uleb()? };
    let mut forms = Forms { address: 0, table: None, has: false };
    if text.first() == Some(&b'z') {
        forms.has = true;
        let n = r.uleb()?;
        let end = (r.at as u64).checked_add(n).filter(|e| *e <= stop as u64)? as usize;
        for t in &text[1..] {
            match t {
                b'R' => forms.address = r.n(1)? as u8,
                b'P' => {
                    let f = r.n(1)? as u8;
                    r.address(f, w, 0)?;
                }
                b'L' => forms.table = Some(r.n(1)? as u8).filter(|t| *t != 0xff),
                b'S' | b'B' => {}
                _ => break,
            }
        }
        r.at = end
    }
    Some((Cie { code, data, ra, start: (r.at, stop) }, forms))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Does {
    /// It may go on in the function.
    Catches,
    /// Destructors run, and the exception goes on to the caller.
    Cleans,
    /// Such as a check of the stack.
    Nothing,
}

/// What a function does itself when an exception comes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Handler {
    /// Where the function starts.
    pub at: u64,
    /// The code that it is for.
    pub code: Vec<(u64, u64)>,
    pub does: Does,
    /// Its data has a known form.
    pub known: bool,
    /// The routine that reads this data, if the tables name it for each function.
    pub by: Option<u64>,
}

/// `u` is the unwind data of the function at `at`, `file` gives the bytes at a place in the file. No
/// code means all of the function. What is not understood counts as a handler.
fn own<'a>(u: &[u8], at: u64, file: impl Fn(u32) -> &'a [u8]) -> Option<Handler> {
    if u.len() < 4 || u[0] >> 3 & 3 == 0 {
        return None;
    }
    let word = |b: &[u8], o: usize| pretend_os::pe::u32_at(b, o);
    let from = 8 + 2 * (u[2] as usize).next_multiple_of(2);
    let all = Handler { at, code: vec![], does: Does::Catches, known: true, by: word(u, from - 4).map(|a| a as u64) };
    let unknown = Handler { known: false, ..all.clone() };
    let Some(first) = word(u, from) else { return Some(unknown) };
    let entry = |i: usize| Some((word(u, from + 4 + 16 * i)?, word(u, from + 8 + 16 * i)?));
    if (1..=0x1000).contains(&first) {
        let fits = |x: &(u32, u32)| x.0 < x.1 && !file(x.0).is_empty();
        let code = |x: (u32, u32)| (x.0 as u64, x.1 as u64);
        let table: Option<Vec<_>> = (0..first as usize).map(|i| entry(i).filter(fits).map(code)).collect();
        if let Some(code) = table {
            return Some(Handler { code, ..all });
        }
    }
    // a small number is only the place of the value that a check of the stack compares
    let does = if first < 0x1000 { Some(Does::Nothing) } else { cpp(file(first)).or_else(|| packed(first, at, file)) };
    Some(does.map_or(unknown, |does| Handler { does, ..all }))
}

/// What the table of a C++ function says, by the count of its states and of its blocks with a handler.
pub fn cpp(info: &[u8]) -> Option<Does> {
    let word = |o: usize| pretend_os::pe::u32_at(info, o);
    let magic = word(0)? & 0x1fff_ffff;
    (0x1993_0520..=0x1993_0522).contains(&magic).then_some(())?;
    Some(match (word(4)?, word(12)?) {
        (0, 0) => Does::Nothing,
        (_, 0) => Does::Cleans,
        _ => Does::Catches,
    })
}

/// The same for the form that newer compilers write with 64 bits, at `info` for the function at `at`.
/// Nothing marks this form, but its list of code and states has to fit.
fn packed<'a>(info: u32, at: u64, file: impl Fn(u32) -> &'a [u8]) -> Option<Does> {
    const FUNCLET: u8 = 1;
    const APART: u8 = 2;
    const COUNTS: u8 = 4;
    const STATES: u8 = 8;
    const TRIES: u8 = 16;
    let (&head, mut rest) = file(info).split_first()?;
    if head & (0x80 | APART) != 0 {
        return None;
    }
    if head & COUNTS != 0 {
        short(&mut rest)?;
    }
    let mut place = || {
        let (a, more) = rest.split_first_chunk()?;
        rest = more;
        Some(file(u32::from_le_bytes(*a))).filter(|l| !l.is_empty())
    };
    let states = if head & STATES != 0 { short(&mut place()?)? } else { 0 };
    if head & TRIES != 0 {
        short(&mut place()?).filter(|n| *n > 0)?;
    }
    let (mut list, mut to) = (place()?, at as u32);
    for _ in 0..short(&mut list).filter(|n| *n > 0)? {
        to = to.checked_add(short(&mut list)?)?;
        if short(&mut list)? > states || file(to).is_empty() {
            return None;
        }
    }
    Some(match head {
        // the code of a handler is a function of its own there
        _ if head & (FUNCLET | TRIES) != 0 => Does::Catches,
        _ if head & STATES != 0 => Does::Cleans,
        _ => Does::Nothing,
    })
}

/// A number whose lowest bits say how many bytes it has.
fn short(d: &mut &[u8]) -> Option<u32> {
    let n = d.first()?.trailing_ones().min(4) as usize;
    let (own, rest) = d.split_at_checked(n + 1)?;
    *d = rest;
    let all = own.iter().rev().fold(0u64, |a, b| a << 8 | *b as u64);
    Some(if n == 4 { all >> 8 } else { all >> (n + 1) } as u32)
}

/// The same for the table of a function from `from` to `to`, as compilers for ELF write it.
fn own_elf(mut r: Read, w: usize, from: u64, to: u64) -> Vec<Handler> {
    let (mut catches, mut cleans) = (vec![], vec![]);
    let mut all = || {
        // where handlers are counted from, then the types that they are for
        if r.n(1)? != 0xff {
            return None;
        }
        if r.n(1)? != 0xff {
            r.uleb()?;
        }
        let form = r.n(1)? as u8;
        let end = r.uleb()?.checked_add(r.at as u64)?;
        while (r.at as u64) < end {
            let (at, n, handler) = (r.address(form, w, 0)?, r.address(form, w, 0)?, r.address(form, w, 0)?);
            let list = if r.uleb()? == 0 { &mut cleans } else { &mut catches };
            if handler != 0 {
                let at = from.checked_add(at).filter(|a| *a <= to)?;
                list.push((at, at.checked_add(n).filter(|e| *e <= to)?))
            }
        }
        Some(())
    };
    let known = all().is_some();
    let of = |code: Vec<(u64, u64)>, does: Does| Handler { at: from, code, does, known, by: None };
    if !known {
        return vec![of(vec![(from, to)], Does::Catches)];
    }
    [of(catches, Does::Catches), of(cleans, Does::Cleans)].into_iter().filter(|h| !h.code.is_empty()).collect()
}

/// Start of the function an entry belongs to. Every entry of a function except the first names the
/// one before it.
fn first_entry(d: &[u8], pe: &Pe, mut f: (u32, u32, u32)) -> u32 {
    for _ in 0..32 {
        let u = pe.slice(d, f.2);
        if u.len() < 4 || u[0] >> 3 & 4 == 0 {
            break;
        }
        let p = 4 + 2 * (u[2] as usize).next_multiple_of(2);
        let at = |o: usize| pretend_os::pe::u32_at(u, p + o);
        let (Some(a), Some(b), Some(i)) = (at(0), at(4), at(8)) else { break };
        f = (a, b, i)
    }
    f.0
}

#[allow(clippy::too_many_arguments)]
fn pe_step(
    c: &mut Cpu,
    s: &State,
    rva: u32,
    base: u64,
    d: &[u8],
    pe: &Pe,
    list: &[(u32, u32, u32)],
    first: bool,
) -> Option<(State, u64)> {
    if pe.bits != 64 {
        return None;
    }
    let mut n = *s;
    let leave = |c: &mut Cpu, mut n: State| -> Option<(State, u64)> {
        let sp = n.r[SP]?;
        n.pc = word(c, sp, 8)?;
        n.r[SP] = Some(sp.wrapping_add(8));
        Some((n, sp))
    };
    let i = list.partition_point(|f| f.0 <= rva);
    let Some(mut f) = list[..i].last().copied().filter(|f| rva < f.1) else {
        // no entry: a leaf function that does not move the stack, only possible for the innermost
        // frame
        return if first
            && pe
                .sections
                .iter()
                .any(|s| s.flags & pretend_os::pe::S_EXEC != 0 && rva >= s.rva && rva - s.rva < s.span())
        {
            leave(c, n)
        } else {
            None
        };
    };
    if first {
        if let Some(n) = epilog(c, s, base.wrapping_add(f.1 as u64)) {
            return leave(c, n);
        }
    }
    let mut inside = rva - f.0;
    for _ in 0..32 {
        let u = pe.slice(d, f.2);
        let (flags, prolog, count, frame) = (*u.first()? >> 3, *u.get(1)? as u32, *u.get(2)? as usize, *u.get(3)?);
        let code = |i: usize| -> Option<(u32, u8, u8)> {
            let (a, b) = (*u.get(4 + 2 * i)?, *u.get(5 + 2 * i)?);
            Some((a as u32, b & 15, b >> 4))
        };
        let slot = |i: usize| pretend_os::pe::u16_at(u, 4 + 2 * i).map(|v| v as u64);
        let mut i = 0;
        let mut done = false;
        while i < count {
            let (at, op, x) = code(i)?;
            let runs = inside >= prolog || at <= inside;
            let used = match op {
                0 | 2 | 3 | 10 => 1,
                1 if x == 0 => 2,
                1 => 3,
                4 | 8 | 6 => 2,
                5 | 9 => 3,
                _ => return None,
            };
            if op == 3 && runs && !done {
                n.r[SP] = Some(n.r[frame as usize & 15]?.wrapping_sub((frame as u64 >> 4) * 16));
                done = true
            }
            if runs {
                let sp = n.r[SP]?;
                match op {
                    0 => {
                        n.r[x as usize] = word(c, sp, 8);
                        n.r[SP] = Some(sp.wrapping_add(8))
                    }
                    1 if x == 0 => n.r[SP] = Some(sp.wrapping_add(8 * slot(i + 1)?)),
                    1 => n.r[SP] = Some(sp.wrapping_add(slot(i + 1)? | slot(i + 2)? << 16)),
                    2 => n.r[SP] = Some(sp.wrapping_add(8 * x as u64 + 8)),
                    4 => n.r[x as usize] = word(c, sp.wrapping_add(8 * slot(i + 1)?), 8),
                    5 => n.r[x as usize] = word(c, sp.wrapping_add(slot(i + 1)? | slot(i + 2)? << 16), 8),
                    10 => {
                        // UWOP_PUSH_MACHFRAME: RIP, CS, RFLAGS, RSP
                        let at = sp.wrapping_add(8 * x as u64);
                        n.pc = word(c, at, 8)?;
                        n.r[SP] = Some(word(c, at.wrapping_add(24), 8)?);
                        return Some((n, at));
                    }
                    _ => {}
                }
            }
            i += used
        }
        if flags & 4 == 0 {
            return leave(c, n);
        }
        let p = 4 + 2 * count.next_multiple_of(2);
        let at = |o: usize| pretend_os::pe::u32_at(u, p + o);
        f = (at(0)?, at(4)?, at(8)?);
        inside = u32::MAX
    }
    None
}

fn epilog(c: &mut Cpu, s: &State, end: u64) -> Option<State> {
    use iced_x86::{Code, Decoder, Mnemonic, OpKind, Register};
    let mut b = [0u8; 64];
    let k = c.peek(s.pc, &mut b);
    let mut dec = Decoder::with_ip(64, &b[..k], s.pc, 0);
    let mut n = *s;
    let reg = |r: Register| (r.is_gpr64()).then(|| r.number());
    for step in 0..12 {
        if dec.ip() >= end && step > 0 || !dec.can_decode() {
            return None;
        }
        let i = dec.decode();
        let sp = n.r[SP]?;
        match i.mnemonic() {
            Mnemonic::Ret => return Some(n),
            Mnemonic::Pop if i.op0_kind() == OpKind::Register => {
                n.r[reg(i.op0_register())?] = word(c, sp, 8);
                n.r[SP] = Some(sp.wrapping_add(8))
            }
            Mnemonic::Add
                if step == 0
                    && i.op0_kind() == OpKind::Register
                    && i.op0_register() == Register::RSP
                    && i.op1_kind() != OpKind::Register =>
            {
                n.r[SP] = Some(sp.wrapping_add(i.immediate(1)))
            }
            Mnemonic::Lea if step == 0 && i.op0_register() == Register::RSP && i.memory_index() == Register::None => {
                let x = n.r[reg(i.memory_base())?]?;
                n.r[SP] = Some(x.wrapping_add(i.memory_displacement64()))
            }
            Mnemonic::Jmp if step > 0 => {
                let out = i.is_jmp_near_indirect()
                    || i.is_jmp_short_or_near() && !(s.pc..end).contains(&i.near_branch_target());
                return out.then_some(n);
            }
            _ if i.code() == Code::INVALID => return None,
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions_with_a_handler_of_their_own() {
        let words = |w: &[u32]| w.iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<u8>>();
        // code at 0x1000, C++ with one block and with destructors only at 0x2000 and 0x2010
        let file = |a: u32| match a {
            0x1000..0x2000 => vec![0x90; 16],
            0x2000 => words(&[0x1993_0522, 2, 0x3000, 1]),
            0x2010 => words(&[0x1993_0522, 2, 0x3000, 0]),
            0x3000 => words(&[7, 7, 7, 7]),
            _ => vec![],
        };
        // version 1 with a step and the flags, then the place of the common handler
        let of = |flags: u8, more: &[u32]| [&[1 | flags << 3, 4, 1, 0, 4, 0x42, 0, 0][..], &words(more)].concat();
        let is = |u: Vec<u8>| {
            let all: Vec<u8> = [0x1000, 0x2000, 0x2010, 0x3000].iter().flat_map(|a| file(*a)).collect();
            own(&u, 0x1000, |a| {
                let n = [0x1000, 0x2000, 0x2010, 0x3000].iter().position(|x| a >= *x && a < x + 16);
                n.map_or(&[][..], |n| &all[16 * n..][..16])
            })
        };
        let all = Handler { at: 0x1000, code: vec![], does: Does::Catches, known: true, by: Some(0x1500) };
        let part = Handler { code: vec![(0x1000, 0x1008)], ..all.clone() };
        let unknown = Handler { known: false, ..all.clone() };
        // one __try with __except, and with __finally, which may leave the function by a return
        assert_eq!(is(of(3, &[0x1500, 1, 0x1000, 0x1008, 1, 0x100c])), Some(part.clone()));
        assert_eq!(is(of(2, &[0x1500, 1, 0x1000, 0x1008, 0x1009, 0])), Some(part.clone()));
        assert_eq!(is(of(3, &[0x1500, 0x2010])), Some(Handler { does: Does::Cleans, ..all.clone() }));
        assert_eq!(is(of(3, &[0x1500, 0x2000])), Some(all));
        // the check of the stack, no handler at all, the second part of a function, a table that is not known
        assert_eq!(is(of(3, &[0x1500, 0x33])), Some(Handler { does: Does::Nothing, code: vec![], ..part }));
        assert_eq!((is(of(0, &[])), is(vec![])), (None, None));
        assert_eq!(is(of(4, &[0x1000, 0x1010, 0x2000])), None);
        assert_eq!((is(of(1, &[0x1500, 0x3000])), is(of(1, &[0x1500]))), (Some(unknown.clone()), Some(unknown)))
    }

    #[test]
    fn packed_tables_of_cpp() {
        // the table is at 0x2000, two lists behind it, and code from 0x1000 to 0x1100
        let of = |head: u8, places: &[u32], list: &[u8]| {
            let table = [&[head][..], &places.iter().flat_map(|p| p.to_le_bytes()).collect::<Vec<_>>()].concat();
            let file = |a: u32| match a {
                0x1000..0x1100 => &[0xccu8][..],
                0x2000 => &table[..],
                0x2100 => &[4][..],
                0x2200 => list,
                _ => &[],
            };
            packed(0x2000, 0x1000, file)
        };
        // two parts of code, at 0x10 without a state and 0x90 further in the second one
        let list = [4, 0x20, 0, 0x41, 2, 4];
        assert_eq!(of(0x28, &[0x2100, 0x2200], &list), Some(Does::Cleans));
        assert_eq!(of(0x38, &[0x2100, 0x2100, 0x2200], &list), Some(Does::Catches));
        assert_eq!(of(0x29, &[0x2100, 0x2200], &list), Some(Does::Catches));
        assert_eq!(of(0x60, &[0x2200], &[2, 0x20, 0]), Some(Does::Nothing));
        // a state that is not there, code behind the end, a place that is not there, more parts than there are
        for (head, places, list) in [
            (0x28, &[0x2100, 0x2200][..], &[2, 0x20, 6][..]),
            (0x28, &[0x2100, 0x2200], &[2, 0x41, 8, 4]),
            (0x28, &[0x3000, 0x2200], &[2, 0x20, 0]),
            (0x28, &[0x2100, 0x2200], &[6, 0x20, 0]),
            (0xa8, &[0x2100, 0x2200], &[2, 0x20, 0]),
        ] {
            assert_eq!(of(head, places, list), None, "{list:x?}")
        }
        let numbers = [&[0x0eu8][..], &[0x41, 2], &[0x03, 0, 1], &[0x07, 0, 0, 1], &[0x0f, 1, 0, 0, 0x80]];
        assert_eq!(numbers.map(|mut d| short(&mut d)), [7, 0x90, 0x2000, 0x10_0000, 0x8000_0001].map(Some));
        assert_eq!((short(&mut &[][..]), short(&mut &[7, 0][..])), (None, None))
    }

    #[test]
    fn handlers_and_destructors_of_elf() {
        // no other start, types behind it, numbers with 7 bits: code, its size, the handler, what it does
        let of = |list: &[[u8; 4]]| {
            let all = [&[0xff, 0x9b, 0x20, 1, 4 * list.len() as u8][..], &list.concat()].concat();
            let own = own_elf(Read { d: &all, at: 0, big: false }, 8, 0x1000, 0x1040);
            own.into_iter().map(|h| (h.does == Does::Catches, h.known, h.code)).collect::<Vec<_>>()
        };
        let (none, cleans, catches) = ([0, 8, 0, 0], [8, 4, 0x20, 0], [16, 5, 0x30, 1]);
        assert_eq!(of(&[none]), []);
        assert_eq!(of(&[none, cleans]), [(false, true, vec![(0x1008, 0x100c)])]);
        let both = [(true, true, vec![(0x1010, 0x1015)]), (false, true, vec![(0x1008, 0x100c)])];
        assert_eq!(of(&[cleans, none, catches]), both);
        // code behind the end of the function, and a table that is not there
        assert_eq!(of(&[[0x3f, 8, 1, 0]]), [(true, false, vec![(0x1000, 0x1040)])]);
        assert!(!own_elf(Read { d: &[], at: usize::MAX, big: false }, 8, 0x1000, 0x1040)[0].known)
    }

    #[test]
    fn numbers_of_the_tables() {
        let mut r = Read { d: &[0xe5, 0x8e, 0x26, 0x7f, 0x80, 0x7f, 2], at: 0, big: false };
        assert_eq!(r.uleb(), Some(624_485));
        assert_eq!(r.sleb(), Some(-1));
        assert_eq!(r.sleb(), Some(-128));
        assert_eq!(r.sleb(), Some(2));
        assert_eq!(r.uleb(), None);
    }
}
