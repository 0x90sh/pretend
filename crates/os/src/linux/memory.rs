//! Memory: mapping, protection, `mremap`, and thread segments.

use super::err::*;
use super::files::special;
use super::io::O_WRONLY;
use super::limits::ram;
use super::load::{TAG_FILE, TAG_HEAP, TAG_STACK};
use super::order::{Order, Words};
use super::{no, ok, ret, unknown, Abi, Call, Linux, Module, Out, Src, R};
use crate::event::{Sure, What};
use crate::machine::Machine;
use crate::vfs::{Data, Id, Kind};
use pretend_core::cpu::reg::{FSB, GSB};
use pretend_core::mem::{Back, Region, PAGE, R as PR, TOP, W as PW, X as PX};
use pretend_keep::Keep;
use std::sync::Arc;

const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_NOREPLACE: u64 = 0x100000;
/// `vm.mmap_min_addr`.
const LOWEST: u64 = 0x10000;
pub const RAM_PAGES: u64 = 4_020_904;
/// `vm.max_map_count`.
const MOST_PARTS: usize = 65_530;
/// The event for a file in shared memory. The writes into the memory are not seen one by one.
const MAPPED: &str = "mapped to write";

#[derive(Clone, Copy, Debug, Keep)]
pub struct Desc {
    pub base: u32,
    pub limit: u32,
    pub flags: u32,
}

pub fn prot_of(p: u64) -> u8 {
    (if p & 1 != 0 { PR } else { 0 }) | (if p & 2 != 0 { PW | PR } else { 0 }) | (if p & 4 != 0 { PX | PR } else { 0 })
}

fn up(v: u64) -> Option<u64> {
    Some(v.checked_add(PAGE - 1)? & !(PAGE - 1))
}

/// The marks for children of the kinds `cut` without what they say about a range, and all others.
fn marks_outside(marks: &[(u64, u64, bool)], at: u64, end: u64, cut: impl Fn(bool) -> bool) -> Vec<(u64, u64, bool)> {
    let mut left = vec![];
    for &(from, to, wipe) in marks {
        if !cut(wipe) || to <= at || from >= end {
            left.push((from, to, wipe));
            continue;
        }
        if from < at {
            left.push((from, at, wipe))
        }
        if to > end {
            left.push((end, to, wipe))
        }
    }
    left
}

/// The marks of a mapping for its new place. What it grows by belongs to its last part, and a second view of shared
/// memory, for which `old` is 0, gets the marks of its first page.
fn marks_moved(marks: &[(u64, u64, bool)], at: u64, old: u64, to: u64, new: u64) -> Vec<(u64, u64, bool)> {
    let end = at + old.max(PAGE);
    let part = |&(from, till, wipe): &(u64, u64, bool)| {
        let first = from.max(at) - at;
        let last = if till >= end { new } else { till.saturating_sub(at).min(new) };
        (from < end && first < last).then_some((to + first, to + last, wipe))
    };
    marks.iter().filter_map(part).collect()
}

/// The marks that a child starts with. It has no mappings where the parent has a DONTFORK mark.
pub(super) fn marks_of_child(marks: &[(u64, u64, bool)]) -> Vec<(u64, u64, bool)> {
    let (wiped, mut gone): (Vec<_>, Vec<_>) = marks.iter().copied().partition(|x| x.2);
    // marks of one kind do not overlap, so their ends are in order too
    gone.sort_unstable();
    let mut left = vec![];
    for (mut from, to, wipe) in wiped {
        let first = gone.partition_point(|x| x.1 <= from);
        for x in gone[first..].iter().take_while(|x| x.0 < to) {
            if from < x.0 {
                left.push((from, x.0, wipe))
            }
            from = x.1
        }
        if from < to {
            left.push((from, to, wipe))
        }
    }
    left
}

impl Linux {
    fn limit(&mut self, m: &Machine) -> u64 {
        Abi::of(&m.cpu.regs, self.proc(m).bits).room[0]
    }

    fn prot(&mut self, m: &Machine, p: u64) -> u8 {
        let all = self.proc(m).personality & 0x40_0000 != 0 && p & 1 != 0;
        prot_of(p | if all { 4 } else { 0 })
    }

    pub(super) fn mmap(&mut self, m: &mut Machine, a: [u64; 6], off: u64, bits: u32) -> R {
        let [at, len, prot, flags, fd, _] = a;
        let kind = flags & 0xf;
        if len == 0 || off & 4095 != 0 || !(1..=3).contains(&kind) {
            return no(EINVAL);
        }
        let size = up(len).ok_or(Out::Err(ENOMEM))?;
        let limit = self.limit(m);
        if size > limit || m.cpu.mem.parts() >= MOST_PARTS {
            return no(ENOMEM);
        }
        let shared = kind != 2;
        let mut file = None;
        if flags & MAP_ANONYMOUS == 0 {
            let (_, o) = self.open_of(m, fd)?;
            let Src::Node(id) = o.src else { return no(ENODEV) };
            if self.queues.contains_key(&id) {
                return no(ENODEV);
            }
            if o.flags & super::io::O_PATH != 0 {
                return no(EBADF);
            }
            if o.flags & 3 == O_WRONLY || (shared && prot & 2 != 0 && o.flags & 3 != 2) {
                return no(EACCES);
            }
            if off.checked_add(size).is_none() {
                return no(EOVERFLOW);
            }
            let seal = self.seals.get(&id).copied().unwrap_or(0);
            if shared && prot & 2 != 0 && seal & 0x18 != 0 {
                return no(EPERM);
            }
            match m.sys.world.files.get(id).map(|n| &n.kind) {
                Some(Kind::File(d)) => {
                    let own = !matches!(d, Data::Host(_)) || o.flags & 3 == 2;
                    file = Some((id, own && shared, o.path))
                }
                Some(Kind::Special(special::ZERO)) => {}
                _ => return no(ENODEV),
            }
        }
        let writable = !shared && prot & 2 != 0;
        if writable && flags & 0x4000 == 0 && size / PAGE > ram(&m.sys.world) / PAGE + 524_288 {
            return no(ENOMEM);
        }
        if !self.fits(m, size) {
            return no(ENOMEM);
        }

        let at = if flags & (MAP_FIXED | MAP_NOREPLACE) != 0 {
            if at & 4095 != 0 {
                return no(EINVAL);
            }
            if at.checked_add(size).is_none_or(|e| e > limit) {
                return no(ENOMEM);
            }
            if at < LOWEST {
                return no(EPERM);
            }
            if flags & MAP_NOREPLACE != 0 && !m.cpu.mem.is_free(at, size) {
                return no(EEXIST);
            }
            at
        } else {
            let low = flags & 0x40 != 0 && bits == 64;
            let hint = up(at).unwrap_or(0).max(if at != 0 { LOWEST } else { 0 });
            if hint != 0 && !low && hint.checked_add(size).is_some_and(|e| e <= limit) && m.cpu.mem.is_free(hint, size)
            {
                hint
            } else {
                self.place(m, size, low)?
            }
        };
        let mut back = Back::Zero;
        let mut tag = if flags & 0x100 != 0 { TAG_STACK } else { 0 };
        if let Some((id, own, path)) = file {
            back = if own {
                Back::Shared(m.file_object(id).ok_or(Out::Err(EACCES))?)
            } else {
                Back::File(m.file_show(id).ok_or(Out::Err(ENOMEM))?)
            };
            if own && prot & 2 != 0 {
                self.note_change(m, id, MAPPED)
            }
            tag = TAG_FILE | (id as u32) << 4;
            self.note_module(m, id, at, size, off, &path);
        } else if shared {
            back = Back::Shared(m.cpu.mem.new_object(size, None));
        }
        let off = if flags & MAP_ANONYMOUS != 0 || matches!(back, Back::Zero) { 0 } else { off };
        let p = self.prot(m, prot);
        self.unmark(m, at, at + size);
        m.cpu.map(at, size, p, back, off, tag, at);
        ret(at)
    }

    fn place(&mut self, m: &Machine, size: u64, low: bool) -> Result<u64, Out> {
        let top = if low { 0x8000_0000 } else { self.proc(m).top };
        let mem = &m.cpu.mem;
        let limit = self.limit(m);
        mem.find_free_down(LOWEST, top, size, PAGE)
            .or_else(|| if low { None } else { mem.find_free(top, limit, size, PAGE) })
            .ok_or(Out::Err(ENOMEM))
    }

    pub(super) fn old_mmap(&mut self, m: &mut Machine, c: &Call) -> R {
        let (mut a, w) = ([0; 6], c.word());
        for (i, v) in a.iter_mut().enumerate() {
            *v = m.cpu.get_n(c.a[0] + w * i as u64, w as usize)?
        }
        self.mmap(m, a, a[5], c.bits)
    }

    fn note_module(&mut self, m: &mut Machine, id: Id, at: u64, size: u64, off: u64, path: &str) {
        if off != 0 || self.proc(m).modules.iter().any(|x| x.node == id && x.base == at) {
            return;
        }
        let mut head = [0u8; 4];
        m.file_read(id, 0, &mut head);
        if head != *b"\x7fELF" {
            return;
        }
        let Some(e) = m.file_whole(id).and_then(|d| crate::elf::Elf::parse(d).ok()) else { return };
        let (lo, hi) = e.span().unwrap_or((0, size));
        let x = Module { path: path.into(), base: at, size: hi - lo, bias: at.wrapping_sub(lo), node: id };
        m.event(What::Module { name: path.to_string().into(), base: at, size: x.size });
        Arc::make_mut(&mut self.proc(m).modules).push(x);
    }

    pub(super) fn munmap(&mut self, m: &mut Machine, at: u64, len: u64) -> R {
        let size = up(len).unwrap_or(0);
        if at & 4095 != 0 || size == 0 || at.checked_add(size).is_none_or(|e| e > TOP) {
            return no(EINVAL);
        }
        let end = at + size;
        if m.cpu.mem.parts() >= MOST_PARTS && m.cpu.mem.region(at).is_some_and(|r| r.start < at && r.end > end) {
            return no(ENOMEM);
        }
        self.unmap(m, at, size);
        let p = self.proc(m);
        if p.modules.iter().any(|x| x.base >= at && x.base < end) {
            Arc::make_mut(&mut p.modules).retain(|x| x.base < at || x.base >= end)
        }
        if p.shm.contains_key(&at) {
            self.shm_gone(m, at)
        }
        ok()
    }

    pub(super) fn unmap(&mut self, m: &mut Machine, at: u64, len: u64) {
        self.unmark(m, at, at + len);
        m.cpu.unmap(at, len)
    }

    /// The marks for children belong to a mapping and end with it.
    fn unmark(&mut self, m: &Machine, at: u64, end: u64) {
        let p = self.proc(m);
        if p.at_fork.iter().any(|x| x.0 < end && x.1 > at) {
            p.at_fork = Arc::new(marks_outside(&p.at_fork, at, end, |_| true))
        }
    }

    /// Marks the new place of a mapping like its old one.
    fn move_marks(&mut self, m: &Machine, at: u64, old: u64, to: u64, new: u64) -> Result<(), Out> {
        let p = self.proc(m);
        let moved = marks_moved(&p.at_fork, at, old, to, new);
        let mut marks = marks_outside(&p.at_fork, to, to + new, |_| true);
        marks.extend(moved);
        if marks.len() > MOST_PARTS {
            return Err(Out::Err(ENOMEM));
        }
        p.at_fork = Arc::new(marks);
        Ok(())
    }

    fn whole(m: &Machine, at: u64, end: u64) -> bool {
        let mut a = at;
        while a < end {
            match m.cpu.mem.region(a) {
                Some(r) => a = r.end,
                None => return false,
            }
        }
        true
    }

    pub(super) fn mprotect(&mut self, m: &mut Machine, at: u64, len: u64, prot: u64) -> R {
        let (Some(size), 0) = (up(len), at & 4095) else { return no(if at & 4095 != 0 { EINVAL } else { ENOMEM }) };
        if prot & !0x300_000f != 0 || prot & 0x300_0000 == 0x300_0000 {
            return no(EINVAL);
        }
        if size == 0 {
            return ok();
        }
        let Some(end) = at.checked_add(size).filter(|_| m.cpu.mem.parts() < MOST_PARTS) else { return no(ENOMEM) };
        let p = self.prot(m, prot);
        let mut a = at;
        while a < end {
            let Some(r) = m.cpu.mem.region(a).cloned() else { return no(ENOMEM) };
            let changes_file = p & PW != 0 && matches!(r.back, Back::Shared(_)) && r.tag & 15 == TAG_FILE;
            if changes_file && self.only_read(m, r.tag >> 4) {
                return no(EACCES);
            }
            if changes_file && r.prot & PW == 0 {
                self.note_change(m, (r.tag >> 4) as Id, MAPPED)
            }
            let to = r.end.min(end);
            m.cpu.protect(a, to - a, p);
            a = to
        }
        ok()
    }

    fn only_read(&mut self, m: &Machine, node: u32) -> bool {
        let id = node as Id;
        let sealed = self.seals.get(&id).is_some_and(|s| s & 0x18 != 0);
        let who = self.who(m);
        sealed || m.sys.world.files.get(id).is_some_and(|n| !who.may(n, 2))
    }

    fn fits(&mut self, m: &Machine, more: u64) -> bool {
        let most = self.proc(m).limits[9].0;
        most == u64::MAX || m.cpu.mem.regions().map(|r| r.end - r.start).sum::<u64>().saturating_add(more) <= most
    }

    fn mapped(m: &Machine, at: u64, end: u64) -> u64 {
        m.cpu.mem.regions().map(|r| r.end.min(end).saturating_sub(r.start.max(at))).sum()
    }

    pub(super) fn brk(&mut self, m: &mut Machine, at: u64) -> R {
        let p = self.proc(m);
        let (brk, start) = (p.brk, p.brk_start);
        let max = p.limits[2].0.min(if p.bits == 64 { 8 << 30 } else { 1 << 30 });
        if at < start || at - start > max {
            return ret(brk);
        }
        let (old, new) = (brk.div_ceil(PAGE) * PAGE, at.div_ceil(PAGE) * PAGE);
        if new > old && !self.fits(m, new - old) {
            return ret(brk);
        }
        if new > old {
            if m.cpu.mem.parts() >= MOST_PARTS || !m.cpu.mem.is_free(old, new - old + PAGE) {
                return ret(brk);
            }
            let rights = self.prot(m, 3);
            m.cpu.map(old, new - old, rights, Back::Zero, 0, TAG_HEAP, start);
            // joined, so that the heap stays one mapping however often it grows
            m.cpu.mem.retag(old, new - old, TAG_HEAP, start)
        } else if new < old {
            self.unmap(m, new, old - new)
        }
        self.proc(m).brk = at;
        ret(at)
    }

    pub(super) fn mremap(&mut self, m: &mut Machine, c: &Call) -> R {
        let [at, old, new, flags, to, _] = c.a;
        let (Some(old), Some(new)) = (up(old), up(new)) else { return no(EINVAL) };
        if flags & !7 != 0
            || flags & 6 != 0 && flags & 1 == 0
            || at & 4095 != 0
            || new == 0
            || flags & 4 != 0 && old != new
        {
            return no(EINVAL);
        }
        let limit = self.limit(m);
        let fixed = flags & 2 != 0;
        if fixed
            && (to & 4095 != 0
                || to.checked_add(new).is_none_or(|e| e > limit)
                || at < to + new && to < at.saturating_add(old))
        {
            return no(EINVAL);
        }
        let Some(first) = m.cpu.mem.region(at).cloned() else { return no(EFAULT) };
        let Some(end) = at.checked_add(old) else { return no(EINVAL) };
        if old == 0 && (!matches!(first.back, Back::Shared(_)) || flags & 1 == 0) {
            return no(EINVAL);
        }
        if !Self::whole(m, at, end) {
            return no(EFAULT);
        }
        let replaced = if fixed { Self::mapped(m, to, to + new) } else { 0 };
        let more = new.saturating_sub(replaced + if flags & 4 != 0 { 0 } else { old });
        if m.cpu.mem.parts() >= MOST_PARTS || more > 0 && !self.fits(m, more) {
            return no(ENOMEM);
        }
        if old == 0 {
            let place = if fixed { to } else { self.place(m, new, false)? };
            self.move_marks(m, at, old, place, new)?;
            m.cpu.map(place, new, first.prot, first.back.clone(), first.offset(at), first.tag, place);
            return ret(place);
        }
        if new / PAGE > ram(&m.sys.world) / PAGE + 524_288 {
            return no(ENOMEM);
        }
        if !fixed && flags & 4 == 0 {
            if new <= old {
                if new < old {
                    self.unmap(m, at + new, old - new)
                }
                return ret(at);
            }
            if end + (new - old) <= limit && m.cpu.mem.is_free(end, new - old) {
                let r = m.cpu.mem.region(end - 1).unwrap().clone();
                self.move_marks(m, at, old, at, new)?;
                self.extend(m, &r, end, new - old, end, r.base);
                return ret(at);
            }
            if flags & 1 == 0 {
                return no(ENOMEM);
            }
        }
        let list: Vec<Region> = m.cpu.mem.regions().filter(|r| r.end > at && r.start < end).cloned().collect();
        if m.cpu.mem.parts() + list.len() > MOST_PARTS {
            return no(ENOMEM);
        }
        let place = if fixed { to } else { self.place(m, new, false)? };
        if fixed {
            self.unmap(m, to, new)
        }
        self.move_marks(m, at, old, place, new)?;
        for r in &list {
            let (from, till) = (r.start.max(at), r.end.min(end).min(at + new));
            if from >= till {
                continue;
            }
            self.extend(m, r, from, till - from, place + (from - at), place);
            if !matches!(r.back, Back::Shared(_)) {
                self.copy_pages(m, from, place + (from - at), till - from, r)
            }
        }
        if new > old {
            self.extend(m, list.last().unwrap(), end, new - old, place + old, place)
        }
        if flags & 4 != 0 {
            m.cpu.drop_pages(at, end)
        } else {
            self.unmap(m, at, old)
        }
        ret(place)
    }

    fn extend(&mut self, m: &mut Machine, r: &Region, from: u64, len: u64, to: u64, base: u64) {
        let off = if matches!(r.back, Back::Zero) { 0 } else { r.offset(from) };
        m.cpu.map(to, len, r.prot, r.back.clone(), off, r.tag, base);
        m.cpu.mem.retag(to, len, r.tag, base)
    }

    fn copy_pages(&mut self, m: &mut Machine, from: u64, to: u64, len: u64, r: &Region) {
        let file = if let Back::File(f) = &r.back { Some(f.clone()) } else { None };
        let mut at = from;
        while let Some((a, end)) = m.cpu.mem.next_used(at, from + len, PAGE) {
            at = end;
            let i = a - from;
            let mut b = [0u8; PAGE as usize];
            if m.cpu.mem.peek(from + i, &mut b) < b.len() {
                continue;
            }
            let same = match &file {
                None => b.iter().all(|b| *b == 0),
                Some(f) => {
                    let part = f.page(r.off + (from + i - r.start));
                    b.starts_with(part) && b[part.len()..].iter().all(|b| *b == 0)
                }
            };
            if !same {
                m.cpu.poke(to + i, &b);
            }
        }
    }

    pub(super) fn madvise(&mut self, m: &mut Machine, at: u64, len: u64, advice: u64) -> R {
        let (Some(size), 0) = (up(len), at & 4095) else { return no(EINVAL) };
        let advice = advice as u32;
        if !matches!(advice, 0..=4 | 8..=25 | 100 | 101) {
            return no(EINVAL);
        }
        if advice >= 100 {
            return no(EPERM);
        }
        let Some(end) = at.checked_add(size) else { return no(EINVAL) };
        let list: Vec<(u64, u64, bool)> = m
            .cpu
            .mem
            .regions()
            .filter(|r| r.end > at && r.start < end)
            .map(|r| (r.start.max(at), r.end.min(end), matches!(r.back, Back::Shared(_))))
            .collect();
        match advice {
            4 | 24 => {
                for (a, b, _) in &list {
                    m.cpu.drop_pages(*a, *b)
                }
            }
            9 => {
                if list.iter().any(|r| !r.2) {
                    return no(EINVAL);
                }
                for (a, b, _) in &list {
                    let mut at = *a;
                    while let Some((p, end)) = m.cpu.mem.next_used(at, *b, PAGE) {
                        m.cpu.poke(p, &[0; PAGE as usize]);
                        at = end
                    }
                }
            }
            10 | 11 | 18 | 19 => {
                let (p, wipe) = (self.proc(m), advice >= 18);
                let mut marks = marks_outside(&p.at_fork, at, end, |w| w == wipe);
                if advice == 10 || advice == 18 {
                    marks.extend(list.iter().map(|r| (r.0, r.1, wipe)))
                }
                // on Linux each marked range is a mapping of its own
                if marks.len() > MOST_PARTS {
                    return no(EAGAIN);
                }
                p.at_fork = Arc::new(marks)
            }
            _ => {}
        }
        if list.iter().map(|r| r.1 - r.0).sum::<u64>() < size {
            no(ENOMEM)
        } else {
            ok()
        }
    }

    pub(super) fn msync(&mut self, m: &mut Machine, c: &Call) -> R {
        let [at, len, flags, ..] = c.a;
        if at & 4095 != 0 || flags & !7 != 0 || flags & 5 == 5 {
            return no(EINVAL);
        }
        let end = up(len).and_then(|l| at.checked_add(l)).ok_or(Out::Err(ENOMEM))?;
        if Self::whole(m, at, end) {
            ok()
        } else {
            no(ENOMEM)
        }
    }

    pub(super) fn mincore(&mut self, m: &mut Machine, c: &Call) -> R {
        let [at, len, vec, ..] = c.a;
        let end = up(len).and_then(|l| at.checked_add(l)).ok_or(Out::Err(ENOMEM))?;
        if at & 4095 != 0 {
            return no(EINVAL);
        }
        let Some(last) = vec.checked_add((end - at) / PAGE) else { return no(EFAULT) };
        if !Self::whole(m, at, end) {
            return no(ENOMEM);
        }
        m.note("mincore reports all pages with content as resident", Sure::Partial);
        let page = |p: u64| vec + (p - at) / PAGE;
        let zeros = [0; PAGE as usize];
        let mut to = vec;
        while to < last {
            let n = (last - to).min(PAGE);
            m.cpu.write(to, &zeros[..n as usize])?;
            to += n
        }
        let mut a = at;
        while let Some((p, next)) = m.cpu.mem.next_used(a, end, PAGE) {
            let mut b = [0; PAGE as usize];
            let zero = m.cpu.mem.region(p).is_some_and(|r| matches!(r.back, Back::Zero));
            if !zero || m.cpu.mem.peek(p, &mut b) > 0 && b != zeros {
                m.cpu.write(page(p), &[1])?
            }
            a = next.next_multiple_of(PAGE)
        }
        ok()
    }

    pub(super) fn mlock(&mut self, m: &mut Machine, c: &Call) -> R {
        let at = c.a[0] & !4095;
        let end = c.a[0].checked_add(c.a[1]).and_then(up).ok_or(Out::Err(EINVAL))?;
        if c.name == "mlock2" && c.a[2] & !1 != 0 {
            return no(EINVAL);
        }
        if c.name != "munlock" && end - at > self.proc(m).limits[8].0 {
            return no(ENOMEM);
        }
        if Self::whole(m, at, end) {
            ok()
        } else {
            no(ENOMEM)
        }
    }

    pub(super) fn membarrier(&mut self, m: &mut Machine, c: &Call) -> R {
        let cmd = c.a[0] as u32;
        let have = self.proc(m).barriers;
        match cmd {
            0 => ret(0x3ff),
            _ if c.a[1] != 0 && cmd != 0x80 => no(EINVAL),
            1 | 2 => ok(),
            4 | 0x10 | 0x40 | 0x100 => {
                self.proc(m).barriers |= cmd;
                ok()
            }
            8 | 0x20 | 0x80 if have & cmd << 1 == 0 => no(EPERM),
            8 | 0x20 | 0x80 => ok(),
            0x200 => ret(have as u64),
            _ => no(EINVAL),
        }
    }

    pub(super) fn mempolicy(&mut self, m: &mut Machine, c: &Call) -> R {
        let [mode, mask, max, _, flags, _] = c.a;
        if mask != 0 && max < 1024 {
            return no(EINVAL);
        }
        if mode != 0 {
            m.cpu.set_u32(mode, 0)?;
        }
        if mask != 0 {
            let mut b = vec![0u8; (max.min(4096) as usize).div_ceil(64) * 8];
            b[0] = (flags & 4 != 0) as u8;
            m.cpu.write(mask, &b)?;
        }
        ok()
    }

    pub(super) fn vm_copy(&mut self, m: &mut Machine, c: &Call, write: bool) -> R {
        let [pid, local, n, remote, k, flags] = c.a;
        if flags != 0 {
            return no(EINVAL);
        }
        let (own, far) = (Self::parts(m, c, local, n)?, Self::parts(m, c, remote, k)?);
        let pid = pid as u32;
        let to = match self.tasks.get(&pid) {
            Some(t) => t.pid,
            None if self.pfs.ghost(pid).is_some() => return no(EPERM),
            None => return no(ESRCH),
        };
        if !self.may_trace(m, to) {
            return no(EPERM);
        }
        let space = self.space_of(m, to).ok_or(Out::Err(ESRCH))?;
        let want: u64 = own.iter().fold(0u64, |a, p| a.saturating_add(p.1)).min(64 << 20);
        if write {
            let data = Self::gather(m, &own, 0, want as usize)?;
            let done = m.in_space(space, |m| {
                let mut done = 0;
                for (at, len) in far {
                    let k = (len as usize).min(data.len() - done);
                    for (o, p) in pretend_core::mem::split_pages(at, k)
                        .scan(0, |s, (a, n)| Some((std::mem::replace(s, *s + n), (a, n))))
                    {
                        if m.cpu.write(p.0, &data[done + o..done + o + p.1]).is_err() {
                            return done + o;
                        }
                    }
                    done += k
                }
                done
            });
            return if done == 0 && want > 0 { no(EFAULT) } else { ret(done as u64) };
        }
        let data = m.in_space(space, |m| {
            let mut v = vec![];
            for (at, len) in far {
                for (a, n) in pretend_core::mem::split_pages(at, len.min(want - v.len() as u64) as usize) {
                    match m.cpu.read_vec(a, n) {
                        Ok(b) => v.extend(b),
                        Err(_) => return v,
                    }
                }
            }
            v
        });
        if data.is_empty() && want > 0 {
            return no(EFAULT);
        }
        ret(Self::scatter(m, &own, &data, crate::machine::Place::Time)? as u64)
    }

    pub(super) fn arch_prctl(&mut self, m: &mut Machine, code: u64, at: u64) -> R {
        let wide = self.proc(m).bits == 64;
        match code {
            0x1001 | 0x1002 if wide => {
                if at >= TOP - PAGE {
                    return no(EPERM);
                }
                let (r, s) = if code == 0x1001 { (GSB, 5) } else { (FSB, 4) };
                m.cpu.regs.r[r as usize] = at;
                m.cpu.regs.seg[s] = 0;
                ok()
            }
            0x1003 | 0x1004 if wide => {
                let v = m.cpu.regs.r[if code == 0x1003 { FSB } else { GSB } as usize];
                m.cpu.set_u64(at, v)?;
                ok()
            }
            // `ARCH_GET_CPUID`
            0x1011 => ret(1),
            0x1012 if at != 0 => ok(),
            0x1012 => unknown("a faulting cpuid instruction is not supported"),
            // `ARCH_GET_XCOMP_SUPP`, `ARCH_GET_XCOMP_PERM`
            0x1021 | 0x1022 => {
                m.cpu.set_u64(at, 7)?;
                ok()
            }
            0x1023 => no(if at < 19 { EOPNOTSUPP } else { EINVAL }),
            _ => no(EINVAL),
        }
    }

    pub(super) fn read_desc(m: &mut Machine, at: u64) -> Result<(u32, Desc), Out> {
        let mut v = [0u32; 4];
        for (i, v) in v.iter_mut().enumerate() {
            *v = m.cpu.get_u32(at + 4 * i as u64)?
        }
        Ok((v[0], Desc { base: v[1], limit: v[2], flags: v[3] }))
    }

    pub(super) fn set_thread_area(&mut self, m: &mut Machine, at: u64) -> R {
        let (mut nr, d) = Self::read_desc(m, at)?;
        let t = self.task(m);
        if nr == u32::MAX {
            let Some(i) = t.tls.iter().position(|t| t.is_none()) else { return no(ESRCH) };
            nr = 12 + i as u32;
            m.cpu.set_u32(at, nr)?;
        }
        if !(12..=14).contains(&nr) {
            return no(EINVAL);
        }
        let t = self.task(m);
        let empty = d.base == 0 && d.limit == 0 && (d.flags & 0x7f == 0x28 || d.flags == 0);
        t.tls[nr as usize - 12] = if empty { None } else { Some(d) };
        if !empty {
            let (fs, gs) = (m.cpu.regs.seg[4], m.cpu.regs.seg[5]);
            let own = nr as u16 * 8 + 3;
            let r = if fs == own || gs >= 0x63 && gs != own { FSB } else { GSB };
            m.cpu.regs.r[r as usize] = d.base as u64;
        }
        ok()
    }

    pub(super) fn get_thread_area(&mut self, m: &mut Machine, at: u64) -> R {
        let o = Order::here(m);
        let nr = m.cpu.get_u32(at)?;
        if !(12..=14).contains(&nr) {
            return no(EINVAL);
        }
        let d = self.task(m).tls[nr as usize - 12].unwrap_or(Desc { base: 0, limit: 0, flags: 0x28 });
        let b: Vec<u8> = [nr, d.base, d.limit, d.flags].iter().flat_map(|v| o.of(v)).collect();
        m.cpu.write(at, &b)?;
        ok()
    }

    pub(super) fn modify_ldt(&mut self, m: &mut Machine, c: &Call) -> R {
        match c.a[0] {
            0 => ok(),
            2 => {
                let n = c.a[2].min(128);
                m.cpu.write(c.a[1], &vec![0; n as usize])?;
                ret(n)
            }
            1 | 0x11 => unknown("custom segments (modify_ldt) are not supported"),
            _ => no(ENOSYS),
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::{new_proc, Proc};
    use super::*;
    use crate::machine::Os;
    use crate::world::World;
    use pretend_core::mem::Mem;

    const AT: u64 = 0x10_0000;
    const END: u64 = 1 << 40;

    /// A process without memory. New mappings are placed below `END`.
    pub fn machine() -> (Linux, Machine) {
        let mut l = Linux::default();
        l.procs.insert(1, Proc { top: END, ..new_proc(1, 64) });
        (l, Machine::new(Mem::new(), Os::Bare, World::new(false)))
    }

    pub fn call(a: [u64; 6]) -> Call {
        Call { name: "", nr: 0, bits: 64, a, old: None, cut: false }
    }

    pub fn told(r: R) -> Result<u64, i32> {
        match r {
            Ok(Out::Ret(v)) => Ok(v),
            Ok(Out::Err(e)) | Err(Out::Err(e)) => Err(e),
            _ => panic!("neither a result nor an error"),
        }
    }

    /// Adds mappings until only `free` more are allowed.
    fn crowd(m: &mut Machine, free: usize) {
        for i in m.cpu.mem.parts()..MOST_PARTS - free {
            m.cpu.mem.map_zero(2 * END + i as u64 * 2 * PAGE, PAGE, PR)
        }
    }

    #[test]
    fn another_view_of_shared_memory_counts_as_a_mapping() {
        let (mut l, mut m) = machine();
        let object = m.cpu.mem.new_object(PAGE, None);
        m.cpu.map(AT, PAGE, PR | PW, Back::Shared(object), 0, 0, AT);
        let view = call([AT, 0, PAGE, 1, 0, 0]);
        let at = told(l.mremap(&mut m, &view)).unwrap();
        m.cpu.write(at, b"seen").unwrap();
        assert_eq!(m.cpu.read_vec(AT, 4).unwrap(), b"seen");
        crowd(&mut m, 1);
        assert!(told(l.mremap(&mut m, &view)).is_ok());
        assert_eq!(told(l.mremap(&mut m, &view)), Err(ENOMEM));
        assert_eq!(m.cpu.mem.parts(), MOST_PARTS)
    }

    #[test]
    fn a_copy_of_many_mappings_counts_all_of_them() {
        let (mut l, mut m) = machine();
        for i in 0..4 {
            m.cpu.mem.map_zero(AT + i * PAGE, PAGE, PR | PW)
        }
        let copy = call([AT, 4 * PAGE, 4 * PAGE, 5, 0, 0]);
        crowd(&mut m, 3);
        assert_eq!(told(l.mremap(&mut m, &copy)), Err(ENOMEM));
        assert_eq!(m.cpu.mem.parts(), MOST_PARTS - 3)
    }

    #[test]
    fn mremap_respects_the_limit_of_the_address_space() {
        let (mut l, mut m) = machine();
        let to = 2 * AT;
        for at in [AT, to] {
            m.cpu.mem.map_zero(at, 4 * PAGE, PR | PW)
        }
        Arc::make_mut(&mut l.proc(&m).limits)[9].0 = 8 * PAGE;
        // the last one keeps the old addresses
        for (new, flags) in [(5 * PAGE, 1), (!(PAGE - 1), 1), (4 * PAGE, 5)] {
            assert_eq!(told(l.mremap(&mut m, &call([AT, 4 * PAGE, new, flags, 0, 0]))), Err(ENOMEM))
        }
        // the mapping at the new address is replaced and leaves room
        assert_eq!(told(l.mremap(&mut m, &call([AT, 4 * PAGE, 8 * PAGE, 3, to, 0]))), Ok(to));
        assert_eq!(m.cpu.mem.regions().map(|r| r.end - r.start).sum::<u64>(), 8 * PAGE)
    }

    #[test]
    fn what_grows_stays_one_mapping() {
        let (mut l, mut m) = machine();
        let p = l.proc(&m);
        (p.brk_start, p.brk) = (AT, AT);
        for n in 1..=40 {
            assert_eq!(told(l.brk(&mut m, AT + n * PAGE)), Ok(AT + n * PAGE))
        }
        assert_eq!(m.cpu.mem.parts(), 1);
        // in the way of the first steps, so that some move and some do not
        m.cpu.mem.map_zero(END, PAGE, PR);
        let mut at = told(l.mmap(&mut m, [0, PAGE, 3, 0x22, u64::MAX, 0], 0, 64)).unwrap();
        for n in 1..40 {
            m.cpu.write(at + (n - 1) * PAGE, &[n as u8]).unwrap();
            at = told(l.mremap(&mut m, &call([at, n * PAGE, (n + 1) * PAGE, 1, 0, 0]))).unwrap()
        }
        assert_eq!(m.cpu.mem.parts(), 3);
        for n in 1..40 {
            assert_eq!(m.cpu.read_vec(at + (n - 1) * PAGE, 1).unwrap(), [n as u8])
        }
        crowd(&mut m, 0);
        assert_eq!(told(l.brk(&mut m, AT + 41 * PAGE)), Ok(AT + 40 * PAGE))
    }

    #[test]
    fn marks_for_children_are_limited() {
        let (mut l, mut m) = machine();
        m.cpu.mem.map_zero(END, 2 * PAGE, PR);
        let marks = (1..MOST_PARTS as u64).map(|i| (i * PAGE, (i + 1) * PAGE, false)).collect();
        l.proc(&m).at_fork = Arc::new(marks);
        for (at, r) in [(END, Ok(0)), (END, Ok(0)), (END + PAGE, Err(EAGAIN))] {
            assert_eq!(told(l.madvise(&mut m, at, PAGE, 10)), r);
            assert_eq!(l.proc(&m).at_fork.len(), MOST_PARTS)
        }
    }

    #[test]
    fn marks_for_children_end_with_their_mapping() {
        let (mut l, mut m) = machine();
        let at = |n: u64| AT + n * PAGE;
        m.cpu.mem.map_zero(AT, 6 * PAGE, PR | PW);
        // DONTFORK for all, DOFORK for the second page, KEEPONFORK changes nothing about them
        for (from, len, advice) in [(at(0), 6, 10), (at(1), 1, 11), (at(2), 1, 19)] {
            assert_eq!(told(l.madvise(&mut m, from, len * PAGE, advice)), Ok(0))
        }
        assert_eq!(l.proc(&m).at_fork[..], [(at(0), at(1), false), (at(2), at(6), false)]);
        assert_eq!(told(l.munmap(&mut m, at(3), PAGE)), Ok(0));
        assert_eq!(told(l.mmap(&mut m, [at(0), PAGE, 3, 0x32, u64::MAX, 0], 0, 64)), Ok(at(0)));
        assert_eq!(told(l.mremap(&mut m, &call([at(4), 2 * PAGE, PAGE, 0, 0, 0]))), Ok(at(4)));
        assert_eq!(l.proc(&m).at_fork[..], [(at(2), at(3), false), (at(4), at(5), false)])
    }

    #[test]
    fn marks_for_children_move_with_their_mapping() {
        let (mut l, mut m) = machine();
        let [at, to] = [AT, 2 * AT].map(|a| move |n: u64| a + n * PAGE);
        m.cpu.mem.map_zero(AT, 4 * PAGE, PR | PW);
        for (from, advice) in [(at(1), 10), (at(3), 18)] {
            assert_eq!(told(l.madvise(&mut m, from, PAGE, advice)), Ok(0))
        }
        // what is added belongs to the last part
        assert_eq!(told(l.mremap(&mut m, &call([at(0), 4 * PAGE, 6 * PAGE, 3, to(0), 0]))), Ok(to(0)));
        assert_eq!(l.proc(&m).at_fork[..], [(to(1), to(2), false), (to(3), to(6), true)]);
        // the old place stays mapped
        assert_eq!(told(l.mremap(&mut m, &call([to(0), 6 * PAGE, 6 * PAGE, 7, at(0), 0]))), Ok(at(0)));
        assert_eq!(l.proc(&m).at_fork[2..], [(at(1), at(2), false), (at(3), at(6), true)]);

        l.proc(&m).at_fork = Default::default();
        let id = told(l.shmget(&mut m, 0, PAGE, 0o600)).unwrap();
        let shared = told(l.shmat(&mut m, id, 0, 0, 64)).unwrap();
        assert_eq!(told(l.madvise(&mut m, shared, PAGE, 10)), Ok(0));
        assert_eq!(told(l.shmdt(&mut m, shared)), Ok(0));
        assert!(l.proc(&m).at_fork.is_empty())
    }

    #[test]
    fn a_child_can_use_the_place_of_what_it_did_not_get() {
        let (mut l, mut m) = machine();
        let fork = |l: &mut Linux, m: &mut Machine| {
            told(l.fork(m, &call([0; 6]), 17)).unwrap();
            m.switch(m.sys.threads.len() - 1)
        };
        // in the way, so that a mapping below it moves when it grows
        m.cpu.mem.map_zero(END, PAGE, PR);
        let at = told(l.mmap(&mut m, [0, 8 * PAGE, 3, 0x22, u64::MAX, 0], 0, 64)).unwrap();
        assert_eq!(told(l.madvise(&mut m, at, 8 * PAGE, 10)), Ok(0));
        fork(&mut l, &mut m);
        let small = told(l.mmap(&mut m, [0, PAGE, 3, 0x22, u64::MAX, 0], 0, 64)).unwrap();
        let large = told(l.mremap(&mut m, &call([small, PAGE, 4 * PAGE, 1, 0, 0]))).unwrap();
        assert!(at <= large && large < small && small < at + 8 * PAGE);
        m.cpu.write(large, b"kept").unwrap();
        fork(&mut l, &mut m);
        assert_eq!(m.cpu.read_vec(large, 4).unwrap(), b"kept");

        let marks = [(0, 10, true), (5, 20, false), (2, 3, false), (30, 31, true)];
        assert_eq!(marks_of_child(&marks), [(0, 2, true), (3, 5, true), (30, 31, true)])
    }

    #[test]
    fn the_stack_grows_as_one_mapping() {
        let (mut l, mut m) = machine();
        m.cpu.map(END, PAGE, PR | PW, Back::Zero, 0, TAG_STACK, END);
        for n in 1..=40 {
            assert!(l.grow_stack(&mut m, END - n * PAGE))
        }
        assert_eq!(m.cpu.mem.parts(), 1)
    }

    #[test]
    fn mincore_refuses_an_answer_behind_the_last_address() {
        let (mut l, mut m) = machine();
        let to = 2 * AT;
        m.cpu.mem.map_zero(AT, 4 * PAGE, PR | PW);
        m.cpu.mem.map_zero(to, PAGE, PR | PW);
        for (vec, r) in [(u64::MAX, Err(EFAULT)), (u64::MAX - 3, Err(EFAULT)), (to, Ok(0))] {
            assert_eq!(told(l.mincore(&mut m, &call([AT, 4 * PAGE, vec, 0, 0, 0]))), r)
        }
        m.cpu.write(AT + PAGE, b"x").unwrap();
        assert_eq!(told(l.mincore(&mut m, &call([AT, 4 * PAGE, to, 0, 0, 0]))), Ok(0));
        assert_eq!(m.cpu.read_vec(to, 5).unwrap(), [0, 1, 0, 0, 0])
    }
}
