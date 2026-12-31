//! Memory management for drivers: synthetic page tables, MDLs, pages at two addresses, physical
//! addresses and sections.

use super::*;
use crate::windows::info::PAGES;
use pretend_core::mem::{Back, Region, PAGE, R, RESERVED, SHARED_KEY, W, X};

mod mdl {
    pub const MAPPED: u16 = 1;
    pub const LOCKED: u16 = 2;
    pub const POOL: u16 = 4;
    pub const NEXT: u64 = 0;
    pub const SIZE: u64 = 8;
    pub const FLAGS: u64 = 0xa;
    pub const PROCESS: u64 = 0x10;
    pub const MAPPED_AT: u64 = 0x18;
    pub const START: u64 = 0x20;
    pub const COUNT: u64 = 0x28;
    pub const OFFSET: u64 = 0x2c;
    pub const HEAD: u64 = 0x30;
}

/// Physical memory below 640 KB, below the devices and above 4 GB, as first and last page.
const LOW: (u64, u64) = (1, 0x9e);
const MIDDLE: (u64, u64) = (0x100, 0x7_c000);
pub const UPPER: u64 = 0x10_0000;
/// Address of the top-level page table in the self-map, and the index of the entry that points to
/// itself.
const TOP_TABLE: u64 = 0xffff_f6fb_7dbe_d000;
const TOP_TABLE_SELF: u64 = 0x1ed;
const FRAME: u64 = 0x000f_ffff_ffff_f000;
pub const IN_ONE_PIECE: u64 = 0x1_0000;
pub const CONTIGUOUS: u32 = tag(b"MmCm");
pub fn object_of(key: u64) -> (u32, u64) {
    (((key & !SHARED_KEY) >> 36) as u32, key & ((1 << 36) - 1))
}

pub const fn upper_pages() -> u64 {
    PAGES - (LOW.1 - LOW.0) - (MIDDLE.1 - MIDDLE.0)
}

const DEVICE: u32 = 2;

fn field(m: &Machine, mdl: u64, field: u64, n: usize) -> u64 {
    peek_n(m, mdl.wrapping_add(field), n)
}

fn set_field(m: &mut Machine, mdl: u64, field: u64, b: &[u8]) {
    m.cpu.poke(mdl.wrapping_add(field), b);
}

fn head(m: &Machine, at: u64) -> (u16, u64, u64) {
    let flags = field(m, at, mdl::FLAGS, 2) as u16;
    let start = field(m, at, mdl::START, 8).wrapping_add(field(m, at, mdl::OFFSET, 4));
    (flags, start, field(m, at, mdl::COUNT, 4))
}

fn set_flags(m: &mut Machine, at: u64, on: u16, off: u16) {
    let f = field(m, at, mdl::FLAGS, 2) as u16;
    set_field(m, at, mdl::FLAGS, &(f & !off | on).to_le_bytes())
}

/// `ADDRESS_AND_SIZE_TO_SPAN_PAGES`, which wraps around in the kernel as well.
fn pages(at: u64, len: u64) -> u64 {
    (at & 4095).wrapping_add(len).wrapping_add(PAGE - 1) / PAGE
}

impl Windows {
    pub fn pte(&mut self, m: &Machine, at: u64) -> u64 {
        if at & !7 == TOP_TABLE + TOP_TABLE_SELF * 8 {
            return m.cpu.regs.sys[sys::CR3] & FRAME | 0x63;
        }
        let va = (((at - PTES) >> 3 << 12) << 16) as i64 >> 16;
        let va = va as u64;
        if (PTES..PTES + (1 << 39)).contains(&va) {
            let low = (((va - PTES) >> 3 << 12) << 16) as i64 >> 16;
            let mut span = PAGE << 9;
            let mut low = low as u64;
            while (PTES..PTES + (1 << 39)).contains(&low) && span < 1 << 47 {
                low = ((((low - PTES) >> 3 << 12) << 16) as i64 >> 16) as u64;
                span <<= 9
            }
            let low = low & !(span - 1);
            if m.cpu.mem.is_free(low, span) {
                return 0;
            }
            let table = self.table_frame(m, va & !4095, low >> 63 != 0);
            return table << 12 | 0x63 | if low >> 63 == 0 { 4 } else { 0 };
        }
        let Some(r) = m.cpu.mem.region(va).cloned() else { return 0 };
        if r.prot & (R | W | X) == 0 && !self.ke().misc.cleared.is_empty() {
            let space = if va >> 63 != 0 { 0 } else { self.space(m) };
            if let Some(v) = self.ke().misc.cleared.get(&(space, va >> 12)) {
                return *v;
            }
        }
        self.entry_of(m, va, &r)
    }

    fn table_frame(&mut self, m: &Machine, at: u64, shared: bool) -> u64 {
        const FIRST: u64 = 0x8000;
        const MANY: u64 = 0x7_0000;
        let key = (if shared { 0 } else { self.space(m) }, at);
        let k = self.k();
        if let Some(f) = k.tables.get(&key) {
            return *f;
        }
        let n = k.tables.len() as u64;
        // scattered but never repeated: the step is coprime to the number of frames
        let mut f = FIRST + (n % MANY * 40_503 + (k.layout.nt >> 21) % MANY) % MANY;
        while n < MANY && k.table_owners.contains_key(&f) {
            f = FIRST + (f - FIRST + 1) % MANY
        }
        Arc::make_mut(&mut k.tables).insert(key, f);
        Arc::make_mut(&mut k.table_owners).insert(f, key);
        f
    }

    pub fn table_at(&self, m: &Machine, frame: u64) -> Option<u64> {
        if frame == (m.cpu.regs.sys[sys::CR3] & FRAME) >> 12 {
            return Some(TOP_TABLE);
        }
        self.ke().table_owners.get(&frame).filter(|o| o.0 == 0 || o.0 == self.space(m)).map(|o| o.1)
    }

    fn table_of_other(&self, m: &Machine, frame: u64) -> Option<(u32, u64)> {
        if let Some((s, at)) = self.ke().table_owners.get(&frame) {
            return Some((*s, *at));
        }
        if self.ke().owners.contains_key(&frame) {
            return None;
        }
        let top = |e: u64| (self.kget(m, e, "_EPROCESS", "Pcb.DirectoryTableBase").unwrap_or(0) & FRAME) >> 12;
        let p = *self.ke().misc.tops.get(&frame)?;
        self.ke().procs.get(&p).filter(|e| self.procs.contains_key(&p) && top(**e) == frame).map(|_| (p, TOP_TABLE))
    }

    /// The _MMPFN of a physical page, limited to the fields in [`TOLD`]. Computed on every read and
    /// never stored, because some drivers read the whole database.
    fn page_entry(&mut self, m: &mut Machine, frame: u64) -> [u8; 0x30] {
        const ACTIVE: u8 = 6 | 1 << 4 | 1 << 6;
        const ZEROED: u8 = 1 << 6;
        const EXISTS: u64 = 1 << 54;
        const PROTOTYPE: u64 = 1 << 63;
        let found = match self.table_at(m, frame).map(|at| (0, at)).or_else(|| self.table_of_other(m, frame)) {
            Some((s, at)) => Some((s, at, false)),
            None => match self.ke().owners.get(&frame).copied() {
                Some((u32::MAX, _)) => self.ke().misc.first_at.get(&frame).map(|vpn| (0, vpn << 12, true)),
                Some((s, vpn)) => Some((s, vpn << 12, false)),
                None => None,
            },
        };
        let (pte, users, state, more) = match found {
            Some((s, at, many)) => {
                let up = |at: u64| PTES + (at >> 9 & 0x7f_ffff_fff8);
                let pte = up(at);
                let there = s == 0 || s == self.space(m);
                let table = if there { self.pte(m, up(pte)) } else { self.as_space(m, s, |w, m| w.pte(m, up(pte))) };
                (pte, 1, ACTIVE, (table & FRAME) >> 12 | EXISTS | if many { PROTOTYPE } else { 0 })
            }
            None => (0, 0, ZEROED, EXISTS),
        };
        let mut e = [0; 0x30];
        e[8..0x10].copy_from_slice(&pte.to_le_bytes());
        e[0x18..0x20].copy_from_slice(&u64::to_le_bytes(users));
        e[0x20..0x23].copy_from_slice(&[users as u8, 0, state]);
        e[0x28..].copy_from_slice(&more.to_le_bytes());
        self.say_once(m, "the entries of physical pages are derived from the state of the machine: the owner and location of each page. Pages never requested count as free and zeroed".into(), Sure::Partial);
        e
    }

    pub fn is_told(&self, n: u32) -> bool {
        is_memory(n as u64) && !self.ke().misc.own_entries.contains(&n)
    }

    pub fn over_entries(&mut self, m: &mut Machine, entries: &[(u64, u32)], at: u64, len: u8, v: u64) -> u64 {
        let mut b = v.to_le_bytes();
        for (entry, n) in entries.iter().filter(|e| self.is_told(e.1)).copied().collect::<Vec<_>>() {
            let e = self.page_entry(m, n as u64);
            for (i, b) in b.iter_mut().enumerate().take(len as usize) {
                let o = (at + i as u64).wrapping_sub(entry);
                if TOLD.iter().any(|t| (t.0 as u64..t.1 as u64).contains(&o)) {
                    *b = e[o as usize]
                }
            }
        }
        u64::from_le_bytes(b)
    }

    pub fn owns_entry(&mut self, m: &mut Machine, entry: u64, n: u32) {
        if self.is_told(n) && self.ke().misc.own_entries.len() < 100_000 {
            let e = self.page_entry(m, n as u64);
            for (a, z) in TOLD {
                self.put(m, entry + a as u64, &e[a as usize..z as usize])
            }
            self.k().misc.own_entries.insert(n);
        }
    }

    fn peek_tables(&mut self, m: &Machine, at: u64, b: &mut [u8]) {
        for (i, b) in b.iter_mut().enumerate() {
            let at = at + i as u64;
            *b = self.pte(m, at & !7).to_le_bytes()[(at & 7) as usize]
        }
    }

    fn entry_of(&mut self, m: &Machine, va: u64, r: &Region) -> u64 {
        if r.prot & (R | W | X) == 0 || r.prot & RESERVED != 0 {
            return 0;
        }
        let frame = self.device_page(r, va).or_else(|| self.frame_of(m, va)).unwrap_or(0);
        let user = va >> 63 == 0;
        frame << 12
            | 0x21
            | (r.prot & W != 0) as u64 * 0x42
            | user as u64 * 4
            | !user as u64 * 0x100
            | (r.prot & X == 0) as u64 * (1 << 63)
    }

    pub fn set_pte(&mut self, m: &mut Machine, at: u64, len: u8, value: u64) -> Result<(), String> {
        let old = self.pte(m, at & !7);
        let new = if len == 8 {
            value
        } else {
            old & !(((1u64 << (8 * len)) - 1) << ((at & 7) * 8)) | value << ((at & 7) * 8)
        };
        let va = ((((at & !7) - PTES) >> 3 << 12) << 16) as i64 >> 16;
        let va = va as u64;
        if (PTES..PTES + (1 << 39)).contains(&va) {
            return Err("it changes a page table that maps the page tables".into());
        }
        if new == old {
            return Ok(());
        }
        let (was, frame) = (old >> 12 & 0xf_ffff_ffff, new >> 12 & 0xf_ffff_ffff);
        let prot =
            if new & 1 == 0 { 0 } else { R | if new & 2 != 0 { W } else { 0 } | if new >> 63 == 0 { X } else { 0 } };
        m.note(format!("the driver changes the page table entry of {va:#x} from {old:#x} to {new:#x}"), Sure::Exact);
        let space = if va >> 63 != 0 { 0 } else { self.space(m) };
        if frame == was || new & 1 == 0 {
            if m.cpu.mem.region(va).is_none() {
                return Err(format!("nothing is mapped at {va:#x}, so there is no page to change"));
            }
            if new & 1 == 0 && self.ke().misc.cleared.len() < 1 << 20 {
                self.k().misc.cleared.insert((space, va >> 12), new);
            } else {
                self.k().misc.cleared.remove(&(space, va >> 12));
            }
            m.cpu.protect(va, PAGE, prot);
            return Ok(());
        }
        self.k().misc.cleared.remove(&(space, va >> 12));
        self.map_frame(m, va, frame, prot).then_some(()).ok_or(format!("physical page {frame:#x} is not in use yet"))
    }

    pub fn set_space(&mut self, m: &mut Machine, table: u64) -> Result<(), String> {
        let want = table & 0x000f_ffff_ffff_f000;
        if want == m.cpu.regs.sys[sys::CR3] & 0x000f_ffff_ffff_f000 {
            return Ok(());
        }
        let all: Vec<(u32, u64)> = self.ke().procs.iter().map(|(p, e)| (*p, *e)).collect();
        let hit = all.iter().find(|(_, e)| {
            self.kget(m, *e, "_EPROCESS", "Pcb.DirectoryTableBase").unwrap_or(0) & 0x000f_ffff_ffff_f000 == want
        });
        let Some((pid, _)) = hit else { return Err(format!("no process has its page table at {want:#x}")) };
        let pid = if *pid == 0 { SYSTEM } else { *pid };
        m.note(
            format!("the driver switches directly to the address space of {} ({pid})", self.process_name(pid)),
            Sure::Exact,
        );
        let n = self.side(m).attached.len();
        self.enter_space(m, pid, 0).map_err(|_| "this process has ended".to_string())?;
        self.side(m).attached.truncate(n);
        self.show_attached(m);
        Ok(())
    }

    fn shared_parts(&mut self, m: &mut Machine, from: u64, len: u64) -> Option<Vec<(u32, u64, u64)>> {
        let (mut at, end) = (from & !(PAGE - 1), end_of(from, len).ok()?);
        let mut out: Vec<(u32, u64, u64)> = vec![];
        while at < end {
            let r = m.cpu.mem.region(at)?.clone();
            let to = r.end.min(end);
            match r.back {
                Back::Shared(o) | Back::Veil(o) => out.push((o, r.off + at - r.start, to - at)),
                Back::Device(_) | Back::Host(_) => return None,
                _ if r.prot & RESERVED != 0 => return None,
                _ => {
                    let n = to - at;
                    if n > m.room() {
                        return None;
                    }
                    let o = m.cpu.mem.new_object(n, None);
                    let mut b = vec![0; n as usize];
                    m.cpu.peek(at, &mut b);
                    m.cpu.object_write(o, 0, &b);
                    let space = if at >> 63 != 0 { 0 } else { self.space(m) };
                    let old = |i: u64| (space, (at >> 12) + i);
                    let had: Vec<(u64, u64)> =
                        (0..n / PAGE).filter_map(|i| Some((i, *self.ke().frames.get(&old(i))?))).collect();
                    m.cpu.map(at, n, r.prot, Back::Shared(o), 0, r.tag, r.base);
                    for (i, f) in had {
                        Arc::make_mut(&mut self.k().frames).remove(&old(i));
                        self.give_frame((u32::MAX, pretend_core::mem::shared_key(o, i)), f, (at >> 12) + i)
                    }
                    out.push((o, 0, n))
                }
            }
            at = to
        }
        Some(out)
    }

    pub fn alias(&mut self, m: &mut Machine, from: u64, len: u64, prot: u8) -> Option<u64> {
        let parts = self.shared_parts(m, from, len)?;
        let all: u64 = parts.iter().map(|p| p.2).sum();
        let at = self.take_area(m, |l| &mut l.ptes, all, prot, PAGE)?;
        self.put_parts(m, at, &parts, prot, 0, at);
        Some(at + (from & 4095))
    }

    fn put_parts(&mut self, m: &mut Machine, to: u64, parts: &[(u32, u64, u64)], prot: u8, t: u32, base: u64) {
        let mut at = to;
        for (o, off, n) in parts {
            m.cpu.map(at, *n, prot, Back::Shared(*o), *off, t, base);
            at = at.wrapping_add(*n)
        }
    }

    fn alias_user(&mut self, m: &mut Machine, from: u64, len: u64, want: u64) -> Result<u64, Out> {
        let parts = self.shared_parts(m, from, len).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        let all: u64 = parts.iter().map(|p| p.2).sum();
        let pid = m.thread().space;
        let (low, top) = self.procs.get(&pid).map_or((0x1_0000, 0x7fff_0000_0000), |p| (p.low, p.top));
        let at = if want != 0 {
            want
        } else {
            m.cpu.mem.find_free(low, top, all, 0x1_0000).ok_or(Out::St(st::NO_MEMORY))?
        };
        let fits = at % PAGE == 0 && at >= low && at.checked_add(all).is_some_and(|end| end <= top);
        if !fits || !m.cpu.mem.is_free(at, all) {
            return Err(Out::St(st::CONFLICTING_ADDRESSES));
        }
        let t = crate::windows::mm::tag(crate::windows::mm::MAP, 4, 4);
        self.put_parts(m, at, &parts, R | W, t, at);
        Ok(at + (from & 4095))
    }

    fn map_frame(&mut self, m: &mut Machine, va: u64, frame: u64, prot: u8) -> bool {
        let Some((space, vpn)) = self.ke().owners.get(&frame).copied() else {
            if !is_memory(frame) {
                self.map_device(m, va, frame << 12, PAGE, prot);
                return true;
            }
            if self.ke().misc.raw == 0 {
                let o = m.cpu.mem.new_object((UPPER + upper_pages()) * PAGE, None);
                self.k().misc.raw = o
            }
            m.cpu.map(va, PAGE, prot, Back::Shared(self.ke().misc.raw), frame * PAGE, 0, va);
            return true;
        };
        let from = vpn << 12;
        let parts = match space {
            0 => self.shared_parts(m, from, PAGE),
            u32::MAX => {
                let (o, i) = object_of(vpn);
                Some(vec![(o, i * PAGE, PAGE)])
            }
            s if s == self.space(m) => self.shared_parts(m, from, PAGE),
            s if m.sys.parked.contains_key(&s) => self.as_space(m, s, |w, m| w.shared_parts(m, from, PAGE)),
            _ => None,
        };
        let Some(parts) = parts else { return false };
        self.put_parts(m, va, &parts, prot, 0, va);
        let key = (u32::MAX, m.cpu.mem.key(va >> 12));
        self.give_frame(key, frame, va >> 12);
        true
    }

    fn map_device(&mut self, m: &mut Machine, va: u64, real: u64, len: u64, prot: u8) {
        m.cpu.map(va, len, prot & !X, Back::Device(DEVICE), real, 0, va)
    }

    fn device_page(&self, r: &Region, va: u64) -> Option<u64> {
        matches!(r.back, Back::Device(DEVICE)).then(|| (r.off + (va & !4095) - r.start) >> 12)
    }

    pub fn device_at(&self, m: &Machine, at: u64) -> Option<u64> {
        let r = m.cpu.mem.region(at)?;
        matches!(r.back, Back::Device(DEVICE)).then(|| r.off + at - r.start)
    }

    pub fn real_of(&mut self, m: &Machine, at: u64) -> Option<u64> {
        if (PTES..PTES + (1 << 39)).contains(&at) {
            let e = self.pte(m, PTES + (at >> 9 & 0x7f_ffff_fff8));
            return (e & 1 != 0).then_some(e & FRAME | at & 4095);
        }
        let r = m.cpu.mem.region(at)?.clone();
        let f = self.device_page(&r, at).or_else(|| self.frame_of(m, at))?;
        Some(f << 12 | at & 4095)
    }

    fn fill_frames(&mut self, m: &mut Machine, mdl: u64) {
        let (_, start, len) = head(m, mdl);
        let first = start & !4095;
        for i in 0..pages(start, len).min(1 << 18) {
            let f = self.real_of(m, first.wrapping_add(i * PAGE)).map_or(0, |r| r >> 12);
            set_field(m, mdl, mdl::HEAD + i * 8, &f.to_le_bytes())
        }
    }
}

pub fn memory() -> [(u64, u64); 3] {
    [LOW, MIDDLE, (UPPER, UPPER + upper_pages())]
}

/// Byte ranges of an _MMPFN that are emulated.
pub const TOLD: [(u32, u32); 3] = [(8, 0x10), (0x18, 0x23), (0x28, 0x30)];
pub fn is_memory(frame: u64) -> bool {
    memory().iter().any(|r| (r.0..r.1).contains(&frame))
}

fn prot_of(p: u32) -> u8 {
    match p & 0xff {
        1 => 0,
        2 | 8 => R,
        4 => R | W,
        0x10 | 0x20 => R | X,
        0x40 | 0x80 => R | W | X,
        _ => R | W,
    }
}

fn valid(w: &mut Windows, m: &Machine, at: u64) -> bool {
    if (PTES..PTES + (1 << 39)).contains(&at) {
        return w.pte(m, PTES + (at >> 9 & 0x7f_ffff_fff8)) & 1 != 0;
    }
    m.cpu.mem.region(at).is_some_and(|r| r.prot & RESERVED == 0 && r.prot & (R | W | X) != 0)
}

fn no_mem() -> Out {
    Out::St(st::INSUFFICIENT_RESOURCES)
}

/// Physically contiguous memory between `low` and `high` that crosses no multiple of `edge`, unless
/// that is 0.
fn contiguous(w: &mut Windows, m: &mut Machine, len: u64, low: u64, high: u64, edge: u64) -> Ans {
    let n = len.div_ceil(PAGE);
    if n == 0 || n > IN_ONE_PIECE || low > high {
        return Ok(0);
    }
    let top = UPPER + upper_pages();
    let areas = [(top - IN_ONE_PIECE, top), (0x400, 0x8000)];
    let (low, high) = (low.div_ceil(PAGE), (high >> 12).saturating_add(1));
    let edge = edge >> 12;
    let find = |w: &Windows| {
        areas.iter().find_map(|(from, to)| {
            let (from, to) = ((*from).max(low), (*to).min(high));
            let mut f = from;
            while f.checked_add(n)? <= to {
                if edge > 1 && f / edge != (f + n - 1) / edge {
                    f = (f / edge + 1) * edge;
                    continue;
                }
                match (f..f + n).rev().find(|f| w.ke().owners.contains_key(f)) {
                    Some(taken) => f = taken + 1,
                    None => return Some(f),
                }
            }
            None
        })
    };
    let Some(first) = find(w) else { return Ok(0) };
    let Some(at) = w.pool(m, (n * PAGE).max(0x1000), CONTIGUOUS, false, true) else { return Ok(0) };
    for i in 0..n {
        w.give_frame((0, (at >> 12) + i), first + i, (at >> 12) + i)
    }
    Ok(at)
}

fn copy_virtual(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (from, to) = (w.pid_at(a[0])?, w.pid_at(a[2])?);
    let len = a[4].min(1 << 30);
    if a[5] as u8 != 0 && (a[1] >> 47 != 0 || a[3] >> 47 != 0) {
        return Err(Out::St(st::ACCESS_VIOLATION));
    }
    if len > m.room() {
        return Err(no_mem());
    }
    let mut b = vec![0; len as usize];
    let read = |w: &mut Windows, m: &mut Machine, pid: u32, b: &mut [u8]| w.inside(m, pid, |_, m| m.cpu.peek(a[1], b));
    let n = read(w, m, from, &mut b);
    let n = w.inside(m, to, |_, m| {
        let mut done = 0;
        for (at, part) in pretend_core::mem::split_pages(a[3], n) {
            if m.cpu.mem.prot(at).is_none_or(|p| p & W == 0) {
                break;
            }
            m.cpu.poke(at, &b[done..done + part]);
            done += part
        }
        done
    });
    if a[6] != 0 {
        m.cpu.poke(a[6], &(n as u64).to_le_bytes());
    }
    if (n as u64) < a[4] {
        Err(Out::St(st::PARTIAL_COPY))
    } else {
        Ok(0)
    }
}

fn copy_memory(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let [to, from, len, flags, done] = a[..5] else { unreachable!() };
    if !matches!(flags as u32, 1 | 2) {
        return Err(Out::St(st::INVALID_PARAMETER_4));
    }
    let len = len.min(1 << 30);
    let mut n = 0;
    while n < len {
        let at = from.wrapping_add(n);
        let part = (PAGE - at % PAGE).min(len - n);
        let mut b = vec![0; part as usize];
        let good = if flags as u32 == 2 && (PTES..PTES + (1 << 39)).contains(&at) {
            let there = w.real_of(m, at).is_some();
            if there {
                w.peek_tables(m, at, &mut b)
            }
            there
        } else if flags as u32 == 2 {
            m.cpu.peek(at, &mut b) == b.len()
        } else {
            w.peek_real(m, at, &mut b)
        };
        if !good {
            break;
        }
        m.cpu.poke(to.wrapping_add(n), &b);
        n += part
    }
    m.cpu.poke(done, &n.to_le_bytes());
    if n < len {
        Err(Out::St(st::PARTIAL_COPY))
    } else {
        Ok(0)
    }
}

impl Windows {
    pub fn peek_real(&mut self, m: &mut Machine, real: u64, b: &mut [u8]) -> bool {
        let frame = real >> 12;
        if !is_memory(frame) {
            return false;
        }
        if let Some(at) = self.table_at(m, frame) {
            self.peek_tables(m, at | real & 4095, b);
            return true;
        }
        if let Some((pid, at)) = self.table_of_other(m, frame) {
            self.as_space(m, pid, |w, m| w.peek_tables(m, at | real & 4095, b));
            if at == TOP_TABLE {
                let own = (frame << 12 | 0x63).to_le_bytes();
                for (i, b) in b.iter_mut().enumerate() {
                    if let Some(o) =
                        ((real & 4095) as usize + i).checked_sub(TOP_TABLE_SELF as usize * 8).filter(|o| *o < 8)
                    {
                        *b = own[o]
                    }
                }
            }
            return true;
        }
        let Some((space, vpn)) = self.ke().owners.get(&frame).copied() else {
            self.say_once(m, "unused physical memory is emulated as empty".into(), Sure::Partial);
            b.fill(0);
            m.cpu.mem.object_read(self.ke().misc.raw, real, b);
            return true;
        };
        if space == u32::MAX {
            let (o, i) = object_of(vpn);
            m.cpu.mem.object_read(o, i * PAGE + (real & 4095), b);
            return true;
        }
        let at = vpn << 12 | real & 4095;
        let n = match space {
            0 => m.cpu.peek(at, b),
            s => self.inside(m, s, |_, m| m.cpu.peek(at, b)),
        };
        if n < b.len() {
            b[n..].fill(0)
        }
        true
    }
}

fn routine(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let name = text(m, a[0])?;
    let at = w.export_of("ntoskrnl.exe", &name, 0).or_else(|| w.export_of("hal.dll", &name, 0));
    Ok(at.unwrap_or(0))
}

fn new_mdl(w: &mut Windows, m: &mut Machine, at: u64, len: u64) -> Option<u64> {
    let n = pages(at, len);
    let size = mdl::HEAD + n * 8;
    let b = w.pool(m, size, tag(b"Mdl "), false, true)?;
    m.cpu.poke(b + mdl::SIZE, &(size as u16).to_le_bytes());
    m.cpu.poke(b + mdl::START, &Bytes::new().u64(at & !4095).u32(len as u32).u32((at & 4095) as u32).0);
    Some(b)
}

fn pages_for(w: &mut Windows, m: &mut Machine, len: u64) -> Ans {
    let Some(len) = len.checked_next_multiple_of(PAGE) else { return Ok(0) };
    if len == 0 || len > m.room() || len > 1 << 31 {
        return Ok(0);
    }
    let Some(at) = w.take_area(m, |l| &mut l.ptes, len, R | W, PAGE) else { return Ok(0) };
    let Some(b) = new_mdl(w, m, at, len) else { return Ok(0) };
    set_flags(m, b, mdl::LOCKED, 0);
    w.k().misc.hidden.insert(b, (at, len));
    m.cpu.poke(b + mdl::START, &[0; 8]);
    for i in 0..len / PAGE {
        let f = w.frame_of(m, at + i * PAGE).unwrap_or(0);
        m.cpu.poke(b + mdl::HEAD + i * 8, &f.to_le_bytes());
    }
    Ok(b)
}

fn source(w: &Windows, m: &Machine, mdl: u64) -> (u64, u64) {
    let (_, start, len) = head(m, mdl);
    match w.ke().misc.hidden.get(&mdl) {
        Some((at, _)) => (at + (start & 4095), len),
        None => (start, len),
    }
}

fn map_locked(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (flags, ..) = head(m, a[0]);
    let (from, len) = source(w, m, a[0]);
    if a[1] as u8 != 0 {
        let at = match w.alias_user(m, from, len, a[3]) {
            Ok(at) => at,
            Err(Out::St(s)) => return w.raise_status(m, s),
            Err(e) => return Err(e),
        };
        return Ok(at);
    }
    if flags & mdl::MAPPED != 0 {
        return Ok(field(m, a[0], mdl::MAPPED_AT, 8));
    }
    let at = if from >> 63 != 0 && !w.ke().misc.hidden.contains_key(&a[0]) {
        w.alias(m, from, len, R | W)
    } else {
        w.alias(m, from, len, R | W)
    };
    let Some(at) = at else { return Ok(0) };
    set_field(m, a[0], mdl::MAPPED_AT, &at.to_le_bytes());
    set_flags(m, a[0], mdl::MAPPED, 0);
    Ok(at)
}

fn end_of(at: u64, len: u64) -> Result<u64, Out> {
    at.checked_add(len.max(1)).and_then(|e| e.checked_next_multiple_of(PAGE)).ok_or(Out::St(st::INVALID_PARAMETER))
}

fn unmap_at(m: &mut Machine, at: u64, len: u64) {
    let from = at & !4095;
    if let Ok(end) = end_of(at, len) {
        m.cpu.unmap(from, end - from)
    }
}

pub fn all_mapped(m: &Machine, start: u64, end: u64, need: u8) -> bool {
    let mut at = start;
    while at < end {
        match m.cpu.mem.region(at).filter(|r| r.prot & RESERVED == 0 && r.prot & need != 0) {
            Some(r) => at = r.end,
            None => return false,
        }
    }
    true
}

/// Locks the pages of an MDL that belong to the current address space. The error is the status that
/// the caller has to raise.
fn lock_pages(w: &mut Windows, m: &mut Machine, mdl: u64, user: bool, write: bool) -> Result<(), u32> {
    let (_, start, len) = head(m, mdl);
    let end = start.checked_add(len).filter(|end| !user || *end <= 1 << 47).ok_or(st::ACCESS_VIOLATION)?;
    if !all_mapped(m, start & !4095, end, if write { W } else { R }) {
        return Err(st::ACCESS_VIOLATION);
    }
    w.fill_frames(m, mdl);
    if start >> 63 == 0 {
        let p = w.ke().procs.get(&m.thread().space).copied().unwrap_or(0);
        set_field(m, mdl, mdl::PROCESS, &p.to_le_bytes());
        w.alias_later(m, mdl, start, len).ok_or(st::INSUFFICIENT_RESOURCES)?
    }
    set_flags(m, mdl, mdl::LOCKED | if write { 0x80 } else { 0 }, 0);
    Ok(())
}

pub const ROWS: Rows = &[
    ("MmGetSystemRoutineAddress", routine),
    ("MmIsAddressValid", |w, m, a| Ok(valid(w, m, a[0]) as u64)),
    ("MmIsNonPagedSystemAddressValid", |w, m, a| Ok((a[0] >> 63 != 0 && valid(w, m, a[0])) as u64)),
    // the kernel derives the table indices from the address, so its upper 16 bits do not count
    ("MmGetPhysicalAddress", |w, m, a| Ok(w.real_of(m, ((a[0] << 16) as i64 >> 16) as u64).unwrap_or(0))),
    ("MmGetVirtualForPhysical", |w, m, a| {
        if let Some(at) = w.table_at(m, a[0] >> 12) {
            return Ok(at | a[0] & 4095);
        }
        let Some((space, vpn)) = w.ke().owners.get(&(a[0] >> 12)).copied() else { return Ok(0) };
        let at = match space {
            0 => vpn,
            u32::MAX => match w.ke().misc.first_at.get(&(a[0] >> 12)) {
                Some(v) if m.cpu.mem.key(*v) == vpn => *v,
                _ => return Ok(0),
            },
            _ => return Ok(0),
        };
        Ok(at << 12 | a[0] & 4095)
    }),
    ("IoAllocateMdl", |w, m, a| {
        let Some(b) = new_mdl(w, m, a[0], a[1] as u32 as u64) else { return Ok(0) };
        if a[4] != 0 {
            if a[2] as u8 != 0 {
                let mut last = peek_n(m, a[4].wrapping_add(8), 8);
                for _ in 0..0x1_0000 {
                    match peek_n(m, last, 8) {
                        0 => break,
                        next => last = next,
                    }
                }
                if last != 0 {
                    set_field(m, last, mdl::NEXT, &b.to_le_bytes())
                }
            } else {
                m.cpu.poke(a[4].wrapping_add(8), &b.to_le_bytes());
            }
        }
        Ok(b)
    }),
    ("IoFreeMdl", |w, m, a| {
        let (flags, _, len) = head(m, a[0]);
        if flags & mdl::MAPPED != 0 && flags & mdl::POOL == 0 {
            let at = field(m, a[0], mdl::MAPPED_AT, 8);
            unmap_at(m, at, len)
        }
        w.k().misc.hidden.remove(&a[0]);
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("MmCreateKernelStack", |w, m, a| {
        let len = if peek_n(m, a[0], 4) & 1 != 0 { 0x1_2000 } else { STACK };
        let used = w.ke().layout.ptes[1] - w.ke().layout.ptes[0];
        let top = if used > 1 << 32 { 0 } else { w.new_stack(m, len).map_or(0, |s| s.1) };
        m.cpu.poke(a[0].wrapping_add(0x18), &Bytes::new().u64(top).u64(0).0);
        Ok((top != 0) as u64)
    }),
    ("MmGrowKernelStackEx", |w, m, a| {
        let e = w.side(m).ethread;
        let get = |w: &Windows, m: &Machine, f: &str| w.kget(m, e, "_ETHREAD", f).unwrap_or(0);
        let (control, limit) = (get(w, m, "Tcb.InitialStack"), get(w, m, "Tcb.StackLimit"));
        let end = peek_n(m, control.wrapping_add(8), 8) & !1;
        let want = a[0].wrapping_sub(a[1]) & !(PAGE - 1);
        if want < end || want > a[0] {
            return Err(Out::St(0xc000_00fd));
        }
        if want < limit {
            w.set(m, e, "_ETHREAD", "Tcb.StackLimit", want)
        }
        Ok(0)
    }),
    ("MmFindDataTableEntryByAddress", |w, _, a| Ok(w.image_at(a[0]).map_or(0, |i| i.entry))),
    ("MmDeleteKernelStack", |w, m, a| {
        let len = if peek_n(m, a[0], 4) & 1 != 0 { 0x1_2000 } else { STACK };
        let top = peek_n(m, a[0].wrapping_add(0x18), 8);
        let from = top.wrapping_sub(len);
        let l = w.ke().layout.ptes;
        if top % PAGE != 0 || from < l[0] || top > l[1] || (from..top).contains(&m.cpu.regs.r[RSP as usize]) {
            return unknown(format!("freeing a kernel stack at {top:#x} that was not created here"));
        }
        m.cpu.unmap(from, len);
        Ok(0)
    }),
    ("IoBuildPartialMdl", |w, m, a| {
        let (flags, start, len) = head(m, a[0]);
        let at = a[2];
        let n = if a[3] as u32 == 0 { start.saturating_add(len).saturating_sub(at) } else { a[3] as u32 as u64 };
        let process = field(m, a[0], mdl::PROCESS, 8);
        set_field(m, a[1], mdl::PROCESS, &process.to_le_bytes());
        set_field(m, a[1], mdl::START, &Bytes::new().u64(at & !4095).u32(n as u32).u32((at & 4095) as u32).0);
        let mapped = field(m, a[0], mdl::MAPPED_AT, 8);
        let has = flags & (mdl::MAPPED | mdl::POOL);
        if has != 0 {
            set_field(m, a[1], mdl::MAPPED_AT, &mapped.wrapping_add(at.wrapping_sub(start)).to_le_bytes())
        }
        set_flags(m, a[1], 0x10 | has & mdl::POOL | if has != 0 { 0x20 } else { 0 }, 0);
        let skip = (at & !4095).wrapping_sub(start & !4095) >> 12;
        for i in 0..pages(at, n).min(1 << 18) {
            let f = field(m, a[0], mdl::HEAD + (skip + i) * 8, 8);
            set_field(m, a[1], mdl::HEAD + i * 8, &f.to_le_bytes())
        }
        if let Some((from, all)) = w.ke().misc.hidden.get(&a[0]).copied() {
            w.k().misc.hidden.insert(a[1], (from.wrapping_add(skip * PAGE), all.saturating_sub(skip * PAGE)));
        }
        Ok(0)
    }),
    ("MmSizeOfMdl", |_, _, a| Ok(mdl::HEAD + pages(a[0], a[1]) * 8)),
    ("MmCreateMdl", |w, m, a| {
        let n = pages(a[1], a[2]);
        let at = if a[0] != 0 { a[0] } else { new_mdl(w, m, a[1], a[2]).unwrap_or(0) };
        if at != 0 {
            m.cpu.poke(at, &[0; 0x30]);
            set_field(m, at, mdl::SIZE, &((mdl::HEAD + n * 8) as u16).to_le_bytes());
            let range = Bytes::new().u64(a[1] & !4095).u32(a[2] as u32).u32((a[1] & 4095) as u32).0;
            set_field(m, at, mdl::START, &range)
        }
        Ok(at)
    }),
    ("MmBuildMdlForNonPagedPool", |w, m, a| {
        w.fill_frames(m, a[0]);
        let (_, start, _) = head(m, a[0]);
        set_field(m, a[0], mdl::MAPPED_AT, &start.to_le_bytes());
        set_flags(m, a[0], mdl::POOL, 0);
        Ok(0)
    }),
    ("MmProbeAndLockPages", |w, m, a| match lock_pages(w, m, a[0], a[1] as u8 != 0, a[2] as u32 != 0) {
        Ok(()) => Ok(0),
        Err(status) => w.raise_status(m, status),
    }),
    ("MmProbeAndLockProcessPages", |w, m, a| {
        let pid = w.pid_at(a[1])?;
        w.enter_space(m, pid, 0)?;
        let locked = lock_pages(w, m, a[0], a[2] as u8 != 0, a[3] as u32 != 0);
        // the handlers of the driver run in its own address space again
        w.detach(m, 0);
        match locked {
            Ok(()) => Ok(0),
            Err(status) => w.raise_status(m, status),
        }
    }),
    ("MmProbeAndLockSelectedPages", |_, _, _| unknown("locking selected pages is not supported")),
    ("MmUnlockPages", |w, m, a| {
        let (flags, _, len) = head(m, a[0]);
        if flags & mdl::MAPPED != 0 && flags & mdl::POOL == 0 {
            let at = field(m, a[0], mdl::MAPPED_AT, 8);
            unmap_at(m, at, len)
        }
        if let Some((at, len)) = w.k().misc.hidden.remove(&a[0]) {
            unmap_at(m, at, len)
        }
        set_flags(m, a[0], 0, mdl::LOCKED | mdl::MAPPED | 0x80);
        Ok(0)
    }),
    ("MmMapLockedPagesSpecifyCache", map_locked),
    ("MmMapLockedPages", |w, m, a| map_locked(w, m, &[a[0], a[1], 1, 0, 0, 0])),
    ("MmUnmapLockedPages", |_, m, a| {
        let (_, _, len) = head(m, a[1]);
        unmap_at(m, a[0], len);
        if a[0] >> 63 != 0 {
            set_flags(m, a[1], 0, mdl::MAPPED | 0x20)
        }
        Ok(0)
    }),
    ("MmPrepareMdlForReuse", |_, m, a| {
        let (flags, _, len) = head(m, a[0]);
        if flags & 0x20 != 0 && flags & mdl::MAPPED != 0 {
            let at = field(m, a[0], mdl::MAPPED_AT, 8);
            unmap_at(m, at, len);
            set_flags(m, a[0], 0, 0x21)
        }
        Ok(0)
    }),
    ("MmProtectMdlSystemAddress", |_, m, a| {
        let (flags, start, len) = head(m, a[0]);
        let at = if flags & mdl::MAPPED != 0 { field(m, a[0], mdl::MAPPED_AT, 8) } else { start };
        let from = at & !4095;
        let end = end_of(at, len)?;
        m.cpu.protect(from, end - from, prot_of(a[1] as u32));
        Ok(0)
    }),
    ("MmProtectDriverSection", |_, _, _| Ok(0)),
    ("MmAllocatePagesForMdl", |w, m, a| pages_for(w, m, a[3])),
    ("MmAllocatePagesForMdlEx", |w, m, a| pages_for(w, m, a[3])),
    ("MmAllocatePartitionNodePagesForMdlEx", |w, m, a| pages_for(w, m, a[3])),
    ("MmAllocateNodePagesForMdlEx", |w, m, a| pages_for(w, m, a[3])),
    ("MmFreePagesFromMdl", |w, m, a| {
        if let Some((at, len)) = w.k().misc.hidden.remove(&a[0]) {
            unmap_at(m, at, len)
        }
        Ok(0)
    }),
    ("MmFreePagesFromMdlEx", |w, m, a| {
        if let Some((at, len)) = w.k().misc.hidden.remove(&a[0]) {
            unmap_at(m, at, len)
        }
        Ok(0)
    }),
    ("MmAllocateContiguousMemory", |w, m, a| contiguous(w, m, a[0], 0, a[1], 0)),
    ("MmAllocateContiguousMemorySpecifyCache", |w, m, a| contiguous(w, m, a[0], a[1], a[2], a[3])),
    ("MmAllocateContiguousMemorySpecifyCacheNode", |w, m, a| contiguous(w, m, a[0], a[1], a[2], a[3])),
    ("MmAllocateContiguousNodeMemory", |w, m, a| contiguous(w, m, a[0], a[1], a[2], a[3])),
    ("MmAllocateContiguousMemoryEx", |w, m, a| {
        let at = contiguous(w, m, peek_n(m, a[0], 8), a[1], a[2], a[3])?;
        m.cpu.poke(a[9], &at.to_le_bytes());
        if at == 0 {
            Err(no_mem())
        } else {
            Ok(0)
        }
    }),
    ("MmFreeContiguousMemory", |w, m, a| {
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("MmFreeContiguousMemorySpecifyCache", |w, m, a| {
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("MmAllocateIndependentPagesEx", |w, m, a| {
        if a[0] == 0 || a[0].div_ceil(PAGE) > PAGES / 2 {
            return Ok(0);
        }
        Ok(w.take_area(m, |l| &mut l.ptes, a[0], R | W, PAGE).unwrap_or(0))
    }),
    ("MmFreeIndependentPages", |_, m, a| {
        if a[0] >> 63 == 0 || m.cpu.mem.region(a[0]).is_none() {
            return unknown(format!("freeing pages at {:#x}, where none are allocated", a[0]));
        }
        unmap_at(m, a[0], a[1]);
        Ok(0)
    }),
    // address, size, PAGE_ protection. Fails for all but these five; code may be writable because
    // memory integrity is off
    ("MmSetPageProtection", |_, m, a| {
        if !matches!(a[2] as u32, 2 | 4 | 0x10 | 0x20 | 0x40) {
            return Ok(0);
        }
        if m.cpu.mem.region(a[0]).is_none() {
            return unknown(format!("changing the protection of pages at {:#x}, where none are mapped", a[0]));
        }
        let from = a[0] & !4095;
        let Ok(end) = end_of(a[0], a[1]) else { return Ok(0) };
        m.cpu.protect(from, end - from, prot_of(a[2] as u32));
        Ok(1)
    }),
    ("MiSetPageProtection", |_, m, a| {
        let prot = match a[2] as u32 {
            0 => 0,
            1 => R,
            2 => X,
            3 => R | X,
            4 => R | W,
            6 => R | W | X,
            n => return unknown(format!("unsupported memory manager protection {n}")),
        };
        let from = a[0] & !4095;
        let end = end_of(a[0], a[1])?;
        m.cpu.protect(from, end - from, prot);
        Ok(0)
    }),
    ("MmAllocateNonCachedMemory", |w, m, a| Ok(w.pool(m, a[0].max(PAGE), tag(b"MmNc"), false, true).unwrap_or(0))),
    ("MmFreeNonCachedMemory", |w, m, a| {
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("MmMapIoSpace", |w, m, a| map_io(w, m, a[0], a[1], R | W)),
    ("MmMapIoSpaceEx", |w, m, a| map_io(w, m, a[0], a[1], prot_of(a[2] as u32))),
    ("MmUnmapIoSpace", |_, m, a| {
        unmap_at(m, a[0], a[1]);
        Ok(0)
    }),
    ("MmMapVideoDisplay", |w, m, a| map_io(w, m, a[0], a[1], R | W)),
    ("MmUnmapVideoDisplay", |_, m, a| {
        unmap_at(m, a[0], a[1]);
        Ok(0)
    }),
    ("MmCopyMemory", copy_memory),
    ("MmCopyVirtualMemory", copy_virtual),
    ("MmGetPhysicalMemoryRanges", |w, m, _| ranges(w, m)),
    ("MmGetPhysicalMemoryRangesEx", |w, m, _| ranges(w, m)),
    ("MmGetPhysicalMemoryRangesEx2", |w, m, _| ranges(w, m)),
    ("MmQuerySystemSize", |_, _, _| Ok(2)),
    ("MmIsThisAnNtAsSystem", |_, _, _| Ok(0)),
    ("MmIsDriverVerifying", |_, _, _| Ok(0)),
    ("MmIsDriverVerifyingByAddress", |_, _, _| Ok(0)),
    ("MmIsDriverSuspectForVerifier", |_, _, _| Ok(0)),
    ("MmIsVerifierEnabled", |_, m, a| {
        m.cpu.poke(a[0], &[0; 4]);
        Err(Out::St(st::NOT_SUPPORTED))
    }),
    ("MmLockPagableDataSection", |_, _, a| Ok(a[0])),
    ("MmLockPagableSectionByHandle", |_, _, _| Ok(0)),
    ("MmUnlockPagableImageSection", |_, _, _| Ok(0)),
    ("MmPageEntireDriver", |w, _, a| Ok(w.image_at(a[0]).map_or(0, |i| i.base))),
    ("MmResetDriverPaging", |_, _, _| Ok(0)),
    ("MmAdvanceMdl", |_, _, _| unknown("advancing the start of an MDL is not supported")),
    ("MmBadPointer", |_, _, _| unknown("this export is a variable, not a function")),
    ("MmAllocateMappingAddress", |w, m, a| {
        let Some(len) = a[0].checked_next_multiple_of(PAGE).filter(|l| *l != 0) else { return Ok(0) };
        Ok(w.take_area(m, |l| &mut l.ptes, len, RESERVED, PAGE).unwrap_or(0))
    }),
    ("MmAllocateMappingAddressEx", |w, m, a| {
        let Some(len) = a[0].checked_next_multiple_of(PAGE).filter(|l| *l != 0) else { return Ok(0) };
        Ok(w.take_area(m, |l| &mut l.ptes, len, RESERVED, PAGE).unwrap_or(0))
    }),
    ("MmFreeMappingAddress", |_, m, a| {
        if let Some(r) = m.cpu.mem.region(a[0]).cloned() {
            m.cpu.unmap(r.start, r.end - r.start)
        }
        Ok(0)
    }),
    ("MmMapLockedPagesWithReservedMapping", |w, m, a| {
        let (from, len) = source(w, m, a[2]);
        let Some(parts) = w.shared_parts(m, from, len) else { return Ok(0) };
        let to = a[0] & !4095;
        if end_of(to, parts.iter().map(|p| p.2).sum()).is_err() {
            return Ok(0);
        }
        w.put_parts(m, to, &parts, R | W, 0, to);
        let at = to + (from & 4095);
        set_field(m, a[2], mdl::MAPPED_AT, &at.to_le_bytes());
        set_flags(m, a[2], mdl::MAPPED, 0);
        Ok(at)
    }),
    ("MmUnmapReservedMapping", |_, m, a| {
        let (_, start, len) = head(m, a[2]);
        let from = a[0] & !4095;
        m.cpu.map(from, pages(start, len) * PAGE, RESERVED, Back::Zero, 0, 0, from);
        set_flags(m, a[2], 0, mdl::MAPPED);
        Ok(0)
    }),
    ("MmSecureVirtualMemory", |_, _, a| Ok(a[0] | 1)),
    ("MmSecureVirtualMemoryEx", |_, _, a| Ok(a[0] | 1)),
    ("MmUnsecureVirtualMemory", |_, _, _| Ok(0)),
    ("MmFlushImageSection", |_, _, _| Ok(1)),
    ("MmDoesFileHaveUserWritableReferences", |_, _, _| Ok(0)),
    ("MmCanFileBeTruncated", |_, _, _| Ok(1)),
    ("MmForceSectionClosed", |_, _, _| Ok(1)),
    ("MmSetAddressRangeModified", |_, _, _| Ok(1)),
    ("MmIsRecursiveIoFault", |_, _, _| Ok(0)),
    ("MmIsFileSectionActive", |_, _, _| Ok(0)),
    ("MmSetPermanentCacheAttribute", |_, _, _| Ok(0)),
    ("MmAddPhysicalMemory", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("MmRemovePhysicalMemory", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("MmAddVerifierThunks", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("MmAddVerifierSpecialThunks", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("MmGetCacheAttribute", |_, m, a| {
        m.cpu.poke(a[1], &1u32.to_le_bytes());
        Ok(0)
    }),
    ("MmMapUserAddressesToPage", |_, _, _| Ok(0)),
    ("MmCreateSection", create_section),
    ("MmMapViewInSystemSpace", |w, m, a| map_view(w, m, a[0], a[1], a[2], 0)),
    ("MmMapViewInSessionSpace", |w, m, a| map_view(w, m, a[0], a[1], a[2], 0)),
    ("MmMapViewInSystemSpaceEx", |w, m, a| {
        let off = peek_n(m, a[3], 8);
        map_view(w, m, a[0], a[1], a[2], off)
    }),
    ("MmUnmapViewInSystemSpace", unmap_view),
    ("MmUnmapViewInSessionSpace", unmap_view),
];

fn unmap_view(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let Some(r) = m.cpu.mem.region(a[0]).cloned() else { return Err(Out::St(st::NOT_MAPPED_VIEW)) };
    let base = r.base;
    w.k().misc.images_take.remove(&base);
    let mut at = base;
    while let Some(r) = m.cpu.mem.region(at).filter(|r| r.base == base).cloned() {
        m.cpu.unmap(r.start, r.end - r.start);
        at = r.end
    }
    Ok(0)
}

fn create_section(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let file = match (a[6], a[7]) {
        (0, 0) => None,
        (0, fo) => Some(w.number_of(fo).ok_or(Out::Unknown("a section for an unknown file object".into()))?),
        (h, _) => Some(w.driver_handle(m, h)?.obj),
    };
    let room = w.pool(m, 16, tag(b"MmSc"), false, true).ok_or(no_mem())?;
    m.cpu.poke(room, &[0; 16]);
    let own = file.map_or(0, |id| w.give_handle(m, id, 0x1f_01ff, true));
    let mut args = [0; ARGS];
    args[..7].copy_from_slice(&[room, a[1] as u32 as u64, a[2], a[3], a[4] as u32 as u64, a[5] as u32 as u64, own]);
    let r = w.system_call(m, "ZwCreateSection", &args);
    let h = peek_n(m, room, 8);
    w.free_pool(m, room);
    if own != 0 {
        w.close_any(m, own)?;
    }
    let s = r?;
    if s >> 30 & 3 == 3 {
        return Ok(s);
    }
    let id = w.driver_handle(m, h)?.obj;
    let at = w.show_object(m, id);
    if let Some(at) = at {
        w.add_ref(m, at, 1);
    }
    w.close_any(m, h)?;
    m.cpu.poke(a[0], &at.ok_or(no_mem())?.to_le_bytes());
    Ok(s)
}

fn map_view(w: &mut Windows, m: &mut Machine, sect: u64, to: u64, size: u64, off: u64) -> Ans {
    let Some(id) = w.number_of(sect) else { return unknown("an unknown section object") };
    let Some(crate::windows::obj::Ob::Section(s)) = w.ob(id) else { return Err(Out::St(st::OBJECT_TYPE_MISMATCH)) };
    let s = s.clone();
    let s = w.section_copied(m, id, &s);
    if let (Some(node), Some(_)) = (s.file(), &s.image) {
        let path = s.path.clone().unwrap_or_default();
        let i = w.map_kernel(m, node, &path, 0, false)?;
        let x = Arc::make_mut(&mut w.k().images).remove(i);
        m.cpu.poke(to, &x.base.to_le_bytes());
        m.cpu.poke(size, &x.size.to_le_bytes());
        return Ok(0);
    }
    let off = off & !(PAGE - 1);
    let len = match peek_n(m, size, 8) {
        0 => s.size.saturating_sub(off),
        n => n,
    };
    let len = len.checked_next_multiple_of(PAGE).ok_or(Out::St(st::INVALID_VIEW_SIZE))?;
    if s.object == 0 || len == 0 || len > 1 << 32 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if off.checked_add(len).is_none_or(|end| end > s.size.next_multiple_of(PAGE)) {
        return Err(Out::St(st::INVALID_VIEW_SIZE));
    }
    let at = w.take_area(m, |l| &mut l.ptes, len, R | W, PAGE).ok_or(no_mem())?;
    m.cpu.map(at, len, R | W, Back::Shared(s.object), off, 0, at);
    m.cpu.poke(to, &at.to_le_bytes());
    m.cpu.poke(size, &len.to_le_bytes());
    Ok(0)
}

fn map_io(w: &mut Windows, m: &mut Machine, real: u64, len: u64, prot: u8) -> Ans {
    // a physical address has at most 52 bits
    if len == 0 || len > 1 << 30 || real.checked_add(len).is_none_or(|end| end > 1 << 52) {
        return Ok(0);
    }
    let (first, n) = (real >> 12, pages(real, len));
    let Some(at) = w.take_area(m, |l| &mut l.ptes, n * PAGE, prot, PAGE) else { return Ok(0) };
    for i in 0..n {
        if !w.map_frame(m, at + i * PAGE, first + i, prot) {
            return Ok(0);
        }
    }
    if let Some(b) = misc::firmware_at(w, m, real & !4095, n * PAGE) {
        m.cpu.map(at, n * PAGE, prot, Back::Zero, 0, 0, at);
        m.cpu.poke(at, &b);
    }
    Ok(at + (real & 4095))
}

fn ranges(w: &mut Windows, m: &mut Machine) -> Ans {
    let at = w.pool(m, 64, tag(b"hPmM"), false, true).unwrap_or(0);
    let all = memory();
    let b = all.iter().fold(Bytes::new(), |b, (a, z)| b.u64(a << 12).u64((z - a) << 12)).0;
    m.cpu.poke(at, &b);
    Ok(at)
}

impl Windows {
    pub fn lock_mdl(&mut self, m: &mut Machine, at: u64, write: bool) -> Result<(), Out> {
        let (_, start, len) = head(m, at);
        self.fill_frames(m, at);
        let pid = m.thread().space;
        let p = self.ke().procs.get(&pid).copied().unwrap_or(0);
        set_field(m, at, mdl::PROCESS, &p.to_le_bytes());
        self.alias_later(m, at, start, len).ok_or(no_mem())?;
        set_flags(m, at, mdl::LOCKED | if write { 0x80 } else { 0 }, 0);
        Ok(())
    }

    fn alias_later(&mut self, m: &mut Machine, mdl: u64, start: u64, len: u64) -> Option<()> {
        let at = self.alias(m, start, len, R | W)?;
        self.k().misc.hidden.insert(mdl, (at & !4095, pages(start, len) * PAGE));
        Some(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::machine::Os;
    use crate::world::World;
    use pretend_core::mem::Mem;

    const AT: u64 = 0x10_0000;
    const LAST: u64 = !0xfff;
    const OBJECT: u64 = 0xffff_8000_1234_5680;

    fn memory() -> Mem {
        let mut mem = Mem::new();
        (mem.wide, mem.guarded) = (true, true);
        mem
    }

    pub(in crate::kernel) fn machine() -> (Windows, Machine) {
        let (mut w, m) = (Windows::default(), Machine::new(memory(), Os::Bare, World::new(true)));
        w.ke = Some(Arc::new(Kernel { layout: Arc::new(Layout::new(1)), ..Default::default() }));
        (w, m)
    }

    fn call(w: &mut Windows, m: &mut Machine, name: &str, a: &[u64]) -> Ans {
        let mut all = [0; ARGS];
        all[..a.len()].copy_from_slice(a);
        ROWS.iter().find(|r| r.0 == name).unwrap().1(w, m, &all)
    }

    #[test]
    fn sizes_and_addresses_at_the_end_of_memory() {
        let (mut w, mut m) = machine();
        for (name, a, want) in [
            ("MmAllocatePagesForMdl", [0, !0, 0, !0], 0),
            ("MmAllocatePagesForMdlEx", [0, !0, 0, !0], 0),
            ("MmMapIoSpace", [LAST, 0x1000, 0, 0], 0),
            ("MmSizeOfMdl", [0xfff, 2, 0, 0], 0x40),
            ("MmSizeOfMdl", [0, !0, 0, 0], 0x30),
            ("MmBuildMdlForNonPagedPool", [!3, 0, 0, 0], 0),
            ("MmUnlockPages", [!3, 0, 0, 0], 0),
            ("IoFreeMdl", [!3, 0, 0, 0], 0),
        ] {
            assert_eq!(call(&mut w, &mut m, name, &a).ok(), Some(want), "{name}")
        }
        assert!(w.alias(&mut m, LAST, 0x1000, R).is_none());
        let mdl = new_mdl(&mut w, &mut m, LAST, 0x1000).unwrap();
        assert_eq!(lock_pages(&mut w, &mut m, mdl, false, false), Err(st::ACCESS_VIOLATION));
        assert_eq!(head(&m, mdl).0 & mdl::LOCKED, 0)
    }

    #[test]
    fn views_stay_inside_of_their_place() {
        let (mut w, mut m) = machine();
        m.cpu.map(AT, 0x2000, R | W, Back::Zero, 0, 0, AT);
        for want in [LAST, AT + 0x1_0010, 1 << 47] {
            let r = w.alias_user(&mut m, AT, 0x2000, want);
            assert!(matches!(r, Err(Out::St(st::CONFLICTING_ADDRESSES))), "{want:x}")
        }
        assert_eq!(w.alias_user(&mut m, AT + 8, 0x1000, AT + 0x1_0000).ok(), Some(AT + 0x1_0008));
        let mdl = new_mdl(&mut w, &mut m, AT, 0x1000).unwrap();
        assert_eq!(call(&mut w, &mut m, "MmMapLockedPagesWithReservedMapping", &[LAST, 0, mdl]).ok(), Some(0))
    }

    #[test]
    fn a_view_of_a_section_ends_with_it() {
        let (mut w, mut m) = machine();
        m.cpu.map(AT, 0x1000, R | W, Back::Zero, 0, 0, AT);
        let object = m.cpu.mem.new_object(0x3000, None);
        let s =
            crate::windows::mm::Sect { size: 0x3000, prot: 4, flags: 0, object, node: None, path: None, image: None };
        let id = w.new_obj(crate::windows::obj::Ob::Section(Arc::new(s)));
        Arc::make_mut(&mut w.k().things).insert(OBJECT, ob::Thing::Ob(id));
        let mut view = |size: u64, off: u64| {
            m.cpu.poke(AT, &Bytes::new().u64(0).u64(size).u64(off).0);
            let r = call(&mut w, &mut m, "MmMapViewInSystemSpaceEx", &[OBJECT, AT, AT + 8, AT + 16]);
            match r {
                Ok(_) => Ok(peek_n(&m, AT + 8, 8)),
                Err(Out::St(s)) => Err(s),
                Err(_) => Err(0),
            }
        };
        assert_eq!(view(0, 0x1000), Ok(0x2000));
        assert_eq!(view(0x2ff0, 0), Ok(0x3000));
        for (size, off) in [(0x3000, 0x1000), (!0, 0), (0x1000, LAST)] {
            assert_eq!(view(size, off), Err(st::INVALID_VIEW_SIZE), "{size:x} {off:x}")
        }
    }

    #[test]
    fn a_view_of_a_program_shows_what_its_section_holds() {
        use crate::vfs::{Data, Kind, Node};
        let (mut w, mut m) = machine();
        m.cpu.map(AT, 0x1000, R | W, Back::Zero, 0, 0, AT);
        let node = m.sys.world.files.put("/C:/a.sys", Node::file(crate::pe::tests::small(64), 0x20)).unwrap();
        let s = w.image_section(&mut m, node, r"\Device\HarddiskVolume3\a.sys").ok().unwrap();
        let id = w.new_obj(crate::windows::obj::Ob::Section(s));
        Arc::make_mut(&mut w.k().things).insert(OBJECT, ob::Thing::Ob(id));
        m.sys.world.files.get_mut(node).unwrap().kind = Kind::File(Data::Whole(Arc::new(vec![1; 5000])));
        assert_eq!(call(&mut w, &mut m, "MmMapViewInSystemSpace", &[OBJECT, AT, AT + 8]).ok(), Some(0));
        assert_eq!(peek_n(&m, peek_n(&m, AT, 8), 2), 0x5a4d)
    }

    #[test]
    fn pages_of_another_process_are_locked() {
        const START: u64 = AT + 0xff0;
        let (mut w, mut m) = machine();
        let mut other = memory();
        other.map_zero(AT, 0x2000, R | W);
        m.add_memory(8, other);
        m.in_space(8, |m| m.cpu.poke(START, b"in two pages of it"));
        Arc::make_mut(&mut w.k().things).insert(OBJECT, ob::Thing::Process(8));
        Arc::make_mut(&mut w.k().procs).insert(8, OBJECT);

        let mdl = new_mdl(&mut w, &mut m, START, 18).unwrap();
        assert_eq!(lock_pages(&mut w, &mut m, mdl, true, true), Err(st::ACCESS_VIOLATION));
        assert_eq!(call(&mut w, &mut m, "MmProbeAndLockProcessPages", &[mdl, OBJECT, 1, 1]).ok(), Some(0));
        assert_eq!((m.thread().space, w.side(&m).attached.len()), (1, 0));
        assert_eq!((head(&m, mdl).0, field(&m, mdl, mdl::PROCESS, 8)), (mdl::LOCKED | 0x80, OBJECT));

        let at = call(&mut w, &mut m, "MmMapLockedPages", &[mdl, 0]).ok().unwrap();
        let mut b = [0; 18];
        assert_eq!((m.cpu.peek(at, &mut b), &b), (18, b"in two pages of it"));
        m.cpu.poke(at, b"by");
        let mut b = [0; 6];
        m.in_space(8, |m| m.cpu.peek(START, &mut b));
        assert_eq!(&b, b"by two");

        let mdl = new_mdl(&mut w, &mut m, AT + 0x1000, 0x2000).unwrap();
        assert!(matches!(call(&mut w, &mut m, "MmProbeAndLockProcessPages", &[mdl, OBJECT, 0, 0]), Err(Out::Set)));
        assert_eq!((m.thread().space, w.side(&m).attached.len()), (1, 0))
    }
}
