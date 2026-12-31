//! Virtual memory and sections. The tag of a memory region holds what Windows tracks for its pages:
//! type, protection, and the protection at allocation.

use super::*;
use crate::pe::{self, Bad, Pe};
use crate::vfs::Id;
use pretend_core::file::File;
use pretend_core::mem::{self, Back, Region, PAGE};
use pretend_keep::Keep;
use std::fmt::Write;

pub const CALLS: &[(&str, Call)] = &[
    ("AllocateVirtualMemory", |w, m, a| {
        allocate(w, m, a[0], a[1], a[3], a[4] as u32, a[5] as u32, a[2], Bounds::default())
    }),
    ("AllocateVirtualMemoryEx", allocate_ex),
    ("FreeVirtualMemory", free),
    ("ProtectVirtualMemory", protect),
    ("QueryVirtualMemory", query),
    // a no-op on x86, where Windows does not even check the handle
    ("FlushInstructionCache", |_, _, _| Ok(st::SUCCESS)),
    ("FlushProcessWriteBuffers", |_, _, _| Ok(st::SUCCESS)),
    ("SetInformationVirtualMemory", set_info),
    ("GetWriteWatch", get_writes),
    ("ResetWriteWatch", |w, m, a| {
        let pid = w.process(m, a[0], 8)?;
        let (from, to) = (a[1] & !(PAGE - 1), a[1].saturating_add(a[2]));
        w.inside(m, pid, |_, m| {
            let v =
                m.cpu.mem.writes(from, to, usize::MAX).filter(|_| a[2] != 0).ok_or(Out::St(st::INVALID_PARAMETER_1))?;
            m.cpu.mem.forget_writes(v.into_iter());
            m.cpu.flush_writes();
            Ok(st::SUCCESS)
        })
    }),
];

pub const NOACCESS: u32 = 1;
pub const READONLY: u32 = 2;
pub const READWRITE: u32 = 4;
pub const WRITECOPY: u32 = 8;
pub const EXECUTE: u32 = 0x10;
pub const EXECUTE_READ: u32 = 0x20;
pub const EXECUTE_READWRITE: u32 = 0x40;
pub const EXECUTE_WRITECOPY: u32 = 0x80;
pub const GUARD: u32 = 0x100;

pub const COMMIT: u32 = 0x1000;
pub const RESERVE: u32 = 0x2000;
const WATCHED: u32 = 0x20_0000;
/// `MEM_RESERVE_PLACEHOLDER` and `MEM_REPLACE_PLACEHOLDER`.
const HOLD: u32 = 0x4_0000;
pub const FILL: u32 = 0x4000;
const FREE: u32 = 0x10000;
pub const PRIVATE: u32 = 0x20000;
const MAPPED: u32 = 0x40000;
const IMAGE: u32 = 0x100_0000;
pub const TOP_DOWN: u32 = 0x10_0000;

pub const SEC_FILE: u32 = 0x80_0000;
pub const SEC_IMAGE: u32 = 0x100_0000;
pub const SEC_RESERVE: u32 = 0x400_0000;
pub const SEC_COMMIT: u32 = 0x800_0000;

pub const GRAIN: u64 = 0x10000;
pub const MOST: u64 = 24 << 30;

pub fn prot_text(p: u32) -> String {
    let mut s = match p & 0xff {
        NOACCESS => "none".to_string(),
        READONLY => "r".into(),
        READWRITE => "rw".into(),
        WRITECOPY => "rw copy".into(),
        EXECUTE => "x".into(),
        EXECUTE_READ => "rx".into(),
        EXECUTE_READWRITE => "rwx".into(),
        EXECUTE_WRITECOPY => "rwx copy".into(),
        _ => return format!("{p:#x}"),
    };
    if p & GUARD != 0 {
        s += " guard"
    }
    if p & !0x1ff != 0 {
        let _ = write!(s, " {:#x}", p & !0x1ff);
    }
    s
}

fn core_prot(p: u32) -> u8 {
    let r = match p & 0xff {
        READONLY => mem::R,
        READWRITE | WRITECOPY => mem::R | mem::W,
        EXECUTE | EXECUTE_READ => mem::R | mem::X,
        EXECUTE_READWRITE | EXECUTE_WRITECOPY => mem::R | mem::W | mem::X,
        _ => 0,
    };
    r | if p & GUARD != 0 { mem::GUARD } else { 0 }
}

pub fn valid_prot(p: u32) -> bool {
    let kind = p & 0xff;
    let more = p & 0x700;
    kind.count_ones() == 1 && p & !0xe000_07ff == 0 && (more == 0 || kind != NOACCESS && more.count_ones() == 1)
}

pub const PRIV: u32 = 0;
pub const MAP: u32 = 1;
const IMG: u32 = 2;
pub fn tag(kind: u32, prot: u32, alloc: u32) -> u32 {
    kind | (prot & 0x7ff) << 2 | (alloc & 0x7ff) << 13
}

fn tag_prot(t: u32) -> u32 {
    t >> 2 & 0x7ff
}

fn tag_alloc(t: u32) -> u32 {
    t >> 13 & 0x7ff
}

fn retagged(t: u32, prot: u32) -> u32 {
    tag(t & 3, prot, tag_alloc(t)) | t & FILLED
}

pub const PLACE: u32 = 1 << 24;
pub const FILLED: u32 = 1 << 25;
pub fn reserved(r: &Region) -> bool {
    r.prot & mem::RESERVED != 0
}

#[derive(Clone, Keep)]
pub struct Image {
    pub pe: Arc<Pe>,
    /// The file as it was when the section was made.
    pub from: Arc<Vec<u8>>,
    /// A file with this content, once that of the section is deleted or holds something else.
    pub copy: Option<Id>,
}

#[derive(Clone, Keep)]
pub struct Placed {
    pub base: u64,
    pub pe: Arc<Pe>,
    bytes: File,
    pub takes: u64,
    from: Arc<Vec<u8>>,
}

#[derive(Keep)]
pub struct Sect {
    pub size: u64,
    pub prot: u32,
    pub flags: u32,
    pub object: u32,
    pub node: Option<Id>,
    pub path: Option<Arc<str>>,
    pub image: Option<Image>,
}

impl Sect {
    /// The file that holds what the section shows.
    pub fn file(&self) -> Option<Id> {
        self.image.as_ref().and_then(|i| i.copy).or(self.node)
    }
}

impl Windows {
    pub fn process(&self, m: &Machine, h: u64, access: u32) -> Result<u32, Out> {
        let o = self.need(m, h, "Process", access)?;
        let pid = kind_of!(self, o, Ob::Process(p) => *p)?;
        match self.procs.get(&pid) {
            Some(p) if p.exit.is_none() || access == 0 || access & 0x1400 != 0 => Ok(pid),
            _ => Err(Out::St(st::PROCESS_IS_TERMINATING)),
        }
    }

    fn room(&self, pid: u32, base: u64, limit: u64) -> (u64, u64) {
        let p = &self.procs[&pid];
        let limit = if p.bits == 32 && base == 0 && limit == u64::MAX { p.far } else { limit };
        (p.low, p.top.min(limit))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn alloc_at(
        &mut self,
        m: &mut Machine,
        pid: u32,
        base: u64,
        size: u64,
        kind: u32,
        prot: u32,
        limit: u64,
    ) -> Result<(u64, u64), Out> {
        let (low, top) = self.room(pid, base, limit);
        let up = |v: u64| v.checked_next_multiple_of(PAGE);
        if kind & RESERVE != 0 || base == 0 {
            let start = base / GRAIN * GRAIN;
            let end = base.checked_add(size).and_then(up).ok_or(Out::St(st::INVALID_PARAMETER_4))?;
            let len = end - start;
            if len > top {
                return Err(Out::St(st::NO_MEMORY));
            }
            let at = if base != 0 {
                if end > top || start < GRAIN {
                    return Err(Out::St(st::INVALID_PARAMETER_2));
                }
                if !m.cpu.mem.is_free(start, len) {
                    return Err(Out::St(st::CONFLICTING_ADDRESSES));
                }
                start
            } else if kind & TOP_DOWN != 0 {
                m.cpu.mem.find_free_down(GRAIN, top, len, GRAIN).ok_or(Out::St(st::NO_MEMORY))?
            } else {
                find_up(&m.cpu.mem, low, top, len, GRAIN).ok_or(Out::St(st::NO_MEMORY))?
            };
            if kind & COMMIT != 0 && len > MOST {
                return Err(Out::St(st::COMMITMENT_LIMIT));
            }
            let (now, rights) = if kind & COMMIT != 0 { (prot, core_prot(prot)) } else { (0, mem::RESERVED) };
            m.cpu.map(at, len, rights, Back::Zero, 0, tag(PRIV, now, prot), at);
            return Ok((at, len));
        }
        let start = base / PAGE * PAGE;
        let end = base.checked_add(size).and_then(up).ok_or(Out::St(st::INVALID_PARAMETER_4))?;
        if end - start > MOST {
            return Err(Out::St(st::COMMITMENT_LIMIT));
        }
        let parts = self.one_allocation(m, start, end)?;
        if parts[0].tag & 3 == IMG || parts[0].tag & PLACE != 0 {
            return Err(Out::St(st::CONFLICTING_ADDRESSES));
        }
        let shared = parts.iter().find_map(|r| match r.back {
            Back::Shared(o) if reserved(r) => Some((o, r.off + start - r.start)),
            _ => None,
        });
        self.apply(m, &parts, start, end, prot);
        if let Some((object, from)) = shared {
            self.give_pages(m, object, [from, from + (end - start)])
        }
        Ok((start, end - start))
    }

    fn give_pages(&mut self, m: &mut Machine, object: u32, pages: [u64; 2]) {
        Arc::make_mut(&mut self.given).entry(object).or_default().push(pages);
        let of = |v: &View| v.sect.object == object && v.sect.flags & SEC_RESERVE != 0;
        let views: Vec<(u32, u64)> =
            self.procs.iter().flat_map(|(pid, p)| p.views.iter().filter(|x| of(x.1)).map(|x| (*pid, *x.0))).collect();
        for (pid, at) in views {
            self.inside(m, pid, |_, m| given_in(m, at, &[pages]))
        }
    }

    fn unlock_pages(&mut self, pid: u32, start: u64, end: u64) {
        let Some(p) = self.procs.get_mut(&pid).filter(|p| !p.locked.is_empty()) else { return };
        Arc::make_mut(&mut p.locked).retain(|k| !(start / PAGE..end / PAGE).contains(k))
    }

    fn one_allocation(&self, m: &Machine, start: u64, end: u64) -> Result<Vec<Region>, Out> {
        let mut parts: Vec<Region> = vec![];
        let mut at = start;
        while at < end {
            let r = m.cpu.mem.region(at).ok_or(Out::St(st::CONFLICTING_ADDRESSES))?;
            if parts.first().is_some_and(|p| p.base != r.base) {
                return Err(Out::St(st::CONFLICTING_ADDRESSES));
            }
            at = r.end;
            parts.push(r.clone())
        }
        if parts.is_empty() {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        Ok(parts)
    }

    fn apply(&self, m: &mut Machine, parts: &[Region], start: u64, end: u64, prot: u32) {
        m.cpu.protect(start, end - start, core_prot(prot));
        for r in parts {
            let (from, to) = (r.start.max(start), r.end.min(end));
            // a shared image page becomes private to the process
            if let (Back::Shared(o), WRITECOPY | EXECUTE_WRITECOPY, IMG) = (&r.back, prot & 0xff, r.tag & 3) {
                if let Some((f, _)) = m.cpu.mem.object_file(*o) {
                    m.cpu.map(from, to - from, core_prot(prot), Back::File(f), r.off + (from - r.start), r.tag, r.base)
                }
            }
            m.cpu.mem.retag(from, to - from, retagged(r.tag, prot), r.base)
        }
    }

    pub fn image_section(&mut self, m: &mut Machine, node: Id, path: &str) -> Result<Arc<Sect>, Out> {
        let d = m.file_whole(node).ok_or(Out::St(st::INVALID_FILE_FOR_SECTION))?;
        let pe = match self.images.get(&node).filter(|x| Arc::ptr_eq(&x.from, &d)) {
            Some(x) => x.pe.clone(),
            None => {
                let pe = Pe::read(&d).map_err(|b| match b {
                    Bad::NotMz => st::INVALID_IMAGE_NOT_MZ,
                    Bad::NotPe => st::INVALID_IMAGE_PROTECT,
                    Bad::Format | Bad::Short | Bad::Machine(_) => st::INVALID_IMAGE_FORMAT,
                })?;
                Arc::new(pe)
            }
        };
        if pe.sections.iter().any(common) && !self.mapped(node, true) {
            let gone: Vec<_> = self.commons.iter().filter(|c| c.0 .0 == node).map(|c| *c.0).collect();
            for k in gone {
                let o = Arc::make_mut(&mut self.commons).remove(&k).unwrap();
                m.cpu.mem.object_resize(o, 0)
            }
        }
        let size = pe.span() as u64;
        Ok(Arc::new(Sect {
            size,
            prot: EXECUTE_WRITECOPY,
            flags: SEC_IMAGE | SEC_FILE,
            object: 0,
            node: Some(node),
            path: Some(path.into()),
            image: Some(Image { pe, from: d, copy: None }),
        }))
    }

    pub fn place(&mut self, m: &mut Machine, s: &Sect) -> Result<Placed, Out> {
        let (Some(node), Some(i)) = (s.file(), &s.image) else { return Err(Out::St(st::INVALID_PARAMETER)) };
        let d = i.from.clone();
        // a copy has the address that its file was given
        let files = [Some(node), s.node];
        let known = files.iter().flatten().filter_map(|n| self.images.get(n)).find(|x| Arc::ptr_eq(&x.from, &d));
        if let Some(p) = known {
            return Ok(p.clone());
        }
        let pe = &i.pe;
        let much = |m: &mut Machine| {
            let name = s.path.as_deref().unwrap_or("a library").to_string();
            m.note(
                format!("{name} needs more memory than this session allows, --memory raises the limit"),
                Sure::Partial,
            );
            Out::St(st::NO_MEMORY)
        };
        let mut bytes = pe.image(&d, m.room()).ok_or_else(|| much(m))?;
        let mut base = pe.base;
        if pe.il_only() {
            base = (0x10 + (pe.time as u64 ^ pe.size as u64 >> 12) % 0xf0) * GRAIN
        } else if pe.dll_flags & 0x40 != 0 && (pe.is_dll() || !m.sys.world.preferred) && pe.moves_well(&bytes) {
            // one row of addresses per kind of image, with gaps as on a real system; 32-bit code
            // jumps into wow64cpu.dll, so it has to be reachable from there
            let near = s.path.as_ref().is_some_and(|p| p.to_ascii_lowercase().ends_with(r"\system32\wow64cpu.dll"));
            let row = (pe.bits == 64 && !near) as usize * 2 + pe.is_dll() as usize;
            let gap = GRAIN * (1 + (pe.time as u64 ^ pe.size as u64 >> 12) % 23);
            let below = self.next_image[row].checked_sub(pe.span() as u64 + gap).map(|at| at / GRAIN * GRAIN);
            // an image that no longer fits into its row stays at its preferred address
            if let Some(at) = below.filter(|at| *at >= GRAIN) {
                base = at;
                self.next_image[row] = at;
                if !pe.relocate(&mut bytes, base) {
                    return Err(much(m));
                }
            }
        }
        if !m.keep(bytes.takes(), || self.keeps()) {
            return Err(much(m));
        }
        let p = Placed { base, takes: bytes.takes(), bytes: bytes.file(), pe: pe.clone(), from: d };
        Arc::make_mut(&mut self.images).insert(node, p.clone());
        Ok(p)
    }

    fn common(&mut self, m: &mut Machine, pid: u32, node: Id, place: &Placed) -> Back {
        let key = (node, self.session(pid));
        let o = self.commons.get(&key).copied().unwrap_or_else(|| {
            let o = m.cpu.mem.new_object(place.pe.span() as u64, Some(place.bytes.clone()));
            Arc::make_mut(&mut self.commons).insert(key, o);
            o
        });
        Back::Shared(o)
    }

    pub fn map_image(
        &mut self,
        m: &mut Machine,
        pid: u32,
        s: &Arc<Sect>,
        want: u64,
        limit: u64,
    ) -> Result<(u64, bool), Out> {
        let place = self.place(m, s)?;
        let pe = s.image.as_ref().unwrap().pe.clone();
        let len = pe.span() as u64;
        let (low, top) = (self.procs[&pid].low, self.procs[&pid].top.min(limit));
        let free = |m: &Machine, at: u64| {
            at >= GRAIN && at.checked_add(len).is_some_and(|end| end <= top) && m.cpu.mem.is_free(at, len)
        };
        let base = if want != 0 {
            if !free(m, want / GRAIN * GRAIN) {
                return Err(Out::St(st::CONFLICTING_ADDRESSES));
            }
            want / GRAIN * GRAIN
        } else if free(m, place.base) {
            place.base
        } else {
            let at = find_up(&m.cpu.mem, low, top, len, GRAIN);
            at.ok_or(Out::St(st::NO_MEMORY))?
        };
        let shared = pe.sections.iter().any(common).then(|| self.common(m, pid, s.file().unwrap(), &place));
        let back = Back::File(place.bytes);
        let mut put = |rva: u32, len: u32, prot: u32, back: &Back| {
            let (rights, now) = if prot == 0 { (mem::RESERVED, 0) } else { (core_prot(prot), prot) };
            let t = tag(IMG, now, EXECUTE_WRITECOPY);
            m.cpu.map(base + rva as u64, len as u64, rights, back.clone(), rva as u64, t, base)
        };
        if pe.flat() {
            put(0, pe.span(), EXECUTE_WRITECOPY, &back)
        } else {
            let mut at = pe.header_size.max(1).next_multiple_of(pe::PAGE).min(pe.span());
            put(0, at, READONLY, &back);
            for x in &pe.sections {
                if x.rva > at {
                    put(at, x.rva - at, 0, &back)
                }
                let end = x.rva.saturating_add(x.span()).min(pe.span());
                let flags = if pe.il_only() { x.flags & !pe::S_EXEC } else { x.flags };
                let shared = shared.as_ref().filter(|_| common(x));
                // only sections that are file-backed and not shared are copied on write
                let prot = match section_prot(flags) {
                    WRITECOPY if x.file == 0 || shared.is_some() => READWRITE,
                    EXECUTE_WRITECOPY if x.file == 0 || shared.is_some() => EXECUTE_READWRITE,
                    p => p,
                };
                put(x.rva, end.saturating_sub(x.rva), prot, shared.unwrap_or(&back));
                at = end.max(at)
            }
            put(at, pe.span().saturating_sub(at), 0, &back);
        }
        self.add_view(m, pid, base, len, s.clone());
        Ok((base, base != if pe.il_only() { pe.base } else { place.base }))
    }

    fn add_view(&mut self, m: &mut Machine, pid: u32, base: u64, size: u64, sect: Arc<Sect>) {
        let path = sect.path.clone();
        if let (Some(p), Some(_)) = (&path, &sect.image) {
            m.event(What::Module { name: self.dos_path(p).into(), base, size });
            self.tell_drivers(m, crate::kernel::news::Fact::Image { pid, path: p.clone(), base, size })
        }
        let p = self.procs.get_mut(&pid).unwrap();
        Arc::make_mut(&mut p.views).insert(base, View { size, sect, path });
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_data(
        &mut self,
        m: &mut Machine,
        pid: u32,
        s: &Arc<Sect>,
        want: u64,
        off: u64,
        len: u64,
        prot: u32,
        kind: u32,
        limit: u64,
    ) -> Result<(u64, u64), Out> {
        let grain = if kind & FILL != 0 { PAGE } else { GRAIN };
        if !off.is_multiple_of(grain) || !want.is_multiple_of(grain) {
            return Err(Out::St(st::MAPPED_ALIGNMENT));
        }
        let end = s.size.next_multiple_of(PAGE);
        let len = if len == 0 {
            end.saturating_sub(off)
        } else {
            len.checked_next_multiple_of(PAGE).ok_or(Out::St(st::INVALID_VIEW_SIZE))?
        };
        if len == 0 || off.checked_add(len).is_none_or(|e| e > end) {
            return Err(Out::St(st::INVALID_VIEW_SIZE));
        }
        if !allows(s.prot, prot) {
            return Err(Out::St(st::SECTION_PROTECTION));
        }
        let (low, top) = self.room(pid, want, limit);
        let mem = &m.cpu.mem;
        let at = if want != 0 {
            if want.checked_add(len).is_none_or(|end| end > top) || !mem.is_free(want, len) {
                return Err(Out::St(st::CONFLICTING_ADDRESSES));
            }
            want
        } else if kind & TOP_DOWN != 0 {
            mem.find_free_down(GRAIN, top, len, GRAIN).ok_or(Out::St(st::NO_MEMORY))?
        } else {
            find_up(mem, low, top, len, GRAIN).ok_or(Out::St(st::NO_MEMORY))?
        };
        let copy = matches!(prot & 0xff, WRITECOPY | EXECUTE_WRITECOPY);
        let back = if copy {
            let (f, pages) = m.cpu.mem.object_file(s.object).ok_or(Out::St(st::INVALID_PARAMETER))?;
            m.may_write(pages * PAGE)?;
            Back::File(f)
        } else {
            Back::Shared(s.object)
        };
        let later = s.flags & SEC_RESERVE != 0;
        let (rights, now) = if later { (mem::RESERVED, 0) } else { (core_prot(prot), prot) };
        m.cpu.map(at, len, rights, back, off, tag(MAP, now, prot), at);
        if let Some(all) = self.given.get(&s.object).filter(|_| later) {
            given_in(m, at, all)
        }
        self.add_view(m, pid, at, len, s.clone());
        Ok((at, len))
    }

    pub fn system_file(&mut self, m: &mut Machine, pid: u32, data: Arc<Vec<u8>>, node: Id, path: &str) -> u64 {
        let size = data.len() as u64;
        let at = system_data(self, m, pid, data, size);
        if at != 0 {
            let s = Sect {
                size,
                prot: READONLY,
                flags: SEC_FILE,
                object: 0,
                node: Some(node),
                path: Some(path.into()),
                image: None,
            };
            self.add_view(m, pid, at, size.next_multiple_of(PAGE), Arc::new(s))
        }
        at
    }
}

fn given_in(m: &mut Machine, at: u64, pages: &[[u64; 2]]) {
    let Some(first) = m.cpu.mem.region(at).map(|r| r.off) else { return };
    for [from, to] in pages {
        let mut next = at + from.saturating_sub(first);
        while let Some(r) = m.cpu.mem.region(next).filter(|r| r.base == at && r.off < *to).cloned() {
            next = r.end;
            let (a, b) = (r.off.max(*from), (r.off + (r.end - r.start)).min(*to));
            if reserved(&r) && a < b {
                commit(m, r.start + (a - r.off), r.start + (b - r.off), tag_alloc(r.tag))
            }
        }
    }
}

pub fn system_page(m: &mut Machine, at: u64, object: u32) {
    m.cpu.map(at, PAGE, mem::R, Back::Shared(object), 0, tag(PRIV, READONLY, READONLY), at)
}

pub fn system_data(w: &Windows, m: &mut Machine, pid: u32, data: Arc<Vec<u8>>, len: u64) -> u64 {
    let p = &w.procs[&pid];
    let len = len.next_multiple_of(PAGE);
    let at = find_up(&m.cpu.mem, p.low, p.top, len, GRAIN).unwrap_or(0);
    if at != 0 {
        m.cpu.map(at, len, mem::R, Back::File(data.into()), 0, tag(MAP, READONLY, READONLY), at)
    }
    at
}

pub fn reserve(m: &mut Machine, at: u64, len: u64) {
    m.cpu.map(at, len, mem::RESERVED, Back::Zero, 0, tag(PRIV, 0, READWRITE), at)
}

pub fn commit(m: &mut Machine, from: u64, to: u64, prot: u32) {
    m.cpu.protect(from, to - from, core_prot(prot));
    retag_pages(m, from, to, prot)
}

pub fn decommit(m: &mut Machine, from: u64, to: u64) {
    m.cpu.mem.drop_pages(from, to);
    m.cpu.protect(from, to - from, mem::RESERVED);
    retag_pages(m, from, to, 0)
}

fn retag_pages(m: &mut Machine, from: u64, to: u64, prot: u32) {
    let mut at = from;
    while let Some(r) = m.cpu.mem.region(at).filter(|_| at < to).cloned() {
        let end = r.end.min(to);
        m.cpu.mem.retag(at, end - at, retagged(r.tag, prot), r.base);
        at = end
    }
}

pub fn unguard(m: &mut Machine, page: u64) {
    if let Some(r) = m.cpu.mem.region(page) {
        let prot = tag_prot(r.tag) & !GUARD;
        commit(m, page, page + PAGE, prot)
    }
}

fn common(x: &pe::Section) -> bool {
    x.flags & pe::S_SHARED != 0 && x.flags & pe::S_WRITE != 0
}

fn section_prot(flags: u32) -> u32 {
    let (x, r, w) = (flags & pe::S_EXEC != 0, flags & pe::S_READ != 0, flags & pe::S_WRITE != 0);
    match (x, w, r) {
        (false, false, false) => NOACCESS,
        (false, false, true) => READONLY,
        (false, true, _) => WRITECOPY,
        (true, false, false) => EXECUTE,
        (true, false, true) => EXECUTE_READ,
        (true, true, _) => EXECUTE_WRITECOPY,
    }
}

fn allows(have: u32, want: u32) -> bool {
    let (h, w) = (have & 0xff, want & 0xff);
    let write = matches!(w, READWRITE | EXECUTE_READWRITE);
    let run = w >= EXECUTE;
    (!write || matches!(h, READWRITE | EXECUTE_READWRITE)) && (!run || h >= EXECUTE)
}

fn find_up(mem: &mem::Mem, low: u64, top: u64, len: u64, align: u64) -> Option<u64> {
    let down = (low >> 20 & 0xff) * GRAIN + 0x40_0000;
    [low, down, GRAIN].into_iter().filter(|from| *from < top).find_map(|from| mem.find_free(from, top, len, align))
}

/// Limit on regions per process. Windows itself is only limited by memory.
const MOST_PARTS: usize = 1 << 17;
pub fn room(m: &Machine) -> Result<(), Out> {
    if m.cpu.mem.parts() < MOST_PARTS {
        Ok(())
    } else {
        Err(Out::St(st::NO_MEMORY))
    }
}

pub fn zero_bits(v: u64) -> Result<u64, Out> {
    match v {
        0 => Ok(u64::MAX),
        1..=21 => Ok(1 << (32 - v)),
        22..=31 => Err(Out::St(st::INVALID_PARAMETER_3)),
        v => Ok((1u64 << (64 - v.leading_zeros()).min(63)).max(GRAIN)),
    }
}

pub fn fits_below(size: u64, limit: u64) -> Result<(), Out> {
    let size = size.checked_next_multiple_of(PAGE).unwrap_or(u64::MAX);
    match limit {
        l if l > 1 << 32 => Ok(()),
        l if size.saturating_add(PAGE) >= l => Err(Out::St(st::INVALID_PARAMETER)),
        l if size.saturating_add(GRAIN) >= l => Err(Out::St(st::CONFLICTING_ADDRESSES)),
        _ => Ok(()),
    }
}

const LARGE: u32 = 0x2000_0000;
const PHYSICAL: u32 = 0x40_0000;

#[allow(clippy::too_many_arguments)]
fn allocate(
    w: &mut Windows,
    m: &mut Machine,
    h: u64,
    base_at: u64,
    size_at: u64,
    kind: u32,
    prot: u32,
    zero: u64,
    b: Bounds,
) -> R {
    let (base, size) = (m.cpu.read_u64(base_at)?, m.cpu.read_u64(size_at)?);
    m.cpu.probe_write(base_at, 8)?;
    m.cpu.probe_write(size_at, 8)?;
    let pid = w.process(m, h, 8)?;
    w.new_code(m, pid, prot)?;
    let limit = zero_bits(zero)?;
    if size == 0 || size > w.procs[&pid].top {
        return Err(Out::St(st::INVALID_PARAMETER_4));
    }
    if kind & !(COMMIT | RESERVE | TOP_DOWN | 0x8_0000 | WATCHED | LARGE | PHYSICAL | HOLD | FILL | 0x100_0000) != 0 {
        return Err(Out::St(st::INVALID_PARAMETER_5));
    }
    if !valid_prot(prot) || matches!(prot & 0xff, WRITECOPY | EXECUTE_WRITECOPY) {
        return Err(Out::St(st::INVALID_PAGE_PROTECTION));
    }
    if kind & 0x108_0000 != 0 {
        // MEM_RESET and MEM_RESET_UNDO only state whether the content is still needed
        let end = base.checked_add(size).ok_or(Out::St(st::INVALID_PARAMETER_4))?;
        return w.inside(m, pid, |w, m| w.one_allocation(m, base / PAGE * PAGE, end).map(|_| st::SUCCESS));
    }
    if kind & LARGE != 0 {
        return Err(Out::St(st::PRIVILEGE_NOT_HELD));
    }
    // an AWE window; allocating the physical pages for it needs a privilege that no account has
    if kind & PHYSICAL != 0 && (kind & !TOP_DOWN != PHYSICAL | RESERVE || prot != READWRITE) {
        return Err(Out::St(st::INVALID_PARAMETER_5));
    }
    if kind & (COMMIT | RESERVE) == 0 || kind & WATCHED != 0 && kind & RESERVE == 0 {
        return Err(Out::St(st::INVALID_PARAMETER_5));
    }
    if base == 0 {
        fits_below(size, limit)?
    }
    let bare = kind & !TOP_DOWN;
    if kind & HOLD != 0 && (bare != HOLD | RESERVE || prot != NOACCESS)
        || kind & FILL != 0 && (kind & RESERVE == 0 || base == 0)
    {
        return Err(Out::St(st::INVALID_PARAMETER_5));
    }
    let more = match () {
        _ if kind & COMMIT == 0 => 0,
        _ if kind & RESERVE != 0 || base == 0 => size.next_multiple_of(PAGE),
        _ => w.inside(m, pid, |_, m| not_committed(m, base / PAGE * PAGE, base.saturating_add(size))),
    };
    w.may_commit(m, pid, more)?;
    let (at, len) = w.inside(m, pid, |w, m| {
        room(m)?;
        if kind & FILL != 0 {
            let r = place(m, base, size)?;
            let now = if kind & COMMIT != 0 { prot & 0x7ff } else { 0 };
            let rights = if kind & COMMIT != 0 { core_prot(prot) } else { mem::RESERVED };
            m.cpu.unmap(r.start, r.end - r.start);
            m.cpu.map(r.start, r.end - r.start, rights, Back::Zero, 0, tag(PRIV, now, prot) | FILLED, r.start);
            return Ok((r.start, r.end - r.start));
        }
        let base = choose(w, m, pid, b, base, size, kind & TOP_DOWN != 0)?;
        let r = w.alloc_at(m, pid, base, size, kind, prot & 0x7ff, limit)?;
        if kind & WATCHED != 0 {
            m.cpu.mem.count_writes(r.0, r.1)
        }
        if kind & HOLD != 0 {
            m.cpu.mem.retag(r.0, r.1, tag(PRIV, 0, NOACCESS) | PLACE, r.0)
        }
        Ok::<_, Out>(r)
    })?;
    m.cpu.write_u64(base_at, at)?;
    m.cpu.write_u64(size_at, len)?;
    if pid != m.pid() {
        m.event(What::Process {
            text: format!("memory in process {pid}: {at:#x}, {len:#x} bytes, {}", prot_text(prot)).into(),
        })
    }
    Ok(st::SUCCESS)
}

fn not_committed(m: &Machine, start: u64, end: u64) -> u64 {
    let mut at = start;
    let mut sum = 0;
    while let Some(r) = m.cpu.mem.region(at).filter(|_| at < end) {
        if reserved(r) {
            sum += r.end.min(end).next_multiple_of(PAGE) - at
        }
        at = r.end
    }
    sum
}

pub fn place(m: &Machine, base: u64, size: u64) -> Result<Region, Out> {
    let r = m.cpu.mem.region(base).filter(|r| r.tag & PLACE != 0 && r.start == base && r.end - r.start == size);
    r.cloned().ok_or(Out::St(st::CONFLICTING_ADDRESSES))
}

fn join_places(m: &mut Machine, start: u64, end: u64) -> Result<(u64, u64), Out> {
    let (mut at, mut n) = (start, 0);
    while at < end {
        let r = m.cpu.mem.region(at).filter(|r| r.tag & PLACE != 0 && r.start == at && r.end <= end);
        at = r.ok_or(Out::St(st::CONFLICTING_ADDRESSES))?.end;
        n += 1
    }
    if n < 2 {
        return Err(Out::St(st::CONFLICTING_ADDRESSES));
    }
    m.cpu.mem.retag(start, end - start, tag(PRIV, 0, NOACCESS) | PLACE, start);
    Ok((start, end - start))
}

fn cut_place(m: &mut Machine, start: u64, end: u64) -> Result<(u64, u64), Out> {
    let r = m.cpu.mem.region(start).cloned().ok_or(Out::St(st::MEMORY_NOT_ALLOCATED))?;
    let mut last = r.end;
    while let Some(n) = m.cpu.mem.region(last).filter(|n| n.base == r.base) {
        last = n.end
    }
    if r.tag & (PLACE | FILLED) == 0 || r.tag & PLACE != 0 && (r.start, r.end) == (start, end) {
        return Err(Out::St(st::CONFLICTING_ADDRESSES));
    }
    if end > last {
        return Err(Out::St(st::INVALID_PARAMETER_4));
    }
    let mut at = end;
    while let Some(n) = m.cpu.mem.region(at).filter(|n| n.base == r.base).cloned() {
        m.cpu.mem.retag(at, n.end - at, n.tag, end);
        at = n.end
    }
    m.cpu.unmap(start, end - start);
    m.cpu.map(start, end - start, mem::RESERVED, Back::Zero, 0, tag(PRIV, 0, NOACCESS) | PLACE, start);
    Ok((start, end - start))
}

#[derive(Clone, Copy, Default, PartialEq)]
pub struct Bounds {
    pub low: u64,
    pub high: u64,
    pub align: u64,
}

pub fn extended(m: &mut Machine, at: u64, count: u64) -> Result<Bounds, Out> {
    let mut b = Bounds::default();
    let mut seen = 0u32;
    let wrong = Err(Out::St(st::INVALID_PARAMETER));
    if count as u32 > 16 {
        return wrong;
    }
    for i in 0..count as u32 as u64 {
        let kind = m.cpu.read_u64(at + i * 16)? as u8;
        let v = m.cpu.read_u64(at + i * 16 + 8)?;
        if seen >> kind.min(31) & 1 != 0 {
            return wrong;
        }
        seen |= 1 << kind.min(31);
        match kind {
            1 => {
                b = Bounds { low: m.cpu.read_u64(v)?, high: m.cpu.read_u64(v + 8)?, align: m.cpu.read_u64(v + 16)? };
                if b.high != 0 {
                    b.high = b.high.wrapping_add(1);
                    if b.high % PAGE != 0 || b.high <= b.low {
                        return wrong;
                    }
                }
                if b.align != 0 && (!b.align.is_power_of_two() || b.align < GRAIN)
                    || !b.low.is_multiple_of(b.align.max(GRAIN))
                {
                    return wrong;
                }
            }
            2 | 3 | 5 => {}
            _ => return wrong,
        }
    }
    Ok(b)
}

pub fn choose(w: &Windows, m: &Machine, pid: u32, b: Bounds, base: u64, size: u64, down: bool) -> Result<u64, Out> {
    if b == Bounds::default() {
        return Ok(base);
    }
    let (low, top) = w.room(pid, 0, u64::MAX);
    let len = size.checked_next_multiple_of(PAGE).ok_or(Out::St(st::INVALID_PARAMETER))?;
    let end = if b.high == 0 { top } else { b.high };
    if base != 0 || end > w.procs[&pid].top || b.low.checked_add(len).is_none_or(|e| e > end) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let (mem, align, from) = (&m.cpu.mem, b.align.max(GRAIN), b.low.max(GRAIN));
    let at = if down {
        mem.find_free_down(from, end, len, align)
    } else if b.low == 0 {
        find_up(mem, low, end, len, align)
    } else {
        mem.find_free(from, end, len, align)
    };
    at.ok_or(Out::St(st::NO_MEMORY))
}

fn allocate_ex(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let b = extended(m, a[5], a[6])?;
    allocate(w, m, a[0], a[1], a[2], a[3] as u32, a[4] as u32, 0, b)
}

fn get_writes(w: &mut Windows, m: &mut Machine, a: &[u64; 18]) -> R {
    let pid = w.process(m, a[0], 8)?;
    if a[1] & !1 != 0 {
        return Err(Out::St(st::INVALID_PARAMETER_2));
    }
    let most = m.cpu.read_u64(a[5])?;
    if most == 0 {
        return Err(Out::St(st::INVALID_PARAMETER_5));
    }
    let (from, to) = (a[2] & !(PAGE - 1), a[2].saturating_add(a[3]));
    let v = w.inside(m, pid, |_, m| {
        let v = m.cpu.mem.writes(from, to, most.min(1 << 20) as usize).filter(|_| a[3] != 0)?;
        if a[1] & 1 != 0 {
            m.cpu.mem.forget_writes(v.iter().copied());
            m.cpu.flush_writes()
        }
        Some(v)
    });
    let v = v.ok_or(Out::St(st::INVALID_PARAMETER_1))?;
    let b: Vec<u8> = v.iter().flat_map(|p| p.to_le_bytes()).collect();
    m.cpu.write(a[4], &b)?;
    m.cpu.write_u64(a[5], v.len() as u64)?;
    m.cpu.write_u32(a[6], PAGE as u32)?;
    Ok(st::SUCCESS)
}

fn free(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let kind = a[3] as u32;
    let (base, size) = (m.cpu.read_u64(a[1])?, m.cpu.read_u64(a[2])?);
    m.cpu.probe_write(a[1], 8)?;
    m.cpu.probe_write(a[2], 8)?;
    let pid = w.process(m, a[0], 8)?;
    if kind & !0xc003 != 0 || (kind & 0xc000).count_ones() != 1 || !matches!(kind & 0x4003, 0..=2 | 0x4000) {
        return Err(Out::St(st::INVALID_PARAMETER_4));
    }
    let release = kind & 0x8000 != 0;
    if kind & 3 != 0 && size == 0 {
        return Err(Out::St(st::INVALID_PARAMETER_3));
    }
    let (at, len) = w.inside(m, pid, |w, m| {
        let start = base / PAGE * PAGE;
        let r = m.cpu.mem.region(start).cloned().ok_or(Out::St(st::MEMORY_NOT_ALLOCATED))?;
        if r.tag & 3 != PRIV {
            return Err(Out::St(st::UNABLE_TO_DELETE_SECTION));
        }
        let mut end = base
            .checked_add(size)
            .and_then(|e| e.checked_next_multiple_of(PAGE))
            .ok_or(Out::St(st::INVALID_PARAMETER_3))?;
        match kind & 3 {
            1 => return join_places(m, start, end),
            2 => return room(m).and_then(|_| cut_place(m, start, end)),
            _ => {}
        }
        if size == 0 {
            if start != r.base {
                return Err(Out::St(st::FREE_VM_NOT_AT_BASE));
            }
            end = r.end;
            while let Some(n) = m.cpu.mem.region(end).filter(|n| n.base == r.base) {
                end = n.end
            }
        }
        let parts = w.one_allocation(m, start, end).map_err(|_| Out::St(st::UNABLE_TO_FREE_VM))?;
        w.unlock_pages(pid, start, end);
        if release {
            m.cpu.unmap(start, end - start);
            let mut at = end;
            while let Some(n) = m.cpu.mem.region(at).filter(|n| n.base == r.base).cloned() {
                m.cpu.mem.retag(n.start, n.end - n.start, n.tag, end);
                at = n.end
            }
        } else {
            room(m)?;
            m.cpu.mem.drop_pages(start, end);
            m.cpu.protect(start, end - start, mem::RESERVED);
            for r in parts {
                let (from, to) = (r.start.max(start), r.end.min(end));
                m.cpu.mem.retag(from, to - from, retagged(r.tag, 0), r.base)
            }
        }
        Ok((start, end - start))
    })?;
    m.cpu.write_u64(a[1], at)?;
    m.cpu.write_u64(a[2], len)?;
    Ok(st::SUCCESS)
}

fn protect(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, base_at, size_at, prot, old_at, ..] = *a;
    let (base, size, prot) = (m.cpu.read_u64(base_at)?, m.cpu.read_u64(size_at)?, prot as u32);
    for (at, n) in [(base_at, 8), (size_at, 8), (old_at, 4)] {
        m.cpu.probe_write(at, n)?;
    }
    if !valid_prot(prot) {
        return Err(Out::St(st::INVALID_PAGE_PROTECTION));
    }
    let pid = w.process(m, h, 8)?;
    if size == 0 {
        return Err(Out::St(st::INVALID_PARAMETER_3));
    }
    let start = base / PAGE * PAGE;
    let end = base
        .checked_add(size)
        .and_then(|e| e.checked_next_multiple_of(PAGE))
        .ok_or(Out::St(st::INVALID_PARAMETER_3))?;
    let old = w.inside(m, pid, |w, m| {
        room(m)?;
        let parts = w.one_allocation(m, start, end)?;
        if parts.iter().any(reserved) {
            return Err(Out::St(st::NOT_COMMITTED));
        }
        let mut new = prot & 0x7ff;
        if core_prot(new) & mem::W != 0 || !parts.iter().all(|r| tag_prot(r.tag) & 0xf0 != 0) {
            w.new_code(m, pid, new)?
        }
        match parts[0].tag & 3 {
            IMG => {
                new = match new & 0xff {
                    READWRITE => new & !0xff | WRITECOPY,
                    EXECUTE_READWRITE => new & !0xff | EXECUTE_WRITECOPY,
                    _ => new,
                }
            }
            MAP => {
                let view = w.procs[&pid].views.get(&parts[0].base);
                if view.is_some_and(|v| !allows(v.sect.prot, new)) {
                    return Err(Out::St(st::SECTION_PROTECTION));
                }
            }
            _ if matches!(new & 0xff, WRITECOPY | EXECUTE_WRITECOPY) => {
                return Err(Out::St(st::INVALID_PAGE_PROTECTION))
            }
            _ => {}
        }
        let old = prot_at(&m.cpu.mem, &parts[0], start);
        w.apply(m, &parts, start, end, new);
        Ok(old)
    })?;
    m.cpu.write_u64(base_at, start)?;
    m.cpu.write_u64(size_at, end - start)?;
    m.cpu.write_u32(old_at, old)?;
    Ok(st::SUCCESS)
}

struct Span {
    start: u64,
    end: u64,
    base: u64,
    state: u32,
    prot: u32,
    alloc: u32,
    kind: u32,
}

/// The pages from `at` on that look the same. The search ends at `limit`.
fn span(w: &Windows, m: &Machine, pid: u32, at: u64, limit: u64) -> Span {
    let at = at / PAGE * PAGE;
    let mem = &m.cpu.mem;
    let Some(r) = mem.region(at) else {
        let end = mem.region_from(at).map_or(w.procs[&pid].top, |r| r.start).max(at.saturating_add(PAGE));
        return Span { start: at, end, base: 0, state: FREE, prot: NOACCESS, alloc: 0, kind: 0 };
    };
    let same = |n: &&Region| n.base == r.base && n.tag == r.tag && n.prot == r.prot;
    let mut end = r.end;
    while let Some(n) = mem.region(end).filter(|n| end < limit && same(n)) {
        end = n.end
    }
    let prot = prot_at(mem, r, at);
    if copied(r) {
        end = same_until(mem, at, end.min(limit))
    }
    let kind = [PRIVATE, MAPPED, IMAGE, 0][(r.tag & 3) as usize];
    let state = if reserved(r) { RESERVE } else { COMMIT };
    Span { start: at, end, base: r.base, state, prot, alloc: tag_alloc(r.tag), kind }
}

/// The end of the pages from `at` on that are all written or all unwritten. A view can have far more
/// pages than were ever used, so unused ones are skipped at once.
fn same_until(mem: &mem::Mem, at: u64, end: u64) -> u64 {
    let wrote = mem.written(at);
    let mut to = at + PAGE;
    while to < end {
        let next = if wrote { Some((to, to + PAGE)) } else { mem.next_used(to, end, 1 << 20) };
        let Some((from, until)) = next else { return end };
        if let Some(page) = (from..until).step_by(PAGE as usize).find(|page| mem.written(*page) != wrote) {
            return page;
        }
        to = until.next_multiple_of(PAGE)
    }
    to
}

fn copied(r: &mem::Region) -> bool {
    matches!(tag_prot(r.tag) & 0xff, WRITECOPY | EXECUTE_WRITECOPY)
}

fn prot_at(mem: &mem::Mem, r: &mem::Region, at: u64) -> u32 {
    let p = tag_prot(r.tag);
    match p & 0xff {
        WRITECOPY if mem.written(at) => p ^ WRITECOPY ^ READWRITE,
        EXECUTE_WRITECOPY if mem.written(at) => p ^ EXECUTE_WRITECOPY ^ EXECUTE_READWRITE,
        _ => p,
    }
}

fn query(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, at, class, buf, size, needed, ..] = *a;
    let class = class as u32;
    let right = match class {
        9 | 10 | 15.. => return Err(Out::St(st::INVALID_INFO_CLASS)),
        12 => return Err(Out::St(st::INVALID_PARAMETER)),
        13 => return Err(Out::St(st::NOT_SUPPORTED)),
        1 | 4 | 11 => 0x400,
        _ => 0x1000,
    };
    let pid = w.process(m, h, right)?;
    if at >= w.procs[&pid].top.max(pretend_core::mem::TOP - GRAIN) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let done = |m: &mut Machine, b: &[u8]| -> R {
        if (size as usize) < b.len() {
            return Err(Out::St(st::INFO_LENGTH_MISMATCH));
        }
        m.cpu.write(buf, b)?;
        if needed != 0 {
            m.cpu.write_u64(needed, b.len() as u64)?;
        }
        Ok(st::SUCCESS)
    };
    match class {
        0 | 8 => {
            let s = w.inside(m, pid, |w, m| span(w, m, pid, at, u64::MAX));
            let b = Bytes::new().u64(s.start).u64(s.base).u32(s.alloc).u32(0).u64(s.end - s.start);
            done(m, &b.u32(s.state).u32(s.prot).u32(s.kind).u32(0).0)
        }
        1 => {
            if size < 8 {
                return Err(Out::St(st::INFO_LENGTH_MISMATCH));
            }
            let list = working_set(w, m, pid);
            m.cpu.write_u64(buf, list.len() as u64)?;
            done(m, &list.iter().fold(Bytes::new().u64(list.len() as u64), |b, e| b.u64(*e)).0)
        }
        2 => {
            let v = view_of(w, m, pid, at).ok_or(Out::St(st::INVALID_ADDRESS))?;
            let path = v.1.path.ok_or(Out::St(st::FILE_INVALID))?;
            let path = w.path_now(m, v.1.sect.node, &path);
            let t = to_wide(&path);
            let n = t.len() as u16;
            if size & !1 == 18 + 2 * root::VOLUME.len() as u64 {
                return Err(Out::St(st::OBJECT_PATH_INVALID));
            }
            if needed != 0 {
                m.cpu.write_u64(needed, 18 + n as u64)?;
            }
            if size < 18 + n as u64 {
                return Err(Out::St(if size < 16 { st::INFO_LENGTH_MISMATCH } else { st::BUFFER_OVERFLOW }));
            }
            let text = buf.wrapping_add(16);
            m.cpu.write(buf, &Bytes::new().u16(n).u16(n + 2).u32(0).u64(text).raw(&t).u16(0).0)?;
            Ok(st::SUCCESS)
        }
        3 | 7 => {
            let r = w.inside(m, pid, |_, m| {
                let r = m.cpu.mem.region(at).cloned()?;
                let (mut end, mut commit) = (r.base, 0);
                while let Some(n) = m.cpu.mem.region(end).filter(|n| n.base == r.base) {
                    commit += if reserved(n) { 0 } else { n.end - n.start };
                    end = n.end
                }
                Some((r, end, commit))
            });
            let (r, end, commit) = r.ok_or(Out::St(st::INVALID_ADDRESS))?;
            let kind = match r.tag & 3 {
                k if class == 3 => [PRIVATE, MAPPED, IMAGE, 0][k as usize],
                PRIV => 1,
                MAP if view_of(w, m, pid, at).is_some_and(|v| v.1.sect.node.is_none()) => 8,
                MAP => 2,
                _ => 4,
            };
            let b = Bytes::new()
                .u64(r.base)
                .u32(tag_alloc(r.tag))
                .u32(kind)
                .u64(end - r.base)
                .u64(commit)
                .u64(0)
                .u64(0xffff_ffff)
                .0;
            let n = if class == 3 && size < 0x30 { 24 } else { b.len() };
            done(m, &b[..n])
        }
        4 => {
            // for each address: valid bit, share count, protection
            if size == 0 || size % 16 != 0 || size > 1 << 20 {
                return Err(Out::St(st::INFO_LENGTH_MISMATCH));
            }
            let mut b = m.cpu.read_vec(buf, size as usize)?;
            w.inside(m, pid, |w, m| {
                for e in b.chunks_exact_mut(16) {
                    let at = u64::from_le_bytes(e[..8].try_into().unwrap());
                    let (page, next) = (at & !(PAGE - 1), (at | (PAGE - 1)).saturating_add(1));
                    let s = span(w, m, pid, at, next);
                    let (used, wrote) = (m.cpu.mem.next_used(page, next, PAGE).is_some(), m.cpu.mem.written(at));
                    let common = at & !(PAGE - 1) == 0x7ffe_0000;
                    let copy = matches!(s.alloc & 0xff, WRITECOPY | EXECUTE_WRITECOPY) && wrote;
                    // ntdll treats a private copy of one of its code pages as a hook
                    let v = match (s.state == COMMIT, common || s.kind != PRIVATE && !copy) {
                        (false, _) => 0,
                        (_, true) => {
                            1 << 30
                                | 1 << 15
                                | if common || used || matches!(s.prot & 0xff, WRITECOPY) || s.kind == IMAGE {
                                    7 << 1 | 1
                                } else {
                                    0
                                }
                        }
                        (_, false) => (5 << 24 | 1) * used as u64,
                    };
                    let v = v | ((s.prot as u64 & 0x7ff) << 4) * (v & 1);
                    e[8..].copy_from_slice(&v.to_le_bytes())
                }
            });
            done(m, &b)
        }
        5 => {
            let pages: u64 =
                w.procs[&pid].views.values().filter(|v| v.sect.node.is_none()).map(|v| v.size.div_ceil(PAGE)).sum();
            done(m, &pages.to_le_bytes())
        }
        6 => {
            let v = view_of(w, m, pid, at).filter(|v| v.1.sect.image.is_some());
            let level = |v: &View| {
                if v.path.as_ref().is_some_and(|p| w.dos_path(p).to_lowercase().starts_with(r"c:\windows\")) {
                    12 << 2
                } else {
                    0
                }
            };
            let (base, size, flags) = v.map_or((0, 0, 0), |v| (v.0, v.1.size, level(&v.1)));
            done(m, &Bytes::new().u64(base).u64(size).u32(flags).u32(0).0)
        }
        14 => {
            if size < 24 {
                return Err(Out::St(st::INFO_LENGTH_MISMATCH));
            }
            let (kind, flags) = (m.cpu.read_u32(buf)?, m.cpu.read_u32(buf + 4)?);
            if flags != 0 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            view_of(w, m, pid, at).filter(|v| v.1.sect.image.is_some()).ok_or(Out::St(st::INVALID_ADDRESS))?;
            match kind {
                0 => done(m, &[0; 24]),
                1 => Err(Out::St(st::NOT_SUPPORTED)),
                _ => Err(Out::St(st::INVALID_PARAMETER)),
            }
        }
        _ => Err(Out::St(st::INVALID_PARAMETER)),
    }
}

fn working_set(w: &mut Windows, m: &mut Machine, pid: u32) -> Vec<u64> {
    w.inside(m, pid, |w, m| {
        // the same pages can be mapped any number of times, but the working set fits into the physical
        // memory
        let (mut at, mut list, mut left) = (0, vec![], info::PAGES);
        while let Some((from, to)) = m.cpu.mem.next_used(at, mem::TOP, 1 << 20).filter(|_| left > 0) {
            let n = (to - from).div_ceil(PAGE).min(left);
            let to = from + n * PAGE;
            (at, left) = (from, left - n);
            while at < to {
                let s = span(w, m, pid, at, to);
                let end = s.end.min(to).max(at + PAGE);
                let prot =
                    [READONLY, EXECUTE, EXECUTE_READ, READWRITE, WRITECOPY, EXECUTE_READWRITE, EXECUTE_WRITECOPY]
                        .iter()
                        .position(|p| *p == s.prot);
                if let Some(prot) = prot.filter(|_| s.state == COMMIT) {
                    let common =
                        |at: u64, m: &Machine| at == 0x7ffe_0000 || s.kind != PRIVATE && !m.cpu.mem.written(at);
                    list.extend(
                        (at..end)
                            .step_by(PAGE as usize)
                            .map(|at| at | prot as u64 + 1 | if common(at, m) { 0x1e0 } else { 0 }),
                    )
                }
                at = end
            }
        }
        list
    })
}

pub fn view_of(w: &Windows, _: &Machine, pid: u32, at: u64) -> Option<(u64, View)> {
    let (b, v) = w.procs.get(&pid)?.views.range(..=at).next_back()?;
    (at < b + v.size.next_multiple_of(PAGE)).then(|| (*b, v.clone()))
}

/// Limit on the ranges of one call. Windows copies them into kernel memory first.
const MOST_RANGES: u64 = 1 << 20;
fn set_info(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (what, n, size) = (a[1] as u32, a[2], a[5] as u32);
    let targets = what == 2;
    match () {
        _ if what > 7 => return Err(Out::St(st::INVALID_PARAMETER_2)),
        _ if targets && size < 0x18 => return Err(Out::St(st::INVALID_PARAMETER_6)),
        _ if n == 0 => return Err(Out::St(st::INVALID_PARAMETER_3)),
        _ if a[4] == 0 => return Err(Out::St(st::INVALID_PARAMETER_5)),
        _ if !targets && size != 4 => return Err(Out::St(st::INVALID_PARAMETER_6)),
        _ => {}
    }
    for i in 0..n.min(MOST_RANGES) {
        let at = a[3].wrapping_add(i * 16);
        let (from, len) = (m.cpu.read_u64(at)?, m.cpu.read_u64(at.wrapping_add(8))?);
        if len == 0 || from.checked_add(len).is_none_or(|e| e > 0x7fff_ffff_0000) {
            return Err(Out::St(st::INVALID_PARAMETER_4));
        }
    }
    if n > MOST_RANGES {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    w.process(m, a[0], 8)?;
    match what {
        // VmPrefetchInformation, VmPagePriorityInformation, VmCfgCallTargetInformation, and one
        // class without an effect here
        0..=2 | 7 => Ok(st::SUCCESS),
        6 => Err(Out::St(st::DEVICE_NOT_CONNECTED)),
        _ => Err(Out::St(st::NOT_SUPPORTED)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Os;
    use crate::vfs::Node;
    use crate::world::World;
    use pretend_core::mem::{Mem, R, W};

    const AT: u64 = 0x10_0000;
    const LAST: u64 = !0xffff;

    fn machine() -> (Windows, Machine) {
        let mut w = Windows::default();
        let obj = w.new_obj(Ob::Process(1));
        w.procs.insert(1, Proc::empty(1, 0, obj, 0, 0));
        (w, Machine::new(Mem::new(), Os::Bare, World::new(true)))
    }

    /// A library at 0x1000_0000 that can move, with one section that fills the image.
    fn library(w: &mut Windows, m: &mut Machine, path: &str, size: u32) -> Arc<Sect> {
        const HEADER: usize = 0x98;
        const SECTION: usize = HEADER + 96 + 128;
        let mut d = crate::pe::tests::small(32);
        d[HEADER + 70] = 0x40;
        d[HEADER + 56..HEADER + 60].copy_from_slice(&size.to_le_bytes());
        d[SECTION + 8..SECTION + 12].copy_from_slice(&(size - 0x1000).to_le_bytes());
        let node = m.sys.world.files.put(path, Node::file(d, 0o755)).unwrap();
        w.image_section(m, node, path).ok().unwrap()
    }

    fn section(object: u32, size: u64, flags: u32) -> Arc<Sect> {
        Arc::new(Sect { size, prot: READWRITE, flags, object, node: None, path: None, image: None })
    }

    #[test]
    fn images_that_do_not_fit_into_their_row_keep_their_address() {
        let (mut w, mut m) = machine();
        let bases = ["/one.dll", "/two.dll", "/three.dll"].map(|path| {
            let size = if path == "/three.dll" { 0x10_0000 } else { 0x7000_0000 };
            let s = library(&mut w, &mut m, path, size);
            w.place(&mut m, &s).ok().unwrap().base
        });
        assert!((GRAIN..0x800_0000).contains(&bases[0]), "{bases:x?}");
        assert_eq!(bases[1], 0x1000_0000);
        assert!((GRAIN..bases[0]).contains(&bases[2]), "a small one still fits: {bases:x?}")
    }

    #[test]
    fn views_do_not_wrap_around() {
        let (mut w, mut m) = machine();
        let object = m.cpu.mem.new_object(0x2_0000, None);
        let r = w.map_data(&mut m, 1, &section(object, 0x2_0000, SEC_COMMIT), LAST, 0, 0, READWRITE, 0, u64::MAX);
        assert!(matches!(r, Err(Out::St(st::CONFLICTING_ADDRESSES))));
        let s = library(&mut w, &mut m, "/one.dll", 0x2_0000);
        let r = w.map_image(&mut m, 1, &s, LAST, u64::MAX);
        assert!(matches!(r, Err(Out::St(st::CONFLICTING_ADDRESSES))));
        assert!(m.cpu.mem.regions().next().is_none());
        assert!(matches!(fits_below(!0, 1 << 31), Err(Out::St(st::INVALID_PARAMETER))))
    }

    #[test]
    fn a_view_shows_the_committed_parts_of_its_section() {
        let (mut w, mut m) = machine();
        let object = m.cpu.mem.new_object(0x4_0000, None);
        let parts = vec![[0, 0x1_1000], [0x2_0000, 0x2_1000], [0x3_0000, 0x4_0000]];
        w.given = Arc::new([(object, parts)].into());
        let s = section(object, 0x4_0000, SEC_RESERVE);
        let r = w.map_data(&mut m, 1, &s, 0, 0x1_0000, 0x2_0000, READWRITE, 0, u64::MAX);
        let (at, len) = r.ok().unwrap();
        assert_eq!(len, 0x2_0000);
        let there = [0, 0x1000, 0x1_0000, 0x1_1000].map(|o| !reserved(m.cpu.mem.region(at + o).unwrap()));
        assert_eq!(there, [true, false, true, false])
    }

    #[test]
    fn only_the_requested_pages_of_a_section_are_committed() {
        let (mut w, mut m) = machine();
        let object = m.cpu.mem.new_object(4 * PAGE, None);
        let s = section(object, 4 * PAGE, SEC_RESERVE);
        let at = w.map_data(&mut m, 1, &s, 0, 0, 0, READWRITE, 0, u64::MAX).ok().unwrap().0;
        // the second call starts at a page that is already committed
        for len in [PAGE, 2 * PAGE] {
            assert_eq!(w.alloc_at(&mut m, 1, at, len, COMMIT, READWRITE, u64::MAX).ok(), Some((at, len)))
        }
        let there = [0, 1, 2, 3].map(|i| !reserved(m.cpu.mem.region(at + i * PAGE).unwrap()));
        assert_eq!(there, [true, true, false, false])
    }

    #[test]
    fn the_number_of_ranges_is_limited() {
        const VIEW: u64 = 0x10_0000;
        let (mut w, mut m) = machine();
        let object = m.cpu.mem.new_object(VIEW, None);
        let range = [AT.to_le_bytes(), PAGE.to_le_bytes()].concat();
        m.cpu.object_write(object, 0, &range.repeat(VIEW as usize / 16));
        for at in (0..=MOST_RANGES * 16 / VIEW).map(|i| AT + i * VIEW) {
            m.cpu.map(at, VIEW, R, Back::Shared(object), 0, 0, at)
        }
        let mut a = [0; MAX_ARGS];
        a[..6].copy_from_slice(&[!0, 0, 1 << 40, AT, AT, 4]);
        assert!(matches!(set_info(&mut w, &mut m, &a), Err(Out::St(st::INSUFFICIENT_RESOURCES))));
        a[2] = 3;
        assert!(matches!(set_info(&mut w, &mut m, &a), Ok(st::SUCCESS)))
    }

    #[test]
    fn unused_pages_of_a_large_view_cost_nothing() {
        const LEN: u64 = 1 << 44;
        let (w, mut m) = machine();
        let t = tag(MAP, WRITECOPY, WRITECOPY);
        m.cpu.map(AT, LEN, R | W, Back::File(vec![0u8; 0x3000].into()), 0, t, AT);
        m.cpu.write_u32(AT + 0x1000, 1).unwrap();
        let look = |at: u64, limit: u64| {
            let s = span(&w, &m, 1, at, limit);
            (s.start, s.end, s.prot)
        };
        assert_eq!(look(AT + 8, u64::MAX), (AT, AT + 0x1000, WRITECOPY));
        assert_eq!(look(AT + 0x1000, u64::MAX), (AT + 0x1000, AT + 0x2000, READWRITE));
        assert_eq!(look(AT + 0x2000, u64::MAX), (AT + 0x2000, AT + LEN, WRITECOPY));
        assert_eq!(look(AT + 0x2000, AT + 0x3000), (AT + 0x2000, AT + 0x3000, WRITECOPY))
    }

    #[test]
    fn the_last_page_can_be_asked_about() {
        let (mut w, mut m) = machine();
        m.cpu.map(AT, PAGE, R | W, Back::Zero, 0, 0, AT);
        m.cpu.write_u64(AT, u64::MAX).unwrap();
        m.cpu.write_u64(AT + 8, 1).unwrap();
        let mut a = [0; MAX_ARGS];
        a[..5].copy_from_slice(&[!0, 0, 4, AT, 16]);
        assert!(matches!(query(&mut w, &mut m, &a), Ok(st::SUCCESS)));
        assert_eq!(m.cpu.read_u64(AT + 8), Ok(0))
    }
}
