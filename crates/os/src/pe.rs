//! Reader for PE images, 32 and 64 bit. It is as tolerant as the Windows loader: only what Windows
//! itself refuses is an error, anything else that is broken reads as missing.

use pretend_core::file::{File, PART};
use pretend_keep::Keep;
use std::collections::BTreeMap;
use std::sync::Arc;

pub const PAGE: u32 = 4096;
pub const I386: u16 = 0x14c;
pub const AMD64: u16 = 0x8664;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bad {
    NotMz,
    NotPe,
    Format,
    Short,
    Machine(u16),
}

pub const EXPORT: usize = 0;
pub const IMPORT: usize = 1;
pub const RESOURCE: usize = 2;
pub const EXCEPTION: usize = 3;
pub const SECURITY: usize = 4;
pub const RELOC: usize = 5;
pub const DEBUG: usize = 6;
pub const TLS: usize = 9;
pub const LOAD_CONFIG: usize = 10;
pub const DELAY_IMPORT: usize = 13;
pub const DOTNET: usize = 14;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Keep)]
pub struct Dir {
    pub rva: u32,
    pub size: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Keep)]
pub struct Section {
    pub name: String,
    pub rva: u32,
    pub vsize: u32,
    /// File offset as Windows uses it, rounded down to 512.
    pub raw: u32,
    pub raw_size: u32,
    pub file: u32,
    pub flags: u32,
}

pub const S_SHARED: u32 = 0x1000_0000;
pub const S_EXEC: u32 = 0x2000_0000;
pub const S_READ: u32 = 0x4000_0000;
pub const S_WRITE: u32 = 0x8000_0000;

impl Section {
    pub fn span(&self) -> u32 {
        let v = if self.vsize == 0 { self.raw_size } else { self.vsize };
        v.checked_next_multiple_of(PAGE).unwrap_or(0xffff_f000)
    }
}

#[derive(Clone, Debug, Keep)]
pub struct Pe {
    pub bits: u32,
    pub machine: u16,
    pub flags: u16,
    pub dll_flags: u16,
    pub time: u32,
    pub checksum: u32,
    pub entry: u32,
    pub base: u64,
    pub size: u32,
    pub header_size: u32,
    pub align: u32,
    pub file_align: u32,
    pub subsystem: u16,
    pub sub_version: (u16, u16),
    pub os_version: (u16, u16),
    pub stack: (u64, u64),
    pub heap: (u64, u64),
    pub code_size: u32,
    pub dirs: [Dir; 16],
    pub sections: Vec<Section>,
    pub nt: u32,
    table: usize,
    pub dotnet: Option<((u16, u16), u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    pub ordinal: u32,
    pub name: Option<String>,
    pub rva: u32,
    pub forward: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    pub dll: String,
    pub names: Vec<(String, u32)>,
    pub delayed: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Tls {
    pub start: u64,
    pub end: u64,
    pub index: u64,
    pub zero_fill: u32,
    pub callbacks: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Name {
    Id(u32),
    Text(String),
}

#[derive(Clone, Debug)]
pub struct Resource {
    pub kind: Name,
    pub name: Name,
    pub lang: u32,
    pub rva: u32,
    pub size: u32,
}

pub type Version = ([u16; 4], Vec<(String, String)>);

/// An image as it is in memory, in pieces. Pieces of zeros are left out, because a file of 4 KB
/// can ask for 2 GB of them.
#[derive(Clone)]
pub struct Laid {
    len: u32,
    parts: Vec<Option<Arc<Vec<u8>>>>,
    room: usize,
}

impl Laid {
    const PART: usize = PART as usize;
    fn new(len: u32, room: u64) -> Laid {
        Laid { len, parts: vec![None; len.div_ceil(PART as u32) as usize], room: (room / PART) as usize }
    }

    pub fn get<const N: usize>(&self, at: u32) -> Option<[u8; N]> {
        if at as u64 + N as u64 > self.len as u64 {
            return None;
        }
        let (i, o) = (at as usize / Self::PART, at as usize % Self::PART);
        if o + N <= Self::PART {
            return Some(self.parts[i].as_ref().map_or([0; N], |p| p[o..o + N].try_into().unwrap()));
        }
        let one = |k: usize| {
            self.parts[(at as usize + k) / Self::PART].as_ref().map_or(0, |p| p[(at as usize + k) % Self::PART])
        };
        Some(std::array::from_fn(one))
    }

    fn zeros(&self, at: u32) -> u64 {
        if self.parts[at as usize / Self::PART].is_none() {
            PART - at as u64 % PART
        } else {
            0
        }
    }

    fn put(&mut self, at: u32, b: &[u8]) -> bool {
        let mut done = 0;
        while done < b.len() && at as usize + done < self.len as usize {
            let (i, o) = ((at as usize + done) / Self::PART, (at as usize + done) % Self::PART);
            let n = (Self::PART - o).min(b.len() - done).min(self.len as usize - at as usize - done);
            let from = &b[done..done + n];
            if self.parts[i].is_some() || from.iter().any(|b| *b != 0) {
                if self.parts[i].is_none() {
                    if self.room == 0 {
                        return false;
                    }
                    self.room -= 1
                }
                Arc::make_mut(self.parts[i].get_or_insert_with(|| Arc::new(vec![0; Self::PART])))[o..o + n]
                    .copy_from_slice(from)
            }
            done += n
        }
        true
    }

    pub fn takes(&self) -> u64 {
        self.parts.iter().flatten().count() as u64 * PART
    }

    pub fn file(self) -> File {
        let parts = self
            .parts
            .into_iter()
            .enumerate()
            .filter_map(|(i, p)| Some((i as u64, pretend_core::file::Piece { bytes: p?, turn: 0 })));
        File::parts(self.len as u64, Arc::new(parts.collect()))
    }
}

pub fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

pub fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

pub fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

const MANY: usize = 1 << 16;
/// Limit for the texts and entries of one table. Tables may overlap, so a small file could otherwise
/// yield billions of them.
fn room(d: &[u8]) -> usize {
    d.len().saturating_mul(16).min(32 << 20)
}

fn take(room: &mut usize, n: usize) -> bool {
    let good = *room >= n + 64;
    *room = room.saturating_sub(n + 64);
    good
}

const HEADER: u32 = 0x108;
const LARGEST: u32 = 0x7700_0000;

impl Pe {
    pub fn read(d: &[u8]) -> Result<Pe, Bad> {
        let (pe, len) = Pe::head(d)?;
        if !pe.flat() && len > d.len() as u64 {
            return Err(Bad::Short);
        }
        Ok(pe)
    }

    pub fn head(d: &[u8]) -> Result<(Pe, u64), Bad> {
        if d.len() < 2 || &d[..2] != b"MZ" {
            return Err(Bad::NotMz);
        }
        let nt = u32_at(d, 0x3c).ok_or(Bad::NotPe)?;
        let n = nt as usize;
        if d.get(n..n.saturating_add(4)) != Some(b"PE\0\0") || nt & 3 != 0 || d.len() < n + HEADER as usize {
            return Err(Bad::NotPe);
        }
        let w = |o: usize| u16_at(d, n + o).ok_or(Bad::Format);
        let l = |o: usize| u32_at(d, n + o).ok_or(Bad::Format);
        let q = |o: usize| u64_at(d, n + o).ok_or(Bad::Format);
        let machine = w(4)?;
        let bits = match (w(24)?, machine) {
            (0x10b, I386) => 32,
            (0x20b, AMD64) => 64,
            (0x10b | 0x20b, m) => return Err(Bad::Machine(m)),
            _ => return Err(Bad::Format),
        };
        let long = bits == 64;
        let word = |o32: usize, o64: usize| if long { q(24 + o64) } else { l(24 + o32).map(|v| v as u64) };
        let mut dirs = [Dir::default(); 16];
        let first = if long { 24 + 112 } else { 24 + 96 };
        let count = l(first - 4)?.min(16) as usize;
        for (i, x) in dirs.iter_mut().enumerate().take(count) {
            *x = Dir { rva: l(first + i * 8).unwrap_or(0), size: l(first + i * 8 + 4).unwrap_or(0) };
        }
        let (align, file_align) = (l(24 + 32)?, l(24 + 36)?);
        let (mut sections, mut len) = (vec![], 0);
        let table = n + 24 + w(20)? as usize;
        if w(6)? != 0 && table >= d.len() {
            return Err(Bad::Format);
        }
        for i in 0..w(6)? as usize {
            let mut h = [0; 40];
            let there = d.get((table + i * 40).min(d.len())..).unwrap_or(&[]);
            let k = there.len().min(40);
            h[..k].copy_from_slice(&there[..k]);
            let f = |o| u32_at(&h, o).unwrap();
            let name = h[..8].split(|b| *b == 0).next().unwrap_or(&[]);
            let (raw, raw_size) = (f(20), f(16));
            let (from, end) = (if align < PAGE { raw } else { raw & !511 }, raw as u64 + raw_size as u64);
            if raw_size != 0 {
                len = end.max(len)
            }
            let there = if raw == 0 || raw_size == 0 {
                0
            } else {
                end.next_multiple_of(file_align.max(1) as u64) - from as u64
            };
            sections.push(Section {
                name: String::from_utf8_lossy(name).into_owned(),
                vsize: f(8),
                rva: f(12),
                raw_size,
                raw: from,
                file: there.min(u32::MAX as u64) as u32,
                flags: f(36),
            });
        }
        let mut pe = Pe {
            bits,
            machine,
            flags: w(22)?,
            dll_flags: w(24 + 70)?,
            time: l(8)?,
            checksum: l(24 + 64)?,
            entry: l(24 + 16)?,
            base: word(28, 24)?,
            size: l(24 + 56)?,
            header_size: l(24 + 60)?,
            align,
            file_align,
            subsystem: w(24 + 68)?,
            sub_version: (w(24 + 48)?, w(24 + 50)?),
            os_version: (w(24 + 40)?, w(24 + 42)?),
            stack: (word(72, 72)?, word(76, 80)?),
            heap: (word(80, 88)?, word(84, 96)?),
            code_size: l(24 + 4)?,
            dirs,
            sections,
            nt,
            table,
            dotnet: None,
        };
        pe.dotnet = Some(pe.dirs[DOTNET].rva).filter(|r| *r != 0).and_then(|r| pe.offset(r)).and_then(|at| {
            let at = at as usize;
            Some(((u16_at(d, at + 4)?, u16_at(d, at + 6)?), u32_at(d, at + 16)?))
        });
        pe.check()?;
        Ok((pe, len))
    }

    /// The checks Windows makes before it maps an image, see `tests/windows/headers.c`.
    fn check(&self) -> Result<(), Bad> {
        let bad = !self.align.is_power_of_two()
            || !self.file_align.is_power_of_two()
            || self.align < self.file_align
            || self.file_align & 511 != 0 && self.file_align != self.align
            || self.header_size >= self.size
            || self.size > LARGEST
            || self.base & 0xffff != 0
            || self.flags & 2 == 0;
        if bad {
            return Err(Bad::Format);
        }
        if self.flat() {
            let good = self.sections.iter().all(|s| s.raw == s.rva && s.raw_size >= s.vsize);
            return if good { Ok(()) } else { Err(Bad::Format) };
        }
        let up = |v: u32| v.checked_next_multiple_of(self.align).ok_or(Bad::Format);
        let mut at = up(self.header_size)?;
        for s in &self.sections {
            if s.rva != at || s.span() == 0 {
                return Err(Bad::Format);
            }
            let size = if s.vsize == 0 { s.raw_size } else { s.vsize };
            at = at.checked_add(up(size)?).ok_or(Bad::Format)?;
        }
        if self.sections.is_empty() || at > up(self.size)? {
            return Err(Bad::Format);
        }
        Ok(())
    }

    pub fn flat(&self) -> bool {
        self.align < PAGE
    }

    fn header(&self) -> u32 {
        match self.header_size {
            _ if self.flat() => self.span(),
            n if self.nt.saturating_add(HEADER) < PAGE => n,
            n => n.next_multiple_of(PAGE),
        }
    }

    pub fn starts(&self) -> bool {
        let there = self.header();
        !self.is_dll()
            && self.nt.saturating_add(26) <= there
            && self.nt.saturating_add(HEADER) <= there.next_multiple_of(PAGE)
    }

    pub fn is_dll(&self) -> bool {
        self.flags & 0x2000 != 0
    }

    pub fn can_move(&self) -> bool {
        self.flags & 1 == 0
    }

    pub fn is_dotnet(&self) -> bool {
        self.dirs[DOTNET].rva != 0
    }

    pub fn il_only(&self) -> bool {
        self.dotnet.is_some_and(|(_, flags)| flags & 1 != 0)
    }

    pub fn runtime(&self, d: &[u8]) -> Option<String> {
        self.dotnet?;
        let meta = self.slice(d, u32_at(self.slice(d, self.dirs[DOTNET].rva), 8)?);
        let len = u32_at(meta, 12)?.min(255) as usize;
        let text = meta.get(16..16 + len).filter(|_| meta.starts_with(b"BSJB"))?;
        Some(String::from_utf8_lossy(text).trim_end_matches('\0').to_string())
    }

    /// Address size of the process. An image that is only for the .NET runtime has 32 bit headers
    /// but runs with 64 bits unless it says otherwise.
    pub fn runs_as(&self) -> u32 {
        match self.dotnet {
            Some((version, flags)) if flags & 3 == 1 && version >= (2, 5) => 64,
            _ => self.bits,
        }
    }

    pub fn span(&self) -> u32 {
        self.size.next_multiple_of(PAGE)
    }

    pub fn image(&self, d: &[u8], room: u64) -> Option<Laid> {
        let mut v = Laid::new(self.span(), room);
        let from = |at: u32, n: u32| d.get(at as usize..(at as usize + n as usize).min(d.len())).unwrap_or(&[]);
        let mut good = v.put(0, from(0, self.header()));
        if !self.flat() {
            good &= self.sections.iter().all(|s| v.put(s.rva, from(s.raw, s.file.min(s.span()))));
            for i in (0..self.sections.len()).filter(|i| self.sections[*i].raw_size == 0) {
                let at = self.table + i * 40 + 20;
                good &= at + 4 > self.header() as usize || v.put(at as u32, &[0; 4])
            }
        }
        good.then_some(v)
    }

    /// Whether Windows relocates this image. It checks the whole relocation table first and keeps
    /// the preferred base if anything in it is wrong, while a missing table is fine.
    pub fn moves_well(&self, img: &Laid) -> bool {
        let dir = self.dirs[RELOC];
        if !self.can_move()
            || (dir.rva == 0) != (dir.size == 0)
            || dir.rva as u64 + dir.size as u64 > self.span() as u64
        {
            return false;
        }
        let word = |at: u32| img.get(at).map_or(0, u32::from_le_bytes);
        let (mut at, mut left, mut last) = (dir.rva, dir.size, 0);
        while left != 0 {
            if left < 8 {
                return false;
            }
            let (start, size) = (word(at), word(at + 4));
            (at, left) = (at + 8, left - 8);
            if left == 0 {
                break;
            }
            if size < 8 || size % 2 != 0 || size - 8 > left {
                return false;
            }
            if size > 8 {
                if start / PAGE <= last || start >= self.span() {
                    return false;
                }
                last = start / PAGE
            }
            let end = at + size - 8;
            while at < end {
                let e = img.get(at).map_or(0, u16::from_le_bytes) as u32;
                if !matches!(e >> 12, 0 | 3 | 10) || start % PAGE + (e & 0xfff) >= PAGE {
                    return false;
                }
                at += (2 * (img.zeros(at) as u32 / 2).max(1)).min(end - at)
            }
            left -= size - 8
        }
        true
    }

    pub fn relocate(&self, img: &mut Laid, to: u64) -> bool {
        let delta = to.wrapping_sub(self.base);
        let list = img.clone();
        let mut good = true;
        self.moves(&list, &mut |at, kind| {
            good = match kind {
                3 => img
                    .get(at)
                    .is_none_or(|v| img.put(at, &u32::from_le_bytes(v).wrapping_add(delta as u32).to_le_bytes())),
                10 => img.get(at).is_none_or(|v| img.put(at, &u64::from_le_bytes(v).wrapping_add(delta).to_le_bytes())),
                1 | 2 => {
                    let d = if kind == 1 { delta >> 16 } else { delta };
                    img.get(at).is_none_or(|v| img.put(at, &u16::from_le_bytes(v).wrapping_add(d as u16).to_le_bytes()))
                }
                _ => true,
            };
            good
        });
        let at = self.nt.saturating_add(24 + if self.bits == 64 { 24 } else { 28 });
        good && img.put(at, &to.to_le_bytes()[..self.bits as usize / 8])
    }

    /// Calls `f` for every relocation with its type (3: 32 bit, 10: 64 bit) until it returns false.
    fn moves(&self, img: &Laid, f: &mut dyn FnMut(u32, u8) -> bool) {
        let dir = self.dirs[RELOC];
        let (mut at, end) = (dir.rva as u64, dir.rva as u64 + dir.size as u64);
        let word = |at: u64| img.get(at.try_into().ok()?).map(u32::from_le_bytes);
        while dir.rva != 0 && at + 8 <= end {
            let (Some(page), Some(size)) = (word(at), word(at + 4)) else { return };
            if size < 8 {
                return;
            }
            let (mut o, stop) = (at + 8, (at + size as u64).min(end));
            while o < stop {
                let Some(e) = o.try_into().ok().and_then(|o| img.get(o)).map(u16::from_le_bytes) else { return };
                if e >> 12 != 0 && !f(page.wrapping_add(e as u32 & 0xfff), (e >> 12) as u8) {
                    return;
                }
                o += 2 * (img.zeros(o as u32) / 2).max(1)
            }
            at += size as u64
        }
    }

    pub fn offset(&self, rva: u32) -> Option<usize> {
        if self.flat() || rva < self.header_size {
            return Some(rva as usize);
        }
        let s = self.sections.iter().find(|s| rva >= s.rva && rva - s.rva < s.span())?;
        let o = rva - s.rva;
        (o < s.file).then_some(s.raw as usize + o as usize)
    }

    pub fn slice<'a>(&self, d: &'a [u8], rva: u32) -> &'a [u8] {
        let Some(at) = self.offset(rva) else { return &[] };
        let s = self.sections.iter().find(|s| rva >= s.rva && rva - s.rva < s.span() && rva >= self.header_size);
        let end = match s {
            Some(s) if !self.flat() => s.raw as usize + s.file as usize,
            _ => d.len(),
        };
        d.get(at..end.min(d.len())).unwrap_or(&[])
    }

    pub fn text(&self, d: &[u8], rva: u32) -> Option<String> {
        let s = self.slice(d, rva);
        let n = s.iter().take(MANY).position(|b| *b == 0)?;
        Some(String::from_utf8_lossy(&s[..n]).into_owned())
    }

    pub fn exports(&self, d: &[u8]) -> Vec<Export> {
        let dir = self.dirs[EXPORT];
        let h = self.slice(d, dir.rva);
        if dir.rva == 0 || h.len() < 40 {
            return vec![];
        }
        let f = |o| u32_at(h, o).unwrap();
        let (base, funcs, names) = (f(16), f(20) as usize, f(24) as usize);
        let (addr, name, ord) = (self.slice(d, f(28)), self.slice(d, f(32)), self.slice(d, f(36)));
        let mut by: BTreeMap<u16, Vec<String>> = BTreeMap::new();
        let mut room = room(d);
        for i in 0..names.min(MANY) {
            let (Some(n), Some(o)) = (u32_at(name, i * 4), u16_at(ord, i * 2)) else { break };
            if let Some(t) = self.text(d, n) {
                if !take(&mut room, t.len()) {
                    break;
                }
                by.entry(o).or_default().push(t)
            }
        }
        let mut out = vec![];
        for i in 0..funcs.min(MANY) {
            let Some(rva) = u32_at(addr, i * 4) else { break };
            if rva == 0 {
                continue;
            }
            let forward = (rva >= dir.rva && rva - dir.rva < dir.size).then(|| self.text(d, rva)).flatten();
            let ordinal = base.wrapping_add(i as u32);
            let names = by.get(&(i as u16)).map_or(1, |v| v.len());
            if forward.as_ref().is_some_and(|f| !take(&mut room, f.len() * names)) {
                break;
            }
            match by.remove(&(i as u16)) {
                Some(v) => {
                    out.extend(v.into_iter().map(|n| Export { ordinal, name: Some(n), rva, forward: forward.clone() }))
                }
                None => out.push(Export { ordinal, name: None, rva, forward }),
            }
        }
        out
    }

    fn word(&self, s: &[u8], at: usize) -> Option<u64> {
        if self.bits == 64 {
            u64_at(s, at)
        } else {
            u32_at(s, at).map(|v| v as u64)
        }
    }

    fn thunks(&self, d: &[u8], names: u32, slots: u32, room: &mut usize) -> Vec<(String, u32)> {
        let w = self.bits / 8;
        let mut v = vec![];
        for i in 0..MANY as u32 {
            let s = self.slice(d, names.wrapping_add(i * w));
            let Some(t) = self.word(s, 0).filter(|t| *t != 0) else { break };
            let name = if t >> (self.bits - 1) & 1 == 1 {
                format!("#{}", t as u16)
            } else {
                self.text(d, (t as u32).wrapping_add(2)).unwrap_or_default()
            };
            if !take(room, name.len()) {
                break;
            }
            v.push((name, slots.wrapping_add(i * w)));
        }
        v
    }

    pub fn imports(&self, d: &[u8]) -> Vec<Import> {
        let mut out = vec![];
        let mut room = room(d);
        let at = self.dirs[IMPORT].rva;
        for i in 0..4096 {
            let h = self.slice(d, at.wrapping_add(i * 20));
            if at == 0 || h.len() < 20 {
                break;
            }
            let f = |o| u32_at(h, o).unwrap();
            if f(12) == 0 || f(16) == 0 {
                break;
            }
            let Some(dll) = self.text(d, f(12)).filter(|t| take(&mut room, t.len())) else { break };
            let names = if f(0) != 0 { f(0) } else { f(16) };
            out.push(Import { dll, names: self.thunks(d, names, f(16), &mut room), delayed: false });
        }
        let at = self.dirs[DELAY_IMPORT].rva;
        for i in 0..4096 {
            let h = self.slice(d, at.wrapping_add(i * 32));
            if at == 0 || h.len() < 32 {
                break;
            }
            let f = |o| u32_at(h, o).unwrap();
            // old files hold addresses instead of offsets
            let fix = |v: u32| if f(0) & 1 == 1 { v } else { v.wrapping_sub(self.base as u32) };
            if f(4) == 0 {
                break;
            }
            let Some(dll) = self.text(d, fix(f(4))).filter(|t| take(&mut room, t.len())) else { break };
            out.push(Import { dll, names: self.thunks(d, fix(f(16)), fix(f(12)), &mut room), delayed: true });
        }
        out
    }

    pub fn tls(&self, d: &[u8]) -> Option<Tls> {
        let dir = self.dirs[TLS];
        if dir.rva == 0 {
            return None;
        }
        let h = self.slice(d, dir.rva);
        let w = self.bits as usize / 8;
        let f = |i: usize| self.word(h, i * w);
        let mut t = Tls { start: f(0)?, end: f(1)?, index: f(2)?, zero_fill: u32_at(h, 4 * w)?, callbacks: vec![] };
        let list = f(3)?;
        for i in 0..1024 {
            let Ok(rva) = u32::try_from(list.wrapping_sub(self.base).wrapping_add(i * w as u64)) else { break };
            match self.word(self.slice(d, rva), 0) {
                Some(c) if c != 0 && list != 0 => t.callbacks.push(c),
                _ => break,
            }
        }
        Some(t)
    }

    pub fn functions(&self, d: &[u8]) -> Vec<(u32, u32, u32)> {
        let dir = self.dirs[EXCEPTION];
        if self.bits != 64 || dir.rva == 0 {
            return vec![];
        }
        let s = self.slice(d, dir.rva);
        let n = (dir.size as usize).min(s.len()) / 12;
        let f = |i: usize, o: usize| u32_at(s, i * 12 + o).unwrap();
        (0..n).map(|i| (f(i, 0), f(i, 4), f(i, 8))).filter(|x| x.0 < x.1).collect()
    }

    pub fn resources(&self, d: &[u8]) -> Vec<Resource> {
        let root = self.dirs[RESOURCE].rva;
        let mut out = vec![];
        if root == 0 {
            return out;
        }
        let place = |v: u32| root.wrapping_add(v & 0x7fff_ffff);
        let name_of = |v: u32| {
            if v >> 31 == 0 {
                return Name::Id(v);
            }
            let s = self.slice(d, place(v));
            let n = u16_at(s, 0).unwrap_or(0) as usize;
            let t: Vec<u16> = (0..n.min(1024)).map_while(|i| u16_at(s, 2 + i * 2)).collect();
            Name::Text(String::from_utf16_lossy(&t))
        };
        let mut left = 4 * MANY;
        let mut list = |at: u32| -> Vec<(u32, u32)> {
            let s = self.slice(d, place(at));
            let n = u16_at(s, 12).unwrap_or(0) as usize + u16_at(s, 14).unwrap_or(0) as usize;
            let v: Vec<_> =
                (0..n.min(left)).map_while(|i| Some((u32_at(s, 16 + i * 8)?, u32_at(s, 20 + i * 8)?))).collect();
            left = left.saturating_sub(v.len() + 1);
            v
        };
        let mut room = room(d);
        for (kind, a) in list(0).into_iter().filter(|x| x.1 >> 31 == 1) {
            for (name, b) in list(a).into_iter().filter(|x| x.1 >> 31 == 1) {
                for (lang, c) in list(b) {
                    let s = self.slice(d, place(c));
                    let (Some(rva), Some(size)) = (u32_at(s, 0), u32_at(s, 4)) else { continue };
                    let r = Resource { kind: name_of(kind), name: name_of(name), lang, rva, size };
                    let len = |n: &Name| if let Name::Text(t) = n { t.len() } else { 0 };
                    if !take(&mut room, len(&r.kind) + len(&r.name)) {
                        return out;
                    }
                    out.push(r);
                }
            }
        }
        out
    }

    pub fn resource<'a>(&self, d: &'a [u8], kind: u32, name: Option<u32>) -> Option<&'a [u8]> {
        let r = self.resources(d);
        let r = r.iter().find(|r| r.kind == Name::Id(kind) && name.is_none_or(|n| r.name == Name::Id(n)))?;
        let s = self.slice(d, r.rva);
        Some(&s[..s.len().min(r.size as usize)])
    }

    pub fn manifest<'a>(&self, d: &'a [u8]) -> Option<&'a [u8]> {
        self.resource(d, 24, Some(if self.is_dll() { 2 } else { 1 }))
    }

    pub fn version(&self, d: &[u8]) -> Option<Version> {
        let s = self.resource(d, 16, None)?;
        let at = s.windows(4).position(|w| w == [0xbd, 0x04, 0xef, 0xfe])?;
        let (hi, lo) = (u32_at(s, at + 8)?, u32_at(s, at + 12)?);
        let mut texts = vec![];
        version_texts(s, 0, s.len(), 0, &mut texts);
        Some(([(hi >> 16) as u16, hi as u16, (lo >> 16) as u16, lo as u16], texts))
    }

    pub fn overlay(&self, d: &[u8]) -> Option<std::ops::Range<usize>> {
        let end = self.sections.iter().map(|s| s.raw as usize + s.raw_size as usize).max().unwrap_or(0);
        let end = end.max(self.header_size as usize);
        let cert = self.dirs[SECURITY];
        let signed = cert.rva as usize >= end && cert.size > 0;
        let stop = if signed { (cert.rva as usize).min(d.len()) } else { d.len() };
        (end < stop).then_some(end..stop)
    }

    pub fn load_config(&self, d: &[u8], o32: usize, o64: usize) -> u64 {
        let dir = self.dirs[LOAD_CONFIG];
        let s = self.slice(d, dir.rva);
        let size = u32_at(s, 0).unwrap_or(0) as usize;
        let o = if self.bits == 64 { o64 } else { o32 };
        if dir.rva == 0 || o + self.bits as usize / 8 > size {
            return 0;
        }
        self.word(s, o).unwrap_or(0)
    }
}

fn version_texts(s: &[u8], mut at: usize, end: usize, depth: u32, texts: &mut Vec<(String, String)>) {
    let wide = |from: usize, to: usize| {
        let t: Vec<u16> = (from..to).step_by(2).map_while(|i| u16_at(s, i)).take_while(|c| *c != 0).collect();
        String::from_utf16_lossy(&t)
    };
    while at + 6 <= end && texts.len() < 1000 {
        let (Some(len), Some(vlen)) = (u16_at(s, at), u16_at(s, at + 2)) else { return };
        if len < 6 {
            return;
        }
        let stop = (at + len as usize).min(end);
        let name = wide(at + 6, stop);
        let value = (at + 6 + name.encode_utf16().count() * 2 + 2).next_multiple_of(4);
        if depth == 3 {
            texts.push((name, wide(value, stop.min(value + vlen as usize * 2))))
        } else {
            let skip = if depth == 0 { vlen as usize } else { 0 };
            version_texts(s, (value + skip).next_multiple_of(4), stop, depth + 1, texts)
        }
        at = (at + len as usize).next_multiple_of(4);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn small(bits: u32) -> Vec<u8> {
        let mut d = vec![0u8; 0x600];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c] = 0x80;
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        let w = |d: &mut Vec<u8>, at: usize, v: u64, n: usize| d[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
        let long = bits == 64;
        w(&mut d, 0x84, if long { 0x8664 } else { 0x14c }, 2);
        w(&mut d, 0x86, 1, 2);
        w(&mut d, 0x94, if long { 0xf0 } else { 0xe0 }, 2);
        w(&mut d, 0x96, 0x2022, 2);
        let o = 0x98;
        w(&mut d, o, if long { 0x20b } else { 0x10b }, 2);
        w(&mut d, o + if long { 24 } else { 28 }, 0x1000_0000, if long { 8 } else { 4 });
        w(&mut d, o + 32, 0x1000, 4);
        w(&mut d, o + 36, 0x200, 4);
        w(&mut d, o + 56, 0x2000, 4);
        w(&mut d, o + 60, 0x200, 4);
        let dirs = o + if long { 112 } else { 96 };
        w(&mut d, dirs - 4, 16, 4);
        w(&mut d, dirs, 0x1000, 4);
        w(&mut d, dirs + 4, 0x100, 4);
        w(&mut d, dirs + 40, 0x1200, 4);
        w(&mut d, dirs + 44, 12, 4);
        let s = dirs + 128;
        d[s..s + 5].copy_from_slice(b".text");
        w(&mut d, s + 8, 0x400, 4);
        w(&mut d, s + 12, 0x1000, 4);
        w(&mut d, s + 16, 0x400, 4);
        w(&mut d, s + 20, 0x200, 4);
        w(&mut d, s + 36, 0x6000_0020, 4);
        for (at, v) in [(16, 5), (20, 2), (24, 1), (28, 0x1040), (32, 0x1050), (36, 0x1058)] {
            w(&mut d, 0x200 + at, v, 4)
        }
        w(&mut d, 0x240, 0x1300, 4);
        w(&mut d, 0x244, 0x1070, 4);
        w(&mut d, 0x250, 0x1060, 4);
        d[0x260..0x263].copy_from_slice(b"one");
        d[0x270..0x277].copy_from_slice(b"B.other");
        w(&mut d, 0x400, 0x1000, 4);
        w(&mut d, 0x404, 12, 4);
        w(&mut d, 0x408, if long { 0xa310 } else { 0x3310 }, 2);
        w(&mut d, 0x510, 0x1000_1300, if long { 8 } else { 4 });
        d
    }

    #[test]
    fn reads_and_moves() {
        for bits in [32, 64] {
            let d = small(bits);
            let p = Pe::read(&d).unwrap();
            assert_eq!((p.bits, p.base, p.sections.len()), (bits, 0x1000_0000, 1));
            let e = p.exports(&d);
            assert_eq!((e[0].ordinal, e[0].name.as_deref(), e[0].rva), (5, Some("one"), 0x1300));
            assert_eq!((e[1].ordinal, e[1].forward.as_deref()), (6, Some("B.other")));
            let mut i = p.image(&d, 1 << 20).unwrap();
            assert!(p.moves_well(&i) && p.relocate(&mut i, 0x2000_0000));
            assert_eq!(i.get(0x1310).map(u32::from_le_bytes), Some(0x2000_1300));
        }
    }

    #[test]
    fn no_directory_no_dotnet() {
        let mut d = small(64);
        d[16] = 1;
        let p = Pe::read(&d).unwrap();
        assert!(!p.is_dotnet() && !p.il_only());
    }

    #[test]
    fn broken_tables_stay() {
        let with = |size: u32, words: &[u32]| {
            let mut d = small(64);
            let dir = 0x98 + 112 + RELOC * 8;
            d[dir + 4..dir + 8].copy_from_slice(&size.to_le_bytes());
            words
                .iter()
                .enumerate()
                .for_each(|(i, w)| d[0x400 + i * 4..0x404 + i * 4].copy_from_slice(&w.to_le_bytes()));
            let p = Pe::read(&d).unwrap();
            p.moves_well(&p.image(&d, 1 << 20).unwrap())
        };
        let one = 0xa310;
        assert!(
            with(12, &[0x1000, 12, one])
                && with(8, &[0x1000, 0, 0])
                && with(8, &[0, 0, 0])
                && with(20, &[0x1000, 12, one, 0, 0])
        );
        assert!(with(20, &[0x1000, 8, 0x1000, 12, one]), "an empty block");
        for (why, size, words) in [
            ("zeros", 12, [0, 0, 0, 0, 0]),
            ("a size of nothing", 0, [0x1000, 12, one, 0, 0]),
            ("less than a block", 4, [0x1000, 12, one, 0, 0]),
            ("two bytes too many", 14, [0x1000, 12, one, 0, 0]),
            ("a block that is too long", 12, [0x1000, 14, one, 0, 0]),
            ("an odd size", 12, [0x1000, 11, one, 0, 0]),
            ("zeros behind it", 24, [0x1000, 12, one, 0, 0]),
            ("another kind", 12, [0x1000, 12, 0x5310, 0, 0]),
            ("the page of the headers", 12, [0, 12, one, 0, 0]),
            ("a page behind the end", 12, [0x2000, 12, one, 0, 0]),
            ("into the next page", 12, [0x1f00, 12, one, 0, 0]),
            ("outside", 0x2000, [0x1000, 12, one, 0, 0]),
        ] {
            assert!(!with(size, &words), "{why}")
        }
    }

    #[test]
    fn no_runtime_without_its_directory() {
        for (bits, count) in [(32, 16), (64, 16), (64, 11)] {
            let mut d = small(bits);
            d[4..0x3c].fill(1);
            let dirs = 0x98 + if bits == 64 { 112 } else { 96 };
            d[dirs - 4..dirs].copy_from_slice(&u32::to_le_bytes(count));
            let p = Pe::read(&d).unwrap();
            assert!(p.dotnet.is_none() && !p.il_only() && p.runs_as() == bits);
        }
    }

    #[test]
    fn zeros_take_no_memory() {
        for bits in [32, 64] {
            let mut d = small(bits);
            let pe = u32_at(&d, 0x3c).unwrap() as usize;
            let s = pe + 24 + u16_at(&d, pe + 20).unwrap() as usize;
            let size = 0x7000_0000u32;
            d[s + 8..s + 12].copy_from_slice(&(size - 0x1000).to_le_bytes());
            d[pe + 24 + 56..pe + 24 + 60].copy_from_slice(&size.to_le_bytes());
            d[0x400..0x404].copy_from_slice(&(size - 0x1000).to_le_bytes());
            let p = Pe::read(&d).unwrap();
            let mut i = p.image(&d, 1 << 20).unwrap();
            assert_eq!((p.span(), i.takes()), (size, PART));
            assert!(p.relocate(&mut i, 0x2000_0000));
            assert_eq!(
                (i.get(size - 0x1000 + 0x310).map(u32::from_le_bytes), i.takes()),
                (Some(0x1000_0000), 2 * PART)
            );
            let mut i = p.image(&d, PART).unwrap();
            assert!(!p.relocate(&mut i, 0x2000_0000) && p.image(&d, PART - 1).is_none());
            let dir = pe + 24 + if bits == 64 { 112 } else { 96 } + RELOC * 8;
            d[dir + 4..dir + 8].copy_from_slice(&(size - 0x2000).to_le_bytes());
            d[0x404..0x408].copy_from_slice(&(size - 0x2000).to_le_bytes());
            let p = Pe::read(&d).unwrap();
            let (mut i, mut n) = (p.image(&d, 1 << 20).unwrap(), 0);
            p.moves(&i.clone(), &mut |_, _| {
                n += 1;
                true
            });
            assert!(n < 100 && p.relocate(&mut i, 0x2000_0000));
        }
    }

    #[test]
    fn hostile_files_never_panic() {
        let mut x = 0x1234_5678_9abc_def1u64;
        let mut rnd = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 8) as usize % n
        };
        let mut read = 0;
        for round in 0..60_000 {
            let mut d = small(if round & 1 == 0 { 32 } else { 64 });
            for _ in 0..1 + rnd(12) {
                let at = if rnd(4) == 0 { rnd(d.len()) } else { 0x80 + rnd(0x200) };
                d[at] = match rnd(4) {
                    0 => 0,
                    1 => 0xff,
                    2 => d[at] ^ 1 << rnd(8),
                    _ => rnd(256) as u8,
                };
            }
            if rnd(8) == 0 {
                d.truncate(rnd(0x600))
            }
            let Ok(p) = Pe::read(&d) else { continue };
            read += 1;
            (p.exports(&d), p.imports(&d), p.tls(&d), p.functions(&d), p.resources(&d));
            (p.version(&d), p.manifest(&d), p.overlay(&d), p.load_config(&d, 60, 88));
            if let Some(mut i) = p.image(&d, 1 << 20) {
                (p.moves_well(&i), p.relocate(&mut i, 0x7ff0_0000_0000));
            }
        }
        assert!(read > 5000, "{read}");
    }
}
