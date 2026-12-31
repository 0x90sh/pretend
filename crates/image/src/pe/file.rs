//! A PE file in parts that can grow, move and disappear, and the way back to a file.

pub use crate::piece::{put, put32, u16_at, u32_at, u64_at};
use std::collections::BTreeSet;

pub const EXPORT: usize = 0;
pub const IMPORT: usize = 1;
pub const RESOURCE: usize = 2;
pub const EXCEPTION: usize = 3;
pub const SECURITY: usize = 4;
pub const RELOC: usize = 5;
pub const DEBUG: usize = 6;
pub const TLS: usize = 9;
pub const LOAD_CONFIG: usize = 10;
pub const BOUND: usize = 11;
pub const IAT: usize = 12;
pub const DELAY: usize = 13;
pub const DOTNET: usize = 14;

pub const CODE: u32 = 0x6000_0020;
pub const READ: u32 = 0x4000_0040;
pub const WRITE: u32 = 0xc000_0040;
pub const S_EXEC: u32 = 0x2000_0000;
pub const S_WRITE: u32 = 0x8000_0000;
pub const S_DISCARD: u32 = 0x0200_0000;
pub const S_NOT_PAGED: u32 = 0x0800_0000;
pub const LARGEST: u64 = 0x7700_0000;
const SYMBOL: usize = 18;

#[derive(Clone)]
pub struct Section {
    pub name: [u8; 8],
    pub rva: u32,
    pub size: u32,
    pub flags: u32,
    pub data: Vec<u8>,
}

impl Section {
    pub fn new(name: &str, flags: u32, rva: u32, data: Vec<u8>) -> Section {
        let mut n = [0; 8];
        name.bytes().take(8).enumerate().for_each(|(i, b)| n[i] = b);
        Section { name: n, rva, size: data.len() as u32, flags, data }
    }

    pub fn end(&self) -> u32 {
        self.rva.saturating_add(self.size)
    }

    pub fn title(&self) -> String {
        String::from_utf8_lossy(self.name.split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
    }

    pub fn has(&self, rva: u32) -> bool {
        rva >= self.rva && rva < self.end()
    }
}

pub struct File {
    dos: Vec<u8>,
    coff: [u8; 20],
    pub opt: Vec<u8>,
    /// Bytes behind the section headers with their place in the file.
    rest: Vec<(usize, u8)>,
    pub header_size: u32,
    pub sections: Vec<Section>,
    /// COFF symbols as they are, and their texts with the size in front.
    pub symbols: Vec<u8>,
    pub texts: Vec<u8>,
    pub overlay: Vec<u8>,
    overlay_at: usize,
    pub wide: bool,
    pub base: u64,
    pub align: u32,
    file_align: u32,
    /// The file is mapped as it is, places in the file and in memory are the same.
    flat: bool,
    pub notes: Vec<String>,
}

impl File {
    pub fn read(d: &[u8]) -> Result<File, String> {
        if !d.starts_with(b"MZ") {
            return Err("this is not a Windows program".into());
        }
        let nt = u32_at(d, 0x3c) as usize;
        if d.get(nt..nt.saturating_add(4)) != Some(b"PE\0\0") {
            return Err("this program has no PE header".into());
        }
        let coff: [u8; 20] = d.get(nt + 4..nt + 24).ok_or("the header is cut off")?.try_into().unwrap();
        let from = nt + 24;
        let wide = match (u16_at(&coff, 0), u16_at(d, from)) {
            (0x8664, 0x20b) => true,
            (0x14c, 0x10b) => false,
            (m, _) => {
                return Err(format!("programs for machine {m:#x} are not supported, only x86 with 32 and 64 bits"))
            }
        };
        let opt_size = u16_at(&coff, 16) as usize;
        let table = from + opt_size;
        let fixed = if wide { 112 } else { 96 };
        let mut opt = d[from.min(d.len())..table.min(d.len())].to_vec();
        // directories beyond the count do not exist, whatever is written there
        let count = u32_at(&opt, fixed - 4).min(16) as usize;
        opt.truncate((fixed + count * 8).max(fixed));
        opt.resize(fixed + 128, 0);
        put32(&mut opt, fixed - 4, 16);
        let (align, file_align, header_size) = (u32_at(&opt, 32), u32_at(&opt, 36), u32_at(&opt, 60));
        if !align.is_power_of_two() || u32_at(&opt, 56) as u64 > LARGEST {
            return Err("the header has impossible sizes".into());
        }
        let flat = align < 4096;
        let n = u16_at(&coff, 2) as usize;
        let head_end = (header_size as usize).min(d.len());
        let after = table + n * 40;
        let mut rest: Vec<(usize, u8)> =
            (after..head_end).zip(d.get(after..head_end).unwrap_or(&[])).map(|(i, b)| (i, *b)).collect();
        rest.retain(|x| x.1 != 0);
        let mut f = File {
            dos: d[..nt.min(0x1000)].to_vec(),
            coff,
            rest,
            header_size,
            sections: vec![],
            symbols: vec![],
            texts: vec![],
            overlay: vec![],
            overlay_at: 0,
            wide,
            base: if wide { u64_at(&opt, 24) } else { u32_at(&opt, 28) as u64 },
            align,
            file_align: if file_align.is_power_of_two() && file_align <= 0x10000 { file_align } else { 0x200 },
            flat,
            notes: vec![],
            opt,
        };
        let (mut end, mut whole) = (header_size as usize, 0u64);
        for i in 0..n {
            let h = d.get(table + i * 40..table + i * 40 + 40).ok_or("the table of sections is cut off")?;
            let (size, rva, raw_size, raw) = (u32_at(h, 8), u32_at(h, 12), u32_at(h, 16), u32_at(h, 20));
            let at = if raw_size == 0 { 0 } else { (if flat { raw } else { raw & !511 }) as usize };
            let to = if raw == 0 || raw_size == 0 { 0 } else { raw as usize + raw_size as usize };
            let mut data = d.get(at..to.min(d.len())).unwrap_or(&[]).to_vec();
            end = end.max(to.min(d.len()));
            let size = if size == 0 { raw_size } else { size };
            let room = size.checked_next_multiple_of(align).ok_or("a section has an impossible size")?;
            data.truncate(room as usize);
            whole += data.len() as u64;
            if rva as u64 + room as u64 > LARGEST || whole > LARGEST {
                return Err("a section has an impossible place".into());
            }
            f.sections.push(Section { name: h[..8].try_into().unwrap(), rva, size, flags: u32_at(h, 36), data })
        }
        if f.sections.is_empty() || f.sections.windows(2).any(|s| s[0].end() > s[1].rva) {
            return Err("the sections overlap or are missing".into());
        }
        f.tail(d, end);
        Ok(f)
    }

    /// Everything behind the sections: symbols, the signature, and data without a header that names it.
    fn tail(&mut self, d: &[u8], end: usize) {
        let mut cut: Vec<(usize, usize)> = vec![];
        let (at, count) = (u32_at(&self.coff, 8) as usize, u32_at(&self.coff, 12) as usize);
        let texts = at.saturating_add(count.saturating_mul(SYMBOL));
        if at >= end && count > 0 && texts < d.len() {
            let len = (u32_at(d, texts) as usize).clamp(4, (d.len() - texts).max(4));
            self.symbols = d[at..texts].to_vec();
            self.texts = d[texts..(texts + len).min(d.len())].to_vec();
            cut.push((at, texts + self.texts.len()))
        }
        let (at, len) = self.dir(SECURITY);
        if len > 0 && at > 0 {
            self.set_dir(SECURITY, (0, 0));
            self.notes.push("the signature is removed, it does not fit to the changed file".into());
            cut.push((at as usize, (at as usize).saturating_add(len as usize).min(d.len())))
        }
        let flags = self.opt_u16(70);
        if flags & 0x80 != 0 {
            self.set_opt_u16(70, flags & !0x80);
            self.notes.push("the program no longer asks for a check of its signature".into())
        }
        cut.sort();
        let mut at = end;
        for (from, to) in cut.into_iter().filter(|c| c.1 > end) {
            self.overlay.extend(d.get(at..from.max(at)).unwrap_or(&[]));
            at = at.max(to)
        }
        self.overlay.extend(d.get(at..).unwrap_or(&[]));
        if self.overlay.iter().all(|b| *b == 0) {
            self.overlay.clear()
        }
        self.overlay_at = end
    }

    pub fn opt_u16(&self, at: usize) -> u16 {
        u16_at(&self.opt, at)
    }

    pub fn set_opt_u16(&mut self, at: usize, v: u16) {
        put(&mut self.opt, at, &v.to_le_bytes());
    }

    pub fn flags(&self) -> u16 {
        u16_at(&self.coff, 18)
    }

    pub fn set_base(&mut self, base: u64) -> Result<(), String> {
        if base & 0xffff != 0 || !self.wide && base > u32::MAX as u64 {
            return Err(format!("a program can not be loaded at {base:#x}"));
        }
        self.base = base;
        let at = if self.wide { 24 } else { 28 };
        put(&mut self.opt, at, &base.to_le_bytes()[..if self.wide { 8 } else { 4 }]);
        Ok(())
    }

    /// The program never leaves its address.
    pub fn stay(&mut self) {
        let (flags, how) = (self.flags() | 1, self.opt_u16(70) & !0x60);
        put(&mut self.coff, 18, &flags.to_le_bytes());
        self.set_opt_u16(70, how);
        self.set_dir(RELOC, (0, 0));
    }

    pub fn time(&self) -> u32 {
        u32_at(&self.coff, 4)
    }

    pub fn is_driver(&self) -> bool {
        self.opt_u16(68) == 1
    }

    pub fn entry(&self) -> u32 {
        u32_at(&self.opt, 16)
    }

    pub fn set_entry(&mut self, rva: u32) {
        put32(&mut self.opt, 16, rva)
    }

    fn dir_at(&self, i: usize) -> usize {
        (if self.wide { 112 } else { 96 }) + i * 8
    }

    pub fn dir(&self, i: usize) -> (u32, u32) {
        (u32_at(&self.opt, self.dir_at(i)), u32_at(&self.opt, self.dir_at(i) + 4))
    }

    pub fn set_dir(&mut self, i: usize, d: (u32, u32)) {
        let at = self.dir_at(i);
        put32(&mut self.opt, at, d.0);
        put32(&mut self.opt, at + 4, d.1)
    }

    pub fn find(&self, rva: u32) -> Option<usize> {
        self.sections.iter().position(|s| s.has(rva))
    }

    /// Bytes from the file, what is only in memory does not count.
    pub fn slice(&self, rva: u32, len: u32) -> Option<&[u8]> {
        let s = &self.sections[self.find(rva)?];
        let at = (rva - s.rva) as usize;
        s.data.get(at..at.checked_add(len as usize)?)
    }

    pub fn from(&self, rva: u32) -> &[u8] {
        self.find(rva).and_then(|i| self.sections[i].data.get((rva - self.sections[i].rva) as usize..)).unwrap_or(&[])
    }

    pub fn u32(&self, rva: u32) -> u32 {
        self.slice(rva, 4).map_or(0, |b| u32_at(b, 0))
    }

    pub fn word(&self, rva: u32) -> u64 {
        if self.wide {
            self.slice(rva, 8).map_or(0, |b| u64_at(b, 0))
        } else {
            self.u32(rva) as u64
        }
    }

    pub fn text(&self, rva: u32) -> String {
        let b = self.from(rva);
        String::from_utf8_lossy(b[..b.len().min(4096)].split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
    }

    /// Changes bytes of a section, which grows in the file when they were only in memory.
    pub fn write(&mut self, rva: u32, b: &[u8]) -> bool {
        let Some(i) = self.find(rva) else {
            return b.is_empty();
        };
        let s = &mut self.sections[i];
        let at = (rva - s.rva) as usize;
        if at + b.len() > s.size.next_multiple_of(self.align) as usize {
            return false;
        }
        if at + b.len() > s.data.len() {
            s.data.resize(at + b.len(), 0)
        }
        put(&mut s.data, at, b)
    }

    pub fn put32(&mut self, rva: u32, v: u32) -> bool {
        self.write(rva, &v.to_le_bytes())
    }

    pub fn name_of(&self, s: &Section) -> String {
        let t = s.title();
        let Some(at) = t.strip_prefix('/').and_then(|n| n.parse::<usize>().ok()) else {
            return t;
        };
        let b = self.texts.get(at..).unwrap_or(&[]);
        String::from_utf8_lossy(b.split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
    }

    /// A name for a new section that is not there yet.
    pub fn free_name(&self, plain: &str) -> String {
        let taken = |n: &str| self.sections.iter().any(|s| s.title() == n);
        if !taken(plain) {
            return plain.into();
        }
        (1..).map(|i| format!("{plain}{i}")).find(|n| !taken(n)).unwrap_or_default()
    }

    /// The section headers as they will be in the file.
    pub fn headers(&self) -> Vec<u8> {
        let mut raw = self.first_raw();
        let mut out = vec![];
        for s in &self.sections {
            let len = (s.data.len() as u32).next_multiple_of(self.file_align);
            out.extend(s.name);
            for v in [s.size, s.rva, len, if len == 0 { 0 } else { self.raw_of(s, raw) }, 0, 0, 0, s.flags] {
                out.extend(v.to_le_bytes())
            }
            raw += len
        }
        out
    }

    fn raw_of(&self, s: &Section, next: u32) -> u32 {
        if self.flat {
            s.rva
        } else {
            next
        }
    }

    fn first_raw(&self) -> u32 {
        self.header_size.next_multiple_of(self.file_align)
    }

    /// Place in the file of an address, once all sections are complete.
    pub fn raw(&self, rva: u32) -> u32 {
        let headers = self.headers();
        let i = self.find(rva).unwrap_or(0);
        u32_at(&headers, i * 40 + 20) + rva - self.sections[i].rva
    }

    /// How many more sections the headers have room for, if the old DOS program goes.
    pub fn free_headers(&self) -> usize {
        let used = 0x40 + 24 + self.opt.len() + self.sections.len() * 40;
        (self.sections[0].rva as usize).saturating_sub(used) / 40
    }

    /// Makes sure that the headers have a place for all sections. Returns why not.
    pub fn fit_headers(&mut self) -> Result<(), String> {
        let limit = self.sections[0].rva as usize;
        let need = |dos: usize| dos.next_multiple_of(8) + 24 + self.opt.len() + self.sections.len() * 40;
        if self.dos.len() < 0x40 || need(self.dos.len()) > limit {
            // the old DOS program is the only thing that can go
            self.dos.resize(0x40, 0);
            self.dos.truncate(0x40);
            if need(0x40) > limit {
                return Err(format!("the headers have no room for {} sections", self.sections.len()));
            }
        }
        let end = need(self.dos.len());
        if self.rest.iter().any(|x| x.0 < end) {
            self.rest.clear()
        }
        let last = self.rest.last().map_or(end, |x| x.0 + 1);
        if (self.header_size as usize) < last || self.header_size as usize > limit {
            self.header_size = last.next_multiple_of(self.file_align as usize).min(limit) as u32
        }
        Ok(())
    }

    /// Bound addresses of imports are in the headers and get old with every change of the imports.
    pub fn drop_bound(&mut self) {
        let (at, len) = self.dir(BOUND);
        if at != 0 {
            self.set_dir(BOUND, (0, 0));
            self.rest.retain(|x| x.0 < at as usize || x.0 >= at.saturating_add(len) as usize)
        }
    }

    /// The finished file.
    pub fn build(&mut self) -> Result<Vec<u8>, String> {
        self.fit_headers()?;
        let headers = self.headers();
        let count = |on: fn(&Section) -> bool| -> u32 {
            self.sections
                .iter()
                .filter(|s| on(s))
                .map(|s| (s.data.len() as u32).next_multiple_of(self.file_align))
                .sum()
        };
        let (code, data) = (count(|s| s.flags & 0x20 != 0), count(|s| s.flags & 0x40 != 0));
        put32(&mut self.opt, 4, code);
        put32(&mut self.opt, 8, data);
        let last = &self.sections[self.sections.len() - 1];
        let size = last.rva + last.size.max(1).next_multiple_of(self.align);
        put32(&mut self.opt, 56, size);
        put32(&mut self.opt, 60, self.header_size);
        put32(&mut self.opt, 64, 0);
        put(&mut self.coff, 2, &(self.sections.len() as u16).to_le_bytes());
        put(&mut self.coff, 16, &(self.opt.len() as u16).to_le_bytes());

        let mut out = self.dos.clone();
        let nt = out.len().next_multiple_of(8);
        out.resize(nt, 0);
        put32(&mut out, 0x3c, nt as u32);
        out.extend(b"PE\0\0");
        out.extend(self.coff);
        out.extend(&self.opt);
        out.extend(&headers);
        out.resize(self.first_raw().max(out.len() as u32) as usize, 0);
        for (at, b) in &self.rest {
            put(&mut out, *at, &[*b]);
        }
        for (s, h) in self.sections.iter().zip(headers.as_chunks::<40>().0) {
            let (raw, len) = (u32_at(h, 20) as usize, u32_at(h, 16) as usize);
            if len > 0 {
                out.resize(out.len().max(raw + len), 0);
                out[raw..raw + s.data.len()].copy_from_slice(&s.data)
            }
        }
        let (at, n) = if self.symbols.is_empty() { (0, 0) } else { (out.len(), self.symbols.len() / SYMBOL) };
        put32(&mut out, nt + 12, at as u32);
        put32(&mut out, nt + 16, n as u32);
        if n > 0 {
            out.extend(&self.symbols);
            let len = self.texts.len() as u32;
            put32(&mut self.texts, 0, len);
            out.extend(&self.texts)
        }
        if !self.overlay.is_empty() {
            if out.len() != self.overlay_at {
                let (from, to) = (self.overlay_at, out.len());
                self.notes.push(format!("the data behind the sections moves from {from:#x} to {to:#x} in the file"))
            }
            out.extend(&self.overlay)
        }
        let sum = checksum(&out);
        put32(&mut out, nt + 24 + 64, sum);
        Ok(out)
    }

    /// The first rows of the symbols, without those that only tell more about the one before.
    fn symbols_until(&self, end: usize) -> impl Iterator<Item = &[u8; SYMBOL]> + '_ {
        let rows = self.symbols.as_chunks::<SYMBOL>().0;
        let next = move |i: &usize| Some(i + 1 + rows.get(*i)?[17] as usize);
        std::iter::successors(Some(0), next).take_while(move |i| *i < end).map_while(move |i| rows.get(i))
    }

    /// The name of a symbol, and its place in the texts if it is there.
    fn symbol_name(&self, s: &[u8; SYMBOL]) -> (String, Option<usize>) {
        // the texts begin with their size, a symbol that leads there has no name
        let long = Some(u32_at(s, 4) as usize).filter(|at| s[..4] == [0; 4] && *at >= 4);
        let b = long.map_or(&s[..8], |at| self.texts.get(at..).unwrap_or(&[]));
        (String::from_utf8_lossy(b.split(|b| *b == 0).next().unwrap_or(&[])).into_owned(), long)
    }

    /// Removes the last symbols if they have the form that `add_symbols` gives them, and returns them.
    pub fn take_symbols(&mut self, count: usize) -> Vec<(u32, String, bool)> {
        let rows = self.symbols.as_chunks::<SYMBOL>().0;
        let Some(first) = rows.len().checked_sub(count) else {
            return vec![];
        };
        let (mut out, mut cut) = (vec![], self.texts.len());
        for s in &rows[first..] {
            let section = (u16_at(s, 12) as usize).checked_sub(1).and_then(|i| self.sections.get(i));
            let Some(section) = section.filter(|_| s[16] == 2 && s[17] == 0 && matches!(u16_at(s, 14), 0 | 0x20))
            else {
                return vec![];
            };
            let (name, long) = self.symbol_name(s);
            cut = cut.min(long.unwrap_or(cut));
            out.push((section.rva.wrapping_add(u32_at(s, 8)), name, s[14] == 0x20))
        }
        let titles = self.sections.iter().filter_map(|s| s.title().strip_prefix('/')?.parse::<usize>().ok());
        let others = self.symbols_until(first).filter_map(|s| self.symbol_name(s).1);
        let last = others.chain(titles).max();
        if cut >= 4 && last.is_none_or(|last| last < cut) {
            self.texts.truncate(cut)
        }
        self.symbols.truncate(first * SYMBOL);
        out
    }

    /// Adds functions and data to the COFF symbols, for tools without a reader for symbol files.
    /// Data behind the sections is found by its distance from the end of the sections, then there
    /// is no place for new symbols. Returns how many are new.
    pub fn add_symbols(&mut self, list: &[(u32, String, bool)]) -> u32 {
        if self.symbols.is_empty() && !self.overlay.is_empty() {
            return 0;
        }
        if self.texts.len() < 4 {
            self.texts = vec![4, 0, 0, 0]
        }
        let public = self.symbols_until(usize::MAX).filter(|s| s[16] == 2);
        let known: BTreeSet<(u16, u32, String)> =
            public.map(|s| (u16_at(s, 12), u32_at(s, 8), self.symbol_name(s).0)).collect();
        let mut count = 0;
        for (rva, name, code) in list {
            let Some(i) = self.find(*rva) else {
                continue;
            };
            if known.contains(&(i as u16 + 1, rva - self.sections[i].rva, name.clone())) {
                continue;
            }
            count += 1;
            let mut s = [0; SYMBOL];
            if name.len() <= 8 {
                put(&mut s, 0, name.as_bytes());
            } else {
                put32(&mut s, 4, self.texts.len() as u32);
                self.texts.extend(name.bytes().filter(|b| *b != 0));
                self.texts.push(0)
            }
            put32(&mut s, 8, rva - self.sections[i].rva);
            put(&mut s, 12, &(i as u16 + 1).to_le_bytes());
            s[14] = if *code { 0x20 } else { 0 };
            s[16] = 2;
            self.symbols.extend(s)
        }
        // debug symbols are no longer stripped
        self.coff[18] &= !8;
        count
    }
}

pub fn checksum(d: &[u8]) -> u32 {
    let mut sum: u64 = d.chunks(2).map(|w| w[0] as u64 | (*w.get(1).unwrap_or(&0) as u64) << 8).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16)
    }
    sum as u32 + d.len() as u32
}
