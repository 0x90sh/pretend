//! The parts of a Linux program: segments, sections, dynamic tables.

use super::frames;
use crate::piece::{put, u16_at, u32_at, u64_at};
use std::collections::{BTreeMap, BTreeSet};

pub const PAGE: u64 = 0x1000;
pub const LOAD: u32 = 1;
pub const DYNAMIC: u32 = 2;
pub const INTERP: u32 = 3;
pub const NOTE: u32 = 4;
pub const TABLE: u32 = 6;
pub const THREADS: u32 = 7;
pub const UNWIND: u32 = 0x6474_e550;
pub const PROPERTY: u32 = 0x6474_e553;
pub const EXEC: u32 = 1;
pub const WRITE: u32 = 2;
pub const READ: u32 = 4;

/// Kinds of relocations: the address of a symbol, the same in a slot, for calls, and an address of the program.
pub const WHOLE: u32 = 1;
pub const SLOT: u32 = 6;
pub const CALL: u32 = 7;
pub const RELATIVE: u32 = 8;
const MANY: u64 = 1 << 20;
/// Address and length of the short table of pointers, which Android used under other numbers first.
const SHORT: [(u64, u64); 2] = [(36, 35), (0x6fff_e000, 0x6fff_e001)];

/// Places of fields in the header of a file, and lengths of rows.
pub struct Shape {
    pub header: u64,
    pub segments: usize,
    pub sections: usize,
    /// Length and number of the rows of both tables, then the section with the names.
    pub counts: usize,
    pub segment: u64,
    pub section: u64,
    pub symbol: u64,
    pub reloc: u64,
    /// Tags of the relocations: address, length, length of a row, and how many of the first ones are relative.
    pub relocs: [u64; 4],
    /// Relocation with the address that a function returns.
    pub indirect: u32,
}

pub static WIDE: Shape = Shape {
    header: 64,
    segments: 32,
    sections: 40,
    counts: 54,
    segment: 56,
    section: 64,
    symbol: 24,
    reloc: 24,
    relocs: [7, 8, 9, 0x6fff_fff9],
    indirect: 37,
};
pub static NARROW: Shape = Shape {
    header: 52,
    segments: 28,
    sections: 32,
    counts: 42,
    segment: 32,
    section: 40,
    symbol: 16,
    reloc: 8,
    relocs: [17, 18, 19, 0x6fff_fffa],
    indirect: 42,
};

/// A row of the program header table.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Segment {
    pub kind: u32,
    pub flags: u32,
    pub from: u64,
    pub at: u64,
    /// Bytes in the file and in memory.
    pub len: u64,
    pub size: u64,
    pub align: u64,
}

impl Segment {
    pub fn has(&self, at: u64) -> bool {
        at >= self.at && at - self.at < self.size
    }

    pub fn end(&self) -> u64 {
        self.at.saturating_add(self.size)
    }

    pub fn bytes(&self, wide: bool) -> Vec<u8> {
        let places = [self.from, self.at, self.at, self.len, self.size];
        if wide {
            let kind = [self.kind, self.flags].map(u32::to_le_bytes).concat();
            return [kind, places.map(u64::to_le_bytes).concat(), self.align.to_le_bytes().to_vec()].concat();
        }
        let places = places.map(|v| (v as u32).to_le_bytes()).concat();
        let rest = [self.flags, self.align as u32].map(u32::to_le_bytes).concat();
        [self.kind.to_le_bytes().to_vec(), places, rest].concat()
    }
}

/// A row of the section header table.
#[derive(Clone, Default)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub at: u64,
    pub from: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub align: u64,
    pub each: u64,
}

pub const CODE: u32 = 1;
pub const SYMBOLS: u32 = 2;
pub const STRINGS: u32 = 3;
pub const EMPTY: u32 = 8;
pub const IS_WRITTEN: u64 = 1;
pub const IS_THERE: u64 = 2;
pub const IS_CODE: u64 = 4;

impl Section {
    /// Bytes in the file.
    pub fn len(&self) -> u64 {
        if matches!(self.kind, 0 | EMPTY) {
            0
        } else {
            self.size
        }
    }

    /// The row, with the place of the name.
    pub fn bytes(&self, name: u32, wide: bool) -> Vec<u8> {
        let head = [name, self.kind].map(u32::to_le_bytes).concat();
        let links = [self.link, self.info].map(u32::to_le_bytes).concat();
        let place = [self.flags, self.at, self.from, self.size].map(|v| number(v, wide)).concat();
        let rows = [self.align, self.each].map(|v| number(v, wide)).concat();
        [head, place, links, rows].concat()
    }
}

/// A number of the size of an address.
pub fn number(v: u64, wide: bool) -> Vec<u8> {
    v.to_le_bytes()[..if wide { 8 } else { 4 }].to_vec()
}

/// The numbers of a row in a table of symbols.
#[derive(Clone, Copy, Default)]
pub struct SymbolRow {
    pub name: u32,
    pub info: u8,
    pub other: u8,
    pub section: u16,
    pub at: u64,
    pub size: u64,
}

impl SymbolRow {
    pub fn bytes(&self, wide: bool) -> Vec<u8> {
        let kind = [&[self.info, self.other][..], &self.section.to_le_bytes()].concat();
        let place = [number(self.at, wide), number(self.size, wide)].concat();
        let name = self.name.to_le_bytes().to_vec();
        if wide {
            [name, kind, place].concat()
        } else {
            [name, place, kind].concat()
        }
    }
}

pub struct File {
    pub b: Vec<u8>,
    /// For 64-bit code, otherwise for 32-bit code.
    pub wide: bool,
    pub shape: &'static Shape,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    /// Tags and values of the dynamic table.
    pub dynamic: BTreeMap<u64, u64>,
}

/// A row of the table of relocations: where the row is, and its content.
#[derive(Clone, Copy)]
pub struct Reloc {
    pub row: u64,
    pub at: u64,
    pub kind: u32,
    pub symbol: u32,
    /// What is added to the symbol. 32-bit programs have it at the place that changes.
    pub more: u64,
}

pub struct Symbol {
    pub row: u64,
    pub name: String,
    pub info: u8,
    pub section: u16,
    pub at: u64,
}

pub fn text(b: &[u8], at: u64) -> String {
    let b = usize::try_from(at).ok().and_then(|at| b.get(at..)).unwrap_or(&[]);
    let len = b.iter().take(4096).position(|c| *c == 0).unwrap_or(0);
    String::from_utf8_lossy(&b[..len]).into_owned()
}

/// The places that rows of the short table mean: an address, then bits for the words behind it.
fn unpacked(rows: &[(u64, u64)], w: u64) -> Vec<u64> {
    let (mut out, mut next) = (vec![], 0u64);
    for (_, row) in rows {
        if row & 1 == 0 {
            out.push(*row);
            next = row.wrapping_add(w)
        } else {
            let all = w * 8 - 1;
            out.extend((0..all).filter(|i| row >> (i + 1) & 1 != 0).map(|i| next.wrapping_add(i * w)));
            next = next.wrapping_add(all * w)
        }
    }
    out
}

/// Rows for places that keep whole words between them, sorted.
fn packed(places: &[u64], w: u64) -> Vec<u64> {
    let span = (w * 8 - 1) * w;
    let mut out = vec![];
    let mut rest = places.iter().copied().peekable();
    while let Some(first) = rest.next() {
        out.push(first);
        let mut from = first.wrapping_add(w);
        loop {
            let mut bits = 0u64;
            while let Some(at) = rest.next_if(|at| at.wrapping_sub(from) < span) {
                bits |= 2 << (at.wrapping_sub(from) / w)
            }
            if bits == 0 {
                break;
            }
            out.push(bits | 1);
            from = from.wrapping_add(span)
        }
    }
    out
}

impl File {
    pub fn read(b: &[u8]) -> Result<File, String> {
        let known = |class: u8, machine: u16| b.get(4..6) == Some(&[class, 1]) && u16_at(b, 18) == machine;
        let (wide, shape) = if known(2, 62) { (true, &WIDE) } else { (false, &NARROW) };
        if !wide && !known(1, 3) || (b.len() as u64) < shape.header {
            return Err("only Linux programs for x86, 64-bit and 32-bit, can change".into());
        }
        if !matches!(u16_at(b, 16), 2 | 3) {
            return Err("this is neither a program nor a library".into());
        }
        let (segments, sections, dynamic) = (vec![], vec![], BTreeMap::new());
        let mut f = File { b: b.to_vec(), wide, shape, segments, sections, dynamic };
        f.segments = f.read_segments()?;
        f.sections = f.read_sections();
        for (tag, v) in f.dynamic_rows() {
            f.dynamic.entry(tag).or_insert(v);
        }
        Ok(f)
    }

    fn read_segments(&self) -> Result<Vec<Segment>, String> {
        let (at, end) = self.table();
        let total = self.b.len() as u64;
        if self.count(0) != self.shape.segment || end > total {
            return Err("the program header table is damaged".into());
        }
        let w = self.w() as usize;
        let row = |i: u64| {
            let o = (at + i * self.shape.segment) as usize;
            let half = |k: usize| u32_at(&self.b, o + k);
            let (first, flags) = if self.wide { (8, half(4)) } else { (4, half(24)) };
            let v = |k: usize| self.num(o + first + k * w);
            let align = if self.wide { v(5) } else { v(6) };
            Segment { kind: half(0), flags, from: v(0), at: v(1), len: v(3), size: v(4), align }
        };
        let mut segments: Vec<Segment> = (0..self.count(1)).map(row).filter(|s| s.kind != 0).collect();
        let most = if self.wide { 1 << 47 } else { 1 << 32 };
        for s in segments.iter_mut().filter(|s| s.kind == LOAD) {
            if s.at.checked_add(s.size.max(s.len)).is_none_or(|e| e > most) || s.from > total {
                return Err(format!("the segment at {:#x} is damaged", s.at));
            }
            s.len = s.len.min(total - s.from);
            s.size = s.size.max(s.len)
        }
        if !segments.iter().any(|s| s.kind == LOAD && s.len > 0) {
            return Err("the program has no segments".into());
        }
        // each of thousands of segments can name the whole file
        let named = segments.iter().filter(|s| s.kind == LOAD).fold(0, |n: u64, s| n.saturating_add(s.len));
        if named > 2 * total + (1 << 20) {
            return Err("the segments of the program overlap".into());
        }
        Ok(segments)
    }

    fn read_sections(&self) -> Vec<Section> {
        let (b, w, each) = (&self.b, self.w() as usize, self.shape.section);
        let (at, n) = (self.num(self.shape.sections), self.count(3));
        let whole = at.checked_add(n * each).is_some_and(|e| e <= b.len() as u64);
        if at == 0 || n < 2 || self.count(2) != each || !whole {
            return vec![];
        }
        let mut names = vec![];
        let row = |i: u64| {
            let o = (at + i * each) as usize;
            // two halves come first, and two more behind four words
            let (half, v) = (|k: usize| u32_at(b, o + k), |k: usize| self.num(o + 8 + k * w));
            names.push(half(0) as u64);
            let (link, info) = (half(8 + 4 * w), half(12 + 4 * w));
            let (align, each) = (self.num(o + 16 + 4 * w), self.num(o + 16 + 5 * w));
            let (flags, at, from, size) = (v(0), v(1), v(2), v(3));
            Section { name: String::new(), kind: half(4), flags, at, from, size, link, info, align, each }
        };
        let mut out: Vec<Section> = (0..n).map(row).collect();
        let bad = |s: &Section| s.from.checked_add(s.len()).is_none_or(|e| e > b.len() as u64);
        let Some(strings) = out.get(self.count(4) as usize).filter(|s| s.kind == STRINGS).map(|s| s.from) else {
            return vec![];
        };
        if out.iter().any(bad) {
            return vec![];
        }
        out.iter_mut().zip(names).for_each(|(s, n)| s.name = text(b, strings.saturating_add(n)));
        out
    }

    /// Tags and values of the dynamic table in their order, without the end.
    pub fn dynamic_rows(&self) -> Vec<(u64, u64)> {
        let (table, w) = (self.segment(DYNAMIC).copied().unwrap_or_default(), self.w());
        let row = |i: u64| {
            let at = table.at.checked_add(i * 2 * w)?;
            Some((self.word(at)?, self.word(at.checked_add(w)?).unwrap_or(0)))
        };
        (0..(table.size / (2 * w)).min(4096)).map_while(row).take_while(|r| r.0 != 0).collect()
    }

    /// Bytes of an address.
    pub fn w(&self) -> u64 {
        if self.wide {
            8
        } else {
            4
        }
    }

    /// The number of the size of an address at a place in the file.
    pub fn num(&self, o: usize) -> u64 {
        if self.wide {
            u64_at(&self.b, o)
        } else {
            u32_at(&self.b, o) as u64
        }
    }

    /// An address without what does not fit into one.
    pub fn cut(&self, v: u64) -> u64 {
        if self.wide {
            v
        } else {
            v as u32 as u64
        }
    }

    /// Whether a 32-bit field that ends at `end` can lead to an address.
    pub fn reaches(&self, end: u64, to: u64) -> bool {
        !self.wide || i32::try_from(to.wrapping_sub(end) as i64).is_ok()
    }

    fn count(&self, i: usize) -> u64 {
        u16_at(&self.b, self.shape.counts + 2 * i) as u64
    }

    /// The section with the names of all sections.
    pub fn names_of_sections(&self) -> usize {
        self.count(4) as usize
    }

    /// Number of rows in the program header table.
    pub fn rows(&self) -> usize {
        self.count(1) as usize
    }

    /// Where the program header table starts and ends in the file.
    pub fn table(&self) -> (u64, u64) {
        let at = self.num(self.shape.segments);
        (at, at.saturating_add(self.count(1) * self.shape.segment))
    }

    pub fn loads(&self) -> impl Iterator<Item = &Segment> {
        self.segments.iter().filter(|s| s.kind == LOAD)
    }

    /// The page with the lowest address.
    pub fn base(&self) -> u64 {
        self.loads().map(|s| s.at).min().unwrap_or(0) & !(PAGE - 1)
    }

    pub fn segment(&self, kind: u32) -> Option<&Segment> {
        self.segments.iter().find(|s| s.kind == kind)
    }

    /// Place in the file of an address.
    pub fn place(&self, at: u64) -> Option<usize> {
        let s = self.loads().find(|s| at >= s.at && at - s.at < s.len)?;
        usize::try_from(s.from + (at - s.at)).ok()
    }

    pub fn slice(&self, at: u64, len: u64) -> Option<&[u8]> {
        if len == 0 {
            return Some(&[]);
        }
        self.place(at.checked_add(len - 1)?)?;
        let o = self.place(at)?;
        self.b.get(o..o.checked_add(usize::try_from(len).ok()?)?)
    }

    pub fn write(&mut self, at: u64, b: &[u8]) -> bool {
        let last = at.checked_add((b.len() as u64).saturating_sub(1));
        let whole = b.is_empty() || last.is_some_and(|e| self.place(e).is_some());
        whole && self.place(at).is_some_and(|o| put(&mut self.b, o, b))
    }

    pub fn word(&self, at: u64) -> Option<u64> {
        self.place(at.checked_add(self.w() - 1)?)?;
        self.place(at).map(|o| self.num(o))
    }

    pub fn put_word(&mut self, at: u64, v: u64) -> bool {
        self.write(at, &number(v, self.wide))
    }

    pub fn moves(&self) -> bool {
        u16_at(&self.b, 16) == 3
    }

    pub fn entry(&self) -> u64 {
        self.num(24)
    }

    pub fn tag(&self, tag: u64) -> Option<u64> {
        self.dynamic.get(&tag).copied()
    }

    /// Ranges of the tables whose addresses are looked at one by one.
    pub fn tables(&self) -> Vec<(u64, u64)> {
        let (at, end) = self.table();
        let around = self.loads().filter(|s| at >= s.from && end <= s.from + s.len);
        let headers = around.map(|s| (s.at + (at - s.from), s.at + (end - s.from)));
        let dynamic = self.segment(DYNAMIC).map(|s| (s.at, s.end()));
        let lists = [(self.shape.relocs[0], self.shape.relocs[1]), (23, 2)].into_iter().chain(SHORT);
        let lists = lists.filter_map(|(at, len)| Some((self.tag(at)?, self.tag(len)?)));
        let symbols = self.tag(6).map(|at| (at, self.dynamic_symbols() * self.shape.symbol));
        let ranges = lists.chain(symbols).map(|(at, len)| (at, at.saturating_add(len)));
        headers.chain(dynamic).chain(ranges).collect()
    }

    /// Relocations of the program and of its imports.
    pub fn relocs(&self) -> Vec<Reloc> {
        let (w, each, [own, own_len, ..]) = (self.w(), self.shape.reloc, self.shape.relocs);
        let mut out = vec![];
        for (at, len) in
            [(own, own_len), (23, 2)].into_iter().filter_map(|(at, len)| Some((self.tag(at)?, self.tag(len)?)))
        {
            for row in (0..(len / each).min(MANY)).map(|i| at.wrapping_add(i * each)) {
                let (Some(at), Some(info)) = (self.word(row), self.word(row.wrapping_add(w))) else {
                    break;
                };
                let (symbol, kind) =
                    if self.wide { (info >> 32, info as u32) } else { (info >> 8, info as u32 & 0xff) };
                let more = if self.wide { self.word(row.wrapping_add(2 * w)) } else { self.word(at).or(Some(0)) };
                let Some(more) = more else {
                    break;
                };
                out.push(Reloc { row, at, kind, symbol: symbol as u32, more })
            }
        }
        out
    }

    /// The address that the loader gets for a relocation, if it belongs to the program itself.
    pub fn leads_to(&self, r: &Reloc) -> Option<u64> {
        let from = match r.kind {
            WHOLE => self.value(r.symbol)?,
            k if k == RELATIVE || k == self.shape.indirect => 0,
            _ => return None,
        };
        Some(self.cut(from.wrapping_add(r.more)))
    }

    /// The address of a symbol that the program defines, and 0 without a symbol.
    pub fn value(&self, symbol: u32) -> Option<u64> {
        if symbol == 0 {
            return Some(0);
        }
        let s = self.symbol_row(self.place(self.symbol_at(symbol as u64)?)?);
        // variables of threads have a distance instead
        (s.section != 0 && s.info & 15 != 6).then_some(s.at)
    }

    /// Changes what is added to the symbol of a relocation.
    pub fn set_more(&mut self, r: &Reloc, more: u64) {
        let at = if self.wide { r.row.wrapping_add(16) } else { r.at };
        self.put_word(at, more);
    }

    /// Rows of the short table of pointers, each with its address.
    fn short_rows(&self) -> Vec<(u64, u64)> {
        let table = SHORT.iter().find_map(|(at, len)| Some((self.tag(*at)?, self.tag(*len)?)));
        let (Some((at, len)), w) = (table, self.w()) else {
            return vec![];
        };
        let row = |i: u64| {
            let at = at.wrapping_add(i * w);
            Some((at, self.word(at)?))
        };
        (0..(len / w).min(MANY)).map_while(row).collect()
    }

    /// Places of pointers in the short table.
    pub fn packed(&self) -> BTreeSet<u64> {
        unpacked(&self.short_rows(), self.w()).into_iter().map(|at| self.cut(at)).collect()
    }

    /// Takes places out of the short table. What is left of an address and the bits behind it always
    /// fits into their rows, and a row of bits without any means nothing.
    pub fn unlist(&mut self, gone: &BTreeSet<u64>) {
        let (rows, w) = (self.short_rows(), self.w());
        let mut from = 0;
        while from < rows.len() {
            let more = rows[from + 1..].iter().take_while(|r| r.1 & 1 != 0).count();
            let group = &rows[from..=from + more];
            from += 1 + more;
            let mut places = unpacked(group, w);
            let old = places.len();
            places.retain(|at| !gone.contains(&self.cut(*at)));
            if places.len() < old {
                let new = packed(&places, w).into_iter().chain(std::iter::repeat(1));
                for (row, v) in group.iter().zip(new) {
                    self.put_word(row.0, v);
                }
            }
        }
    }

    /// Number of dynamic symbols. Only the tables for searching know it, or what comes behind it.
    pub fn dynamic_symbols(&self) -> u64 {
        let used = self.relocs().iter().map(|r| r.symbol as u64 + 1).max().unwrap_or(0);
        let (Some(at), Some(strings)) = (self.tag(6), self.tag(5)) else {
            return 0;
        };
        let each = self.shape.symbol;
        let half = |at: u64| self.place(at).map(|o| u32_at(&self.b, o) as u64);
        let listed = self.tag(4).and_then(|h| half(h.checked_add(4)?));
        let row = self.sections.iter().find(|s| s.at == at && s.each == each).map(|s| s.size / each);
        let behind = (strings > at).then(|| (strings - at) / each);
        row.or(listed).or(self.hashed()).or(behind).unwrap_or(0).max(used).min(MANY)
    }

    /// Number of dynamic symbols up to the last one that the newer table for searching has.
    fn hashed(&self) -> Option<u64> {
        let at = self.tag(0x6fff_fef5)?;
        let half = |i: u64| self.place(at.checked_add(i * 4)?).map(|o| u32_at(&self.b, o) as u64);
        let (buckets, first, words) = (half(0)?.min(MANY), half(1)?, half(2)?.min(MANY));
        let lists = 4 + words * self.w() / 4;
        let mut last = (0..buckets).filter_map(|i| half(lists + i)).max().unwrap_or(0);
        if last < first {
            return Some(first);
        }
        while last < MANY && half(lists + buckets + (last - first))? & 1 == 0 {
            last += 1
        }
        Some(last + 1)
    }

    fn symbol_at(&self, i: u64) -> Option<u64> {
        let at = self.tag(6)?.checked_add(i * self.shape.symbol)?;
        self.place(at.checked_add(self.shape.symbol - 1)?).map(|_| at)
    }

    /// The row of a table of symbols at a place in the file.
    pub fn symbol_row(&self, o: usize) -> SymbolRow {
        let (w, first, kind) = if self.wide { (8, 8, 4) } else { (4, 4, 12) };
        let half = u16_at(&self.b, o + kind).to_le_bytes();
        SymbolRow {
            name: u32_at(&self.b, o),
            info: half[0],
            other: half[1],
            section: u16_at(&self.b, o + kind + 2),
            at: self.num(o + first),
            size: self.num(o + first + w),
        }
    }

    pub fn symbol(&self, i: u64) -> Option<Symbol> {
        let row = self.symbol_at(i)?;
        let s = self.symbol_row(self.place(row)?);
        let name =
            self.place(self.tag(5)?.wrapping_add(s.name as u64)).map_or(String::new(), |o| text(&self.b, o as u64));
        Some(Symbol { row, name, info: s.info, section: s.section, at: s.at })
    }

    /// Starts of functions in the unwind data.
    pub fn unwind_starts(&self) -> Vec<u64> {
        frames::starts(self)
    }
}
