//! The section headers and the symbol table, which only tools read.

use super::dwarf;
use super::file::*;
use crate::Names;
use std::collections::{BTreeMap, BTreeSet};

const TABLE_OF_NUMBERS: u32 = 18;
/// Kinds of the relocations of 64-bit and of 32-bit programs.
const RELOCS: [u32; 2] = [4, 9];
const ABSOLUTE: u16 = 0xfff1;
pub const DYNAMIC_SYMBOLS: u32 = 11;
pub const HASHES: u32 = 5;
pub const VERSIONS: u32 = 0x6fff_ffff;
pub const NEEDS: u32 = 0x6fff_fffe;

pub struct Row {
    pub name: String,
    pub info: u8,
    pub other: u8,
    pub section: u16,
    pub at: u64,
    pub size: u64,
}

pub fn old_symbols(f: &File) -> Vec<Row> {
    let Some(s) = f.sections.iter().find(|s| s.kind == SYMBOLS) else {
        return vec![];
    };
    let strings = f.sections.get(s.link as usize).map_or(0, |s| s.from);
    let row = |i: u64| {
        let SymbolRow { name, info, other, section, at, size } = f.symbol_row((s.from + i * f.shape.symbol) as usize);
        Row { name: text(&f.b, strings + name as u64), info, other, section, at, size }
    };
    (1..s.size / f.shape.symbol).map(row).collect()
}

/// The sections of the new file. Those for symbols are written at its end.
pub struct Table {
    pub rows: Vec<Section>,
    symbols: Vec<Row>,
    /// The old symbol table, which others may be linked to.
    links: Vec<usize>,
    wide: bool,
    /// The program has debug information of its own, which stays.
    pub is_foreign: bool,
}

/// A table of the loader that got a new place.
pub struct Part {
    pub kind: u32,
    pub name: &'static str,
    /// The old place, or 0.
    pub old: u64,
    pub at: u64,
    pub size: u64,
    pub each: u64,
    pub info: u32,
}

impl Table {
    pub fn new(f: &File, lost: impl Fn(u64) -> bool) -> Table {
        if f.sections.is_empty() {
            let rows = invent(f, lost);
            return Table { rows, symbols: vec![], links: vec![], wide: f.wide, is_foreign: false };
        }
        let symbols = f.sections.iter().find(|s| s.kind == SYMBOLS);
        let strings = symbols.map_or(0, |s| s.link as usize);
        let names = f.names_of_sections();
        let debug = |s: &Section| s.flags & IS_THERE == 0 && dwarf::SECTIONS.contains(&&s.name[..]);
        let mut info = f.sections.iter().filter(|s| s.name == dwarf::SECTIONS[0]);
        let ours = info.any(|s| f.b.get(s.from as usize..(s.from + s.len()) as usize).is_some_and(dwarf::is_own));
        let is_foreign = !ours && f.sections.iter().any(debug);
        let mut numbers = BTreeMap::new();
        let mut rows = vec![];
        for (i, s) in f.sections.iter().enumerate() {
            let own = matches!(s.kind, SYMBOLS | TABLE_OF_NUMBERS) || i == names || i == strings || ours && debug(s);
            if i == 0 || !own && !(s.flags & IS_THERE != 0 && lost(s.at)) {
                numbers.insert(i as u32, rows.len() as u32);
                rows.push(s.clone())
            }
        }
        let mut links = vec![];
        for (i, s) in rows.iter_mut().enumerate().skip(1) {
            if f.sections.get(s.link as usize).is_some_and(|s| s.kind == SYMBOLS) {
                links.push(i)
            }
            s.link = numbers.get(&s.link).copied().unwrap_or(0);
            if RELOCS.contains(&s.kind) || s.flags & 0x40 != 0 {
                s.info = numbers.get(&s.info).copied().unwrap_or(0)
            }
        }
        let place = |mut s: Row| {
            if s.section != 0 && s.section < 0xff00 {
                s.section = *numbers.get(&(s.section as u32))? as u16
            }
            Some(s)
        };
        let symbols = old_symbols(f).into_iter().filter_map(place).collect();
        Table { rows, symbols, links, wide: f.wide, is_foreign }
    }

    /// Takes out what is between these addresses, which are at the end of the last segment.
    pub fn cut(&mut self, from: u64, to: u64) {
        let inside = |s: &Section| s.flags & IS_THERE != 0 && s.at < to && s.at.saturating_add(s.size) > from;
        while self.rows.last().is_some_and(|s| inside(s) && s.at >= from) {
            self.rows.pop();
        }
        self.rows.iter_mut().filter(|s| inside(s) && s.at < from).for_each(|s| s.size = from - s.at)
    }

    /// Where the last section ends in the old file.
    pub fn end(&self) -> u64 {
        self.rows.iter().map(|s| s.from + s.len()).max().unwrap_or(0)
    }

    /// Adds a section with a name that is free.
    pub fn add(&mut self, name: &str, flags: u64, at: u64, from: u64, size: u64) {
        let name = free_name(&self.rows, name);
        let flags = IS_THERE | flags;
        self.rows.push(Section { name, kind: CODE, flags, at, from, size, align: 16, ..Section::default() })
    }

    /// Adds code to the section that ends right before it, or as one of its own.
    pub fn add_code(&mut self, at: u64, from: u64, size: u64) {
        let is_next = |s: &&mut Section| {
            let end = s.at.saturating_add(s.size);
            s.kind == CODE && s.flags & IS_CODE != 0 && end <= at && at - end < 16 && s.from + (at - s.at) == from
        };
        match self.rows.iter_mut().find(is_next) {
            Some(s) => s.size = at + size - s.at,
            None => self.add(".text", IS_CODE, at, from, size),
        }
    }

    /// Gives the section with this name another place, or adds it. Symbols for its old content go.
    pub fn move_to(&mut self, name: &str, at: u64, from: u64, size: u64) {
        let i = self.rows.iter().position(|s| s.name == name).unwrap_or(self.rows.len());
        if i == self.rows.len() {
            self.rows.push(Section { name: name.into(), kind: CODE, align: 4, ..Section::default() })
        }
        self.symbols.retain(|s| s.section as usize != i);
        let s = &mut self.rows[i];
        (s.flags, s.at, s.from, s.size) = (IS_THERE, at, from, size)
    }

    /// Changes the sections of tables that moved. `from` finds the place in the file of an address.
    pub fn retell(&mut self, parts: &[Part], from: impl Fn(u64) -> u64) {
        for p in parts {
            let old = |s: &Section| s.kind == p.kind && s.flags & IS_THERE != 0 && s.at == p.old;
            let i = self.rows.iter().position(old).unwrap_or(self.rows.len());
            if i == self.rows.len() {
                let name = free_name(&self.rows, p.name);
                self.rows.push(Section { name, kind: p.kind, flags: IS_THERE, ..Section::default() })
            }
            let align = if self.wide { 8 } else { 4 };
            let s = &mut self.rows[i];
            (s.at, s.from, s.size, s.each, s.info) = (p.at, from(p.at), p.size, p.each, s.info.max(p.info));
            s.align = s.align.max(if p.each == 0 { 1 } else { align })
        }
        let there = |s: &Section, kind: u32| s.kind == kind && s.flags & IS_THERE != 0;
        let find = |kind: u32| self.rows.iter().position(|s| there(s, kind)).unwrap_or(0) as u32;
        let (symbols, strings) = (find(DYNAMIC_SYMBOLS), find(STRINGS));
        for p in parts {
            let link = match p.kind {
                HASHES | VERSIONS | 4 | 9 => symbols,
                STRINGS => 0,
                _ => strings,
            };
            self.rows.iter_mut().filter(|s| s.kind == p.kind && s.at == p.at).for_each(|s| s.link = link)
        }
    }

    /// Appends symbols and headers. Returns the place of the headers, their number, and which one
    /// has the names. Symbols at `dead` addresses are replaced by those of `names`. `debug` has the names
    /// and contents of further sections that only tools read.
    pub fn write(
        mut self,
        out: &mut Vec<u8>,
        names: &Names,
        jumps: &[(u64, String)],
        debug: Vec<(&'static str, Vec<u8>)>,
        dead: impl Fn(u64) -> bool,
    ) -> [u64; 3] {
        let number = |at: u64| {
            let inside =
                |s: &Section| s.flags & IS_THERE != 0 && s.flags & 0x400 == 0 && at >= s.at && at - s.at < s.size;
            self.rows.iter().position(inside).map_or(ABSOLUTE, |i| i as u16)
        };
        let new = |name: &str, info: u8, at: u64, size: u64| Row {
            name: name.into(),
            info,
            other: 0,
            section: number(at),
            at,
            size,
        };
        let mut symbols: Vec<Row> = jumps.iter().map(|(at, name)| new(name, 2, *at, 5)).collect();
        symbols.extend(names.functions.iter().map(|(at, f)| new(&f.name, 0x12, *at, f.size as u64)));
        let size = |d: &crate::Data| d.ty.as_ref().and_then(|t| names.types.size(t)).unwrap_or(0);
        symbols.extend(names.data.iter().map(|(at, d)| new(&d.name, 0x11, *at, size(d) as u64)));
        let ours: BTreeSet<u64> = symbols.iter().map(|s| s.at).collect();
        let other = |s: &Row| s.section == 0 || matches!(s.info & 15, 3..=6);
        symbols.extend(self.symbols.into_iter().filter(|s| other(s) || !dead(s.at) && !ours.contains(&s.at)));
        symbols.retain(|s| !s.name.is_empty() || s.info & 15 == 3);
        symbols.sort_by_key(|s| (s.info >> 4 != 0, s.info & 15 != 4, s.at));

        let mut strings = vec![0u8];
        let mut add = |name: &str| {
            let at = strings.len() as u32;
            strings.extend(name.bytes().filter(|b| *b != 0));
            strings.push(0);
            at
        };
        let mut table = SymbolRow::default().bytes(self.wide);
        let each = table.len() as u64;
        for s in &symbols {
            let name = if s.name.is_empty() { 0 } else { add(&s.name) };
            let Row { info, other, section, at, size, .. } = *s;
            table.extend(SymbolRow { name, info, other, section, at, size }.bytes(self.wide))
        }
        let info = 1 + symbols.iter().filter(|s| s.info >> 4 == 0).count() as u32;
        for (name, b) in debug {
            let (from, size) = (out.len() as u64, b.len() as u64);
            self.rows.push(Section { name: name.into(), kind: CODE, from, size, align: 1, ..Section::default() });
            out.extend(b)
        }
        out.resize(out.len().next_multiple_of(8), 0);
        let link = self.rows.len() as u32 + 1;
        self.links.iter().for_each(|i| self.rows[*i].link = link - 1);
        let mut section = |out: &mut Vec<u8>, name: &str, kind, b: &[u8], each: u64| {
            let from = out.len() as u64;
            let (link, info) = if kind == SYMBOLS { (link, info) } else { (0, 0) };
            let size = b.len() as u64;
            let align = each.clamp(1, 8);
            self.rows.push(Section { name: name.into(), kind, flags: 0, at: 0, from, size, link, info, align, each });
            out.extend(b)
        };
        section(out, ".symtab", SYMBOLS, &table, each);
        section(out, ".strtab", STRINGS, &strings, 0);
        let mut all = vec![0u8];
        let mut places = vec![];
        for name in self.rows.iter().map(|s| s.name.as_str()).chain([".shstrtab"]) {
            places.push(if name.is_empty() { 0 } else { all.len() as u32 });
            if !name.is_empty() {
                all.extend(name.bytes());
                all.push(0)
            }
        }
        let size = all.len() as u64;
        let from = out.len() as u64;
        self.rows.push(Section { kind: STRINGS, from, size, align: 1, ..Section::default() });
        out.extend(all);
        out.resize(out.len().next_multiple_of(8), 0);
        let at = out.len() as u64;
        for (s, name) in self.rows.iter().zip(places) {
            out.extend(s.bytes(name, self.wide))
        }
        [at, self.rows.len() as u64, self.rows.len() as u64 - 1]
    }
}

fn free_name(rows: &[Section], plain: &str) -> String {
    let taken = |n: &str| rows.iter().any(|s| s.name == n);
    let more = (1..).map(|i| format!("{plain}{i}"));
    std::iter::once(plain.to_string()).chain(more).find(|n| !taken(n)).unwrap_or_default()
}

/// Sections for a program without any, from what its loader reads.
fn invent(f: &File, lost: impl Fn(u64) -> bool) -> Vec<Section> {
    let (w, [relocs, relocs_len, ..]) = (f.w(), f.shape.relocs);
    let (kind, own, calls) = if f.wide { (4, ".rela.dyn", ".rela.plt") } else { (9, ".rel.dyn", ".rel.plt") };
    let symbols = f.dynamic_symbols() * f.shape.symbol;
    let tag = |t: u64| f.tag(t).unwrap_or(0);
    let part = |kind: u32| f.segment(kind).map_or((0, 0), |s| (s.at, s.size));
    let mut known: Vec<(&str, u32, (u64, u64), u64)> = vec![
        (".interp", CODE, part(INTERP), 0),
        (".dynsym", DYNAMIC_SYMBOLS, (tag(6), symbols), f.shape.symbol),
        (".dynstr", STRINGS, (tag(5), tag(10)), 0),
        (own, kind, (tag(relocs), tag(relocs_len)), f.shape.reloc),
        (calls, kind, (tag(23), tag(2)), f.shape.reloc),
        (".init_array", 14, (tag(25), tag(27)), w),
        (".fini_array", 15, (tag(26), tag(28)), w),
        (".dynamic", 6, part(DYNAMIC), 2 * w),
        (".eh_frame_hdr", CODE, part(UNWIND), 0),
    ];
    known.retain(|k| k.2 .0 != 0 && k.2 .1 != 0);
    known.sort_by_key(|k| k.2);
    let mut rows = vec![Section::default()];
    for s in f.loads().filter(|s| !lost(s.at)) {
        let flags = IS_THERE | (s.flags & 2) as u64 >> 1 | if s.flags & EXEC != 0 { IS_CODE } else { 0 };
        let plain = match s.flags & 3 {
            2 => ".data",
            0 => ".rodata",
            _ => ".text",
        };
        let mut add = |name: &str, kind, at: u64, size, each: u64| {
            let from = s.from + (at - s.at).min(s.len);
            let b = f.b.get(from as usize..(from + size) as usize).unwrap_or(&[]);
            let between = name == plain && size < 16 && b.iter().all(|b| *b == 0);
            if size > 0 && !between {
                let name = free_name(&rows, name);
                let align = if each == 0 { 1 } else { w };
                rows.push(Section { name, kind, flags, at, from, size, each, align, ..Section::default() })
            }
        };
        let (table, behind) = f.table();
        let mut at = s.at + if s.from == 0 { f.shape.header.min(s.len) } else { 0 };
        if table == s.from + (at - s.at) {
            at += (behind - table).min(s.len - (at - s.at))
        }
        let end = s.at + s.len;
        for (name, kind, (from, size), each) in known.iter().filter(|k| s.has(k.2 .0)) {
            if *from < at || from.checked_add(*size).is_none_or(|e| e > end) {
                continue;
            }
            add(plain, CODE, at, from - at, 0);
            add(name, *kind, *from, *size, *each);
            at = from + size
        }
        add(plain, CODE, at, end.saturating_sub(at), 0);
        add(".bss", EMPTY, end, s.size - s.len, 0)
    }
    let find = |n: &str| rows.iter().position(|s| s.name == n).unwrap_or(0) as u32;
    let (names, symbols) = (find(".dynstr"), find(".dynsym"));
    for s in &mut rows {
        match s.kind {
            4 | 9 => s.link = symbols,
            6 => s.link = names,
            DYNAMIC_SYMBOLS => (s.link, s.info) = (names, 1),
            _ => {}
        }
    }
    rows
}
