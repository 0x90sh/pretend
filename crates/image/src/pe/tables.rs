//! The tables of a PE file that change with its code: imports, exports, relocations, unwind data,
//! allowed targets of indirect calls, resources.

use super::file::*;
use std::collections::{BTreeMap, BTreeSet};

const MANY: u32 = 1 << 20;

pub struct Import {
    pub library: String,
    pub name: String,
    pub slot: u32,
}

/// One library of the import table. `#5` is a function without a name.
struct Library {
    row: [u8; 20],
    name: String,
    functions: Vec<String>,
    slots: u32,
    /// Everywhere the loader reads for it.
    parts: Vec<u32>,
}

fn libraries(f: &File) -> Vec<Library> {
    let mut out = vec![];
    let mut at = f.dir(IMPORT).0;
    let w = if f.wide { 8 } else { 4 };
    let top = 1u64 << (w * 8 - 1);
    let mut left = MANY;
    while at != 0 && left > 0 {
        let Some(row) = f.slice(at, 20).and_then(|d| <[u8; 20]>::try_from(d).ok()) else {
            break;
        };
        let (names, library, slots) = (u32_at(&row, 0), u32_at(&row, 12), u32_at(&row, 16));
        if slots == 0 || library == 0 {
            break;
        }
        let list = if names == 0 { slots } else { names };
        let mut l = Library { row, name: f.text(library), functions: vec![], slots, parts: vec![library, list] };
        for k in 0..MANY {
            let v = f.word(list.saturating_add(k * w));
            left = left.saturating_sub(1);
            if v == 0 || left == 0 {
                break;
            }
            l.functions.push(if v & top != 0 {
                format!("#{}", v & 0xffff)
            } else {
                l.parts.push(v as u32);
                f.text((v as u32).saturating_add(2))
            })
        }
        left = left.saturating_sub(1);
        out.push(l);
        at += 20
    }
    out
}

pub fn imports(f: &File) -> Vec<Import> {
    let w = if f.wide { 8 } else { 4 };
    let one = |l: Library| {
        let name = l.name;
        let slot = move |i: usize| l.slots + i as u32 * w;
        l.functions.into_iter().enumerate().map(move |(i, n)| Import { library: name.clone(), name: n, slot: slot(i) })
    };
    libraries(f).into_iter().flat_map(one).collect()
}

pub fn same_library(a: &str, b: &str) -> bool {
    let plain = |s: &str| s.to_ascii_lowercase().trim_end_matches(".dll").to_string();
    plain(a) == plain(b)
}

/// The import table with additions, and without entries in parts of the program that disappear.
pub struct NewImports {
    /// Rows that stay as they are.
    old: Vec<u8>,
    /// Libraries with new lists of names, and the slots of those that have them already.
    lists: Vec<(String, Vec<String>, Option<u32>)>,
    word: u32,
    pub changed: bool,
}

impl NewImports {
    pub fn new(f: &File, more: &[(String, String)], gone: impl Fn(u32) -> bool) -> NewImports {
        let mut n = NewImports { old: vec![], lists: vec![], word: if f.wide { 8 } else { 4 }, changed: false };
        n.changed = gone(f.dir(IMPORT).0) || !more.is_empty();
        for l in libraries(f) {
            if gone(l.slots) {
                n.changed = true
            } else if l.parts.iter().any(|p| gone(*p)) {
                n.changed = true;
                n.lists.push((l.name, l.functions, Some(l.slots)))
            } else {
                n.old.extend(l.row)
            }
        }
        let first = n.lists.len();
        for (l, name) in more {
            match n.lists[first..].iter_mut().find(|x| same_library(&x.0, l)) {
                Some(x) if x.1.contains(name) => {}
                Some(x) => x.1.push(name.clone()),
                None => {
                    let l = if l.contains('.') { l.clone() } else { format!("{l}.dll") };
                    n.lists.push((l, vec![name.clone()], None))
                }
            }
        }
        n
    }

    fn bytes(&self, new: bool) -> u32 {
        self.lists.iter().filter(|l| !new || l.2.is_none()).map(|l| (l.1.len() as u32 + 1) * self.word).sum()
    }

    /// Bytes for the slots that have to be writable.
    pub fn slots(&self) -> u32 {
        self.bytes(true)
    }

    /// The table with lists and names for this address, the content of the slots, and their places.
    pub fn table(&self, at: u32, slots: u32) -> (Vec<u8>, Vec<u8>, Vec<Import>) {
        let w = self.word as usize;
        let lists = (at + self.rows()).next_multiple_of(self.word);
        let names = lists + self.bytes(false);
        let (mut head, mut list, mut own, mut texts, mut places) = (self.old.clone(), vec![], vec![], vec![], vec![]);
        let text = |b: &[u8], texts: &mut Vec<u8>| {
            let from = names + texts.len() as u32;
            texts.extend(b);
            texts.push(0);
            texts.resize(texts.len().next_multiple_of(2), 0);
            from
        };
        for (library, functions, there) in &self.lists {
            let from = list.len();
            let first = there.unwrap_or(slots + own.len() as u32);
            for (i, n) in functions.iter().enumerate() {
                let slot = first + (i * w) as u32;
                places.push(Import { library: library.clone(), name: n.clone(), slot });
                let v = match n.strip_prefix('#').and_then(|n| n.parse::<u16>().ok()) {
                    Some(n) => 1 << (w * 8 - 1) | n as u64,
                    None => text(&[&[0, 0], n.as_bytes()].concat(), &mut texts) as u64,
                };
                list.extend(&v.to_le_bytes()[..w])
            }
            list.resize(list.len() + w, 0);
            if there.is_none() {
                own.extend(&list[from..])
            }
            for v in [lists + from as u32, 0, 0, text(library.as_bytes(), &mut texts), first] {
                head.extend(v.to_le_bytes())
            }
        }
        head.resize((lists - at) as usize, 0);
        head.extend(&list);
        head.extend(&texts);
        (head, own, places)
    }

    /// Bytes of the rows, with the empty one at the end.
    pub fn rows(&self) -> u32 {
        self.old.len() as u32 + (self.lists.len() as u32 + 1) * 20
    }
}

/// Place of every address that moves with the program, with the kind of the field.
pub fn relocations(f: &File) -> Option<BTreeMap<u32, (u8, u16)>> {
    let (at, len) = f.dir(RELOC);
    if at == 0 || len < 8 || f.flags() & 1 != 0 {
        return None;
    }
    let b = f.from(at);
    let b = &b[..b.len().min(len as usize)];
    let (mut out, mut o) = (BTreeMap::new(), 0);
    while o + 8 <= b.len() {
        let (page, size) = (u32_at(b, o), u32_at(b, o + 4) as usize);
        if size < 8 {
            break;
        }
        let mut k = 8;
        while k + 2 <= size && o + k + 2 <= b.len() {
            let v = u16_at(b, o + k);
            k += 2;
            let extra = if v >> 12 == 4 { u16_at(b, o + k) } else { 0 };
            k += if v >> 12 == 4 { 2 } else { 0 };
            if v >> 12 != 0 {
                out.insert(page.wrapping_add(v as u32 & 0xfff), ((v >> 12) as u8, extra));
            }
        }
        o += size
    }
    Some(out)
}

pub fn relocation_table(list: &BTreeMap<u32, (u8, u16)>) -> Vec<u8> {
    let mut out = vec![];
    let mut pages: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for (at, (kind, extra)) in list {
        let b = pages.entry(at & !0xfff).or_default();
        b.extend(((*kind as u16) << 12 | (*at & 0xfff) as u16).to_le_bytes());
        if *kind == 4 {
            b.extend(extra.to_le_bytes())
        }
    }
    for (page, mut b) in pages {
        b.resize(b.len().next_multiple_of(4), 0);
        out.extend(page.to_le_bytes());
        out.extend((b.len() as u32 + 8).to_le_bytes());
        out.extend(b)
    }
    out
}

/// Start, end and unwind data of a function.
pub type Entry = (u32, u32, u32);

pub fn exceptions(f: &File) -> Vec<Entry> {
    let (at, len) = f.dir(EXCEPTION);
    if at == 0 || !f.wide {
        return vec![];
    }
    let b = f.from(at);
    let rows = b[..b.len().min(len as usize)].as_chunks::<12>().0;
    rows.iter().map(|r| (u32_at(r, 0), u32_at(r, 4), u32_at(r, 8))).filter(|r| r.0 != 0 && r.1 > r.0).collect()
}

/// An entry and those that it goes on with: a part of a function leads to the entry of the function.
pub fn chain(f: &File, first: Entry) -> Vec<Entry> {
    let mut out = vec![first];
    let mut unwind = first.2;
    while out.len() < 32 {
        // an odd address is that of another entry
        let at = match f.slice(unwind, 4) {
            _ if unwind & 1 != 0 => unwind - 1,
            Some(d) if d[0] >> 3 & 4 != 0 => unwind + 4 + 2 * (d[2] as u32).next_multiple_of(2),
            _ => break,
        };
        let Some(d) = f.slice(at, 12) else { break };
        unwind = u32_at(d, 8);
        out.push((u32_at(d, 0), u32_at(d, 4), unwind))
    }
    out
}

/// Unwind data for a later part of a function, which only leads to the entry of the function.
pub fn part_of(f: &File, e: Entry) -> Option<Vec<u8>> {
    let of = chain(f, e).into_iter().find(|c| c.2 & 1 == 0)?;
    // version 1 with the flag for a chain, no prologue, and the same frame register
    let mut out = vec![0x21, 0, 0, f.slice(of.2, 4)?[3]];
    [of.0, of.1, of.2].iter().for_each(|v| out.extend(v.to_le_bytes()));
    Some(out)
}

/// The function that unwind data names for exceptions.
pub fn handler(f: &File, unwind: u32) -> Option<u32> {
    let d = f.slice(unwind, 4).filter(|_| unwind & 1 == 0)?;
    let (flags, codes) = (d[0] >> 3, d[2] as u32);
    let at = unwind.checked_add(4 + 2 * codes.next_multiple_of(2))?;
    (flags & 3 != 0 && flags & 4 == 0).then(|| f.u32(at)).filter(|r| *r != 0)
}

/// Functions of the export table: the place of the entry, and what it points to.
pub fn exports(f: &File) -> Vec<(u32, u32)> {
    let (at, len) = f.dir(EXPORT);
    let Some(d) = f.slice(at, 40).filter(|_| at != 0) else {
        return vec![];
    };
    let (count, table) = (u32_at(d, 20).min(0x10000), u32_at(d, 28));
    let inside = |rva: u32| rva >= at && rva - at < len;
    (0..count)
        .map(|i| table.saturating_add(i * 4))
        .map(|p| (p, f.u32(p)))
        .filter(|e| e.1 != 0 && !inside(e.1))
        .collect()
}

/// Fields of the load configuration, with their places for 32 and 64 bits.
#[derive(Clone, Copy)]
pub struct Field(pub u32, pub u32);
/// Handlers of exceptions that a 32-bit program allows.
pub const HANDLER_TABLE: Field = Field(0x40, 0x60);
pub const HANDLER_COUNT: Field = Field(0x44, 0x68);
pub const GUARD_TABLE: Field = Field(0x50, 0x80);
pub const GUARD_COUNT: Field = Field(0x54, 0x88);
pub const GUARD_FLAGS: Field = Field(0x58, 0x90);
pub const LONG_JUMP_TABLE: Field = Field(0x70, 0xb0);
pub const LONG_JUMP_COUNT: Field = Field(0x74, 0xb8);
pub const DYNAMIC_TABLE: Field = Field(0x78, 0xc0);
pub const DYNAMIC: Field = Field(0x88, 0xe0);

/// Flag of the program for its table of places where long jumps arrive.
pub const HAS_LONG_JUMPS: u32 = 0x1_0000;
/// Flag of an allowed target with the hash of its type in front of it.
const HAS_HASH: u8 = 8;

pub fn config(f: &File, field: Field, len: u32) -> Option<u32> {
    let at = f.dir(LOAD_CONFIG).0;
    let o = if f.wide { field.1 } else { field.0 };
    (at != 0 && f.u32(at) >= o + len).then_some(at + o)
}

/// The place of the table with allowed handlers of exceptions, and what it holds.
pub fn handlers(f: &File) -> Option<(u32, Vec<u32>)> {
    let table = f.word(config(f, HANDLER_TABLE, 4).filter(|_| !f.wide)?).checked_sub(f.base)? as u32;
    let count = f.word(config(f, HANDLER_COUNT, 4)?).min(MANY as u64) as u32;
    let b = f.slice(table, count * 4).filter(|b| !b.is_empty())?;
    Some((table, b.chunks_exact(4).map(|r| u32_at(r, 0)).collect()))
}

/// Places where long jumps may arrive.
pub fn long_jumps(f: &File) -> Vec<u32> {
    let field = |x: Field| config(f, x, 4).map_or(0, |at| f.word(at));
    let count = field(LONG_JUMP_COUNT).min(MANY as u64) as usize;
    let table = field(LONG_JUMP_TABLE).checked_sub(f.base).and_then(|t| u32::try_from(t).ok());
    let Some(b) = table.filter(|_| count > 0).map(|t| f.from(t)) else {
        return vec![];
    };
    let more = config(f, GUARD_FLAGS, 4).map_or(0, |at| f.u32(at) >> 28) as usize;
    let rows = |size: usize| -> Vec<u32> { b.chunks_exact(size).take(count).map(|r| u32_at(r, 0)).collect() };
    let sound =
        |l: &Vec<u32>| l.len() == count && l.windows(2).all(|w| w[0] < w[1]) && l.iter().all(|r| f.find(*r).is_some());
    // linkers do not agree on whether these rows have the bytes behind the address too
    [4 + more, 4].into_iter().map(rows).find(sound).unwrap_or_default()
}

/// Allowed targets of indirect calls, with the bytes that follow each of them.
pub struct Guard {
    pub list: BTreeMap<u32, Vec<u8>>,
}

impl Guard {
    pub fn read(f: &File) -> Option<Guard> {
        let table = f.word(config(f, GUARD_TABLE, 4)?).checked_sub(f.base)?;
        let count = f.word(config(f, GUARD_COUNT, 4)?).min(MANY as u64) as u32;
        let more = f.u32(config(f, GUARD_FLAGS, 4)?) >> 28;
        if count == 0 {
            return None;
        }
        let b = f.slice(u32::try_from(table).ok()?, count * (4 + more))?;
        let rows = b.chunks_exact(4 + more as usize);
        Some(Guard { list: rows.map(|r| (u32_at(r, 0), r[4..].to_vec())).collect() })
    }

    /// Adds new code with the flags of the old one. It has no hash of its type in front of it.
    pub fn add(&mut self, rva: u32, mut more: Vec<u8>) {
        more.iter_mut().take(1).for_each(|b| *b &= !HAS_HASH);
        self.list.insert(rva, more);
    }

    pub fn table(&self) -> Vec<u8> {
        self.list.iter().flat_map(|(at, more)| [&at.to_le_bytes(), &more[..]].concat()).collect()
    }
}

/// Moves the addresses inside of the resources. Returns whether everything in them is understood.
pub fn move_resources(section: &mut Section, at: u32, len: u32, to: u32) -> bool {
    let from = section.rva;
    let d = &mut section.data;
    let Some(root) = at.checked_sub(from).map(|r| r as usize) else {
        return false;
    };
    let end = section.size as u64 + from as u64;
    let (mut open, mut seen, mut leaves) = (vec![0usize], BTreeSet::new(), BTreeSet::new());
    while let Some(o) = open.pop() {
        if !seen.insert(o) {
            continue;
        }
        if o + 16 > len as usize || root + o + 16 > d.len() || seen.len() > MANY as usize {
            return false;
        }
        let n = u16_at(d, root + o + 12) as usize + u16_at(d, root + o + 14) as usize;
        for k in 0..n {
            let v = u32_at(d, root + o + 16 + k * 8 + 4);
            match v >> 31 {
                0 => {
                    leaves.insert(v as usize);
                }
                _ => open.push((v & 0x7fff_ffff) as usize),
            }
        }
    }
    let inside = |l: &usize| {
        let (rva, size) = (u32_at(d, root + l), u32_at(d, root + l + 4));
        root + l + 16 <= d.len() && rva >= from && rva as u64 + size as u64 <= end
    };
    if !leaves.iter().all(inside) {
        return false;
    }
    for l in leaves {
        let v = u32_at(d, root + l);
        put32(d, root + l, v - from + to)
    }
    section.rva = to;
    true
}
