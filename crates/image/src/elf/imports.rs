//! More imports for a Linux program: the tables that its loader reads, with new rows in new places.

use super::file::*;
use super::sections::{Part, DYNAMIC_SYMBOLS, HASHES, NEEDS, VERSIONS};
use crate::piece::{put32, u16_at, u32_at};

/// Tags of the dynamic table.
const LIBRARY: u64 = 1;
const HASHES_AT: u64 = 4;
const STRINGS_AT: u64 = 5;
const SYMBOLS_AT: u64 = 6;
const STRINGS_LEN: u64 = 10;
const VERSIONS_AT: u64 = 0x6fff_fff0;
const DEFINED_COUNT: u64 = 0x6fff_fffd;
const NEEDS_AT: u64 = 0x6fff_fffe;
const NEEDS_COUNT: u64 = 0x6fff_ffff;
const MOST_VERSIONS: usize = 1 << 14;
/// Largest number of a version. The bit above it hides a symbol.
const LAST: u16 = 0x7fff;
/// A symbol without a kind, which may be missing in the libraries without keeping the program from starting.
const WEAK: u8 = 0x20;

/// A function of a library, and its version if it is known.
#[derive(Clone)]
pub struct Import {
    pub library: String,
    pub name: String,
    pub version: Option<String>,
}

impl Import {
    /// The name may end with `@` and a version.
    pub fn new(library: &str, name: &str) -> Import {
        let (name, version) = name.split_once('@').unwrap_or((name, ""));
        let version = Some(version.trim_start_matches('@')).filter(|v| !v.is_empty());
        Import { library: library.into(), name: name.into(), version: version.map(String::from) }
    }
}

pub struct Grown {
    /// What the loader only reads.
    pub fixed: Vec<u8>,
    /// What it changes: the slots, then the dynamic table.
    pub written: Vec<u8>,
    /// Address and length of the dynamic table.
    pub dynamic: (u64, u64),
    pub parts: Vec<Part>,
}

struct Version {
    hash: u32,
    flags: u16,
    number: u16,
    name: u32,
}

/// The versions that a program needs of a library.
struct Need {
    library: u32,
    versions: Vec<Version>,
}

/// Whether the program has a loader and tables that can get more rows.
pub fn possible(f: &File) -> bool {
    (f.segment(INTERP).is_some() || f.tag(LIBRARY).is_some()) && grow(f, &[], 0, 0).is_some()
}

/// The tables for `at`, and the slots of the new imports for `slots`.
pub fn grow(f: &File, list: &[Import], at: u64, slots: u64) -> Option<Grown> {
    let (w, wide, shape) = (f.w(), f.wide, f.shape);
    let [relocs_at, relocs_len, relocs_each, _] = shape.relocs;
    let copy = |tag: u64, len: u64| Some(f.slice(f.tag(tag)?, len)?.to_vec());
    let count = f.dynamic_symbols().max(1);
    let mut symbols = copy(SYMBOLS_AT, count * shape.symbol)?;
    let mut strings = copy(STRINGS_AT, f.tag(STRINGS_LEN)?)?;
    if strings.last() != Some(&0) {
        strings.push(0)
    }
    let mut relocs = match f.tag(relocs_len) {
        Some(len) => copy(relocs_at, len / shape.reloc * shape.reloc)?,
        None => vec![],
    };
    let mut versions = match f.tag(VERSIONS_AT) {
        Some(_) => Some(copy(VERSIONS_AT, count * 2)?),
        // the first two numbers stand for nothing and for any version
        None if list.iter().any(|x| x.version.is_some()) => {
            Some((0..count).flat_map(|i| (i.min(1) as u16).to_le_bytes()).collect())
        }
        None => None,
    };
    let mut hashes = match f.tag(HASHES_AT) {
        Some(at) => {
            let head = f.slice(at, 8)?;
            Some(f.slice(at, 8 + 4 * (u32_at(head, 0) as u64 + u32_at(head, 4) as u64))?.to_vec())
        }
        None => None,
    };
    let mut needs = needs(f)?;
    let used = versions.iter().flat_map(|v| v.chunks_exact(2)).map(|v| u16_at(v, 0) & LAST);
    let used = used.chain(needs.iter().flat_map(|n| &n.versions).map(|v| v.number & LAST)).max();
    let defined = f.tag(DEFINED_COUNT).unwrap_or(0).min(LAST as u64) as u16;
    let mut last = used.unwrap_or(1).max(defined).max(1);

    let mut rows = f.dynamic_rows();
    let libraries = rows.iter().filter(|r| r.0 == LIBRARY).map(|r| text(&strings, r.1));
    let mut libraries: Vec<String> = libraries.collect();
    for (i, x) in list.iter().enumerate() {
        if !libraries.contains(&x.library) {
            rows.push((LIBRARY, add(&mut strings, &x.library) as u64));
            libraries.push(x.library.clone())
        }
        if let Some(all) = &mut versions {
            let version = x.version.as_ref().and_then(|v| version(&mut needs, &mut strings, &x.library, v, &mut last));
            all.extend(version.unwrap_or(1).to_le_bytes())
        }
        let symbol = symbols.len() as u64 / shape.symbol;
        let name = add(&mut strings, &x.name);
        symbols.extend(SymbolRow { name, info: WEAK, ..SymbolRow::default() }.bytes(wide));
        let kind = symbol << (if wide { 32 } else { 8 }) | SLOT as u64;
        relocs.extend([number(slots + i as u64 * w, wide), number(kind, wide)].concat());
        if wide {
            relocs.extend([0; 8])
        }
    }

    if let Some(b) = &mut hashes {
        // it has a row for every symbol, and no name leads to those of the new ones
        let total = symbols.len() / shape.symbol as usize;
        b.resize(8 + 4 * (u32_at(b, 0) as usize + total), 0);
        put32(b, 4, total as u32)
    }

    let mut fixed = vec![];
    let mut parts = vec![];
    let mut new =
        vec![(STRINGS_LEN, strings.len() as u64), (relocs_len, relocs.len() as u64), (relocs_each, shape.reloc)];
    let mut put = |tag: u64, (kind, name): (u32, &'static str), b: &[u8], each: u64, info: usize| {
        fixed.resize(fixed.len().next_multiple_of(16), 0);
        let to = at + fixed.len() as u64;
        fixed.extend(b);
        new.push((tag, to));
        let old = f.tag(tag).unwrap_or(0);
        parts.push(Part { kind, name, old, at: to, size: b.len() as u64, each, info: info as u32 })
    };
    put(SYMBOLS_AT, (DYNAMIC_SYMBOLS, ".dynsym"), &symbols, shape.symbol, 1);
    put(STRINGS_AT, (STRINGS, ".dynstr"), &strings, 0, 0);
    put(relocs_at, if wide { (4, ".rela.dyn") } else { (9, ".rel.dyn") }, &relocs, shape.reloc, 0);
    if let Some(b) = &hashes {
        put(HASHES_AT, (HASHES, ".hash"), b, 4, 0)
    }
    if let Some(b) = &versions {
        put(VERSIONS_AT, (VERSIONS, ".gnu.version"), b, 2, 0)
    }
    if !needs.is_empty() {
        put(NEEDS_AT, (NEEDS, ".gnu.version_r"), &needs_bytes(&needs), 0, needs.len());
        new.push((NEEDS_COUNT, needs.len() as u64))
    }
    for (tag, v) in new {
        match rows.iter_mut().find(|r| r.0 == tag) {
            Some(r) => r.1 = v,
            None => rows.push((tag, v)),
        }
    }
    rows.push((0, 0));

    let mut written = vec![0; (list.len() * w as usize).next_multiple_of(16)];
    let dynamic = (slots + written.len() as u64, rows.len() as u64 * 2 * w);
    written.extend(rows.iter().flat_map(|r| [number(r.0, wide), number(r.1, wide)].concat()));
    let old = f.segment(DYNAMIC)?.at;
    let (kind, name) = (6, ".dynamic");
    parts.push(Part { kind, name, old, at: dynamic.0, size: dynamic.1, each: 2 * w, info: 0 });
    Some(Grown { fixed, written, dynamic, parts })
}

fn add(strings: &mut Vec<u8>, s: &str) -> u32 {
    let at = strings.len() as u32;
    strings.extend(s.bytes().filter(|b| *b != 0).chain([0]));
    at
}

/// The number for symbols with a version, which is new if the program did not ask for it yet.
fn version(needs: &mut Vec<Need>, strings: &mut Vec<u8>, library: &str, name: &str, last: &mut u16) -> Option<u16> {
    let known = needs.iter().position(|n| text(strings, n.library as u64) == library);
    let i = known.unwrap_or(needs.len());
    let mut versions = needs.get(i).into_iter().flat_map(|n| &n.versions);
    if let Some(v) = versions.find(|v| text(strings, v.name as u64) == name) {
        return Some(v.number);
    }
    if *last + 1 >= LAST {
        return None;
    }
    *last += 1;
    if known.is_none() {
        needs.push(Need { library: add(strings, library), versions: vec![] })
    }
    needs[i].versions.push(Version { hash: hash(name), flags: 0, number: *last, name: add(strings, name) });
    Some(*last)
}

/// What the loader compares before the name of a version.
fn hash(name: &str) -> u32 {
    name.bytes().fold(0u32, |h, b| {
        let h = (h << 4).wrapping_add(b as u32);
        (h ^ (h >> 28) << 4) & 0x0fff_ffff
    })
}

fn needs(f: &File) -> Option<Vec<Need>> {
    let (mut out, mut left) = (vec![], MOST_VERSIONS);
    let mut next = f.tag(NEEDS_AT).filter(|_| f.tag(NEEDS_COUNT).is_some_and(|n| n > 0));
    while let Some(at) = next {
        let b = f.slice(at, 16)?;
        let mut need = Need { library: u32_at(b, 4), versions: vec![] };
        let mut one = Some(at.checked_add(u32_at(b, 8) as u64)?).filter(|_| u16_at(b, 2) > 0);
        while let Some(at) = one {
            left = left.checked_sub(1)?;
            let v = f.slice(at, 16)?;
            let (hash, flags, number, name) = (u32_at(v, 0), u16_at(v, 4), u16_at(v, 6), u32_at(v, 8));
            need.versions.push(Version { hash, flags, number, name });
            one = after(at, u32_at(v, 12))?
        }
        left = left.checked_sub(1)?;
        next = after(at, u32_at(b, 12))?;
        if !need.versions.is_empty() {
            out.push(need)
        }
    }
    Some(out)
}

/// The place of the next row, if there is one.
fn after(at: u64, more: u32) -> Option<Option<u64>> {
    if more == 0 {
        return Some(None);
    }
    at.checked_add(more as u64).map(Some)
}

fn needs_bytes(needs: &[Need]) -> Vec<u8> {
    let mut out: Vec<u8> = vec![];
    for (i, n) in needs.iter().enumerate() {
        let many = n.versions.len();
        let next = if i + 1 < needs.len() { 16 + 16 * many as u32 } else { 0 };
        out.extend([1, many as u16].map(u16::to_le_bytes).concat());
        out.extend([n.library, 16, next].map(u32::to_le_bytes).concat());
        for (k, v) in n.versions.iter().enumerate() {
            let next = if k + 1 < many { 16 } else { 0 };
            out.extend(v.hash.to_le_bytes());
            out.extend([v.flags, v.number].map(u16::to_le_bytes).concat());
            out.extend([v.name, next].map(u32::to_le_bytes).concat())
        }
    }
    out
}
