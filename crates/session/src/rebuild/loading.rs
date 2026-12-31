//! The tables that the loader of Linux reads, written again for a program that was taken from memory. The symbols of
//! the file itself tell the versions of its imports, so its tables are kept and extended.

use super::versions::{symbol_count, symbol_size, Functions, Needs};
use super::{named, put, word, Exports, Shape};
use crate::stubs::{self, To};
use pretend_core::mem::X;
use pretend_os::elf::{Elf, PT_DYNAMIC, PT_INTERP};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// What the loader of a processor does, with the numbers of its relocations.
struct Kind {
    machine: u16,
    bits: u32,
    /// The address of a symbol.
    whole: u64,
    copy: u64,
    /// The address of a function, for all calls and for calls through a stub.
    slot: u64,
    jump: u64,
    relative: u64,
    indirect: u64,
    /// An instruction that returns to the caller.
    back: &'static [u8],
}

const KINDS: [Kind; 5] = [
    Kind { machine: 62, bits: 64, whole: 1, copy: 5, slot: 6, jump: 7, relative: 8, indirect: 37, back: &[0xc3] },
    Kind { machine: 3, bits: 32, whole: 1, copy: 5, slot: 6, jump: 7, relative: 8, indirect: 42, back: &[0xc3] },
    Kind {
        machine: 183,
        bits: 64,
        whole: 257,
        copy: 1024,
        slot: 1025,
        jump: 1026,
        relative: 1027,
        indirect: 1032,
        back: &[0xc0, 0x03, 0x5f, 0xd6],
    },
    Kind {
        machine: 40,
        bits: 32,
        whole: 2,
        copy: 20,
        slot: 21,
        jump: 22,
        relative: 23,
        indirect: 160,
        back: &[0x1e, 0xff, 0x2f, 0xe1],
    },
    // it has no kind of its own for the address of a function
    Kind {
        machine: 243,
        bits: 64,
        whole: 2,
        copy: 4,
        slot: 2,
        jump: 5,
        relative: 3,
        indirect: 58,
        back: &[0x67, 0x80, 0x00, 0x00],
    },
];
const MOST: u64 = 1 << 20;

/// Tags of the dynamic table.
const NEEDED: u64 = 1;
const GOT: u64 = 3;
const STRINGS: u64 = 5;
const STRINGS_LEN: u64 = 10;
const SYMBOLS: u64 = 6;
/// Relocations with and without an addend. The length of the table and of a row follow.
const ADDED: u64 = 7;
const PLAIN: u64 = 17;
const INIT: u64 = 12;
const FINI: u64 = 13;
/// Tables of functions, and the tag of the length.
const LISTS: [(u64, u64); 3] = [(25, 27), (26, 28), (32, 33)];
const DEBUG: u64 = 21;
const PLT_RELOCS: u64 = 23;
const FLAGS: u64 = 30;
const FLAGS_1: u64 = 0x6fff_fffb;
const VERSIONS: u64 = 0x6fff_fff0;
const NEEDS: u64 = 0x6fff_fffe;
const NEEDS_COUNT: u64 = 0x6fff_ffff;
/// Relocations of other kinds, which memory already contains, and what belongs to the tables that are replaced.
const LEFT_OUT: [u64; 17] =
    [2, 7, 8, 9, 17, 18, 19, 20, 23, 35, 36, 37, 0x6fff_fff9, 0x6fff_fffa, VERSIONS, NEEDS, NEEDS_COUNT];

pub struct Loading {
    /// Content of a new segment, and where in it the dynamic table and the path of the loader are.
    pub bytes: Vec<u8>,
    pub dynamic: (u64, u64),
    pub loader: (u64, u64),
    /// Where the loader writes.
    pub filled: Vec<u64>,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy)]
struct Reloc {
    at: u64,
    symbol: u64,
    kind: u64,
    more: u64,
}

struct Old<'a> {
    b: &'a [u8],
    base: u64,
    moved: bool,
    machine: u16,
    w: usize,
}

impl Old<'_> {
    fn num(&self, at: u64, n: usize) -> Option<u64> {
        word(self.b, usize::try_from(at.checked_sub(self.base)?).ok()?, n)
    }

    fn word(&self, at: u64) -> Option<u64> {
        self.num(at, self.w)
    }

    fn slice(&self, at: u64, len: u64) -> Option<&[u8]> {
        let at = usize::try_from(at.checked_sub(self.base)?).ok()?;
        self.b.get(at..at.checked_add(usize::try_from(len).ok()?)?)
    }

    /// An address of a table, which the loader has moved or not.
    fn place(&self, v: u64) -> u64 {
        if self.moved && v < self.b.len() as u64 {
            v + self.base
        } else {
            v
        }
    }

    fn text(&self, at: u64) -> String {
        let b = at.checked_sub(self.base).and_then(|at| self.b.get(at as usize..)).unwrap_or(&[]);
        String::from_utf8_lossy(&b[..b.iter().take(4096).position(|c| *c == 0).unwrap_or(0)]).into_owned()
    }

    /// The slot that a stub of the packer jumps through. `got` is what 32-bit code keeps in a register for that.
    fn slot_of_stub(&self, at: u64, got: u64) -> Option<u64> {
        let b = self.slice(at, 16)?;
        if !matches!(self.machine, 3 | 62) {
            return match stubs::one((self.machine, false), 0, b, at)? {
                (To::Slot(at), _) => Some(at),
                _ => None,
            };
        }
        let from = if b.starts_with(&[0xf3, 0x0f, 0x1e]) && matches!(b[3], 0xfa | 0xfb) { 4 } else { 0 };
        let from = from + (b[from] == 0xf2) as usize;
        let far = i32::from_le_bytes(b.get(from + 2..from + 6)?.try_into().ok()?);
        match (self.machine, b[from], b[from + 1]) {
            (62, 0xff, 0x25) => Some((at + from as u64 + 6).wrapping_add(far as u64)),
            (_, 0xff, 0x25) => Some(far as u32 as u64),
            (3, 0xff, 0xa3) => Some(got.wrapping_add(far as u64) & 0xffff_ffff),
            _ => None,
        }
    }
}

/// Whether the tables of a program for this processor can be written again.
pub fn is_known(e: &Elf) -> bool {
    !e.big && KINDS.iter().any(|k| (k.machine, k.bits) == (e.machine, e.bits))
}

/// Tables for the segment at `at`. The slots of imports are emptied in `b`, the loader fills them again.
pub fn tables(b: &mut [u8], s: &Shape, e: &Elf, slots: &BTreeMap<u64, u64>, all: &Exports, at: u64) -> Option<Loading> {
    let k = KINDS.iter().find(|k| !e.big && (k.machine, k.bits) == (e.machine, e.bits))?;
    let (w, wide) = (k.bits as u64 / 8, k.bits == 64);
    let (plain, row_size, line) = (if wide { ADDED } else { PLAIN }, if wide { 24 } else { 8 }, symbol_size(w));
    let moved = e.kind == 3 && s.base != 0;
    let old = Old { b: &*b, base: s.base, moved, machine: e.machine, w: w as usize };
    let part = |kind: u32| e.segments.iter().find(|p| p.kind == kind).map(|p| (old.place(p.addr), p.mem));
    let loader = old.text(part(PT_INTERP)?.0);
    let table = part(PT_DYNAMIC)?;
    let row = |i: u64| {
        let at = table.0.wrapping_add(i * 2 * w);
        Some((old.word(at)?, old.word(at.wrapping_add(w))?))
    };
    let rows: Vec<(u64, u64)> = (0..(table.1 / (2 * w)).min(4096)).map_while(row).take_while(|r| r.0 != 0).collect();
    let tag = |t: u64| rows.iter().find(|r| r.0 == t).map(|r| r.1);
    let place_of = |t: u64| tag(t).map(|v| old.place(v));
    let read = |at: u64, n: usize| old.num(at, n);
    let (names_at, symbols_at) = (place_of(STRINGS)?, place_of(SYMBOLS)?);
    if !loader.starts_with('/') {
        return None;
    }

    let mut relocs: Vec<Reloc> = vec![];
    for (from, len) in [(plain, plain + 1), (PLT_RELOCS, 2)] {
        let (Some(from), Some(len)) = (place_of(from), tag(len)) else { continue };
        let row = |i: u64| {
            let field = |n: u64| old.word(from.wrapping_add(i * row_size + n * w));
            let (at, info, more) = (old.place(field(0)?), field(1)?, if wide { field(2)? } else { 0 });
            let (symbol, kind) = if wide { (info >> 32, info & 0xffff_ffff) } else { (info >> 8, info & 0xff) };
            Some(Reloc { at, symbol, kind, more })
        };
        relocs.extend((0..(len / row_size).min(MOST)).map_while(row))
    }
    // memory already has what does not depend on a library
    relocs.retain(|r| r.symbol != 0 || r.kind != 0 && r.kind != k.whole && r.kind != k.relative);
    for r in relocs.iter_mut().filter(|r| wide && r.kind == k.indirect) {
        r.more = old.place(r.more)
    }

    let used = relocs.iter().map(|r| r.symbol + 1).max().unwrap_or(1);
    let count = symbol_count(&read, &place_of, w).max(used).min(MOST);
    let mut symbols = old.slice(symbols_at, count * line)?.to_vec();
    let mut names = old.slice(names_at, tag(STRINGS_LEN)?)?.to_vec();
    let mut versions = match place_of(VERSIONS) {
        Some(v) => Some(old.slice(v, count * 2)?.to_vec()),
        None => None,
    };
    let name_of = |i: u64| Some(old.text(names_at.wrapping_add(old.num(symbols_at + i * line, 4)?)));
    let mut known: HashMap<String, u64> = HashMap::new();
    for i in (1..count).rev() {
        known.insert(name_of(i)?, i);
    }

    let mut addends = vec![];
    if !wide {
        // without a field for it, the addend is in the memory that the loader has changed
        let mut places: HashMap<&str, Vec<u64>> = HashMap::new();
        if relocs.iter().any(|r| r.kind == k.whole) {
            all.iter().for_each(|(at, l)| l.iter().for_each(|n| places.entry(&n.1).or_default().push(*at)))
        }
        relocs.retain(|r| {
            if r.symbol == 0 || r.kind != k.whole {
                return r.symbol != 0 && [k.copy, k.slot, k.jump].contains(&r.kind);
            }
            let own = old.num(symbols_at + r.symbol * line + 4, 4).filter(|v| *v != 0).map(|v| old.place(v));
            let name = name_of(r.symbol).unwrap_or_default();
            let to = own.map_or_else(|| places.get(&name[..]).cloned().unwrap_or_default(), |v| vec![v]);
            let value = old.word(r.at).unwrap_or(0);
            let more = to.iter().map(|t| value.wrapping_sub(*t) & 0xffff_ffff).min().filter(|m| *m < MOST);
            addends.extend(more.map(|m| (r.at, m)));
            more.is_some()
        })
    }

    let packed = |at: u64| s.packer.iter().any(|r| at >= r.0 && at < r.1);
    let ran = |at: u64| s.ran.iter().any(|r| at >= r.0 && at < r.1);
    let own = |at: u64| at >= table.0 && at - table.0 < table.1;
    let filled: BTreeMap<u64, Reloc> = relocs.iter().map(|r| (r.at, *r)).collect();
    let got = place_of(GOT).unwrap_or(0);
    let mut more: BTreeMap<u64, u64> = BTreeMap::new();
    for i in 0..(old.b.len() / old.w * usize::from(!s.packer.is_empty())) as u64 {
        let at = s.base + i * w;
        let to = old.word(at).filter(|to| packed(*to) && !filled.contains_key(&at) && !own(at) && !packed(at));
        let stub = to.filter(|_| !ran(at)).and_then(|to| old.slot_of_stub(to, got)).and_then(|slot| filled.get(&slot));
        if let Some(r) = stub.filter(|r| r.kind == k.slot || r.kind == k.jump) {
            more.insert(at, r.symbol);
        }
    }

    let mut notes = vec![];
    let mut ends: Vec<u64> = (0..)
        .zip(&rows)
        .filter(|(_, r)| matches!(r.0, INIT | FINI) && packed(old.place(r.1)))
        .map(|(i, _)| table.0 + (2 * i + 1) * w)
        .collect();
    // the loader calls every entry of a list, and older programs walk through it themselves, so none can be taken out
    let mut calls: BTreeSet<u64> = BTreeSet::new();
    let mut gone: Vec<u64> = vec![];
    // code that ran is code for sure, while a part with code can also hold data that changes
    let mut code = s.ran.iter().copied().chain(s.parts.iter().filter(|p| p.2 & X != 0).map(|p| (p.0, p.1)));
    let nothing = code.find_map(|part| returns(&old, part, k.back, &packed));
    for (list, size) in LISTS {
        let (Some(from), Some(len)) = (place_of(list), tag(size)) else { continue };
        let entries: Vec<u64> = (0..(len / w).min(MOST)).map(|i| from.wrapping_add(i * w)).collect();
        let of_packer: Vec<u64> = entries.iter().copied().filter(|a| old.word(*a).is_some_and(packed)).collect();
        if nothing.is_none() && !of_packer.is_empty() && of_packer.len() == entries.len() {
            gone.extend([list, size])
        }
        calls.extend(of_packer)
    }
    if !ends.is_empty() || !calls.is_empty() && (nothing.is_some() || !gone.is_empty()) {
        notes.push("the start and end functions of the packer are left out".to_string())
    }
    if nothing.is_some() {
        relocs.retain(|r| !calls.contains(&r.at))
    } else {
        calls.clear()
    }

    let mut libraries: BTreeSet<String> =
        rows.iter().filter(|r| r.0 == NEEDED).map(|r| old.text(names_at.wrapping_add(r.1))).collect();
    let highest = versions.iter().flat_map(|v| v.chunks_exact(2)).map(|v| u16::from_le_bytes([v[0], v[1]]) & 0x7fff);
    let next = highest.max().unwrap_or(1) as u64 + 1;
    let text = |off: u64| old.text(names_at.wrapping_add(off));
    let mut needs = Needs::read(&read, &text, place_of(NEEDS), tag(NEEDS_COUNT).unwrap_or(0), next);
    let mut described: HashMap<Arc<str>, Functions> = HashMap::new();
    let mut needed = vec![];
    let free: BTreeMap<u64, u64> =
        slots.iter().map(|x| (*x.0, *x.1)).filter(|x| !filled.contains_key(&x.0) && !own(x.0)).collect();
    for (slot, library, name) in named(&free, w, all) {
        let to = free.get(&slot).copied().unwrap_or(0);
        let names_of = all.get(&to).map_or(&[][..], |v| &v[..]);
        let symbol = names_of.iter().find_map(|n| known.get(&n.1).copied());
        let symbol = symbol.unwrap_or_else(|| {
            let of = described.entry(library.clone()).or_insert_with(|| {
                s.libraries.iter().find(|l| l.name == *library).and_then(Functions::of).unwrap_or_default()
            });
            let file = of.library.clone().unwrap_or(library.to_string());
            let i = symbols.len() as u64 / line;
            symbols.extend((names.len() as u32).to_le_bytes());
            // a weak symbol that no library has does not keep the program from starting
            if wide {
                symbols.extend([0x20, 0, 0, 0]);
                symbols.extend([0; 16])
            } else {
                symbols.extend([0; 8]);
                symbols.extend([0x20, 0, 0, 0])
            }
            names.extend(name.bytes().chain([0]));
            let version = of.version(&name, to).and_then(|v| needs.index(&mut names, &file, v));
            if version.is_some() && versions.is_none() {
                let none = (0..i).flat_map(|i| (i.min(1) as u16).to_le_bytes());
                versions = Some(none.collect())
            }
            if let Some(v) = &mut versions {
                v.extend(version.unwrap_or(1).to_le_bytes())
            }
            if libraries.insert(file.clone()) {
                needed.push(names.len() as u64);
                names.extend(file.bytes().chain([0]))
            }
            known.insert(name.clone(), i);
            i
        });
        more.insert(slot, symbol);
    }
    let mut list: Vec<Reloc> =
        more.iter().map(|(at, symbol)| Reloc { at: *at, symbol: *symbol, kind: k.slot, more: 0 }).collect();
    list.append(&mut relocs);

    let mut bytes = vec![];
    let mut add = |d: &[u8]| {
        bytes.resize(bytes.len().next_multiple_of(16), 0);
        let place = at + bytes.len() as u64;
        bytes.extend(d);
        place
    };
    let words = |v: &[u64]| v.iter().flat_map(|v| v.to_le_bytes()[..w as usize].to_vec()).collect::<Vec<u8>>();
    let row = |r: &Reloc| match wide {
        true => words(&[r.at, r.symbol << 32 | r.kind, r.more]),
        false => words(&[r.at, r.symbol << 8 | r.kind]),
    };
    let path = add(&[loader.as_bytes(), &[0]].concat());
    let symbols_to = add(&symbols);
    let names_to = add(&names);
    let versions_to = versions.map(|v| add(&v));
    let needs_to = Some(needs.bytes()).filter(|b| !b.is_empty()).map(|b| add(&b));
    let relocs_to = add(&list.iter().flat_map(row).collect::<Vec<u8>>());
    let mut out: Vec<(u64, u64)> = needed.into_iter().map(|n| (NEEDED, n)).collect();
    for (t, v) in rows.iter().copied().filter(|r| !LEFT_OUT.contains(&r.0) && !gone.contains(&r.0)) {
        let v = match t {
            STRINGS => names_to,
            SYMBOLS => symbols_to,
            STRINGS_LEN => names.len() as u64,
            INIT | FINI if packed(old.place(v)) => continue,
            GOT | 4 | INIT | FINI | 25 | 26 | 32 | 0x6fff_fef5 | 0x6fff_fffc => old.place(v),
            DEBUG => 0,
            // everything is bound at the start, and the address is fixed now
            FLAGS => v | 8,
            FLAGS_1 => (v | 1) & !0x0800_0000,
            _ => v,
        };
        out.push((t, v))
    }
    if !out.iter().any(|r| r.0 == FLAGS_1) {
        out.push((FLAGS_1, 1))
    }
    out.extend(versions_to.map(|at| (VERSIONS, at)));
    out.extend(needs_to.into_iter().flat_map(|at| [(NEEDS, at), (NEEDS_COUNT, needs.count())]));
    out.extend([(plain, relocs_to), (plain + 1, list.len() as u64 * row_size), (plain + 2, row_size), (0, 0)]);
    let dynamic = add(&out.iter().flat_map(|r| words(&[r.0, r.1])).collect::<Vec<u8>>());
    let filled = list.iter().map(|r| r.at).collect();
    // what the loader fills or nobody reads any more would look like a use of the code of the packer
    ends.extend(list.iter().filter(|r| r.kind == k.slot || r.kind == k.jump).map(|r| r.at));
    let changes = ends.into_iter().map(|at| (at, 0)).chain(addends);
    let changes: Vec<(u64, u64)> = changes.chain(calls.into_iter().map(|at| (at, nothing.unwrap_or(0)))).collect();
    for (at, v) in changes {
        if let Some(i) = at.checked_sub(s.base) {
            put(b, i as usize, &v.to_le_bytes()[..w as usize])
        }
    }
    Some(Loading {
        bytes,
        dynamic: (dynamic, out.len() as u64 * 2 * w),
        loader: (path, loader.len() as u64 + 1),
        filled,
        notes,
    })
}

/// A function of the program that does nothing but return.
fn returns(old: &Old, (from, to): (u64, u64), code: &[u8], packed: &dyn Fn(u64) -> bool) -> Option<u64> {
    let from = from.next_multiple_of(code.len() as u64);
    let b = old.slice(from, to.checked_sub(from)?)?;
    let places = b.windows(code.len()).enumerate().step_by(code.len()).filter(|x| x.1 == code);
    places.map(|x| from + x.0 as u64).find(|at| !packed(*at))
}
