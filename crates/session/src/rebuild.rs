//! Turns an image from memory back into a file that a disassembler loads: the layout of the sections, the entry point,
//! and the imports, which are found by the addresses that the program calls.

mod loading;
mod reached;
mod versions;

pub use reached::{calls, import_place, Call, Passed};
pub use versions::{Functions, Library};

use crate::say::some;
use pretend_core::mem::{R, W, X};
use pretend_os::elf::{Elf, Segment, PT_DYNAMIC, PT_GNU_STACK, PT_INTERP};
use pretend_os::pe::{self, Pe};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

pub type Exports = HashMap<u64, Vec<(Arc<str>, String)>>;
pub type Import = (u64, Arc<str>, String);

#[derive(Clone, Default)]
pub struct Shape {
    pub base: u64,
    pub bytes: Vec<u8>,
    pub head: Option<Vec<u8>>,
    pub entry: Option<u64>,
    pub narrow: bool,
    pub parts: Vec<(u64, u64, u8)>,
    pub ran: Vec<(u64, u64)>,
    /// Pointers to functions of libraries that were stored later, as slot and function.
    pub later: Vec<(u64, u64)>,
    /// Calls that reach a library through the packer: the 6 bytes of the original instruction, and the function.
    pub calls: Vec<(u64, u64)>,
    pub names: Vec<(u64, String)>,
    /// Ranges with code of the packer.
    pub packer: Vec<(u64, u64)>,
    /// The libraries of a program for Linux.
    pub libraries: Vec<Library>,
}

#[derive(Clone, Default)]
pub struct Built {
    pub bytes: Vec<u8>,
    pub imports: Vec<Import>,
    pub notes: Vec<String>,
}

impl Shape {
    pub fn byte(&self, at: u64) -> Option<u8> {
        self.bytes.get(usize::try_from(at.checked_sub(self.base)?).ok()?).copied()
    }
}

impl Built {
    pub fn libraries(&self) -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = vec![];
        for (_, lib, _) in &self.imports {
            match v.iter_mut().find(|l| l.0 == **lib) {
                Some(l) => l.1 += 1,
                None => v.push((lib.to_string(), 1)),
            }
        }
        v.sort_by_key(|l| std::cmp::Reverse(l.1));
        v
    }
}

const MOST_IMPORTS: usize = 50_000;
const MOST_MORE: usize = 1 << 24;
const ALIGN: u32 = 0x1000;
const I386: u16 = 3;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const FIRST: [&str; 7] =
    ["kernel32.dll", "user32.dll", "advapi32.dll", "ws2_32.dll", "msvcrt.dll", "ucrtbase.dll", "vcruntime140.dll"];
const LAST: [&str; 2] = ["kernelbase.dll", "ntdll.dll"];

fn word(b: &[u8], at: usize, w: usize) -> Option<u64> {
    let mut v = [0; 8];
    v[..w].copy_from_slice(b.get(at..at.checked_add(w)?)?);
    Some(u64::from_le_bytes(v))
}

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    if let Some(to) = at.checked_add(v.len()).and_then(|end| b.get_mut(at..end)) {
        to.copy_from_slice(v)
    }
}

fn rank(lib: &str) -> usize {
    let is = |n: &&str| lib.eq_ignore_ascii_case(n);
    FIRST.iter().position(is).unwrap_or(if LAST.iter().any(|n| is(n)) { 99 } else { 50 })
}

/// Neighbors get the same library when possible, because an import table keeps the functions of a library together.
pub fn named(slots: &BTreeMap<u64, u64>, w: u64, all: &Exports) -> Vec<Import> {
    let mut out = vec![];
    let list: Vec<(u64, u64)> = slots.iter().map(|x| (*x.0, *x.1)).collect();
    let mut i = 0;
    while i < list.len() && out.len() < MOST_IMPORTS {
        let first = i;
        let run = 1 + list[i..].windows(2).take_while(|p| p[1].0 - p[0].0 == w).count();
        let names = |k: usize| all.get(&list[k].1).map_or(&[][..], |v| &v[..]);
        let far = |lib: &str| {
            (first..first + run).take_while(|k| names(*k).iter().any(|n| n.0.eq_ignore_ascii_case(lib))).count()
        };
        let best = names(i).iter().max_by_key(|n| (far(&n.0), std::cmp::Reverse(rank(&n.0)))).map(|n| n.0.clone());
        let Some(lib) = best else {
            i += 1;
            continue;
        };
        for k in i..i + far(&lib) {
            let mut fits = names(k).iter().filter(|n| n.0.eq_ignore_ascii_case(&lib)).map(|n| &n.1);
            let name = fits.clone().find(|n| !n.starts_with(['_', '#'])).or(fits.next()).cloned().unwrap_or_default();
            out.push((list[k].0, lib.clone(), name))
        }
        i += far(&lib)
    }
    out
}

fn slots(s: &Shape, w: usize, all: &Exports) -> BTreeMap<u64, u64> {
    let ran = |at: u64| {
        let i = s.ran.partition_point(|r| r.0 <= at);
        i > 0 && at < s.ran[i - 1].1
    };
    let mut v: BTreeMap<u64, u64> = BTreeMap::new();
    for (i, x) in s.bytes.chunks_exact(w).enumerate() {
        let (at, x) = (s.base + (i * w) as u64, word(x, 0, w).unwrap_or(0));
        if x > 0xffff && all.contains_key(&x) && !ran(at) {
            v.insert(at, x);
        }
    }
    v.extend(s.later.iter().copied().filter(|x| all.contains_key(&x.1)));
    v
}

/// In 32 bits, any number may be the address of a function by chance. A real slot has another one beside it, or code
/// that names it.
fn without_chance(slots: &mut BTreeMap<u64, u64>, s: &Shape, old: &BTreeMap<u64, Import>) {
    let alone =
        |at: &u64| !old.contains_key(at) && !slots.contains_key(&(at + 4)) && !slots.contains_key(&at.wrapping_sub(4));
    let alone: HashSet<u64> = slots.keys().copied().filter(alone).collect();
    if alone.is_empty() {
        return;
    }
    let numbers = s.bytes.windows(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as u64);
    let own = s.base..s.base + s.bytes.len() as u64;
    let used: HashSet<u64> = numbers.filter(|n| own.contains(n) && alone.contains(n)).collect();
    slots.retain(|at, _| !alone.contains(at) || used.contains(at))
}

/// Divides pointers to functions that were stored after the moment of the file into slots for the loader and variables
/// of the program. A single one in writable memory that was empty is a variable. If the loader filled it, the program
/// would find work done that it has not done yet.
pub fn divide(s: &Shape, all: &Exports, stored: Vec<(u64, u64)>) -> (Vec<(u64, u64)>, Vec<(u64, u64)>) {
    let w = if s.narrow { 4 } else { 8 };
    let there = slots(s, w, all);
    let new: BTreeSet<u64> = stored.iter().map(|x| x.0).collect();
    let is_slot = |at: u64| new.contains(&at) || there.contains_key(&at);
    let empty = |at: u64| at.checked_sub(s.base).and_then(|i| word(&s.bytes, i as usize, w)) == Some(0);
    let writable = |at: u64| s.parts.iter().any(|p| at >= p.0 && at < p.1 && p.2 & W != 0);
    let table = |at: u64| is_slot(at.wrapping_add(w as u64)) || is_slot(at.wrapping_sub(w as u64));
    stored.into_iter().partition(|x| !empty(x.0) || !writable(x.0) || table(x.0))
}

struct Layout {
    b: Vec<u8>,
    base: u64,
    nt: usize,
    wide: bool,
    headers: usize,
    count: usize,
    align: u32,
    end: u32,
}

impl Layout {
    fn new(b: Vec<u8>, base: u64) -> Layout {
        let num = |at: usize| pe::u32_at(&b, at).unwrap_or(0);
        let half = |at: usize| pe::u16_at(&b, at).unwrap_or(0) as usize;
        let nt = num(0x3c) as usize;
        let (wide, headers, count) = (half(nt + 24) == 0x20b, nt + 24 + half(nt + 20), half(nt + 6));
        let align = num(nt + 24 + 32);
        // the file of an image with a small alignment has the same layout as its memory
        let align = if align.is_power_of_two() { align.max(16) } else { ALIGN };
        Layout { base, nt, wide, headers, count, align, end: 0, b }
    }

    fn num(&self, at: usize) -> u32 {
        pe::u32_at(&self.b, at).unwrap_or(0)
    }

    fn set(&mut self, at: usize, v: u32) {
        put(&mut self.b, at, &v.to_le_bytes())
    }

    fn rows(&self) -> Vec<usize> {
        (0..self.count).map(|i| self.headers + 40 * i).collect()
    }

    fn word(&self) -> usize {
        if self.wide {
            8
        } else {
            4
        }
    }

    fn change(&mut self, at: usize, on: u16, off: u16) {
        let v = pe::u16_at(&self.b, at).unwrap_or(0) & !off | on;
        put(&mut self.b, at, &v.to_le_bytes())
    }

    fn dir(&self, i: usize) -> (u32, u32) {
        let at = self.nt + 24 + if self.wide { 112 } else { 96 } + 8 * i;
        (self.num(at), self.num(at + 4))
    }

    fn set_dir(&mut self, i: usize, d: (u32, u32)) {
        let at = self.nt + 24 + if self.wide { 112 } else { 96 } + 8 * i;
        self.set(at, d.0);
        self.set(at + 4, d.1)
    }

    fn mark(&mut self, ranges: &[(u64, u64)], flags: u32) {
        for h in self.rows() {
            let from = self.base + self.num(h + 12) as u64;
            let to = from + self.num(h + 16) as u64;
            if ranges.iter().any(|r| r.0 < to && r.1 > from) {
                self.set(h + 36, self.num(h + 36) | flags)
            }
        }
    }

    fn sections(&mut self, len: usize) {
        self.set(self.nt + 24 + 32, self.align);
        self.set(self.nt + 24 + 36, self.align);
        for h in self.rows() {
            let (vsize, rva, raw) = (self.num(h + 8), self.num(h + 12), self.num(h + 16));
            let size = if vsize == 0 { raw } else { vsize }.checked_next_multiple_of(self.align).unwrap_or(0);
            self.set(h + 16, size);
            self.set(h + 20, rva);
            self.end = self.end.max(rva.saturating_add(size))
        }
        if (self.end as usize) < len {
            self.end = (len as u32).next_multiple_of(self.align);
            self.stretch(0, 0)
        }
    }

    /// Lets the last section go on to the end.
    fn stretch(&mut self, on: u32, off: u32) {
        let Some(h) = self.rows().pop() else { return };
        let size = self.end.saturating_sub(self.num(h + 12));
        self.set(h + 8, size);
        self.set(h + 16, size);
        self.set(h + 36, self.num(h + 36) & !off | on)
    }

    fn clean(&mut self, len: usize) {
        put(&mut self.b, self.nt + 12, &[0; 8]);
        self.set(self.nt + 24 + 64, 0);
        for i in 0..16 {
            let d = self.dir(i);
            if matches!(i, 4 | 11) || d.0 as u64 + d.1 as u64 > len as u64 {
                self.set_dir(i, (0, 0))
            }
        }
    }

    /// Whether the relocations are still there. Without them the file is marked as fixed.
    fn relocations(&mut self) -> bool {
        let d = self.dir(5);
        let (page, size) = (self.num(d.0 as usize), self.num(d.0 as usize + 4));
        if d.0 != 0 && page != 0 && page % 0x1000 == 0 && page < self.end && size >= 8 && size <= d.1 {
            return true;
        }
        self.set_dir(5, (0, 0));
        self.change(self.nt + 22, 1, 0);
        self.change(self.nt + 24 + 70, 0, 0x40);
        false
    }

    fn unwind(&mut self) {
        let there = Pe::read(&self.b).map_or(0, |p| p.functions(&self.b).len());
        if let Some(t) = unwind_table(&self.b).filter(|t| self.wide && t.1 as usize / 12 > there) {
            self.set_dir(3, t)
        }
    }

    /// Adds data as a section of its own, or to the last one if the headers have no room or a packer uses it.
    fn append(&mut self, name: &[u8], d: &[u8]) {
        const DATA: u32 = 0xc000_0040;
        const DISCARD: u32 = 0x0200_0000;
        let h = self.headers + 40 * self.count;
        let (at, size) = (self.end, (d.len() as u32).next_multiple_of(self.align));
        let first = if self.count == 0 { at } else { self.num(self.headers + 12) } as usize;
        let room = h + 40 <= first && self.b.get(h..h + 40).is_some_and(|b| b.iter().all(|b| *b == 0));
        self.b.resize(at as usize, 0);
        self.b.extend(d);
        self.end = at + size;
        self.b.resize(self.end as usize, 0);
        if !room {
            // a last section is often one that the system frees once the program or driver has started
            return self.stretch(DATA, DISCARD);
        }
        put(&mut self.b, h, name);
        for (o, v) in [(8, size), (12, at), (16, size), (20, at), (36, DATA)] {
            self.set(h + o, v)
        }
        self.count += 1;
        put(&mut self.b, self.nt + 6, &(self.count as u16).to_le_bytes())
    }
}

pub fn pe(s: &Shape, all: &Exports) -> Built {
    let mut b = s.bytes.clone();
    let mut notes = vec![];
    if let Some(h) = &s.head {
        put(&mut b, 0, &h[..h.len().min(s.bytes.len())])
    }
    let most = s.bytes.len() + MOST_MORE;
    let fits = |x: &pe::Section| x.rva as usize + x.span() as usize <= most;
    let good = |p: &Pe| p.span() as usize <= most && p.align as usize <= most && p.sections.iter().all(fits);
    if !Pe::head(&b).is_ok_and(|p| good(&p.0)) {
        let h = plain_head(s);
        put(&mut b, 0, &h);
        notes.push("its headers were not found, so the sections come from the access rights of the memory".into())
    }
    let mut f = Layout::new(b, s.base);
    f.sections(s.bytes.len());
    f.mark(&s.ran, pe::S_EXEC | 0x20);
    let w = f.word();
    put(&mut f.b, f.nt + 24 + if f.wide { 24 } else { 28 }, &s.base.to_le_bytes()[..w]);
    if let Some(e) = s.entry.and_then(|e| u32::try_from(e.wrapping_sub(s.base)).ok()) {
        f.set(f.nt + 24 + 16, e)
    }
    f.clean(s.bytes.len());
    if !f.relocations() {
        notes.push(format!("its relocations are gone, so it only fits at {:#x}", s.base))
    }
    f.unwind();
    let imports = imports(&mut f, s, all, &mut notes);
    f.set(f.nt + 24 + 56, f.end);
    if f.count > 0 {
        f.set(f.nt + 24 + 60, f.num(f.headers + 12))
    }
    f.b.resize(f.end as usize, 0);
    Built { bytes: f.b, imports, notes }
}

fn imports(f: &mut Layout, s: &Shape, all: &Exports, notes: &mut Vec<String>) -> Vec<Import> {
    let w = f.word();
    let mut old: BTreeMap<u64, Import> = BTreeMap::new();
    for i in Pe::read(&f.b).map_or(vec![], |p| p.imports(&f.b)).into_iter().filter(|i| !i.delayed) {
        let lib: Arc<str> = i.dll.into();
        for (name, rva) in i.names.into_iter().filter(|n| !n.0.is_empty()) {
            let at = s.base + rva as u64;
            old.insert(at, (at, lib.clone(), name));
        }
    }
    let mut slots = slots(s, w, all);
    if w == 4 {
        without_chance(&mut slots, s, &old)
    }
    let mut list = named(&slots, w as u64, all);
    let calls = named_calls(s, all, &slots);
    if calls.is_empty() && list.iter().all(|i| old.contains_key(&i.0)) {
        return list;
    }
    let found = list.len() as u64;
    list.extend(old.into_values().filter(|x| !slots.contains_key(&x.0)));
    list.sort_by_key(|i| i.0);
    let start = s.base + f.end as u64;
    let (mut place, mut lib): (u64, &str) = (start, "");
    for (_, l, name) in &calls {
        if **l != *lib {
            (place, lib) = (place + w as u64, &**l)
        }
        if !list.iter().any(|i| i.1 == *l && i.2 == *name) {
            list.push((place, l.clone(), name.clone()));
            place += w as u64
        }
    }
    let room = (place + w as u64 - start) as u32;
    let at = f.end + room;
    let (size, table) = import_table(&list, at, w, s.base);
    f.append(b".imports", &[vec![0; room as usize], table].concat());
    f.set_dir(1, (at, size));
    f.set_dir(12, (0, 0));
    for (from, lib, name) in &calls {
        let slot = list.iter().find(|i| i.1 == *lib && i.2 == *name).map_or(0, |i| i.0);
        let to = if f.wide { slot.wrapping_sub(from + 6) } else { slot };
        put(&mut f.b, (from - s.base) as usize, &[&[0xff, 0x15][..], &to.to_le_bytes()[..4]].concat())
    }
    // the loader writes to the slots
    let slots: Vec<(u64, u64)> = list.iter().map(|i| (i.0, i.0 + w as u64)).collect();
    f.mark(&slots, 0x8000_0000);
    notes.push(format!("{} rebuilt from the addresses in memory", some(found, "import")));
    if !calls.is_empty() {
        let n = some(calls.len() as u64, "library call");
        notes.push(format!("{n} through the packer changed back to calls of the imports"))
    }
    list
}

fn named_calls(s: &Shape, all: &Exports, slots: &BTreeMap<u64, u64>) -> Vec<Import> {
    let end = s.base + s.bytes.len() as u64;
    let used: HashSet<u64> = slots.values().copied().collect();
    let one = |(at, to): &(u64, u64)| {
        let names = all.get(to).filter(|_| *at >= s.base && at + 6 <= end)?;
        let n = names.iter().min_by_key(|n| (rank(&n.0), n.1.starts_with(['_', '#'])))?;
        Some((!used.contains(to), *at, n.0.clone(), n.1.clone()))
    };
    let mut v: Vec<_> = s.calls.iter().filter_map(one).collect();
    v.sort_by(|a, b| (a.0, &a.2, &a.3).cmp(&(b.0, &b.2, &b.3)));
    v.into_iter().map(|x| (x.1, x.2, x.3)).collect()
}

/// Adds the COFF symbols of the file, which are never loaded into memory.
pub fn keep_symbols(b: &mut Vec<u8>, file: &[u8]) {
    let nt = |d: &[u8]| pe::u32_at(d, 0x3c).unwrap_or(0) as usize;
    let (from, to) = (nt(file), nt(b));
    let (at, n) = (pe::u32_at(file, from + 12).unwrap_or(0), pe::u32_at(file, from + 16).unwrap_or(0));
    let end = b.len() as u32;
    if let Some(d) = file.get(at as usize..).filter(|d| at != 0 && n != 0 && d.len() as u64 > 18 * n as u64) {
        b.extend(d);
        put(b, to + 12, &[end.to_le_bytes(), n.to_le_bytes()].concat())
    }
}

fn import_table(list: &[Import], at: u32, w: usize, base: u64) -> (u32, Vec<u8>) {
    let mut runs: Vec<&[Import]> = vec![];
    let mut rest = list;
    while let Some(first) = rest.first() {
        let n = rest.iter().enumerate().take_while(|(i, x)| x.1 == first.1 && x.0 == first.0 + (i * w) as u64).count();
        let (a, b) = rest.split_at(n);
        runs.push(a);
        rest = b
    }
    let dirs = 20 * (runs.len() + 1);
    let mut d = vec![0u8; dirs.next_multiple_of(8)];
    let mut libs: HashMap<Arc<str>, u32> = HashMap::new();
    for (i, run) in runs.iter().enumerate() {
        let name = *libs.entry(run[0].1.clone()).or_insert_with(|| {
            let p = d.len() as u32;
            d.extend(run[0].1.bytes());
            d.push(0);
            d.resize(d.len().next_multiple_of(8), 0);
            at + p
        });
        let names = d.len();
        d.resize(names + (run.len() + 1) * w, 0);
        for (k, x) in run.iter().enumerate() {
            let entry = match x.2.strip_prefix('#').and_then(|n| n.parse::<u16>().ok()) {
                Some(n) => 1u64 << (8 * w - 1) | n as u64,
                None => {
                    let p = d.len() as u64;
                    d.extend([0, 0]);
                    d.extend(x.2.bytes());
                    d.push(0);
                    d.resize(d.len().next_multiple_of(2), 0);
                    at as u64 + p
                }
            };
            put(&mut d, names + k * w, &entry.to_le_bytes()[..w])
        }
        d.resize(d.len().next_multiple_of(8), 0);
        let row = [at + names as u32, 0, 0, name, (run[0].0 - base) as u32];
        put(&mut d, 20 * i, &row.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>())
    }
    (dirs as u32, d)
}

/// The table of functions for exceptions is recognized by its order and by the unwind records it points to.
fn unwind_table(b: &[u8]) -> Option<(u32, u32)> {
    let row = |at: usize| Some([pe::u32_at(b, at)?, pe::u32_at(b, at + 4)?, pe::u32_at(b, at + 8)?]);
    let good = |r: [u32; 3]| {
        r[0] >= 0x1000
            && r[0] < r[1]
            && (r[1] as usize) < b.len()
            && r[1] - r[0] < 1 << 20
            && r[2] % 4 == 0
            && b.get(r[2] as usize).is_some_and(|v| matches!(v & 7, 1 | 2) && v >> 3 <= 7)
    };
    let (mut best, mut at) = (None::<(u32, u32)>, 0x1000);
    while at + 12 <= b.len() {
        let (mut n, mut last) = (0, 0);
        while let Some(r) = row(at + 12 * n).filter(|r| good(*r) && r[0] >= last) {
            last = r[1];
            n += 1
        }
        if n >= 4 && best.is_none_or(|x| x.1 < 12 * n as u32) {
            best = Some((at as u32, 12 * n as u32))
        }
        at += if n >= 4 { 12 * n } else { 4 }
    }
    best
}

fn plain_head(s: &Shape) -> Vec<u8> {
    let wide = !s.narrow;
    let mut b = vec![0u8; 0x400];
    let nt = 0x80;
    put(&mut b, 0, b"MZ");
    put(&mut b, 0x3c, &(nt as u32).to_le_bytes());
    put(&mut b, nt, b"PE\0\0");
    let opt: u16 = if wide { 240 } else { 224 };
    put(&mut b, nt + 4, &if wide { 0x8664u16 } else { 0x14c }.to_le_bytes());
    put(&mut b, nt + 20, &opt.to_le_bytes());
    put(&mut b, nt + 22, &if wide { 0x2023u16 } else { 0x2103 }.to_le_bytes());
    put(&mut b, nt + 24, &if wide { 0x20bu16 } else { 0x10b }.to_le_bytes());
    for (o, v) in [(32, ALIGN), (36, ALIGN), (56, s.bytes.len() as u32), (60, ALIGN)] {
        put(&mut b, nt + 24 + o, &v.to_le_bytes())
    }
    for (o, v) in [(40, 6u16), (48, 6), (68, 2)] {
        put(&mut b, nt + 24 + o, &v.to_le_bytes())
    }
    put(&mut b, nt + 24 + if wide { 108 } else { 92 }, &16u32.to_le_bytes());
    let mut parts: Vec<(u64, u64, u8)> = vec![];
    let end = s.base + s.bytes.len() as u64;
    for p in &s.parts {
        let (from, to) = (p.0.max(s.base + ALIGN as u64), p.1.min(end));
        let full = parts.len() >= 12;
        match parts.last_mut() {
            _ if from >= to => {}
            Some(l) if l.2 == p.2 || full => l.1 = to,
            _ => parts.push((from, to, p.2)),
        }
    }
    if parts.is_empty() {
        parts.push((s.base + ALIGN as u64, end, R | W | X))
    }
    // the sections of an image follow each other without gaps
    let starts: Vec<u64> = parts.iter().skip(1).map(|p| p.0).chain([end]).collect();
    if let Some(p) = parts.first_mut() {
        p.0 = s.base + ALIGN as u64
    }
    put(&mut b, nt + 6, &(parts.len() as u16).to_le_bytes());
    for (i, (p, to)) in parts.iter().zip(starts).enumerate() {
        let h = nt + 24 + opt as usize + 40 * i;
        let name = if p.2 & X != 0 { "code" } else { "data" };
        put(&mut b, h, format!(".{name}{i}").as_bytes());
        let flags = if p.2 & X != 0 { 0x20 | pe::S_EXEC } else { 0x40 }
            | if p.2 & R != 0 { 0x4000_0000 } else { 0 }
            | if p.2 & W != 0 { 0x8000_0000 } else { 0 };
        for (o, v) in [(8, (to - p.0) as u32), (12, (p.0 - s.base) as u32), (36, flags)] {
            put(&mut b, h + o, &v.to_le_bytes())
        }
    }
    b
}

struct Out {
    b: Vec<u8>,
    wide: bool,
    big: bool,
}

impl Out {
    fn n(&mut self, v: u64, n: usize) {
        let b = v.to_le_bytes();
        if self.big {
            self.b.extend(b[..n].iter().rev())
        } else {
            self.b.extend(&b[..n])
        }
    }

    fn word(&mut self, v: u64) {
        self.n(v, if self.wide { 8 } else { 4 })
    }

    fn segment(&mut self, kind: u32, flags: u32, off: u64, at: u64, size: (u64, u64)) {
        self.aligned(0x1000, kind, flags, off, at, size)
    }

    fn aligned(&mut self, align: u64, kind: u32, flags: u32, off: u64, at: u64, (size, whole): (u64, u64)) {
        self.n(kind as u64, 4);
        if self.wide {
            self.n(flags as u64, 4)
        }
        [off, at, at, size, whole].iter().for_each(|v| self.word(*v));
        if !self.wide {
            self.n(flags as u64, 4)
        }
        self.word(align)
    }

    fn section(&mut self, s: [u64; 10]) {
        let [name, kind, flags, at, off, size, link, info, align, entry] = s;
        self.n(name, 4);
        self.n(kind, 4);
        [flags, at, off, size].iter().for_each(|v| self.word(*v));
        self.n(link, 4);
        self.n(info, 4);
        self.word(align);
        self.word(entry)
    }

    fn symbol(&mut self, name: u64, info: u64, section: u64, at: u64, size: u64) {
        self.n(name, 4);
        if self.wide {
            self.n(info, 1);
            self.n(0, 1);
            self.n(section, 2);
            self.word(at);
            self.word(size)
        } else {
            self.word(at);
            self.word(size);
            self.n(info, 1);
            self.n(0, 1);
            self.n(section, 2)
        }
    }
}

/// An ELF file with fixed addresses. `like` is the start of a file for the same processor.
pub fn elf(s: &Shape, like: &[u8], all: &Exports) -> Option<Built> {
    const HEAD: u64 = 0x1000;
    let mut b = s.bytes.clone();
    let mut notes = vec![];
    if let Some(h) = &s.head {
        put(&mut b, 0, &h[..h.len().min(s.bytes.len())])
    }
    let old = Elf::parse(Arc::new(b.clone())).ok();
    if old.is_none() {
        notes.push("its headers were not found, so the segments come from the access rights of the memory".into())
    }
    let like = Elf::parse(Arc::new(like.to_vec())).ok()?;
    let (wide, big) = (like.bits == 64, like.big);
    let w = if wide { 8 } else { 4 };
    let moved = old.as_ref().is_some_and(|e| e.kind == 3 && s.base != 0);
    let place = |at: u64| if moved { at.wrapping_add(s.base) } else { at };
    let len = b.len() as u64;
    if let Some(e) = old.as_ref().filter(|_| moved && !big) {
        absolute(&mut b, e, s.base, w)
    }
    let mut slots = if big { BTreeMap::new() } else { slots(s, w, all) };
    if like.machine == I386 && !moved {
        // code that can move names a slot by its distance to a register
        without_chance(&mut slots, s, &BTreeMap::new())
    }
    let imports = named(&slots, w as u64, all);

    let mut o = Out { b: vec![], wide, big };
    o.b.extend(&like.data[..16]);
    let mut loads = s.parts.clone();
    loads.truncate(58);
    let behind = s.base + len.next_multiple_of(HEAD);
    let old_tables = old.as_ref().filter(|e| (e.machine, e.bits) == (like.machine, like.bits) && loading::is_known(e));
    let mut closed = vec![];
    let loading = old_tables.and_then(|e| loading::tables(&mut b, s, e, &slots, all, behind));
    if let Some(l) = &loading {
        b.resize((behind - s.base) as usize, 0);
        b.extend(&l.bytes);
        b.resize(b.len().next_multiple_of(HEAD as usize), 0);
        loads.push((behind, s.base + b.len() as u64, R | W));
        // the loader writes there once and protects the range afterwards
        let once = |p: &&mut (u64, u64, u8)| p.2 & W == 0 && l.filled.iter().any(|at| *at >= p.0 && *at < p.1);
        for p in loads.iter_mut().filter(once) {
            closed.push(*p);
            p.2 |= W
        }
        notes.extend(l.notes.iter().cloned())
    }
    let extra: Vec<(&Segment, u64)> = old
        .iter()
        .flat_map(|e| &e.segments)
        .filter(|p| matches!(p.kind, 7 | 0x6474_e550 | PT_GNU_STACK) || p.kind == PT_DYNAMIC && loading.is_none())
        // the entry about the stack only has rights and no address
        .map(|p| (p, if p.kind == PT_GNU_STACK { 0 } else { place(p.addr) }))
        .filter(|(p, at)| {
            let end = at.checked_sub(s.base).and_then(|a| a.checked_add(p.file));
            p.kind == PT_GNU_STACK || end.is_some_and(|end| end <= len)
        })
        .take(6)
        .collect();
    let first = s.base.checked_sub(HEAD);
    let tables = loading.iter().flat_map(|l| [(PT_INTERP, 4, l.loader), (PT_DYNAMIC, 6, l.dynamic)]);
    // there can only be one such range
    let closed = closed.first().filter(|c| c.2 & X == 0).map(|c| (PT_GNU_RELRO, 4, (c.0, c.1 - c.0)));
    let tables: Vec<(u32, u32, (u64, u64))> = tables.chain(closed).collect();
    o.n(2, 2);
    o.n(like.machine as u64, 2);
    o.n(1, 4);
    o.word(s.entry.unwrap_or(0));
    o.word(if wide { 64 } else { 52 });
    let table_at = o.b.len();
    o.word(0);
    o.n(like.flags as u64, 4);
    let (hs, ps, ss) = if wide { (64, 56, 64) } else { (52, 32, 40) };
    let sections = loads.len() as u64 + 4;
    for v in [
        hs,
        ps,
        (loads.len() + extra.len() + tables.len() + first.is_some() as usize) as u64,
        ss,
        sections,
        sections - 1,
    ] {
        o.n(v, 2)
    }
    let off = |at: u64| HEAD + at - s.base;
    let flags = |p: u8| (p & X != 0) as u32 | (p & W != 0) as u32 * 2 | (p & R != 0) as u32 * 4;
    for (kind, flags, (at, len)) in tables {
        o.segment(kind, flags, off(at), at, (len, len))
    }
    // the system tells the program where these headers are
    if let Some(at) = first {
        o.segment(1, 4, 0, at, (HEAD, HEAD))
    }
    for (from, to, p) in &loads {
        o.segment(1, flags(*p), off(*from), *from, (to - from, to - from))
    }
    for (p, at) in extra {
        // the distance of a thread's variables from its register depends on their alignment
        let from = if p.kind == PT_GNU_STACK { 0 } else { off(at) };
        o.aligned(p.align, p.kind, p.flags, from, at, (p.file, p.mem))
    }
    o.b.resize(HEAD as usize, 0);
    o.b.extend(&b);
    o.b.resize(o.b.len().next_multiple_of(16), 0);

    let mut names = vec![0u8];
    let mut text = |t: &str| {
        let at = names.len() as u64;
        names.extend(t.bytes());
        names.push(0);
        at
    };
    let home = |at: u64| loads.iter().position(|l| at >= l.0 && at < l.1).map_or(0xfff1, |i| i as u64 + 1);
    let symbols = o.b.len() as u64;
    o.symbol(0, 0, 0, 0, 0);
    let mut count = 1;
    if let Some(e) = s.entry {
        o.symbol(text("entry"), 0x12, home(e), e, 0);
        count += 1
    }
    for (at, name) in s.names.iter().filter(|n| n.1 != "entry") {
        let code = loads.iter().any(|l| *at >= l.0 && *at < l.1 && l.2 & X != 0);
        o.symbol(text(name), 0x11 + code as u64, home(*at), *at, 0);
        count += 1
    }
    for (at, _, name) in &imports {
        o.symbol(text(&format!("{name}@got")), 0x11, home(*at), *at, w as u64);
        count += 1
    }
    let text_at = o.b.len() as u64;
    o.b.extend(&names);
    let mut titles = vec![0u8];
    let mut title = |t: &str| {
        let at = titles.len() as u64;
        titles.extend(t.bytes());
        titles.push(0);
        at
    };
    let mut rows = vec![[0u64; 10]];
    for (from, to, p) in &loads {
        let name = match (p & X != 0, p & W != 0) {
            (true, _) => ".text",
            (_, true) => ".data",
            _ => ".rodata",
        };
        let f = 2 | (p & W != 0) as u64 | if p & X != 0 { 4 } else { 0 };
        rows.push([title(name), 1, f, *from, off(*from), to - from, 0, 0, 16, 0])
    }
    let size = text_at - symbols;
    rows.push([title(".symtab"), 2, 0, 0, symbols, size, rows.len() as u64 + 1, 1, 8, size / count]);
    rows.push([title(".strtab"), 3, 0, 0, text_at, names.len() as u64, 0, 0, 1, 0]);
    let last = title(".shstrtab");
    let at = o.b.len() as u64;
    rows.push([last, 3, 0, 0, at, titles.len() as u64, 0, 0, 1, 0]);
    o.b.extend(&titles);
    o.b.resize(o.b.len().next_multiple_of(16), 0);
    let table = o.b.len() as u64;
    rows.into_iter().for_each(|r| o.section(r));
    let mut v = Out { b: vec![], wide, big };
    v.word(table);
    put(&mut o.b, table_at, &v.b);
    if !imports.is_empty() {
        notes.push(format!("{} named by the addresses in memory", some(imports.len() as u64, "import")))
    }
    if moved {
        notes.push(format!("it only fits at {:#x}", s.base))
    }
    Some(Built { bytes: o.b, imports, notes })
}

/// Moves the dynamic section and its tables to the address in memory. The loader has done that for some entries.
fn absolute(b: &mut [u8], e: &Elf, base: u64, w: usize) {
    let len = b.len() as u64;
    let Some(p) = e.segments.iter().find(|p| p.kind == 2) else { return };
    let near = |v: u64| if v != 0 && v < len { v + base } else { v };
    let back = |v: u64| if v >= base { v - base } else { v };
    let (mut tables, mut sizes) = (HashMap::new(), HashMap::new());
    for i in 0..(p.mem / (2 * w as u64)).min(1000) as usize {
        let at = (p.addr as usize).wrapping_add(2 * w * i);
        let (Some(tag), Some(v)) = (word(b, at, w), word(b, at.wrapping_add(w), w)) else { return };
        match tag {
            0 => break,
            3..=7 | 12 | 13 | 17 | 23 | 25 | 26 | 32 | 0x6fff_fef5 | 0x6fff_fff0 | 0x6fff_fffc | 0x6fff_fffe => {
                put(b, at + w, &near(v).to_le_bytes()[..w]);
                tables.insert(tag, back(v));
            }
            _ => _ = sizes.insert(tag, v),
        }
    }
    let count = {
        let read = |at: u64, n: usize| word(b, usize::try_from(at).ok()?, n);
        versions::symbol_count(&read, &|t: u64| tables.get(&t).copied(), w as u64)
    };
    let (value, kind, home) = if w == 8 { (8, 4, 6) } else { (4, 12, 14) };
    for i in 0..tables.get(&6).map_or(0, |_| count) {
        let at = tables[&6].wrapping_add(i * versions::symbol_size(w as u64)) as usize;
        let field = |off: usize, n: usize| word(b, at.wrapping_add(off), n);
        let (Some(v), Some(kind), Some(home)) = (field(value, w), field(kind, 1), field(home, 2)) else { break };
        // the value of a variable for each thread is no address, nor is that of a constant
        if v != 0 && v < len && kind & 15 != 6 && home != 0xfff1 {
            put(b, at + value, &(v + base).to_le_bytes()[..w])
        }
    }
    for (table, size, step) in [(7, 8, 3), (17, 18, 2), (23, 2, if w == 8 { 3 } else { 2 })] {
        let (Some(at), Some(size)) = (tables.get(&table), sizes.get(&size)) else { continue };
        for i in 0..(size / (step * w) as u64).min(1 << 20) {
            let at = at.wrapping_add(i * (step * w) as u64) as usize;
            if let Some(v) = word(b, at, w).filter(|v| *v < len) {
                put(b, at, &(v + base).to_le_bytes()[..w])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exports() -> Exports {
        let mut e = Exports::new();
        let mut add = |at: u64, l: &[(&str, &str)]| {
            e.insert(at, l.iter().map(|x| (x.0.into(), x.1.to_string())).collect());
        };
        add(0x7ff0_0000_1000, &[("ntdll.dll", "RtlAllocateHeap"), ("KERNEL32.dll", "HeapAlloc")]);
        add(0x7ff0_0000_2000, &[("KERNEL32.dll", "ExitProcess")]);
        add(0x7ff0_0000_3000, &[("USER32.dll", "MessageBoxA")]);
        add(0x7ff0_0000_4000, &[("WS2_32.dll", "#115")]);
        e
    }

    fn image(head: bool) -> Shape {
        let mut s = Shape {
            base: 0x1_4000_0000,
            bytes: vec![0; 0x3000],
            entry: Some(0x1_4000_1010),
            parts: vec![(0x1_4000_0000, 0x1_4000_2000, 5), (0x1_4000_2000, 0x1_4000_3000, 3)],
            ran: vec![(0x1_4000_1010, 0x1_4000_1020)],
            ..Default::default()
        };
        if head {
            let h = plain_head(&s);
            s.bytes[..h.len()].copy_from_slice(&h)
        }
        for (at, v) in [(0x2100, 0x1000u64), (0x2108, 0x2000), (0x2118, 0x3000), (0x2200, 0x4000)] {
            put(&mut s.bytes, at, &(0x7ff0_0000_0000 + v).to_le_bytes())
        }
        s
    }

    #[test]
    fn a_program_gets_its_imports_back() {
        for head in [true, false] {
            let b = pe(&image(head), &exports());
            let p = Pe::read(&b.bytes).unwrap();
            assert_eq!((p.base, p.entry, p.bits), (0x1_4000_0000, 0x1010, 64));
            let l: Vec<_> = p.imports(&b.bytes).into_iter().map(|i| (i.dll, i.names)).collect();
            let n = |t: &str, at| (t.to_string(), at);
            assert_eq!(l[0], ("KERNEL32.dll".into(), vec![n("HeapAlloc", 0x2100), n("ExitProcess", 0x2108)]));
            assert_eq!(l[1], ("USER32.dll".into(), vec![n("MessageBoxA", 0x2118)]));
            assert_eq!(l[2], ("WS2_32.dll".into(), vec![n("#115", 0x2200)]));
            assert_eq!(p.sections.last().unwrap().name, ".imports");
            assert!(p.sections.iter().all(|s| s.raw == s.rva));
        }
    }

    #[test]
    fn calls_through_a_packer_are_calls_again() {
        let mut s = image(true);
        s.calls = vec![(0x1_4000_1020, 0x7ff0_0000_2000), (0x1_4000_1030, 0x7ff0_0000_5000)];
        let mut all = exports();
        all.insert(0x7ff0_0000_5000, vec![("ADVAPI32.dll".into(), "RegCloseKey".into())]);
        let b = pe(&s, &all);
        let p = Pe::read(&b.bytes).unwrap();
        let slot = |at: usize| {
            assert_eq!(b.bytes[at..at + 2], [0xff, 0x15]);
            pe::u32_at(&b.bytes, at + 2).unwrap() + at as u32 + 6
        };
        assert_eq!(slot(0x1020), 0x2108, "the program has a slot for it");
        let new = p.imports(&b.bytes).into_iter().find(|i| i.dll == "ADVAPI32.dll").unwrap();
        assert_eq!(new.names, [("RegCloseKey".to_string(), slot(0x1030))]);
    }

    #[test]
    fn code_behind_the_table_of_sections_stays() {
        let mut s = image(true);
        let behind = 0x80 + 24 + 240 + 2 * 40;
        s.bytes[behind] = 0x90;
        let flags = behind - 4;
        s.bytes[flags + 3] |= 2;
        let b = pe(&s, &exports());
        let p = Pe::read(&b.bytes).unwrap();
        assert_eq!((b.bytes[behind], p.sections.len()), (0x90, 2));
        let last = &p.sections[1];
        assert!(last.flags & pe::S_WRITE != 0 && last.rva + last.vsize == p.size && p.size > 0x3000);
        assert_eq!(p.imports(&b.bytes)[0].names.len(), 2, "the last section has the table");
        assert_eq!(last.flags & 0x0200_0000, 0, "it stays in memory");
    }

    #[test]
    fn a_file_with_a_small_alignment_keeps_it() {
        let mut s = image(true);
        let set = |b: &mut Vec<u8>, at: usize, v: u32| put(b, at, &v.to_le_bytes());
        for at in [32, 36] {
            set(&mut s.bytes, 0x80 + 24 + at, 0x40)
        }
        for (i, (rva, size)) in [(0x240, 0x1dc0), (0x2000, 0x1000)].into_iter().enumerate() {
            for (at, v) in [(8, size), (12, rva), (16, size), (20, rva)] {
                set(&mut s.bytes, 0x80 + 24 + 240 + 40 * i + at, v)
            }
        }
        let b = pe(&s, &exports());
        let p = Pe::read(&b.bytes).unwrap();
        assert_eq!((p.align, p.file_align, p.sections[0].rva, p.imports(&b.bytes).len()), (0x40, 0x40, 0x240, 3));
        for at in [12, 20] {
            set(&mut s.bytes, 0x80 + 24 + 240 + 40 + at, 0xf000_0000)
        }
        let b = pe(&s, &exports());
        assert!(b.bytes.len() < 0x1_0000 && b.notes[0].contains("headers were not found"));
        // one section at 0 fits to any alignment
        let mut s = image(true);
        put(&mut s.bytes, 0x80 + 6, &1u16.to_le_bytes());
        for (at, v) in [(24 + 32, 0x4000_0000), (24 + 60, 0), (24 + 240 + 12, 0)] {
            set(&mut s.bytes, 0x80 + at, v)
        }
        assert!(Pe::head(&s.bytes).is_ok());
        assert!(pe(&s, &exports()).bytes.len() < 0x1_0000);
    }

    #[test]
    fn a_number_that_is_an_address_by_chance_is_no_import() {
        let mut s = Shape { base: 0x40_0000, bytes: vec![0; 0x3000], narrow: true, ..Default::default() };
        s.parts = vec![(0x40_0000, 0x40_2000, 5), (0x40_2000, 0x40_3000, 3)];
        let mut all = Exports::new();
        for (at, name) in [(0x7600_1000, "ExitProcess"), (0x7600_2000, "HeapAlloc"), (0x7600_3000, "HeapFree")] {
            all.insert(at, vec![("KERNEL32.dll".into(), name.into())]);
        }
        // call [402100h], then a number in the middle of others and a table that is only used by its start
        put(&mut s.bytes, 0x1011, &[0xff, 0x15, 0x00, 0x21, 0x40, 0]);
        for (at, v) in [(0x2100, 0x7600_1000u32), (0x2200, 0x7600_2000), (0x2300, 0x7600_2000), (0x2304, 0x7600_3000)] {
            put(&mut s.bytes, at, &v.to_le_bytes())
        }
        let b = pe(&s, &all);
        let p = Pe::read(&b.bytes).unwrap();
        let slots: Vec<u32> = p.imports(&b.bytes).iter().flat_map(|i| &i.names).map(|n| n.1).collect();
        assert_eq!((p.bits, slots), (32, vec![0x2100, 0x2300, 0x2304]));
        assert_eq!(word(&b.bytes, 0x2200, 4), Some(0x7600_2000));
        // the same in a program for Linux with fixed addresses
        let mut like = Out { b: b"\x7fELF\x01\x01\x01\0\0\0\0\0\0\0\0\0".to_vec(), wide: false, big: false };
        [(2, 2), (3, 2), (1, 4), (0, 4), (52, 4), (0, 4), (0, 4)].iter().for_each(|x| like.n(x.0, x.1));
        [52, 32, 0, 40, 0, 0].iter().for_each(|v| like.n(*v, 2));
        let slots: Vec<u64> = elf(&s, &like.b, &all).unwrap().imports.iter().map(|i| i.0 - s.base).collect();
        assert_eq!(slots, [0x2100, 0x2300, 0x2304]);
    }

    #[test]
    fn a_variable_of_the_program_stays_empty() {
        let mut s = image(true);
        let (base, to) = (s.base, 0x7ff0_0000_2000);
        // alone, beside a slot, a table, in memory that only the loader changes, and with an old value
        let stored = [0x2400, 0x2110, 0x2500, 0x2508, 0x1800, 0x2600].map(|at| (base + at, to));
        put(&mut s.bytes, 0x2600, &[1]);
        let (slots, own) = divide(&s, &exports(), stored.to_vec());
        assert_eq!(own, stored[..1]);
        assert_eq!(slots, stored[1..]);
    }

    #[test]
    fn a_damaged_image_is_no_problem() {
        let mut seed = 7u64;
        for i in 0..3000 {
            let mut s = image(i % 2 == 0);
            for _ in 0..6 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let at = (seed >> 33) as usize % if i % 3 == 0 { 0x3000 } else { 0x200 };
                s.bytes[at] = (seed >> 25) as u8;
            }
            pe(&s, &exports());
            elf(&s, b"\x7fELF", &exports());
        }
    }

    fn words(b: &mut [u8], at: usize, v: &[u64]) {
        v.iter().enumerate().for_each(|(i, v)| put(b, at + i * 8, &v.to_le_bytes()))
    }

    fn unpacked() -> Shape {
        // jmp [rip+0dfah]
        unpacked_on(62, [7, 8], &[0xff, 0x25, 0xfa, 0x0d, 0, 0])
    }

    /// A program for Linux in memory whose loader filled two slots, one of them for the packer. `kinds` are the numbers
    /// of relocations for calls and for the address of the program, and `stub` jumps through the slot at 3f00h.
    fn unpacked_on(machine: u64, kinds: [u64; 2], stub: &[u8]) -> Shape {
        let base = 0x5555_5555_4000u64;
        let mut b = vec![0u8; 0x4000];
        let mut head = Out { b: b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec(), wide: true, big: false };
        [(3, 2), (machine, 2), (1, 4), (0x3000, 8), (64, 8), (0, 8), (0, 4)].iter().for_each(|x| head.n(x.0, x.1));
        [64, 56, 3, 64, 0, 0].iter().for_each(|v| head.n(*v, 2));
        head.segment(PT_INTERP, 4, 0x300, 0x300, (8, 8));
        head.segment(1, 7, 0, 0, (0x4000, 0x4000));
        head.segment(PT_DYNAMIC, 6, 0x400, 0x400, (0x100, 0x100));
        put(&mut b, 0, &head.b);
        put(&mut b, 0x300, b"/lib/ld\0");
        put(&mut b, 0x530, b"\0puts\0libc.so.6\0");
        let info = 0x10u64 << 32;
        words(&mut b, 0x500, &[0, 0, 0, 1 | info, 0, 0]);
        words(&mut b, 0x700, &[0x3f00, 1 << 32 | kinds[0], 0, 0x2010, kinds[1], 0x1000]);
        let rows = [(1, 6), (5, 0x530), (6, 0x500), (10, 16), (11, 24), (7, 0x700), (8, 48), (9, 24), (12, 0x3000)];
        words(&mut b, 0x400, &rows.iter().flat_map(|r| [r.0, r.1]).collect::<Vec<u64>>());
        // the program uses the stub of the packer, and has a slot of its own for another function
        put(&mut b, 0x3100, stub);
        words(&mut b, 0x2000, &[base + 0x3100, 0x7ff0_0000_2000, base + 0x1000]);
        words(&mut b, 0x3f00, &[0x7ff0_0000_1000]);
        Shape {
            base,
            bytes: b,
            entry: Some(base + 0x1000),
            parts: vec![(base, base + 0x2000, 5), (base + 0x2000, base + 0x3000, 3), (base + 0x3000, base + 0x4000, 7)],
            packer: vec![(base + 0x3000, base + 0x4000)],
            ..Default::default()
        }
    }

    #[test]
    fn a_program_for_linux_gets_its_loader_and_imports_back() {
        let s = unpacked();
        let mut all = Exports::new();
        all.insert(0x7ff0_0000_1000, vec![("libc.so.6".into(), "puts".into())]);
        all.insert(0x7ff0_0000_2000, vec![("libm.so.6".into(), "sin".into())]);
        let made = elf(&s, &s.bytes, &all).unwrap();
        let e = Elf::parse(Arc::new(made.bytes.clone())).unwrap();
        assert_eq!((e.kind, e.interp().as_deref()), (2, Some("/lib/ld")));
        let mut needed = e.needed();
        needed.sort();
        assert_eq!(needed, ["libc.so.6", "libm.so.6"]);
        let tags: HashMap<u64, u64> = e.dynamic().into_iter().collect();
        assert!(!tags.contains_key(&12), "the start function of the packer is gone");
        let at = |a: u64| e.file_off(a).unwrap() as usize;
        let read = |a: u64| word(&made.bytes, at(a), 8).unwrap();
        let rows = (0..tags[&8] / 24).map(|i| tags[&7] + i * 24).map(|r| (read(r), read(r + 8)));
        let rows: Vec<(u64, u64)> = rows.collect();
        assert_eq!(
            rows,
            [(s.base + 0x2000, 1 << 32 | 6), (s.base + 0x2008, 2 << 32 | 6), (s.base + 0x3f00, 1 << 32 | 7)]
        );
        assert_eq!(rows.iter().map(|r| read(r.0)).collect::<Vec<_>>(), [0, 0, 0]);
        assert_eq!(read(s.base + 0x2010), s.base + 0x1000, "an address in the program stays");
    }

    #[test]
    fn the_variables_of_a_thread_and_the_rights_of_the_stack_stay() {
        let mut s = Shape { base: 0x40_0000, bytes: vec![0; 0x2000], entry: Some(0x40_1000), ..Default::default() };
        s.parts = vec![(0x40_0000, 0x40_1000, 4), (0x40_1000, 0x40_2000, 7)];
        let mut head = Out { b: b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec(), wide: true, big: false };
        [(2, 2), (62, 2), (1, 4), (0x40_1000, 8), (64, 8), (0, 8), (0, 4)].iter().for_each(|x| head.n(x.0, x.1));
        [64, 56, 3, 64, 0, 0].iter().for_each(|v| head.n(*v, 2));
        head.segment(1, 7, 0, 0x40_0000, (0x2000, 0x2000));
        head.aligned(8, 7, 4, 0x1f00, 0x40_1f00, (0x18, 0x58));
        head.aligned(16, PT_GNU_STACK, 7, 0, 0, (0, 0));
        put(&mut s.bytes, 0, &head.b);
        let e = opened(&elf(&s, &s.bytes, &Exports::new()).unwrap()).0;
        let of =
            |kind: u32| e.segments.iter().find(|p| p.kind == kind).map(|p| (p.addr, p.file, p.mem, p.flags, p.align));
        assert_eq!(of(7), Some((0x40_1f00, 0x18, 0x58, 4, 8)));
        assert_eq!(of(PT_GNU_STACK), Some((0, 0, 0, 7, 16)))
    }

    fn two_functions(base: u64) -> Exports {
        let of = |lib: &str, name: &str| vec![(lib.into(), name.to_string())];
        [(base + 0x1000, of("libc.so.6", "puts")), (base + 0x2000, of("libm.so.6", "sin"))].into_iter().collect()
    }

    /// The dynamic table of a file, and a function that reads words of its memory.
    fn opened(made: &Built) -> (Elf, HashMap<u64, u64>) {
        let e = Elf::parse(Arc::new(made.bytes.clone())).unwrap();
        let tags = e.dynamic().into_iter().collect();
        (e, tags)
    }

    fn read(e: &Elf, at: u64, n: usize) -> u64 {
        word(&e.data, e.file_off(at).unwrap() as usize, n).unwrap()
    }

    #[test]
    fn programs_for_arm64_get_their_imports_back() {
        // adrp x16, 0; ldr x17, [x16, 0f00h]; add x16, x16, 0f00h; br x17
        let stub = [0x9000_0010u32, 0xf947_8211, 0x913c_0210, 0xd61f_0220].map(|w| w.to_le_bytes()).concat();
        let s = unpacked_on(183, [1026, 1027], &stub);
        let (e, tags) = opened(&elf(&s, &s.bytes, &two_functions(0x7ff0_0000_0000)).unwrap());
        assert_eq!((e.machine, e.interp().as_deref()), (183, Some("/lib/ld")));
        let rows = (0..tags[&8] / 24).map(|i| tags[&7] + i * 24).map(|r| (read(&e, r, 8), read(&e, r + 8, 8)));
        let want = [(0x2000, 1 << 32 | 1025), (0x2008, 2 << 32 | 1025), (0x3f00, 1 << 32 | 1026)];
        assert_eq!(rows.collect::<Vec<_>>(), want.map(|r| (s.base + r.0, r.1)));
    }

    #[test]
    fn programs_for_32_bits_get_their_imports_back() {
        let base = 0x5655_5000u64;
        let mut b = vec![0u8; 0x4000];
        let words = |b: &mut Vec<u8>, at: usize, v: &[u64]| {
            v.iter().enumerate().for_each(|(i, v)| put(b, at + i * 4, &(*v as u32).to_le_bytes()))
        };
        let mut head = Out { b: b"\x7fELF\x01\x01\x01\0\0\0\0\0\0\0\0\0".to_vec(), wide: false, big: false };
        [(3, 2), (3, 2), (1, 4), (0x3000, 4), (52, 4), (0, 4), (0, 4)].iter().for_each(|x| head.n(x.0, x.1));
        [52, 32, 3, 40, 0, 0].iter().for_each(|v| head.n(*v, 2));
        head.segment(PT_INTERP, 4, 0x300, 0x300, (8, 8));
        head.segment(1, 7, 0, 0, (0x4000, 0x4000));
        head.segment(PT_DYNAMIC, 6, 0x400, 0x400, (0x100, 0x100));
        put(&mut b, 0, &head.b);
        put(&mut b, 0x300, b"/lib/ld\0");
        put(&mut b, 0x520, b"\0puts\0libc.so.6\0");
        words(&mut b, 0x510, &[1, 0, 0, 0x10]);
        words(&mut b, 0x700, &[0x3f00, 1 << 8 | 7, 0x2010, 8, 0x2020, 1 << 8 | 1]);
        let rows = [(1, 6), (5, 0x520), (6, 0x500), (10, 16), (11, 16), (17, 0x700), (18, 24), (19, 8), (12, 0x3000)];
        words(&mut b, 0x400, &rows.iter().flat_map(|r| [r.0, r.1]).collect::<Vec<u64>>());
        // jmp [slot] in the packer
        put(&mut b, 0x3100, &[0xff, 0x25]);
        words(&mut b, 0x3102, &[base + 0x3f00]);
        words(&mut b, 0x2000, &[base + 0x3100, 0xf7a0_2000, 0, 0, base + 0x1000]);
        // the loader added the address of the function to 4
        words(&mut b, 0x2020, &[0xf7a0_1004]);
        words(&mut b, 0x3f00, &[0xf7a0_1000]);
        let s = Shape {
            base,
            bytes: b,
            narrow: true,
            entry: Some(base + 0x1000),
            parts: vec![(base, base + 0x4000, 7)],
            packer: vec![(base + 0x3000, base + 0x4000)],
            ..Default::default()
        };
        let (e, tags) = opened(&elf(&s, &s.bytes, &two_functions(0xf7a0_0000)).unwrap());
        assert_eq!((e.bits, e.kind, e.needed().len(), tags.contains_key(&7)), (32, 2, 2, false));
        let rows = (0..tags[&18] / 8).map(|i| tags[&17] + i * 8).map(|r| (read(&e, r, 4) - base, read(&e, r + 4, 4)));
        let want = [(0x2000, 1 << 8 | 6), (0x2004, 2 << 8 | 6), (0x3f00, 1 << 8 | 7), (0x2020, 1 << 8 | 1)];
        assert_eq!(rows.collect::<Vec<_>>(), want);
        assert_eq!([0x2000, 0x2010, 0x2020].map(|at| read(&e, base + at, 4)), [0, base + 0x1000, 4]);
    }

    #[test]
    fn functions_of_a_packer_are_no_start_functions() {
        let mut s = unpacked();
        let base = s.base;
        words(&mut s.bytes, 0x490, &[25, 0x900, 27, 16, 26, 0x910, 28, 8]);
        words(&mut s.bytes, 0x900, &[base + 0x3200, base + 0x1010, base + 0x3300]);
        let all = two_functions(0x7ff0_0000_0000);
        let list = |s: &Shape| {
            let (e, tags) = opened(&elf(s, &s.bytes, &all).unwrap());
            let entries = [0x900, 0x908, 0x910].map(|at| read(&e, base + at, 8) - base);
            ([25, 27, 26, 28].map(|t| tags.get(&t).copied()), entries)
        };
        let (tags, entries) = list(&s);
        assert_eq!(
            tags,
            [Some(base + 0x900), Some(16), None, None],
            "the second list only had functions of the packer"
        );
        assert_eq!(entries, [0x3200, 0x1010, 0x3300]);
        s.bytes[0x1020] = 0xc3;
        let (tags, entries) = list(&s);
        assert_eq!(tags, [Some(base + 0x900), Some(16), Some(base + 0x910), Some(8)]);
        assert_eq!(entries, [0x1020, 0x1010, 0x1020], "a function that only returns takes their place");
    }

    #[test]
    fn an_import_keeps_the_version_of_its_function() {
        let mut s = unpacked();
        for (place, want) in [(0x10, "OLD_1"), (0x20, "NEW_2")] {
            s.libraries = vec![versions::tests::library("libm.so.6", 0x7ff0_0000_2000 - place)];
            let (e, tags) = opened(&elf(&s, &s.bytes, &two_functions(0x7ff0_0000_0000)).unwrap());
            let text = |at: u64| {
                let b = &e.data[e.file_off(tags[&5] + read(&e, at, 4)).unwrap() as usize..];
                String::from_utf8_lossy(b.split(|c| *c == 0).next().unwrap()).into_owned()
            };
            let need = tags[&0x6fff_fffe];
            assert_eq!([tags[&0x6fff_ffff], read(&e, need + 2, 2), read(&e, need + 22, 2)], [1, 1, 2]);
            assert_eq!([text(need + 4), text(need + 24)], ["libm.so.6", want]);
            assert_eq!(
                [0, 2, 4].map(|i| read(&e, tags[&0x6fff_fff0] + i, 2)),
                [0, 1, 2],
                "only the new symbol has one"
            );
        }
    }

    #[test]
    fn tables_behind_the_symbols_are_no_symbols() {
        let mut s = unpacked();
        // versions follow the two symbols, and the names are behind them
        put(&mut s.bytes, 0x530, &[0; 16]);
        words(&mut s.bytes, 0x530, &[0x1_0000, 5, 6, 7]);
        put(&mut s.bytes, 0x600, b"\0puts\0libc.so.6\0");
        words(&mut s.bytes, 0x410, &[5, 0x600]);
        words(&mut s.bytes, 0x490, &[0x6fff_fff0, 0x530]);
        let (e, tags) = opened(&elf(&s, &s.bytes, &two_functions(0x7ff0_0000_0000)).unwrap());
        assert_eq!([0x538, 0x540, 0x548].map(|at| read(&e, s.base + at, 8)), [5, 6, 7]);
        assert_eq!([0, 2, 4].map(|i| read(&e, tags[&0x6fff_fff0] + i, 2)), [0, 1, 1]);
        assert_eq!(tags[&5] - tags[&6], 3 * 24 + 8, "two symbols and a new one");
    }

    #[test]
    fn damaged_tables_of_a_program_for_linux_are_no_problem() {
        let (s, all, mut seed) = (unpacked(), exports(), 7u64);
        for _ in 0..3000 {
            let mut x = s.clone();
            for _ in 0..6 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                x.bytes[(seed >> 33) as usize % 0x800] = (seed >> 25) as u8
            }
            elf(&x, &s.bytes, &all);
        }
    }
}
