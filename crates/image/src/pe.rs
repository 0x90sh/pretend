//! Puts new code and a symbol file into Windows programs.

mod file;
mod tables;
#[cfg(test)]
mod tests;

use crate::code::{extent, Area, Found, Ref, Scan, Use};
use crate::piece::again::{self, Kind, Past, Row, Settled};
use crate::piece::{arrival, choose, keep_entered, rename, some, stem, whose, Piece, ALIGN, JUMP};
use crate::{pdb, script, Earlier, Fix, FixKind, FixTo, Made, Names, Patch};
use file::*;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use md5::{Digest, Md5};
use std::collections::{BTreeMap, BTreeSet};
use tables::*;

const HIGHLOW: u8 = 3;
const DIR64: u8 = 10;
const PAGE: u32 = 0x1000;
/// Kind of the debug data with more flags of the program, and those that ask for a shadow stack.
const MORE_FLAGS: u32 = 20;
const SHADOW_STACK: u32 = 3;
const NO_SHADOW_STACK: &str =
    "the program no longer asks for a shadow stack, new code returns to an address that no call left";
/// Bytes of the longest instruction.
const LONGEST: u32 = 15;

/// A new section for data that found no room at the end of an existing one.
struct Store {
    at: u32,
    data: Vec<u8>,
    write: bool,
}

/// How far outside of the program relative addresses may lead.
const REACH: u64 = 1 << 30;

struct Work<'a> {
    f: File,
    pieces: Vec<Piece<'a>>,
    /// Addresses that stand for imports, and their slots.
    slots: BTreeMap<u64, u32>,
    moves: Option<BTreeMap<u32, (u8, u16)>>,
    moves_changed: bool,
    gone: Vec<bool>,
    stays: bool,
    unused: Vec<u64>,
    refused: Vec<(u64, String)>,
    /// In the order of their addresses, the first one is at `behind`.
    stores: Vec<Store>,
    behind: u32,
    /// Unwind data of old code that can still run.
    unwinds: Vec<Entry>,
    /// Place and room of the unwind data for new code, by its address.
    blocks: BTreeMap<u64, (u32, u32)>,
    past: Past,
    /// The addresses that the caller uses for functions that already had new code, by the place of that code.
    asked: BTreeMap<u64, u64>,
    /// Old addresses that still have the same content.
    there: Vec<(u64, u64)>,
    /// The last section that stays where it is.
    last: usize,
    /// Code of functions that moved.
    fresh: Option<Section>,
    notes: Vec<String>,
}

/// What earlier changes left in the program.
fn past(f: &File) -> Past {
    let parts: Vec<(u64, &[u8])> =
        f.sections.iter().map(|s| (f.base.wrapping_add(s.rva as u64), &s.data[..])).collect();
    Past::find(&parts, f.base)
}

pub fn earlier(file: &[u8]) -> Vec<Earlier> {
    File::read(file).map_or(vec![], |f| past(&f).earlier())
}

pub fn make(file: &[u8], name: &str, p: &Patch, names: &Names) -> Result<Made, String> {
    let mut f = File::read(file)?;
    let past = past(&f);
    let old = f.take_symbols(past.symbols as usize);
    let old = old.into_iter().map(|(rva, name, code)| (f.base.wrapping_add(rva as u64), name, code)).collect();
    let names = &past.names(names, old);
    let Settled { mut patch, asked, refused } = past.patch(p);
    let moves = relocations(&f);
    let gone = vec![false; f.sections.len()];
    let mut w = Work {
        f,
        pieces: vec![],
        slots: BTreeMap::new(),
        moves,
        moves_changed: false,
        gone,
        stays: false,
        unused: vec![],
        refused: vec![],
        stores: vec![],
        behind: 0,
        unwinds: vec![],
        blocks: BTreeMap::new(),
        past,
        asked,
        there: vec![],
        last: 0,
        fresh: None,
        notes: vec![],
    };
    w.widen(&mut patch);
    let p = &patch;
    w.bytes(p)?;
    w.choose(p)?;
    let changes = !w.pieces.is_empty() || !p.bytes.is_empty();
    let found = w.references(p, names);
    let wanted = w.known_imports(p);
    w.code(p, &wanted, &found, changes)?;
    let (record, pdb_name) = w.debug(name);
    w.remember();
    w.arrange()?;
    if p.still {
        w.f.stay()
    }
    let mut made = w.finish(name, names, record, &pdb_name)?;
    made.refused.extend(refused);
    Ok(made)
}

pub fn rebased(file: &[u8], base: u64) -> Result<Vec<u8>, String> {
    let mut f = File::read(file)?;
    let by = base.wrapping_sub(f.base);
    if by != 0 {
        let list = relocations(&f).ok_or("it has no relocations")?;
        for (at, (kind, _)) in list {
            let ok = match kind {
                HIGHLOW => f.put32(at, f.u32(at).wrapping_add(by as u32)),
                DIR64 => f.write(at, &f.word(at).wrapping_add(by).to_le_bytes()),
                _ => return Err(format!("it has a relocation of kind {kind}")),
            };
            if !ok {
                return Err(format!("its relocation at {at:#x} is outside of the program"));
            }
        }
    }
    f.set_base(base)?;
    f.build()
}

/// Whether relative code can reach an address around the program, from its start and from its end.
fn is_near(at: u64, from: u64, to: u64) -> bool {
    let low = from.saturating_sub(REACH).max(to.saturating_sub(LARGEST));
    at >= low && at < to.saturating_add(REACH).min(from.saturating_add(LARGEST))
}

impl<'a> Work<'a> {
    fn rva(&self, at: u64) -> Option<u32> {
        let rva = u32::try_from(at.checked_sub(self.f.base)?).ok()?;
        self.f.find(rva).map(|_| rva)
    }

    fn va(&self, rva: u32) -> u64 {
        self.f.base + rva as u64
    }

    /// Bytes that change in place. Addresses in them move only if they still are addresses.
    fn bytes(&mut self, p: &Patch) -> Result<(), String> {
        for (at, b) in &p.bytes {
            let Some(rva) = self.rva(*at).filter(|rva| self.f.write(*rva, b)) else {
                return Err(format!("the program has no bytes at {at:#x} that could change"));
            };
            let last = self.f.sections.last().map_or(0, |s| s.end());
            let image = self.f.base..self.va(last);
            let Some(moves) = &mut self.moves else {
                continue;
            };
            let near = rva.saturating_sub(7)..rva.saturating_add(b.len() as u32);
            let old: Vec<(u32, u8)> = moves.range(near).map(|m| (*m.0, m.1 .0)).collect();
            for (at, kind) in old {
                let len = if kind == DIR64 { 8 } else { 4 };
                let value = if kind == DIR64 { self.f.word(at) } else { self.f.u32(at) as u64 };
                if at + len > rva && !image.contains(&value) {
                    moves.remove(&at);
                    self.moves_changed = true
                }
            }
        }
        Ok(())
    }

    /// Finds the slots of imports that the program has already and returns the others. One in a section that
    /// goes counts as missing, because only new code can still use it.
    fn known_imports(&mut self, p: &Patch) -> Vec<(u64, String, String)> {
        let mut there = imports(&self.f);
        there.retain(|i| !self.lost(i.slot));
        let mut open = vec![];
        for (at, library, name) in &p.imports {
            match there.iter().find(|i| i.name == *name && same_library(&i.library, library)) {
                Some(i) => {
                    self.slots.insert(*at, i.slot);
                }
                None => open.push((*at, library.clone(), name.clone())),
            }
        }
        open
    }

    fn choose(&mut self, p: &'a Patch) -> Result<(), String> {
        let f = &self.f;
        let end = |at| self.rva(at).and_then(|r| f.find(r)).map(|i| self.va(f.sections[i].end()));
        let byte = |at| self.rva(at).and_then(|r| f.slice(r, 1)).map(|b| b[0]);
        let last = self.va(f.sections.last().map_or(0, |s| s.end()));
        let is_slot = |at: u64| p.imports.iter().any(|i| i.0 == at);
        let problem = |x: &Fix| {
            if x.kind == FixKind::Absolute32 && f.wide && self.moves.is_some() {
                return Some("its new code needs a 32-bit address in a program that can move".to_string());
            }
            let near = matches!(x.kind, FixKind::Relative { .. } | FixKind::Image32);
            match x.to {
                FixTo::At(to) if near && !is_slot(to) && !is_near(to, f.base, last) => {
                    Some(format!("its new code uses {to:#x}, which is not in the program"))
                }
                _ => None,
            }
        };
        let mut refused = vec![];
        self.pieces = choose(&p.new, end, byte, problem, is_slot, &mut refused)?;
        self.refused = refused;
        Ok(())
    }

    /// Sections with new code from before that more of it can go into.
    fn own(&self) -> BTreeSet<usize> {
        let rows = self.past.rows.iter().filter(|r| r.kind != Kind::Here);
        let all = rows.filter_map(|r| self.f.find(self.rva(r.own().0)?));
        all.filter(|i| !self.gone[*i] && self.f.sections[*i].flags & (S_EXEC | S_WRITE) == S_EXEC).collect()
    }

    /// How far a section can grow. The last one that stays has only parts behind it that move anyway, but
    /// addresses of a part that disappears still have to mean that part.
    fn limit(&self, i: usize, last: usize) -> u32 {
        let s = &self.f.sections[i];
        let is_whole = s.data.get(s.size as usize..).is_some_and(|b| b.iter().all(|b| *b == 0));
        match is_whole {
            true if i == last && !self.gone[i..].contains(&true) => s.end().max(LARGEST as u32),
            true => s.rva + s.size.next_multiple_of(self.f.align),
            false => s.end(),
        }
    }

    /// Room in a section with new code: between what is taken, and behind it as far as the section can grow.
    fn free(&self, i: usize, last: usize, taken: &[(u64, u64)]) -> Vec<(u64, u64)> {
        let s = &self.f.sections[i];
        let (from, end, limit) = (self.va(s.rva), self.va(s.end()), self.va(self.limit(i, last)));
        let mut b = s.data[..s.data.len().min(s.size as usize)].to_vec();
        // `taken` has what these pieces still need of their old place
        for p in self.pieces.iter().filter(|p| p.at >= from && p.at < end) {
            let o = ((p.at - from) as usize).min(b.len());
            let to = (o + p.room as usize).min(b.len());
            b[o..to].fill(0xcc)
        }
        let mut out = again::free(from, &b, taken);
        match out.last_mut() {
            Some(r) if r.1 == end => r.1 = limit,
            _ => out.push((end.next_multiple_of(ALIGN as u64), limit)),
        }
        out
    }

    fn grow_with_filler(&mut self, i: usize, end: u32) {
        let s = &mut self.f.sections[i];
        if end > s.end() {
            s.data.truncate(s.size as usize);
            s.size = end - s.rva;
            s.data.resize(s.size as usize, 0xcc)
        }
    }

    /// Lets functions stay at the place of their last new code if there is nothing behind it that they
    /// would reach into.
    fn widen(&mut self, p: &mut Patch) {
        let (own, taken) = (self.own(), self.past.taken(&[]));
        // it is not known yet which parts disappear
        let last = if p.remove.is_empty() { self.solid() } else { usize::MAX };
        let mut rooms: BTreeMap<usize, Vec<(u64, u64)>> =
            own.into_iter().map(|i| (i, self.free(i, last, &taken))).collect();
        let whole = self.past.rows.iter().filter(|r| r.kind == Kind::Whole);
        let rows: BTreeMap<u64, Row> = whole.map(|r| (r.to, *r)).collect();
        for n in p.new.iter_mut().filter(|n| n.back.is_none() && n.bytes.len() > n.room as usize) {
            let place = rows.get(&n.at).and_then(|r| Some((r.own().1, self.f.find(self.rva(r.to)?)?)));
            let Some((end, i)) = place else { continue };
            let need = (n.at + n.bytes.len() as u64).next_multiple_of(ALIGN as u64);
            let behind = end.next_multiple_of(ALIGN as u64);
            let free = rooms.get_mut(&i).and_then(|all| {
                let k = all.partition_point(|r| r.0 < behind);
                all.get_mut(k).filter(|r| r.0 == behind && need <= r.1)
            });
            if let Some(r) = free {
                r.0 = need;
                n.room = (need - n.at) as u32;
                self.grow_with_filler(i, (need - self.f.base) as u32)
            }
        }
    }

    /// Finds places in earlier sections for code that moves.
    fn reuse(&mut self) {
        let (own, last, taken) = (self.own(), self.solid(), self.past.taken(&self.pieces));
        for i in own {
            let mut free = self.free(i, last, &taken);
            let mut end = 0;
            for x in self.pieces.iter_mut().filter(|x| x.moves && x.to == x.at) {
                if let Some(at) = again::take(&mut free, x.size()) {
                    x.to = at;
                    end = end.max((at + x.size() as u64).next_multiple_of(ALIGN as u64))
                }
            }
            if end > 0 {
                self.grow_with_filler(i, (end - self.f.base) as u32)
            }
        }
    }

    fn is_code(s: &Section) -> bool {
        s.flags & S_EXEC != 0
    }

    /// Finds what the remaining code refers to, and which sections can go.
    fn references(&mut self, p: &Patch, names: &Names) -> Vec<Ref> {
        let mut ranges: Vec<(u64, u64)> = p.remove.iter().copied().filter(|r| r.0 < r.1).collect();
        ranges.sort();
        let mut merged: Vec<(u64, u64)> = vec![];
        for r in ranges {
            match merged.last_mut() {
                Some(l) if r.0 <= l.1 => l.1 = l.1.max(r.1),
                _ => merged.push(r),
            }
        }
        let inside = |s: &Section| {
            let (a, b) = (self.va(s.rva), self.va(s.end()));
            merged.iter().any(|m| m.0 <= a && b <= m.1)
        };
        self.gone = self.f.sections.iter().map(inside).collect();
        let parts_go = self.gone.contains(&true);
        if self.pieces.is_empty() && !parts_go {
            self.unwinds = exceptions(&self.f);
            return vec![];
        }
        loop {
            // a section that has to stay changes this
            for i in 0..self.pieces.len() {
                let lost = self.rva(self.pieces[i].at).is_some_and(|r| self.lost(r));
                self.pieces[i].leaves(lost)
            }
            let found = self.scan(p, names);
            let users = self.entering(p, names, &found);
            if keep_entered(&mut self.pieces, users, &mut self.notes, &mut self.refused) {
                continue;
            }
            let needed = self.needed(p, names, &found);
            if needed.is_empty() {
                self.unwinds = self.unwinding(&found);
                self.unused = if parts_go { found.unused } else { vec![] };
                return found.refs;
            }
            for (i, why) in needed {
                (self.gone[i], self.stays) = (false, true);
                self.notes.push(format!("section {} stays: {why}", self.f.name_of(&self.f.sections[i])))
            }
        }
    }

    /// Everything outside of replaced code that leads into it, in words.
    fn entering(&self, p: &Patch, names: &Names, found: &Found) -> Vec<(String, u64)> {
        let f = &self.f;
        let before = |to: u64| self.pieces[..self.pieces.partition_point(|x| x.at < to)].last();
        let inside = |to: u64| before(to).is_some_and(|x| x.covers(to));
        let code = found.strays.iter().map(|s| (s.0, arrival(&self.pieces, *s))).filter(|s| inside(s.1));
        let mut out: Vec<(String, u64)> =
            code.map(|(at, to)| (format!("the instruction at {at:#x}{}", whose(names, at)), to)).collect();
        // tables that only the replaced code uses lead back into it
        let live: BTreeSet<u64> = found.refs.iter().map(|r| r.to).chain(self.pointers().map(|x| x.1)).collect();
        let old: BTreeSet<u64> = self.addresses().filter(|x| self.is_replaced(self.va(x.0))).map(|x| x.1).collect();
        let is_shared = |at: u64| old.range(..=at).next_back() <= live.range(..=at).next_back();
        let data = self.pointers().filter(|x| inside(x.1) && is_shared(self.va(x.0)));
        out.extend(data.map(|(at, to)| (format!("the address at {:#x}", self.va(at)), to)));
        // a number is only maybe an address, which is no reason to keep a whole function
        let near = |to: u64| before(to).is_some_and(|x| to - x.at < JUMP as u64);
        let numbers = found.numbers.iter().filter(|n| inside(n.1) && !near(n.1) && !self.is_replaced(n.0));
        out.extend(numbers.map(|(at, to)| (format!("the number at {at:#x}"), *to)));
        let mut lists: Vec<(&str, u64)> = exports(f).iter().map(|e| ("an export", self.va(e.1))).collect();
        lists.extend(self.callbacks().into_iter().map(|c| ("a callback for threads", c.1)));
        lists.push(("the start of the program", p.entry.unwrap_or(self.va(f.entry()))));
        // a chained entry only describes a part of the function that the chain ends with
        let is_part = |e: &Entry| {
            let all = chain(f, *e);
            let of = all.last().filter(|_| all.len() > 1).map(|e| self.va(e.0));
            of.is_some_and(|of| self.pieces.iter().any(|x| x.covers(of) && x.covers(self.va(e.0))))
        };
        let others = exceptions(f).into_iter().filter(|e| inside(self.va(e.0)) && !is_part(e));
        let unwinds = others.map(|e| ("the unwind data of another function", self.va(e.0)));
        let caught = handlers(f).into_iter().flat_map(|h| h.1);
        let caught = caught.map(|r| ("the list of handlers for exceptions", self.va(r)));
        // names can be guesses, but a jump must not end in another function
        let named = names.functions.keys().filter(|at| near(**at)).map(|at| ("the name of another function", *at));
        let guard = Guard::read(f);
        let targets = guard.iter().flat_map(|g| g.list.keys()).map(|r| ("the list of call targets", self.va(*r)));
        // in a section that goes there is no jump, and none of these is a use of the code
        let stays = |at: u64| self.rva(at).is_none_or(|r| !self.lost(r));
        lists.extend(unwinds.chain(caught).chain(named).chain(targets).filter(|l| stays(l.1)));
        out.extend(lists.into_iter().filter(|l| inside(l.1)).map(|(who, to)| (who.to_string(), to)));
        out
    }

    /// Follows the code that stays.
    fn scan(&self, p: &Patch, names: &Names) -> Found {
        let f = &self.f;
        let kept = f.sections.iter().zip(&self.gone).filter(|x| Self::is_code(x.0) && !x.1);
        let areas = kept.map(|(s, _)| Area { from: self.va(s.rva), bytes: &s.data }).collect();
        let moves: Vec<u64> = self.moves.iter().flat_map(|m| m.keys()).map(|r| self.va(*r)).collect();
        // constants behind earlier new code, then what gets new code now
        let known = self.past.rows.iter().filter(|r| r.code > 0 && r.code < r.room);
        let mut closed: Vec<(u64, u64)> = known.map(|r| (r.own().0 + r.code as u64, r.own().1)).collect();
        closed.extend(self.pieces.iter().map(|p| (p.at, p.at + p.room as u64)));
        let loose = p.loose || self.moves.is_none();
        let mut starts: Vec<u64> = names.functions.keys().copied().filter(|a| !p.stay.contains(a)).collect();
        starts.extend(p.stay.iter().filter(|_| loose));
        starts.extend(self.pieces.iter().flat_map(|x| &x.new.fixes).filter_map(|x| match x.to {
            FixTo::At(to) => Some(to),
            _ => None,
        }));
        starts.extend(self.pieces.iter().filter_map(|x| x.next(f.wide)));
        starts.extend(self.past.rows.iter().filter(|r| r.kind != Kind::Way).flat_map(|r| [r.at, r.to]));
        starts.extend(handlers(f).into_iter().flat_map(|h| h.1).map(|r| self.va(r)));
        starts.extend(self.callbacks().iter().map(|c| c.1));
        starts.extend(exceptions(f).iter().map(|e| self.va(e.0)));
        starts.extend(exports(f).iter().map(|e| self.va(e.1)));
        starts.extend(Guard::read(f).iter().flat_map(|g| g.list.keys()).map(|r| self.va(*r)));
        starts.extend(p.entry.is_none().then(|| self.va(f.entry())).or(p.entry));
        starts.extend(self.pointers().map(|x| x.1));
        let mut scan = Scan::new(areas, f.wide, &moves, &closed);
        scan.kept = self.pieces.iter().filter_map(|x| x.kept()).collect();
        scan.left = self.pieces.iter().filter_map(|x| x.left()).collect();
        scan.run(starts);
        let mut numbers = vec![];
        if loose {
            numbers = std::mem::take(&mut scan.numbers);
            numbers.extend(self.words())
        }
        let unused = p.stay.iter().copied().filter(|a| !self.is_piece(*a) && !scan.reached(*a)).collect();
        Found { refs: scan.refs, numbers, strays: scan.strays, unused }
    }

    /// Data that stays, as words of the size of an address.
    fn words(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let size = if self.f.wide { 8 } else { 4 };
        let kept = self.f.sections.iter().zip(&self.gone).filter(|x| !Self::is_code(x.0) && !x.1).map(|x| x.0);
        kept.flat_map(move |s| {
            let word = move |b: &[u8]| b.iter().rev().fold(0, |v, b| v << 8 | *b as u64);
            let all = s.data.chunks_exact(size).enumerate();
            all.map(move |(i, b)| (self.va(s.rva) + (i * size) as u64, word(b))).filter(|w| w.1 > self.f.base)
        })
    }

    /// Places with addresses that move with the program, outside of lost sections.
    fn addresses(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        let list = self.moves.iter().flatten().filter(|m| matches!(m.1 .0, HIGHLOW | DIR64));
        let kept = list.filter(|m| self.f.find(*m.0).is_some_and(|i| !self.gone[i]));
        kept.map(|(at, kind)| (*at, self.address(*at, kind.0)))
    }

    fn address(&self, at: u32, kind: u8) -> u64 {
        if kind == DIR64 {
            self.f.word(at)
        } else {
            self.f.u32(at) as u64
        }
    }

    /// Those of them outside of replaced code.
    fn pointers(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        self.addresses().filter(|m| !self.is_replaced(self.va(m.0)))
    }

    /// Sections of `remove` that are still used, with the reason.
    fn needed(&self, p: &Patch, names: &Names, found: &Found) -> Vec<(usize, String)> {
        let f = &self.f;
        let mut out = vec![];
        let entry = p.entry.unwrap_or(self.va(f.entry()));
        let entry = if self.is_piece(entry) { 0 } else { entry };
        // tables that only the loader reads get a new place
        let tables = [
            handlers(f).and_then(|_| config(f, HANDLER_TABLE, 4)),
            Guard::read(f).and_then(|_| config(f, GUARD_TABLE, 4)),
        ];
        let calls = self.callbacks();
        // only a field with a whole address can lead to the new place of a function
        let direct: BTreeSet<u64> = found.refs.iter().filter(|r| r.how != Use::Memory).map(|r| r.at).collect();
        let follows = |n: &(u64, u64)| {
            let at = (n.0 - f.base) as u32;
            let mut fields =
                self.moves.iter().flat_map(|m| m.range(at..at + LONGEST)).map(|m| self.address(*m.0, m.1 .0));
            calls.iter().any(|c| c.0 == at) || fields.any(|v| v == n.1)
        };
        let unwinds = self.unwinding(found);
        let is_slot = |at: u64| p.imports.iter().any(|i| i.0 == at);
        for (i, s) in f.sections.iter().enumerate().filter(|x| self.gone[x.0]) {
            let has = |at: u64| at >= self.va(s.rva) && at < self.va(s.end());
            let mut why = vec![];
            for (d, what) in [(EXPORT, "exports"), (RESOURCE, "resources"), (LOAD_CONFIG, "load configuration")]
                .into_iter()
                .chain([(DELAY, "delayed imports"), (DOTNET, ".NET data"), (TLS, "thread variables")])
            {
                if f.dir(d).0 != 0 && s.has(f.dir(d).0) && !(d == TLS && self.tls().is_some()) {
                    why.push(format!("it has the {what}"))
                }
            }
            if has(entry) {
                why.push("the program starts there".into())
            }
            let used = |at: u64| has(at) && !self.is_piece(at);
            if exports(f).iter().any(|e| used(self.va(e.1))) {
                why.push("an export leads there".into())
            }
            let reads = |r: &&Ref| used(r.to) || r.how == Use::Memory && has(r.to);
            let mut users: Vec<(u64, u64)> = found.refs.iter().filter(reads).map(|r| (r.at, r.to)).collect();
            users.extend(found.strays.iter().filter(|x| used(x.1) || has(x.1) && !direct.contains(&x.0)));
            let numbers = found.numbers.iter().filter(|n| has(n.1) && !self.is_replaced(n.0));
            users.extend(numbers.filter(|n| used(n.1) || !follows(n)));
            let own = |rva: u32| tables.contains(&Some(rva));
            users.extend(self.pointers().filter(|x| used(x.1) && !own(x.0)).map(|x| (self.va(x.0), x.1)));
            for e in unwinds.iter().filter(|e| f.find(e.0).is_some()) {
                let all = chain(f, *e);
                let parts = all.iter().flat_map(|c| [Some(c.2), handler(f, c.2)]).flatten();
                users.extend(parts.filter(|r| s.has(*r)).map(|r| (self.va(e.0), self.va(r))))
            }
            for x in &self.pieces {
                users.extend(x.new.fixes.iter().filter_map(|k| match k.to {
                    FixTo::At(a) if used(a) && !is_slot(a) => Some((x.at, a)),
                    _ => None,
                }));
                users.extend(x.next(f.wide).filter(|at| has(*at)).map(|at| (x.at, at)));
                users.extend((has(x.at) && !x.moves).then_some((x.at, x.at)))
            }
            users.sort();
            users.dedup_by_key(|u| u.0);
            if !users.is_empty() {
                let show = |u: &(u64, u64)| format!("{:#x}{} ({:#x})", u.0, whose(names, u.0), u.1);
                why.push(format!("it is used from {}", some(&users, show)))
            }
            if !why.is_empty() {
                out.push((i, why.join(", ")))
            }
        }
        out
    }

    /// Unwind data of functions that stay, and of replaced ones if something still enters what is left
    /// of their old code.
    fn unwinding(&self, found: &Found) -> Vec<Entry> {
        let f = &self.f;
        // where it leads, and from where
        let mut code: Vec<(u64, u64)> =
            found.refs.iter().filter(|r| r.how != Use::Memory).map(|r| (r.to, r.at)).collect();
        for x in &self.pieces {
            let fixes = x.new.fixes.iter().filter_map(|k| match k.to {
                FixTo::At(a) => Some(a),
                _ => None,
            });
            code.extend(fixes.chain(x.next(f.wide)).map(|a| (a, u64::MAX)))
        }
        let mut data: Vec<(u64, u64)> = self.pointers().map(|x| (x.1, self.va(x.0))).collect();
        code.sort();
        data.sort();
        let runs = |e: &Entry| {
            let (a, b) = (self.va(e.0), self.va(e.1));
            let Some(x) = self.pieces.iter().find(|x| x.covers(a)) else {
                return true;
            };
            let is_left = |at: u64| at > a && at < b && !self.is_replaced(at);
            let enters = |ways: &[(u64, u64)]| {
                let mut near = ways[ways.partition_point(|w| w.0 <= a)..].iter().take_while(|w| w.0 < b);
                near.any(|w| is_left(w.0) && !(a..b).contains(&w.1))
            };
            let kept = x.new.room > x.room && is_left(x.at + x.room as u64);
            // an address in data may belong to the old code, which is no reason to keep a section
            kept || enters(&code) || enters(&data) && chain(f, *e).iter().all(|c| !self.lost(c.2))
        };
        exceptions(f).into_iter().filter(|e| !self.lost(e.0) && runs(e)).collect()
    }

    fn is_replaced(&self, at: u64) -> bool {
        self.pieces.iter().any(|p| p.covers(at))
    }

    fn is_piece(&self, at: u64) -> bool {
        self.pieces.iter().any(|p| p.at == at)
    }

    fn lost(&self, rva: u32) -> bool {
        self.f.find(rva).is_some_and(|i| self.gone[i])
    }

    /// What the loader calls for every thread, with the places of these addresses.
    fn callbacks(&self) -> Vec<(u32, u64)> {
        let (f, w) = (&self.f, if self.f.wide { 8 } else { 4 });
        let list = Some(f.dir(TLS).0).filter(|t| *t != 0).and_then(|t| self.rva(f.word(t.checked_add(3 * w)?)));
        let place = |i: u32| Some(list? + i * w);
        (0..64).map_while(|i| place(i).map(|at| (at, f.word(at))).filter(|c| c.1 != 0)).collect()
    }

    /// The directory of thread variables without callbacks in lost sections: its fields, and the
    /// list of callbacks. `None` if it has to stay where it is.
    fn tls(&self) -> Option<(Vec<u64>, Vec<u64>)> {
        let f = &self.f;
        let at = f.dir(TLS).0;
        let w = if f.wide { 8 } else { 4 };
        let field: Vec<u64> = (0..4).map(|i| f.word(at + i * w)).collect();
        f.slice(at, 4 * w + 8)?;
        let lost = |a: u64| self.rva(a).is_some_and(|r| self.lost(r));
        let empty = field[1] <= field[0];
        if !empty && lost(field[0]) || lost(field[2]) && !empty {
            return None;
        }
        let list: Vec<u64> =
            self.callbacks().into_iter().map(|c| c.1).filter(|c| !lost(*c) || self.is_piece(*c)).collect();
        if lost(field[2]) && !list.is_empty() {
            return None;
        }
        Some((field, list))
    }

    /// Finds room for data that the loader or a debugger reads.
    fn place(&mut self, len: u32, align: u32, write: bool) -> u32 {
        let whole = self.f.align;
        let gone = &self.gone;
        let fits = |i: usize, s: &Section| {
            // sections can have a smaller alignment than the data
            let room = s.size.next_multiple_of(whole).checked_sub(s.size.next_multiple_of(align));
            let kind = s.flags & (S_EXEC | S_DISCARD | 0x40) == 0x40 && (s.flags & S_WRITE != 0) == write;
            let empty = s.data.get(s.size as usize..).is_none_or(|b| b.iter().all(|b| *b == 0));
            let filled = s.size as usize <= s.data.len() + 0x4000;
            let has_room = room.is_some_and(|room| len <= room);
            !gone[i] && kind && empty && filled && has_room && s.size > 0 && s.size % whole != 0
        };
        let special = [self.f.dir(RESOURCE).0, self.f.dir(RELOC).0];
        let mut list = self.f.sections.iter_mut().enumerate().filter(|s| !special.contains(&s.1.rva));
        if let Some((_, s)) = list.find(|(i, s)| fits(*i, s)) {
            let at = s.size.next_multiple_of(align);
            s.size = at + len;
            s.data.resize(s.data.len().max(s.size as usize), 0);
            return s.rva + at;
        }
        // sections within one page have the same protection
        let apart = whole >= PAGE;
        if self.stores.last().is_none_or(|s| apart && s.write != write) {
            let end = |s: &Store| (s.at + s.data.len() as u32).next_multiple_of(whole);
            let at = self.stores.last().map_or(self.behind, end);
            self.stores.push(Store { at, data: vec![], write })
        }
        let i = self.stores.len() - 1;
        let s = &mut self.stores[i];
        let at = s.data.len().next_multiple_of(align as usize);
        s.data.resize(at + len as usize, 0);
        s.write |= write;
        s.at + at as u32
    }

    fn put(&mut self, rva: u32, b: &[u8]) {
        let store = self.stores.iter_mut().rev().find(|s| rva >= s.at);
        if !store.is_some_and(|s| put(&mut s.data, (rva - s.at) as usize, b)) {
            self.f.write(rva, b);
        }
    }

    fn put_word(&mut self, rva: u32, v: u64) {
        let b = v.to_le_bytes();
        self.put(rva, if self.f.wide { &b } else { &b[..4] })
    }

    /// A field with an address that has to move with the program.
    fn moving(&mut self, rva: u32) {
        let kind = if self.f.wide { DIR64 } else { HIGHLOW };
        if let Some(m) = &mut self.moves {
            self.moves_changed |= m.insert(rva, (kind, 0)).is_none()
        }
    }

    /// Empties a field of the load configuration that holds an address or a number.
    fn forget(&mut self, field: Field) {
        if let Some(at) = config(&self.f, field, if self.f.wide { 8 } else { 4 }) {
            self.put_word(at, 0);
            if let Some(m) = &mut self.moves {
                self.moves_changed |= m.remove(&at).is_some()
            }
        }
    }

    fn code(&mut self, p: &Patch, wanted: &[(u64, String, String)], refs: &[Ref], changes: bool) -> Result<(), String> {
        let whole = self.f.align;
        self.reuse();
        let last = self.solid();
        self.last = last;
        // new code may get the addresses of a section that disappears
        if let Some(mut m) = self.moves.take() {
            let before = m.len();
            m.retain(|at, _| !self.lost(*at));
            self.moves_changed |= m.len() < before;
            self.moves = Some(m)
        }
        // constants for vector instructions need this even if sections have a smaller alignment
        let from = self.f.sections[last].end().next_multiple_of(whole.max(ALIGN));
        let mut at = from;
        for x in self.pieces.iter_mut().filter(|x| x.moves && x.to == x.at) {
            x.to = self.f.base + at as u64;
            at = (at + x.size() as u32).next_multiple_of(ALIGN)
        }
        let mut code = vec![0xcc; (at - from) as usize];
        self.behind = at.next_multiple_of(whole);

        let calls = if self.lost(self.f.dir(TLS).0) { vec![] } else { self.callbacks() };
        self.imports(wanted)?;
        self.thread_data();
        let mut moved = vec![];
        for x in self.pieces.clone() {
            let b = x.bytes(self.f.base, |a| self.target(a));
            let at = (x.at - self.f.base) as u32;
            // what is new at the addresses of a lost section keeps its relocations
            let lost = self.lost(at);
            if let Some(m) = self.moves.as_mut().filter(|_| !lost) {
                let old: Vec<u32> = m.range(at.saturating_sub(7)..at + x.room).map(|m| *m.0).collect();
                for o in old.into_iter().filter(|o| o + if self.f.wide { 8 } else { 4 } > at) {
                    m.remove(&o);
                    self.moves_changed = true
                }
            }
            self.f.write(at, &x.old_place(&b));
            if x.moves {
                moved.push(((x.to - self.f.base) as u32, b))
            }
        }
        // the old place of one function can have the new code of another one
        for (to, b) in moved {
            match to.checked_sub(from) {
                Some(o) => _ = put(&mut code, o as usize, &b),
                None => _ = self.f.write(to, &b),
            }
        }
        for x in self.pieces.clone() {
            self.moving_fields(&x)
        }
        for (at, to) in self.past.leads(&self.pieces) {
            if let Some(rva) = self.rva(at).filter(|r| !self.lost(*r)) {
                self.f.put32(rva + 1, to.wrapping_sub(at + JUMP as u64) as u32);
            }
        }
        self.redirect(refs, calls);
        self.long_jumps();
        self.unwind();
        if changes || self.gone.contains(&true) {
            self.handlers();
            self.guard();
            // places of calls that the kernel may change while loading, they are different now
            self.forget(DYNAMIC_TABLE);
            if let Some(at) = config(&self.f, DYNAMIC, 8) {
                self.f.write(at, &[0; 6]);
            }
        }
        let entry = p.entry.unwrap_or(self.va(self.f.entry()));
        if p.entry.is_some() && self.rva(entry).is_none() {
            return Err(format!("the program has no code at {entry:#x} to start with"));
        }
        if self.f.entry() != 0 || p.entry.is_some() {
            self.f.set_entry((self.target(entry) - self.f.base) as u32)
        }
        if !code.is_empty() {
            let paged = if self.f.is_driver() { S_NOT_PAGED } else { 0 };
            let s = Section::new(&self.f.free_name(".text"), CODE | paged, from, code);
            self.fresh = Some(s)
        }
        Ok(())
    }

    /// The last section that keeps its place. New ones come behind it, relocations and resources too
    /// if something in front of them disappears.
    fn solid(&self) -> usize {
        let s = &self.f.sections;
        let plain = |i: &usize| !self.gone[*i] && s[*i].rva != self.f.dir(RELOC).0;
        let fixed = (0..s.len()).rev().find(|i| plain(i) && s[*i].rva != self.f.dir(RESOURCE).0).unwrap_or(0);
        let next = (fixed + 1..s.len()).find(|i| plain(i));
        match next {
            Some(r) if !self.gone[fixed..r].contains(&true) || !self.resources_move(r) => r,
            _ => fixed,
        }
    }

    fn resources_move(&self, i: usize) -> bool {
        let mut s = self.f.sections[i].clone();
        let (at, len) = self.f.dir(RESOURCE);
        let rva = s.rva;
        move_resources(&mut s, at, len, rva)
    }

    fn imports(&mut self, wanted: &[(u64, String, String)]) -> Result<(), String> {
        let more: Vec<(String, String)> = wanted.iter().map(|w| (w.1.clone(), w.2.clone())).collect();
        let new = NewImports::new(&self.f, &more, |rva| self.lost(rva));
        if !new.changed {
            return Ok(());
        }
        let slots = if new.slots() > 0 { self.place(new.slots(), 8, true) } else { 0 };
        let len = new.table(0, 0).0.len() as u32;
        let at = self.place(len, 8, false);
        let (table, own, places) = new.table(at, slots);
        self.put(slots, &own);
        self.put(at, &table);
        self.f.drop_bound();
        self.f.set_dir(IMPORT, (at, new.rows()));
        if self.lost(self.f.dir(IAT).0) {
            self.f.set_dir(IAT, (0, 0))
        }
        for (stand, library, name) in wanted {
            let slot = places.iter().find(|i| i.name == *name && same_library(&i.library, library));
            self.slots.insert(*stand, slot.ok_or("a new import has no slot")?.slot);
        }
        if !wanted.is_empty() {
            self.notes.push(format!("{} imports are new", more.len()))
        }
        Ok(())
    }

    fn thread_data(&mut self) {
        let at = self.f.dir(TLS).0;
        if at == 0 || !self.lost(at) {
            return;
        }
        let Some((field, list)) = self.tls() else {
            return;
        };
        if list.is_empty() && field[1] <= field[0] {
            self.f.set_dir(TLS, (0, 0));
            return;
        }
        let w = if self.f.wide { 8 } else { 4 };
        let tail = self.f.slice(at + 4 * w, 8).unwrap_or(&[]).to_vec();
        let to = self.place(4 * w + 8 + (list.len() as u32 + 1) * w, 8, false);
        let calls = to + 4 * w + 8;
        for (i, v) in [field[0], field[1], field[2], self.va(calls)].into_iter().enumerate() {
            self.put_word(to + i as u32 * w, v);
            self.moving(to + i as u32 * w)
        }
        self.put(to + 4 * w, &tail);
        for (i, v) in list.iter().enumerate() {
            self.put_word(calls + i as u32 * w, self.target(*v));
            self.moving(calls + i as u32 * w)
        }
        self.f.set_dir(TLS, (to, 4 * w + 8))
    }

    /// Where something is now that new code refers to by its old address.
    fn target(&self, at: u64) -> u64 {
        match (self.slots.get(&at), self.pieces.iter().find(|p| p.at == at)) {
            (Some(s), _) => self.va(*s),
            (_, Some(p)) => p.to,
            _ => at,
        }
    }

    fn moving_fields(&mut self, p: &Piece) {
        let from = (p.to - self.f.base) as u32;
        for x in &p.new.fixes {
            let kind = match x.kind {
                FixKind::Absolute32 => HIGHLOW,
                FixKind::Absolute64 => DIR64,
                _ => continue,
            };
            if let Some(m) = self.moves.as_mut() {
                m.insert(from + x.at, (kind, 0));
                self.moves_changed = true
            }
        }
    }

    /// Everything that referred to a function that moved goes straight to its new place. The loader
    /// reads `calls` as addresses even if no relocation says that they are.
    fn redirect(&mut self, refs: &[Ref], calls: Vec<(u32, u64)>) {
        let mut moved: BTreeMap<u64, u64> = self.pieces.iter().filter(|p| p.moves).map(|p| (p.at, p.to)).collect();
        if moved.is_empty() {
            return;
        }
        moved.extend(self.past.leads(&self.pieces));
        for r in refs.iter().filter(|r| r.how != Use::Memory) {
            if let (Some(to), Some(field)) = (moved.get(&r.to), self.rva(r.field)) {
                self.f.put32(field, to.wrapping_sub(r.end) as u32);
            }
        }
        let pointers: Vec<(u32, u64)> = self.pointers().chain(calls).collect();
        for (at, v) in pointers {
            if let Some(to) = moved.get(&v) {
                self.put_word(at, *to)
            }
        }
        for (at, rva) in exports(&self.f) {
            if let Some(to) = moved.get(&self.va(rva)) {
                self.f.put32(at, (to - self.f.base) as u32);
            }
        }
    }

    /// Unwind data for new functions and for the old code that can still run.
    fn unwind(&mut self) {
        let old = exceptions(&self.f);
        if !self.f.wide || old.is_empty() && self.pieces.iter().all(|p| p.new.unwind.is_empty()) {
            return;
        }
        let (at, len) = self.f.dir(EXCEPTION);
        let room = self.f.find(at).map_or(0, |i| self.f.sections[i].end() - at);
        let len = len.min(room).min(self.f.from(at).len() as u32);
        let place = |at: u64| (at - self.f.base) as u32;
        // entries whose data gets its place below, with its length
        let (mut new, mut data): (Vec<(Entry, u32)>, Vec<u8>) = (vec![], vec![]);
        let mut add = |from: u32, to: u32, b: &[u8]| {
            data.resize(data.len().next_multiple_of(4), 0);
            new.push(((from, to, data.len() as u32), b.len() as u32));
            data.extend(b)
        };
        let mut list = vec![];
        let (free, mut again) = (self.free_unwind_data(&old), vec![]);
        for p in self.pieces.iter().filter(|p| !p.new.unwind.is_empty()) {
            let (from, to) = (place(p.to), place(p.to) + p.code);
            match free.get(&p.at).filter(|u| p.new.unwind.len() <= u.1 as usize) {
                Some(u) => {
                    let mut b = p.new.unwind.clone();
                    b.resize(u.1 as usize, 0);
                    list.push((from, to, u.0));
                    again.push((p.to, *u, b))
                }
                None => add(from, to, &p.new.unwind),
            }
        }
        // a new function in the middle of an old entry splits it, entries never overlap
        let whole = self.pieces.iter().filter(|p| !p.moves && p.new.back.is_none());
        let holes: Vec<(u32, u32)> = whole.map(|p| (place(p.at), place(p.at) + p.room)).collect();
        for e in &self.unwinds {
            let near = holes[holes.partition_point(|h| h.1 <= e.0)..].iter().take_while(|h| h.0 < e.1);
            let mut from = e.0;
            for (a, b) in near.copied().chain([(e.1, e.1)]) {
                if a > from && from == e.0 {
                    list.push((from, a, e.2))
                } else if let Some(rest) = part_of(&self.f, *e).filter(|_| a > from) {
                    add(from, a, &rest)
                }
                from = from.max(b)
            }
        }
        if !data.is_empty() {
            let base = self.place(data.len() as u32, 4, false);
            self.put(base, &data);
            for ((from, to, at), len) in new {
                list.push((from, to, base + at));
                self.blocks.insert(self.f.base + from as u64, (base + at, len.next_multiple_of(4)));
            }
        }
        for (to, own, b) in again {
            self.put(own.0, &b);
            self.blocks.insert(to, own);
        }
        list.sort();
        if list == old && !self.lost(at) {
            return;
        }
        let mut b: Vec<u8> = list.iter().flat_map(|e| [e.0, e.1, e.2]).flat_map(|v| v.to_le_bytes()).collect();
        let size = b.len() as u32;
        // other entries lead to a row of the old table, which has to stay as it is
        let fixed = list.iter().any(|e| e.2 & 1 != 0);
        let is_last = |i: &usize| !self.gone[*i] && at + len + 4 > self.f.sections[*i].end();
        let last = self.f.find(at).filter(|i| !fixed && is_last(i));
        let to = if at != 0 && !fixed && !self.lost(at) && size <= len {
            b.resize(len as usize, 0);
            at
        } else if last.is_some_and(|i| self.grow(i, at + size)) {
            at
        } else {
            self.place(size, 4, false)
        };
        self.put(to, &b);
        self.f.set_dir(EXCEPTION, if size == 0 { (0, 0) } else { (to, size) })
    }

    /// Place and room of the unwind data of functions that get new code once more, by the place of their
    /// last code. No other entry may use it.
    fn free_unwind_data(&self, old: &[Entry]) -> BTreeMap<u64, (u32, u32)> {
        let has = |r: &Row| {
            let (at, unwind) = ((r.to - self.f.base) as u32, r.unwind);
            let entry = old.get(old.partition_point(|e| e.0 < at));
            entry.is_some_and(|e| e.0 == at && e.2 == unwind.0)
                && !self.lost(unwind.0)
                && self.f.slice(unwind.0, unwind.1).is_some()
        };
        let rows = self.past.rows.iter().filter(|r| r.unwind.1 > 0 && self.is_piece(r.to) && has(r));
        let mut free: BTreeMap<u64, (u32, u32)> = rows.map(|r| (r.to, r.unwind)).collect();
        if !free.is_empty() {
            let used: BTreeSet<u32> = self.unwinds.iter().flat_map(|e| chain(&self.f, *e)).map(|c| c.2).collect();
            free.retain(|_, u| !used.contains(&u.0))
        }
        free
    }

    fn grow(&mut self, i: usize, end: u32) -> bool {
        let whole = self.f.align;
        let s = &mut self.f.sections[i];
        let fits = end <= s.rva + s.size.next_multiple_of(whole);
        if fits {
            s.size = s.size.max(end - s.rva)
        }
        fits
    }

    /// The handlers of exceptions that are still there stay allowed, in a table that is still there.
    fn handlers(&mut self) {
        let Some((at, old)) = handlers(&self.f) else { return };
        let moved = |r: &u32| self.pieces.iter().find(|p| p.moves && p.at == self.va(*r)).map(|p| p.to - self.f.base);
        let new: Vec<u32> = old.iter().filter_map(moved).map(|r| r as u32).collect();
        if new.is_empty() && !self.lost(at) && !old.iter().any(|r| self.lost(*r)) {
            return;
        }
        let all: BTreeSet<u32> = old.into_iter().filter(|r| !self.lost(*r)).chain(new).collect();
        let table: Vec<u8> = all.iter().flat_map(|r| r.to_le_bytes()).collect();
        let at = self.place(table.len().max(4) as u32, 4, false);
        self.put(at, &table);
        if let (Some(t), Some(c)) = (config(&self.f, HANDLER_TABLE, 4), config(&self.f, HANDLER_COUNT, 4)) {
            self.put_word(t, self.va(at));
            self.put_word(c, all.len() as u64)
        }
    }

    /// The new code of a function has its own places where a long jump arrives, and they are not known.
    /// Without a table the program allows all of them.
    fn long_jumps(&mut self) {
        let targets = long_jumps(&self.f);
        if targets.is_empty() {
            return;
        }
        let old = exceptions(&self.f);
        let mut replaced = self.pieces.iter().filter(|p| p.new.back.is_none()).map(|p| {
            let at = (p.at - self.f.base) as u32;
            let end = old.iter().find(|e| e.0 == at).map_or(0, |e| e.1);
            at..end.max(at + p.room)
        });
        if !replaced.any(|r| targets.iter().any(|t| r.contains(t))) {
            return;
        }
        self.forget(LONG_JUMP_TABLE);
        self.forget(LONG_JUMP_COUNT);
        if let Some(at) = config(&self.f, GUARD_FLAGS, 4) {
            self.f.put32(at, self.f.u32(at) & !HAS_LONG_JUMPS);
        }
        self.notes.push("the program no longer checks where long jumps arrive, a new function has other places".into())
    }

    /// New places of functions are allowed targets of indirect calls if the old ones are.
    fn guard(&mut self) {
        let table = config(&self.f, GUARD_TABLE, 4).and_then(|t| self.f.word(t).checked_sub(self.f.base));
        let lost = table.is_some_and(|t| self.lost(t as u32));
        if !lost && !self.pieces.iter().any(|p| p.moves) {
            return;
        }
        let Some(mut g) = Guard::read(&self.f) else {
            return;
        };
        if self.f.opt_u16(70) & 0x4000 == 0 {
            if lost {
                self.forget(GUARD_TABLE);
                self.forget(GUARD_COUNT)
            }
            return;
        }
        let place = |at: u64| (at - self.f.base) as u32;
        let moved = self.pieces.iter().filter(|p| p.moves);
        let new: Vec<(u32, Vec<u8>)> =
            moved.filter_map(|p| Some((place(p.to), g.list.get(&place(p.at))?.clone()))).collect();
        g.list.retain(|r, _| !self.lost(*r));
        new.into_iter().for_each(|(at, more)| g.add(at, more));
        let table = g.table();
        let at = self.place(table.len() as u32, 4, false);
        self.put(at, &table);
        if let (Some(t), Some(c)) = (config(&self.f, GUARD_TABLE, 4), config(&self.f, GUARD_COUNT, 4)) {
            self.put_word(t, self.va(at));
            self.put_word(c, g.list.len() as u64)
        }
    }

    /// The record that names the symbol file. Returns where it is.
    fn debug(&mut self, name: &str) -> (u32, String) {
        let pdb = format!("{}.pdb", stem(name));
        let mut record = b"RSDS".to_vec();
        record.extend([0; 16]);
        record.extend(1u32.to_le_bytes());
        record.extend(pdb.bytes().filter(|b| *b != 0));
        record.push(0);
        let (at, len) = self.f.dir(DEBUG);
        let old = self.f.slice(at, len).unwrap_or(&[]).as_chunks::<28>().0.to_vec();
        // what is not mapped has no place that could be found again
        let stays = |r: &&[u8; 28]| {
            let (kind, size, rva) = (u32_at(*r, 12), u32_at(*r, 16), u32_at(*r, 20));
            !matches!(kind, 0 | 1 | 2 | 3 | 4) && (size == 0 || self.f.slice(rva, size).is_some()) && !self.lost(rva)
        };
        let code = old.iter().find(|r| u32_at(*r, 12) == 2).map(|r| (u32_at(r, 20), u32_at(r, 16)));
        let mut rows: Vec<[u8; 28]> = old.iter().filter(stays).copied().collect();
        let wide = self.f.wide;
        for r in rows.iter().filter(|r| u32_at(*r, 12) == MORE_FLAGS) {
            let at = u32_at(r, 20);
            let flags = self.f.u32(at);
            let mut new = self.pieces.iter().map(|p| &p.new.bytes[..p.code as usize]);
            if flags & SHADOW_STACK != 0 && new.any(|b| returns_elsewhere(b, wide)) {
                self.f.put32(at, flags & !SHADOW_STACK);
                self.notes.push(NO_SHADOW_STACK.into())
            }
        }
        let size = record.len() as u32;
        let to = match code {
            Some((rva, len)) if len >= size && self.f.slice(rva, len).is_some() && !self.lost(rva) => {
                record.resize(len as usize, 0);
                rva
            }
            _ => self.place(size, 4, false),
        };
        self.put(to, &record);
        let mut row = [0; 28];
        put32(&mut row, 4, self.f.time());
        put32(&mut row, 12, 2);
        put32(&mut row, 16, size);
        put32(&mut row, 20, to);
        rows.insert(0, row);
        let size = rows.len() as u32 * 28;
        let there = at != 0 && !self.lost(at) && size <= len && self.f.slice(at, len).is_some();
        let table = if there { at } else { self.place(size, 4, false) };
        self.put(table, &rows.concat());
        self.f.set_dir(DEBUG, (table, size));
        (to, pdb)
    }

    /// Leaves a record of all functions with new code for the next change.
    fn remember(&mut self) {
        let lost = |at: u64| self.rva(at).is_none_or(|r| self.lost(r));
        let rows = self.past.after(&self.pieces, lost, |to| self.blocks.get(&to).copied().unwrap_or_default());
        self.past.rows = rows;
        let (at, len) = self.past.place;
        let there = self.rva(at).filter(|r| len > 0 && !self.lost(*r));
        let need = self.past.need();
        let to = match there {
            _ if self.past.rows.is_empty() => None,
            Some(rva) if need <= len => Some((rva, len)),
            // new code matters more, it can need sections for itself, slots, tables and relocations
            _ if self.f.free_headers() <= 4 => None,
            _ => Some((self.place(need, ALIGN, false), need)),
        };
        if let Some(rva) = there.filter(|r| to.is_none_or(|to| to.0 != *r)) {
            self.put(rva, &vec![0; len as usize])
        }
        self.past.place = to.map_or((0, 0), |(rva, len)| (self.va(rva), len));
        if let Some((rva, _)) = to {
            let b = self.past.bytes(self.f.base);
            self.put(rva, &b)
        }
    }

    /// Puts the sections in order and gives relocations and moved resources their place.
    fn arrange(&mut self) -> Result<(), String> {
        let whole = self.f.align;
        let last = self.last;
        let (rsrc, reloc) = (self.f.dir(RESOURCE), self.f.dir(RELOC));
        let mut tail = vec![];
        let mut kept: Vec<Section> = vec![];
        let mut names = vec![];
        let mut relocs = None;
        let table = self.moves.as_ref().filter(|_| self.moves_changed).map(relocation_table);
        let fits = |s: &Section| table.as_ref().is_none_or(|t| t.len() as u32 <= s.size.next_multiple_of(whole));
        let mut numbers = vec![0u16; self.f.sections.len()];
        let base = self.f.base;
        let range = |s: &Section| (base + s.rva as u64, base + s.end() as u64);
        for (i, s) in std::mem::take(&mut self.f.sections).into_iter().enumerate() {
            let pure = reloc.0 != 0 && s.rva == reloc.0;
            if self.gone[i] || pure && i < last && !fits(&s) {
                if self.gone[i] {
                    names.push(self.f.name_of(&s))
                }
                match kept.last_mut() {
                    _ if i > last => {}
                    Some(k) => k.size = s.rva + s.size.next_multiple_of(whole) - k.rva,
                    None => kept.push(Section { data: vec![], name: *b".bss\0\0\0\0", flags: 0x4000_0080, ..s }),
                }
                continue;
            }
            if pure && i > last {
                relocs = Some((i, s))
            } else if i > last && s.rva == rsrc.0 && rsrc.0 != 0 {
                tail.push((i, s))
            } else {
                self.there.push(range(&s));
                kept.push(s);
                numbers[i] = kept.len() as u16
            }
        }
        if !names.is_empty() {
            self.notes.push(format!("removed: {}", names.join(", ")))
        }
        self.f.sections = kept;
        self.f.sections.extend(self.fresh.take());
        let end = |f: &File| f.sections.last().map_or(0, |s| s.end().next_multiple_of(whole));
        let paged = if self.f.is_driver() { S_NOT_PAGED } else { 0 };
        for s in std::mem::take(&mut self.stores).into_iter().filter(|s| !s.data.is_empty()) {
            let (name, flags) = if s.write { (".data", WRITE) } else { (".rdata", READ) };
            let s = Section::new(&self.f.free_name(name), flags | paged, s.at, s.data);
            self.f.sections.push(s)
        }
        for (i, mut s) in tail {
            let to = end(&self.f);
            if to == s.rva {
                self.there.push(range(&s))
            }
            if !move_resources(&mut s, rsrc.0, rsrc.1, to) {
                return Err("the resources can not move".into());
            }
            self.f.set_dir(RESOURCE, (to, rsrc.1));
            self.f.sections.push(s);
            numbers[i] = self.f.sections.len() as u16
        }
        let to = end(&self.f);
        if let Some((i, _)) = &relocs {
            numbers[*i] = self.f.sections.len() as u16 + 1
        }
        match (table, relocs.map(|r| r.1)) {
            (Some(t), Some(s)) => {
                self.f.set_dir(RELOC, (to, t.len() as u32));
                self.f.sections.push(Section { rva: to, size: t.len().max(1) as u32, data: t, ..s })
            }
            (None, Some(s)) => {
                self.f.set_dir(RELOC, (to, reloc.1));
                self.f.sections.push(Section { rva: to, ..s })
            }
            (Some(mut t), None) => {
                let len = t.len() as u32;
                let room = reloc.1.min(self.f.from(reloc.0).len() as u32);
                let there = self.f.find(reloc.0).filter(|_| len <= room || reloc.0 == self.f.sections[0].rva);
                let own = self.f.sections.iter().position(|s| s.rva == reloc.0);
                if let Some(i) = own.or(there) {
                    t.resize(len.max(room) as usize, 0);
                    self.f.sections[i].size = self.f.sections[i].size.max(t.len() as u32);
                    self.f.write(reloc.0, &t);
                    self.f.set_dir(RELOC, (reloc.0, len))
                } else {
                    let s = Section::new(&self.f.free_name(".reloc"), READ | S_DISCARD, to, t);
                    self.f.set_dir(RELOC, (to, len));
                    self.f.sections.push(s)
                }
            }
            (None, None) => {}
        }
        if numbers.iter().enumerate().any(|(i, n)| *n as usize != i + 1) {
            self.f.symbols = renumbered(&self.f.symbols, &numbers)
        }
        Ok(())
    }

    fn finish(mut self, name: &str, names: &Names, record: u32, pdb_name: &str) -> Result<Made, String> {
        // what the caller calls a function, which can be the place of its first jump
        let asked = |at: u64| self.asked.get(&at).copied().unwrap_or(at);
        let moved = self.pieces.iter().filter(|p| p.moves || asked(p.at) != p.at);
        let moved = moved.map(|p| (asked(p.at), p.to)).collect();
        let refused = std::mem::take(&mut self.refused).into_iter().map(|(at, why)| (asked(at), why)).collect();
        let (names, jumps) = self.names(names);
        let mut symbols: Vec<(u32, String, bool)> = vec![];
        let place = |at: &u64| (at - self.f.base) as u32;
        symbols.extend(names.functions.iter().map(|(at, f)| (place(at), f.name.clone(), true)));
        symbols.extend(names.data.iter().map(|(at, d)| (place(at), d.name.clone(), false)));
        symbols.extend(jumps.iter().map(|(at, n)| (place(at), n.clone(), true)));
        let count = self.f.add_symbols(&symbols);
        let (at, len) = self.past.place;
        if len > 0 {
            self.f.put32((at - self.f.base) as u32 + again::SYMBOLS, !count);
        }
        let mut out = self.f.build()?;
        let headers = self.f.headers();
        // the loader does not look at the places of debug data in the file, debuggers do
        let (table, len) = self.f.dir(DEBUG);
        for i in 0..len / 28 {
            let (row, rva) = (self.f.raw(table + i * 28) as usize, self.f.u32(table + i * 28 + 20));
            if rva != 0 && self.f.find(rva).is_some() {
                put32(&mut out, row + 24, self.f.raw(rva))
            }
        }
        let mut program = pdb::Program {
            wide: self.f.wide,
            base: self.f.base,
            guid: [0; 16],
            age: 1,
            time: self.f.time(),
            sections: &headers,
            name: pdb_name,
        };
        let sum = pdb::write(&program, &names, &jumps)?;
        program.guid = Md5::new().chain_update(&out).chain_update(sum).finalize().into();
        let symbols = pdb::write(&program, &names, &jumps)?;
        put(&mut out, self.f.raw(record) as usize + 4, &program.guid);
        let nt = u32_at(&out, 0x3c) as usize;
        put32(&mut out, nt + 24 + 64, 0);
        let sum = checksum(&out);
        put32(&mut out, nt + 24 + 64, sum);

        let mut notes = std::mem::take(&mut self.f.notes);
        notes.append(&mut self.notes);
        if self.moves.is_none() && self.pieces.iter().any(|x| x.new.fixes.iter().any(absolute)) {
            notes.push(format!("the program only runs at its address {:#x}, as before", self.f.base))
        }
        let mut beside = vec![(pdb_name.to_string(), symbols)];
        beside.extend(script::beside(stem(name), self.f.base, &names, &jumps));
        Ok(Made { file: out, beside, moved, stays: self.stays, unused: self.unused, refused, notes })
    }

    fn names(&self, names: &Names) -> (Names, Vec<(u64, String)>) {
        let there = |at: u64| self.there.iter().any(|r| at >= r.0 && at < r.1);
        let ends: BTreeMap<u64, u32> = exceptions(&self.f).iter().map(|e| (self.va(e.0), e.1 - e.0)).collect();
        let size = |at: u64, next: u64| {
            ends.get(&at).copied().unwrap_or_else(|| {
                let s = self.rva(at).and_then(|r| self.f.find(r)).map(|i| &self.f.sections[i]);
                s.filter(|s| at < self.va(s.rva) + s.data.len() as u64)
                    .map_or(0, |s| extent(&Area { from: self.va(s.rva), bytes: &s.data }, self.f.wide, at, next))
            })
        };
        let (names, jumps) = rename(names, &self.pieces, there, ends.keys().copied(), size);
        let jumps = self.past.jumps(&names, jumps);
        (names, jumps)
    }
}

/// Whether code returns to an address that it left on the stack itself. A stack pointer that is not
/// understood counts too.
fn returns_elsewhere(code: &[u8], wide: bool) -> bool {
    let (bits, word, sp) = if wide { (64, 8, Register::RSP) } else { (32, 4, Register::ESP) };
    let list: Vec<Instruction> = Decoder::new(bits, code, DecoderOptions::NONE).into_iter().collect();
    let signed = |v: u64| if wide { v as i64 } else { v as i32 as i64 };
    // then only that register tells how far away the return address is
    let framed = list.iter().filter(|i| i.op0_register() == sp).any(|i| match i.mnemonic() {
        Mnemonic::Lea => i.memory_base() != sp,
        m => m == Mnemonic::Mov,
    });
    let is_own = |end: usize| {
        // where the address is, seen from each instruction in front of the return
        let (mut base, mut at) = (sp, 0i64);
        for i in list[..end].iter().rev() {
            if !matches!(i.flow_control(), FlowControl::Next | FlowControl::ConditionalBranch) {
                return framed && base == sp;
            }
            let (by, sets) = (i.stack_pointer_increment() as i64, i.op0_register() == base);
            let is_number = matches!(i.op1_kind(), OpKind::Immediate8to64 | OpKind::Immediate32to64)
                || matches!(i.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32);
            match i.mnemonic() {
                Mnemonic::Add if sets && is_number => at += signed(i.immediate(1)),
                Mnemonic::Sub if sets && is_number => at -= signed(i.immediate(1)),
                Mnemonic::Lea if sets && i.memory_index() == Register::None => {
                    (base, at) = (i.memory_base(), at + signed(i.memory_displacement64()))
                }
                Mnemonic::Mov if sets && i.op1_kind() == OpKind::Register => base = i.op1_register(),
                Mnemonic::Leave | Mnemonic::Enter => return true,
                _ if sets => return true,
                _ if by != 0 && base == sp => {
                    at += by;
                    if at < 0 {
                        return true;
                    }
                }
                _ if i.op0_kind() == OpKind::Memory && i.memory_base() == base => {
                    let (from, size) = (signed(i.memory_displacement64()), i.memory_size().size() as i64);
                    if i.memory_index() == Register::None && from < at + word && at < from + size {
                        return true;
                    }
                }
                _ => {}
            }
        }
        base != sp || at != 0
    };
    (0..list.len()).any(|n| list[n].flow_control() == FlowControl::Return && is_own(n))
}

fn absolute(x: &Fix) -> bool {
    matches!(x.kind, FixKind::Absolute32 | FixKind::Absolute64)
}

/// COFF symbols without those of removed sections, with the new numbers of the others.
fn renumbered(old: &[u8], numbers: &[u16]) -> Vec<u8> {
    let rows = old.as_chunks::<18>().0;
    let (mut out, mut i) = (vec![], 0);
    while i < rows.len() {
        let more = rows[i][17] as usize;
        let n = u16_at(&rows[i], 12) as i16;
        let new = if n <= 0 { Some(n as u16) } else { numbers.get(n as usize - 1).copied().filter(|n| *n != 0) };
        if let Some(n) = new {
            let from = out.len();
            rows[i..(i + 1 + more).min(rows.len())].iter().for_each(|r| out.extend(r));
            put(&mut out, from + 12, &n.to_le_bytes());
        }
        i += 1 + more
    }
    out
}
