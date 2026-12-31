//! Puts new code and symbols into Linux programs for x86. New code gets a segment of its own behind the
//! others, with the unwind data of the whole program, and so do new imports.

mod dwarf;
mod file;
mod frames;
mod imports;
mod sections;
#[cfg(test)]
mod tests;
mod unwind;

use crate::code::{extent, Area, Found, Ref, Scan, Use};
use crate::piece::again::{self, Kind, Past, Settled};
use crate::piece::{arrival, choose, keep_entered, put, rename, some, stem, u32_at, u64_at, whose, Piece, ALIGN, JUMP};
use crate::{lines, script, Fix, FixKind, FixTo, Made, Names, Patch};
use file::*;
use frames::{Entry, Frames};
use imports::Import;
use sections::Table;
use std::collections::{BTreeMap, BTreeSet};
use unwind::{Built, Code};

/// Largest gap in the file for a program header table where old kernels look for it.
const GAP: u64 = 16 << 20;
/// Tags of the dynamic table whose value is an address.
const PLACES: [u64; 18] =
    [3, 4, 5, 6, 7, 12, 13, 17, 23, 25, 26, 32, 36, 0x6fff_e000, 0x6fff_fef5, 0x6fff_fff0, 0x6fff_fffc, 0x6fff_fffe];
/// Tag of the table to which position-independent 32-bit code is relative.
const GOT: u64 = 3;

/// How far outside of the program relative addresses may lead.
const REACH: u64 = 1 << 30;
/// Numbers in code up to this one are not looked at as possible addresses.
const SMALL: u64 = 0xffff;
/// Bytes of a jump through a slot.
const LONGEST_JUMP: u32 = 7;

struct Work<'a> {
    f: File,
    pieces: Vec<Piece<'a>>,
    /// Addresses that mean imports, and their slots.
    slots: BTreeMap<u64, u64>,
    /// The same for imports that the program did not have.
    added: BTreeMap<u64, u64>,
    /// Segments that disappear.
    gone: Vec<bool>,
    /// What earlier changes left in the program.
    past: Past,
    /// The addresses that the caller uses for functions that already had new code, by the place of that code.
    asked: BTreeMap<u64, u64>,
    /// Unwind data that can get another place, and the code that each entry is for, sorted.
    frames: Option<Frames>,
    ranges: Vec<Range>,
    /// The new segment has unwind data for the whole program.
    is_described: bool,
    stays: bool,
    unused: Vec<u64>,
    refused: Vec<(u64, String)>,
    notes: Vec<String>,
}

/// Start and end of code with unwind data, and whether it does something itself when an exception comes.
type Range = (u64, u64, bool);

/// The last segment, if an earlier change added it. It can grow, because everything from `from` on is
/// made again.
struct Tail {
    at: u64,
    from: u64,
    end: u64,
    has_frames: bool,
}

/// Where everything goes in the new file.
struct Plan {
    sections: Table,
    /// Ranges of the old file that go, and where the part ends that stays.
    cuts: Vec<(u64, u64)>,
    last: u64,
    segments: Vec<Segment>,
    /// The program header table goes to the start of the new segment.
    far: bool,
    /// Whether there is a new segment, its address and place in the file, how much of an earlier one it
    /// has at its start, and the addresses where its new code starts and ends.
    is_new: bool,
    at: u64,
    place: u64,
    kept: u64,
    start: u64,
    end: u64,
    frames: Option<Built>,
    record: Option<Past>,
    /// Imports to add, and the address of their slots.
    wanted: Vec<Import>,
    slots: u64,
}

pub fn make(file: &[u8], name: &str, p: &Patch, names: &Names) -> Result<Made, String> {
    let f = File::read(file)?;
    let parts: Vec<(u64, &[u8])> = f.loads().filter_map(|s| Some((s.at, f.slice(s.at, s.len)?))).collect();
    let past = Past::find(&parts, f.base());
    let names = &past.names(names, names_from_before(&f, &past));
    let Settled { patch, asked, refused } = past.patch(p);
    let p = &patch;
    let frames = frames::read(&f);
    let entries = frames.iter().flat_map(|x| &x.list).filter(|e| e.len > 0);
    let mut ranges: Vec<Range> = entries.map(|e| (e.from, e.from.saturating_add(e.len), e.handles)).collect();
    ranges.sort_unstable();
    let mut w = Work {
        gone: vec![false; f.segments.len()],
        f,
        pieces: vec![],
        slots: BTreeMap::new(),
        added: BTreeMap::new(),
        past,
        asked,
        frames,
        ranges,
        is_described: false,
        stays: false,
        unused: vec![],
        refused: vec![],
        notes: vec![],
    };
    w.bytes(p)?;
    w.known_imports(p);
    w.choose(p)?;
    let refs = w.references(p, names);
    let mut made = w.build(name, p, names, &refs)?;
    made.refused.extend(refused);
    Ok(made)
}

/// The names of functions that already had new code, with their addresses.
fn names_from_before(f: &File, past: &Past) -> Vec<(u64, String, bool)> {
    let known: BTreeSet<u64> = past.rows.iter().flat_map(|r| [r.at, r.to]).collect();
    if known.is_empty() {
        return vec![];
    }
    let all = sections::old_symbols(f).into_iter();
    let all = all.filter(|s| s.info & 15 == 2 && s.section != 0 && known.contains(&s.at));
    all.map(|s| (s.at, s.name, true)).collect()
}

impl<'a> Work<'a> {
    fn lost(&self, at: u64) -> bool {
        self.f.segments.iter().zip(&self.gone).any(|(s, gone)| *gone && s.has(at))
    }

    fn bytes(&mut self, p: &Patch) -> Result<(), String> {
        // other programs have these addresses among the bytes themselves
        let relocs = if self.f.wide { self.f.relocs() } else { vec![] };
        for (at, b) in &p.bytes {
            if !self.f.write(*at, b) {
                return Err(format!("the program has no bytes at {at:#x} that could change"));
            }
            let end = at + b.len() as u64;
            let inside = |r: &&Reloc| r.kind == RELATIVE && r.at >= *at && r.at.saturating_add(8) <= end;
            for r in relocs.iter().filter(inside) {
                self.f.set_more(r, u64_at(b, (r.at - at) as usize))
            }
        }
        Ok(())
    }

    fn known_imports(&mut self, p: &Patch) {
        let relocs = self.f.relocs();
        let slots: BTreeMap<String, u64> = (relocs.iter().rev().filter(|r| matches!(r.kind, SLOT | CALL)))
            .filter_map(|r| Some((self.f.symbol(r.symbol as u64)?.name, r.at)))
            .collect();
        for (at, library, name) in &p.imports {
            if let Some(slot) = slots.get(&Import::new(library, name).name) {
                self.slots.insert(*at, *slot);
            }
        }
    }

    fn choose(&mut self, p: &'a Patch) -> Result<(), String> {
        let f = &self.f;
        let end = |at: u64| {
            let inside = |s: &&Section| s.flags & IS_CODE != 0 && at >= s.at && at - s.at < s.size;
            let section = f.sections.iter().find(inside).map(|s| s.at.saturating_add(s.size));
            let s = f.loads().find(|s| s.flags & EXEC != 0 && at >= s.at && at - s.at < s.len)?;
            Some(section.unwrap_or(u64::MAX).min(s.at + s.len))
        };
        let byte = |at| f.place(at).map(|o| f.b[o]);
        let is_slot = |at| p.imports.iter().any(|i| i.0 == at);
        let can_grow = !p.imports.is_empty() && imports::possible(f);
        let problem = |x: &Fix| {
            if matches!(x.kind, FixKind::Absolute32 | FixKind::Absolute64) && f.moves() {
                return Some("its new code needs a fixed address in a program that can move".to_string());
            }
            let FixTo::At(to) = x.to else {
                return None;
            };
            if let Some((_, library, name)) = p.imports.iter().find(|i| i.0 == to && !self.slots.contains_key(&i.0)) {
                // the kernel brings these, no file has them
                let no_file =
                    library.is_empty() || ["linux-vdso", "linux-gate"].iter().any(|n| library.starts_with(*n));
                let bad = no_file || !can_grow;
                return bad.then(|| format!("its new code needs {name}, which the program does not import"));
            }
            let near = |s: &Segment| to >= s.at.saturating_sub(REACH) && to < s.end().saturating_add(REACH);
            let far = !is_slot(to) && !f.loads().any(near);
            far.then(|| format!("its new code uses {to:#x}, which is not in the program"))
        };
        let mut refused = vec![];
        self.pieces = choose(&p.new, end, byte, problem, is_slot, &mut refused)?;
        self.refused = refused;
        Ok(())
    }

    /// Finds what the remaining code refers to, and which segments can go.
    fn references(&mut self, p: &Patch, names: &Names) -> Vec<Ref> {
        // a file from memory has whole pages, and the rest of a page belongs to no other part of the program
        let slack = if p.loose { PAGE - 1 } else { 0 };
        let whole = |r: &(u64, u64), s: &Segment| r.0 & !slack <= s.at && s.end() <= (r.1 + slack) & !slack;
        let gone = |s: &Segment| s.kind == LOAD && s.size > 0 && p.remove.iter().any(|r| whole(r, s));
        self.gone = self.f.segments.iter().map(gone).collect();
        for r in &p.remove {
            let (from, to) = r;
            if self.f.loads().any(|s| s.at < *to && *from < s.end()) && !self.f.loads().any(|s| whole(r, s)) {
                self.stays = true;
                self.notes.push(format!("{from:#x} to {to:#x} stays, it is only a part of its segment"))
            }
        }
        let parts_go = self.gone.contains(&true);
        if self.pieces.is_empty() && !parts_go {
            return vec![];
        }
        loop {
            // a segment that has to stay changes this
            for i in 0..self.pieces.len() {
                let lost = self.lost(self.pieces[i].at);
                self.pieces[i].leaves(lost)
            }
            let found = self.scan(p, names);
            let users = self.entering(p, names, &found);
            if keep_entered(&mut self.pieces, users, &mut self.notes, &mut self.refused) {
                continue;
            }
            self.plan(p);
            let far = self.too_far();
            if !far.is_empty() {
                self.pieces.retain(|x| !far.iter().any(|f| f.0 == x.at));
                self.refused.extend(far);
                continue;
            }
            let needed = self.needed(p, names, &found);
            if needed.is_empty() {
                self.unused = if parts_go { found.unused } else { vec![] };
                return found.refs;
            }
            for (i, why) in needed {
                (self.gone[i], self.stays) = (false, true);
                self.notes.push(format!("the segment at {:#x} stays: {why}", self.f.segments[i].at))
            }
        }
    }

    /// Functions with a field that is too short for the way to its target, with the reasons.
    fn too_far(&self) -> Vec<(u64, String)> {
        let (f, base) = (&self.f, self.f.base());
        let leads = self.past.leads(&self.pieces);
        let is_far = |at: u64, to: u64| !f.reaches(at + JUMP as u64, to);
        let from_before = |x: &Piece| leads.iter().any(|l| l.1 == x.to && is_far(l.0, l.1));
        let jumps = self.pieces.iter().filter(|x| x.moves && (is_far(x.at, x.to) || from_before(x)));
        let why = |x: &Piece| format!("a jump from there does not reach the new code at {:#x}", x.to);
        let jumps: Vec<(u64, String)> = jumps.map(|x| (x.at, why(x))).collect();
        // others may only be too far away from the new code of these
        if !jumps.is_empty() {
            return jumps;
        }
        let one = |x: &Piece| {
            if let Some(back) = x.new.back.filter(|b| x.moves && !f.reaches(x.to + x.size() as u64, *b)) {
                return Some(format!("a jump from the new code does not reach back to {back:#x}"));
            }
            x.new.fixes.iter().find_map(|k| {
                let (named, to) = match k.to {
                    FixTo::At(a) => (a, self.target(a)),
                    FixTo::Here(o) => (x.at, x.to + o as u64),
                };
                let good = match k.kind {
                    FixKind::Relative { more } => f.reaches(x.to + k.at as u64 + 4 + more as u64, to),
                    // the processor extends the sign of such a field
                    FixKind::Absolute32 => !f.wide || to <= i32::MAX as u64,
                    FixKind::Image32 => to.wrapping_sub(base) <= u32::MAX as u64,
                    FixKind::Absolute64 => true,
                };
                (!good).then(|| format!("its new code does not reach {named:#x}"))
            })
        };
        self.pieces.iter().filter_map(|x| Some((x.at, one(x)?))).collect()
    }

    /// Everything outside of replaced code that leads into it, in words.
    fn entering(&self, p: &Patch, names: &Names, found: &Found) -> Vec<(String, u64)> {
        let before = |to: u64| self.pieces[..self.pieces.partition_point(|x| x.at < to)].last();
        let inside = |to: u64| before(to).is_some_and(|x| x.covers(to));
        let code = found.strays.iter().map(|s| (s.0, arrival(&self.pieces, *s))).filter(|s| inside(s.1));
        let mut out: Vec<(String, u64)> =
            code.map(|(at, to)| (format!("the instruction at {at:#x}{}", whose(names, at)), to)).collect();
        let data = self.pointers().into_iter().filter(|x| inside(x.1));
        out.extend(data.map(|(at, to)| (format!("the address at {at:#x}"), to)));
        // a number is only maybe an address, which is no reason to keep a whole function
        let near = |to: u64| before(to).is_some_and(|x| to - x.at < JUMP as u64);
        let numbers = found.numbers.iter().filter(|n| inside(n.1) && !near(n.1) && !self.dead(n.0));
        out.extend(numbers.map(|(at, to)| (format!("the number at {at:#x}"), *to)));
        let mut lists: Vec<(&str, u64)> = self.exports().iter().map(|e| ("an export", e.at)).collect();
        lists.push(("the start of the program", p.entry.unwrap_or(self.f.entry())));
        lists.extend(self.f.tag(12).into_iter().chain(self.f.tag(13)).map(|at| ("the loader", at)));
        let unwinds = self.f.unwind_starts().into_iter().map(|at| ("the unwind data of another function", at));
        let symbols = self.old_functions().into_iter().map(|at| ("the symbol of another function", at));
        // names can be guesses, but a jump must not end in another function
        let named = names.functions.keys().filter(|at| near(**at)).map(|at| ("the name of another function", *at));
        // in a part that goes there is no jump, and none of these is a use of the code
        lists.extend(unwinds.chain(symbols).chain(named).filter(|l| !self.lost(l.1)));
        out.extend(lists.into_iter().filter(|l| inside(l.1)).map(|(who, to)| (who.to_string(), to)));
        out
    }

    /// Follows the code that stays.
    fn scan(&self, p: &Patch, names: &Names) -> Found {
        let f = &self.f;
        let known: Vec<(u64, u64)> =
            f.sections.iter().filter(|s| s.flags & IS_CODE != 0).map(|s| (s.at, s.size)).collect();
        let loads = f.loads().filter(|s| s.flags & EXEC != 0).map(|s| (s.at, s.len)).collect();
        let ranges: Vec<(u64, u64)> = if known.is_empty() { loads } else { known };
        let area = |(at, len): &(u64, u64)| {
            let o = f.place(*at)?;
            Some(Area { from: *at, bytes: f.b.get(o..o.checked_add(usize::try_from(*len).ok()?)?)? })
        };
        let areas = ranges.iter().filter(|r| !self.lost(r.0)).filter_map(area).collect();
        let mut moves: Vec<u64> = f.relocs().iter().map(|r| r.at).chain(f.packed()).collect();
        moves.sort();
        // constants behind earlier new code, unwind data and the record next to it, then what changes now
        let known = self.past.rows.iter().filter(|r| r.code > 0 && r.code < r.room);
        let mut closed: Vec<(u64, u64)> = known.map(|r| (r.own().0 + r.code as u64, r.own().1)).collect();
        closed.extend(self.tail().map(|t| (t.from, t.end)));
        closed.extend(self.pieces.iter().map(|p| (p.at, p.at + p.room as u64)));
        let loose = p.loose || !f.moves();
        let mut starts: Vec<u64> = names.functions.keys().copied().filter(|a| !p.stay.contains(a)).collect();
        starts.extend(p.stay.iter().filter(|_| loose));
        starts.extend(self.pieces.iter().flat_map(|x| &x.new.fixes).filter_map(|x| match x.to {
            FixTo::At(to) => Some(to),
            _ => None,
        }));
        starts.extend(self.pieces.iter().filter_map(|x| x.next(f.wide)));
        starts.extend(self.past.rows.iter().filter(|r| r.kind != Kind::Way).flat_map(|r| [r.at, r.to]));
        starts.extend(self.starts());
        starts.extend([p.entry.unwrap_or(f.entry())].into_iter().chain(f.tag(12)).chain(f.tag(13)));
        starts.extend(self.pointers().iter().map(|x| x.1));
        let mut scan = Scan::new(areas, f.wide, &moves, &closed);
        scan.kept = self.pieces.iter().filter_map(|x| x.kept()).collect();
        scan.left = self.pieces.iter().filter_map(|x| x.left()).collect();
        scan.run(starts);
        let mut numbers = vec![];
        if let Some(got) = self.got() {
            numbers.extend(scan.numbers.iter().map(|(at, n)| (*at, f.cut(got.wrapping_add(*n)))))
        }
        if loose {
            numbers.append(&mut scan.numbers);
            let w = f.w();
            let kept = f.loads().filter(|s| s.flags & EXEC == 0 && !self.lost(s.at));
            let row = |s: &Segment, i: u64| Some((s.at + i * w, f.word(s.at + i * w)?));
            let tables = f.tables();
            let listed = |at: u64| tables.iter().any(|t| at >= t.0 && at < t.1);
            let words = kept.flat_map(|s| (0..s.size.min(s.len) / w).filter_map(move |i| row(s, i)));
            numbers.extend(words.filter(|x| !listed(x.0)))
        }
        let own = |a: &u64| self.pieces.iter().any(|x| x.at == *a);
        let unused = p.stay.iter().copied().filter(|a| !own(a) && !scan.reached(*a)).collect();
        Found { refs: scan.refs, numbers, strays: scan.strays, unused }
    }

    /// What position-independent 32-bit code adds to its numbers, as it has no addresses relative to the
    /// instruction. Programs with a fixed address can contain such code too.
    fn got(&self) -> Option<u64> {
        let f = &self.f;
        let named = |n: &str| f.sections.iter().find(|s| s.name == n).map(|s| s.at);
        let at = f.tag(GOT).or_else(|| named(".got.plt")).or_else(|| named(".got"));
        at.filter(|_| !f.wide)
    }

    /// Functions that the program itself knows.
    fn starts(&self) -> BTreeSet<u64> {
        let mut out: BTreeSet<u64> = self.f.unwind_starts().into_iter().collect();
        out.extend(self.old_functions());
        out.extend(self.exports().iter().map(|s| s.at));
        out
    }

    /// Functions of the table of symbols that only tools read.
    fn old_functions(&self) -> Vec<u64> {
        let all = sections::old_symbols(&self.f);
        all.iter().filter(|s| s.info & 15 == 2 && s.section != 0).map(|s| s.at).collect()
    }

    fn exports(&self) -> Vec<Symbol> {
        let all = (0..self.f.dynamic_symbols()).map_while(|i| self.f.symbol(i));
        let real = |s: &Symbol| match s.info & 15 {
            1 | 2 | 10 => s.section != 0,
            // assembly code often does not tell the kind of its symbols
            0 => s.section != 0 && s.section < 0xff00,
            _ => false,
        };
        all.filter(|s| real(s) && !self.lost(s.row)).collect()
    }

    /// Places with addresses outside of replaced code and lost segments.
    fn pointers(&self) -> Vec<(u64, u64)> {
        let f = &self.f;
        let mut out: Vec<(u64, u64)> = f.relocs().iter().filter_map(|r| Some((r.at, f.leads_to(r)?))).collect();
        out.extend(f.packed().into_iter().filter_map(|at| Some((at, f.word(at)?))));
        if !f.moves() {
            let w = f.w();
            for (at, len) in [(25, 27), (26, 28), (32, 33)] {
                let (at, len) = (f.tag(at).unwrap_or(0), f.tag(len).unwrap_or(0));
                let places = (0..len.min(PAGE * 16) / w).map(|i| at.wrapping_add(i * w));
                out.extend(places.filter_map(|at| Some((at, f.word(at)?))))
            }
        }
        out.retain(|x| !self.dead(x.0));
        out
    }

    fn has_table(&self, s: &Segment) -> bool {
        let at = self.f.table().0;
        s.kind == LOAD && at >= s.from && at - s.from < s.len
    }

    /// Whether the program header table disappears with its segment.
    fn is_table_lost(&self) -> bool {
        self.f.segments.iter().zip(&self.gone).any(|(s, gone)| *gone && self.has_table(s))
    }

    fn dead(&self, at: u64) -> bool {
        self.lost(at) || self.pieces.iter().any(|p| p.covers(at))
    }

    /// Segments of `remove` that are still used, with the reason.
    fn needed(&self, p: &Patch, names: &Names, found: &Found) -> Vec<(usize, String)> {
        let f = &self.f;
        let entry = p.entry.unwrap_or(f.entry());
        let (exports, pointers) = (self.exports(), self.pointers());
        let places: BTreeMap<u64, u64> = self.pieces.iter().map(|x| (x.at, x.to)).collect();
        // what `redirect` can lead to the new place of a function
        let follows = |r: &&Ref| r.how != Use::Memory && places.get(&r.to).is_some_and(|to| f.reaches(r.end, *to));
        let fields: BTreeSet<u64> = found.refs.iter().filter(follows).map(|r| r.at).collect();
        let listed: BTreeSet<u64> = pointers.iter().map(|x| x.0).collect();
        let got = self.got().filter(|_| f.moves());
        let mut out = vec![];
        for (i, s) in f.segments.iter().enumerate().filter(|x| self.gone[x.0]) {
            let mut why: Vec<String> = vec![];
            if s.from < f.shape.header || !self.pieces.iter().any(|p| p.moves) && self.has_table(s) {
                why.push("it has the headers".into())
            }
            let parts = [
                (DYNAMIC, "dynamic table"),
                (INTERP, "loader"),
                (THREADS, "thread variables"),
                (UNWIND, "unwind data"),
            ];
            // the unwind data of an earlier change is made again
            let is_ours = self.is_described && self.past.place.1 > 0 && s.has(self.past.place.0);
            for (kind, what) in parts.into_iter().filter(|p| p.0 != UNWIND || !is_ours) {
                if f.segment(kind).is_some_and(|x| s.has(x.at)) {
                    why.push(format!("it has the {what}"))
                }
            }
            if PLACES.iter().any(|t| f.tag(*t).is_some_and(|v| v != 0 && s.has(v))) {
                why.push("the loader reads it".into())
            }
            if got.is_some_and(|at| at < s.end() && s.at.saturating_sub(at) <= SMALL) {
                why.push("code can use it with a distance that looks like any small number".into())
            }
            let used = |at: u64| s.has(at) && !places.contains_key(&at);
            if exports.iter().any(|e| used(e.at)) {
                why.push("it has exports".into())
            }
            if used(entry) {
                why.push("the program starts there".into())
            }
            let refs = found.refs.iter().filter(|r| s.has(r.to)).map(|r| r.at);
            let strays = found.strays.iter().filter(|x| s.has(x.1)).map(|x| x.0);
            let mut users: Vec<u64> = refs.chain(strays).filter(|at| !fields.contains(at)).collect();
            users.extend(pointers.iter().filter(|x| used(x.1)).map(|x| x.0));
            let numbers = found.numbers.iter().filter(|x| s.has(x.1) && !self.dead(x.0));
            users.extend(numbers.filter(|x| used(x.1) || !listed.contains(&x.0)).map(|x| x.0));
            let needs = |a: u64| self.slots.get(&a).map_or(used(a), |slot| s.has(*slot));
            for x in &self.pieces {
                let uses = |k: &Fix| matches!(k.to, FixTo::At(a) if needs(a));
                let returns = x.next(f.wide).is_some_and(|at| s.has(at));
                if returns || x.new.fixes.iter().any(uses) || s.has(x.at) && !x.moves {
                    users.push(x.at)
                }
            }
            users.sort();
            users.dedup();
            if !users.is_empty() {
                why.push(format!("it is used from {}", some(&users, |a| format!("{a:#x}{}", whose(names, *a)))))
            }
            if !why.is_empty() {
                out.push((i, why.join(", ")))
            }
        }
        out
    }

    fn target(&self, at: u64) -> u64 {
        let piece = || self.pieces.binary_search_by_key(&at, |p| p.at).ok().map(|i| self.pieces[i].to);
        self.slots.get(&at).or_else(|| self.added.get(&at)).copied().or_else(piece).unwrap_or(at)
    }

    /// Everything that referred to a function that moved goes straight to its new place, and the
    /// loader leaves alone what is not there any more.
    fn redirect(&mut self, refs: &[Ref]) {
        let mut moved: BTreeMap<u64, (u64, u32)> =
            self.pieces.iter().filter(|p| p.moves).map(|p| (p.at, (p.to, p.code))).collect();
        let len: BTreeMap<u64, u32> = moved.values().copied().collect();
        moved.extend(self.past.leads(&self.pieces).into_iter().map(|(at, to)| (at, (to, len[&to]))));
        for r in refs.iter().filter(|r| r.how != Use::Memory) {
            // from too far away the way goes over the jump at the old place
            if let Some((to, _)) = moved.get(&r.to).filter(|m| self.f.reaches(r.end, m.0)) {
                self.f.write(r.field, &(to.wrapping_sub(r.end) as u32).to_le_bytes());
            }
        }
        let relocs: Vec<(Reloc, Option<u64>)> = self.f.relocs().into_iter().map(|r| (r, self.f.leads_to(&r))).collect();
        for (at, v) in self.pointers() {
            if let Some((to, _)) = moved.get(&v).filter(|_| self.f.word(at) == Some(v)) {
                self.f.put_word(at, *to);
            }
        }
        let wide = self.f.wide;
        for e in self.exports() {
            if let Some((to, len)) = moved.get(&e.at) {
                let place = [number(*to, wide), number(*len as u64, wide)].concat();
                self.f.write(e.row + self.f.w(), &place);
            }
        }
        let mut dropped = false;
        for (r, to) in relocs {
            if self.dead(r.at) {
                self.f.put_word(r.row + self.f.w(), 0);
                dropped = true
            } else if let Some((to, own)) = to.zip(self.f.value(r.symbol).or(Some(0))) {
                // the symbol may have moved too, and what is behind the start of its old code did not
                let to = moved.get(&to).map_or(to, |m| m.0);
                let own = if r.kind == WHOLE { own } else { 0 };
                let more = self.f.cut(to.wrapping_sub(own));
                if more != r.more {
                    self.f.set_more(&r, more)
                }
            }
        }
        if dropped {
            // the loader does not look at the kind of the relocations that it counts
            let (table, w) = (self.f.segment(DYNAMIC).copied().unwrap_or_default(), self.f.w());
            let count = self.f.shape.relocs[3];
            if let Some(i) = self.f.dynamic_rows().iter().position(|r| r.0 == count) {
                self.f.put_word(table.at + (2 * i as u64 + 1) * w, 0);
            }
        }
        let dead: BTreeSet<u64> = self.f.packed().into_iter().filter(|at| self.dead(*at)).collect();
        self.f.unlist(&dead)
    }

    /// Ranges of the file that only lost segments use, in steps that keep the others aligned.
    fn cuts(&self) -> Vec<(u64, u64)> {
        let f = &self.f;
        let whole = f.loads().map(|s| s.align.clamp(PAGE, 1 << 30)).max().unwrap_or(PAGE).next_power_of_two();
        let used = |a: u64, b: u64| {
            let mut kept = f.segments.iter().filter(|s| s.kind == LOAD && !self.lost(s.at));
            let sections = f.sections.iter().filter(|s| s.len() > 0 && (s.flags & IS_THERE == 0 || !self.lost(s.at)));
            kept.any(|s| s.from < b && a < s.from + s.len)
                || sections.into_iter().any(|s| s.from < b && a < s.from + s.len())
        };
        let lost = f.segments.iter().zip(&self.gone).filter(|x| *x.1).map(|x| x.0);
        let ranges = lost.map(|s| (s.from, s.from + s.len / whole * whole));
        let mut out: Vec<(u64, u64)> = ranges.filter(|(a, b)| a < b && !used(*a, *b)).collect();
        out.sort();
        out.dedup_by(|b, a| b.0 < a.1);
        out
    }

    /// Whether the unwind data of the new program can tell how an exception passes through new code. It
    /// cannot stop at handlers that only the old code has.
    fn describes(&self, x: &Piece) -> bool {
        if self.frames.is_none() || !unwind::is_known(&x.new.unwind, x.code, self.f.wide) {
            return false;
        }
        let end = x.at + x.room as u64;
        let has_own = self.near(x.at, x.at + 1).any(|r| r.0 == x.at);
        let is_known = has_own || !self.past.rows.iter().any(|r| r.to == x.at && r.at != r.to);
        let is_whole = x.moves || self.near(x.at, end).all(|r| r.0 >= x.at && r.1 <= end);
        is_known && is_whole && !self.handles(x)
    }

    /// Whether there is unwind data, also if it is not understood.
    fn has_unwind_data(&self) -> bool {
        self.frames.as_ref().is_none_or(|x| x.start != x.end)
    }

    /// Whether an exception can pass through the program as it was. Unwind data for nothing but new code
    /// comes from an earlier change of a program that had none.
    fn has_exceptions(&self) -> bool {
        let known: BTreeSet<u64> = self.past.rows.iter().flat_map(|r| [r.at, r.to]).collect();
        let is_old = |e: &Entry| e.len > 0 && !known.contains(&e.from);
        self.f.segment(UNWIND).is_some() || self.frames.as_ref().is_none_or(|x| x.list.iter().any(is_old))
    }

    /// Whether the old code does something itself when an exception comes.
    fn handles(&self, x: &Piece) -> bool {
        let before = self.past.rows.iter().filter(|r| r.to == x.at).map(|r| r.at);
        before.chain([x.at]).any(|at| self.near(at, at + 1).any(|r| r.2))
    }

    /// Code with unwind data between these addresses.
    fn near(&self, from: u64, end: u64) -> impl Iterator<Item = &Range> {
        let first = self.ranges.partition_point(|r| r.0 <= from).saturating_sub(1);
        self.ranges[first..].iter().take_while(move |r| r.0 < end).filter(move |r| r.1 > from)
    }

    /// The length of the code that an old entry still describes.
    fn left_of(&self, e: &Entry) -> Option<u64> {
        if e.len == 0 || self.lost(e.from) {
            return None;
        }
        let before = &self.pieces[..self.pieces.partition_point(|x| x.at <= e.from)];
        let inside = |x: &&Piece| e.from.saturating_add(e.len) <= x.at + x.room as u64;
        match before.last().filter(inside) {
            None => Some(e.len),
            Some(x) if x.at != e.from || !x.moves && self.describes(x) => None,
            // the caller is where it was at the jump, and at the first instruction of other code
            Some(x) => Some(if x.moves { e.len.min(JUMP as u64) } else { 1 }),
        }
    }

    /// A static program first looks at the entries that it was linked with, also after several changes. They
    /// are wrong for code that changed at its place, and 0 instead of an address means that it is not there.
    fn drop_old_entries(&mut self) {
        let is_wrong = |e: &&Entry| e.len > 0 && self.left_of(e).is_none_or(|n| n < e.len.min(JUMP as u64));
        let wrong = self.frames.iter().flat_map(|x| &x.list).filter(is_wrong);
        let wrong: BTreeMap<u64, u64> = wrong.map(|e| (e.from, e.len)).collect();
        let f = &self.f;
        if wrong.is_empty() || f.segment(INTERP).is_some() {
            return;
        }
        let mut found = vec![];
        for s in f.loads() {
            let b = f.slice(s.at, s.len).unwrap_or(&[]);
            // the distance to the code comes first, then its length
            let is_old = |o: &usize| {
                let to = f.cut((s.at + *o as u64).wrapping_add(u32_at(b, *o) as i32 as u64));
                wrong.get(&to).is_some_and(|len| *len == u32_at(b, *o + 4) as u64)
            };
            let first = (s.at.wrapping_neg() % 4) as usize;
            found.extend((first..b.len()).step_by(4).filter(is_old).map(|o| s.at + o as u64))
        }
        for at in found {
            self.f.write(at, &[0; 4]);
        }
    }

    /// The end of the last segment, if everything there is made again with every change.
    fn tail(&self) -> Option<Tail> {
        let f = &self.f;
        let (record, len) = self.past.place;
        let i =
            f.segments.iter().position(|s| s.kind == LOAD && s.has(record)).filter(|i| len > 0 && !self.gone[*i])?;
        let s = &f.segments[i];
        let is_last = f.loads().all(|o| o.at == s.at || o.at < s.at && o.from + o.len <= s.from);
        let fits = |from: u64, end: u64| from == end || end <= s.from || from >= s.from && end <= s.from + s.len;
        let rows = Table::new(f, |at| self.lost(at)).rows;
        let is_alone = fits(f.table().0, f.table().1) && rows.iter().all(|x| fits(x.from, x.from + x.len()));
        let is_plain = s.flags == READ | EXEC && s.len == s.size && record + len as u64 == s.at + s.len;
        if !is_last || !is_alone || !is_plain || self.is_table_lost() {
            return None;
        }
        let mut from = record;
        let frames = self.frames.as_ref().filter(|x| x.start != x.end && s.has(x.start));
        if let Some(x) = frames {
            // the entries, the table for searching and the record lie behind each other
            let table = x.end.next_multiple_of(4);
            let end = table + unwind::table_size(u32_at(f.slice(table + 8, 4)?, 0) as u64);
            if end.next_multiple_of(ALIGN as u64) != record {
                return None;
            }
            from = x.start
        } else if f.segment(UNWIND).is_some_and(|u| s.has(u.at)) {
            return None;
        }
        let end = s.at + s.len;
        from.is_multiple_of(ALIGN as u64).then_some(Tail { at: s.at, from, end, has_frames: frames.is_some() })
    }

    /// Free places in segments of earlier changes, for code that moves.
    fn rooms(&self, tail: Option<&Tail>) -> Vec<(u64, u64)> {
        let f = &self.f;
        let taken = self.past.taken(&self.pieces);
        let has_code = |s: &Segment| self.past.rows.iter().any(|r| r.kind != Kind::Here && s.has(r.own().0));
        let mut out = vec![];
        for s in f.loads().filter(|s| s.flags & (WRITE | EXEC) == EXEC && !self.lost(s.at) && has_code(s)) {
            let end = tail.filter(|t| t.at == s.at).map_or(s.at + s.len, |t| t.from);
            let mut b = f.slice(s.at, end - s.at).unwrap_or(&[]).to_vec();
            // `taken` has what these pieces still need of their old place
            for x in self.pieces.iter().filter(|x| x.at >= s.at && x.at < end) {
                let o = (x.at - s.at) as usize;
                let to = (o + x.room as usize).min(b.len());
                b[o.min(to)..to].fill(0xcc)
            }
            out.extend(again::free(s.at, &b, &taken))
        }
        out
    }

    /// Imports that new code needs and the program does not have, with the addresses that mean them.
    fn wanted(&self, p: &Patch) -> (Vec<u64>, Vec<Import>) {
        let fixes = || self.pieces.iter().flat_map(|x| &x.new.fixes);
        let is_new =
            |i: &&(u64, String, String)| !self.slots.contains_key(&i.0) && fixes().any(|k| k.to == FixTo::At(i.0));
        p.imports.iter().filter(is_new).map(|(at, library, name)| (*at, Import::new(library, name))).unzip()
    }

    /// Decides where everything goes, with what is known so far about the segments that stay.
    fn plan(&mut self, p: &Patch) -> Plan {
        let can_grow = !self.pieces.is_empty() && self.wanted(p).0.is_empty();
        let tail = self.tail().filter(|_| can_grow);
        let mut plan = self.arrange(p, tail.as_ref());
        if tail.is_some_and(|t| t.has_frames) && plan.frames.is_none() {
            // the unwind data there has to stay
            plan = self.arrange(p, None)
        }
        self.is_described = plan.frames.is_some();
        plan
    }

    fn arrange(&mut self, p: &Patch, tail: Option<&Tail>) -> Plan {
        let (new, wanted) = self.wanted(p);
        let mut rooms = self.rooms(tail);
        for x in self.pieces.iter_mut().filter(|x| x.moves) {
            x.to = again::take(&mut rooms, x.size()).unwrap_or(x.at)
        }
        let f = &self.f;
        let (record, len) = self.past.place;
        let lost_frames = len > 0 && self.lost(record) && f.segment(UNWIND).is_some_and(|u| self.lost(u.at));
        let has_record = len > 0 && (!self.pieces.is_empty() || self.lost(record));
        let is_needed = lost_frames || has_record || !new.is_empty() || self.pieces.iter().any(|x| x.moves);
        // without unwind data in the program only tools ask for that of new code
        let is_asked = |x: &Piece| self.describes(x) && (x.moves || self.has_unwind_data());
        let mut has_frames = lost_frames || tail.is_some_and(|t| t.has_frames) || self.pieces.iter().any(is_asked);
        let mut more = usize::from(is_needed || has_frames) + usize::from(!new.is_empty());

        let is_tail = |s: &Segment| s.kind == LOAD && tail.is_some_and(|t| t.at == s.at);
        let again = |at: u64| tail.is_some_and(|t| at >= t.from && at < t.end);
        let mut sections = Table::new(f, |at| self.lost(at) || again(at));
        if let Some(t) = tail {
            sections.cut(t.from, t.end)
        }
        let table_lost = self.is_table_lost();
        let kept = f.segments.iter().filter(|s| s.kind == LOAD && !self.lost(s.at)).map(|s| s.from + s.len);
        let last = kept.chain([if table_lost { 0 } else { f.table().1 }, sections.end()]).max().unwrap_or(0);
        let last = last.min(f.b.len() as u64);
        let cuts = self.cuts();
        // the last one gets another place and never goes
        let gone = |s: &Segment| !matches!(s.kind, TABLE | UNWIND) && s.size > 0 && self.lost(s.at);
        let mut segments: Vec<Segment> = f.segments.iter().filter(|s| !gone(s) && !is_tail(s)).copied().collect();
        segments.iter_mut().for_each(|s| s.from = shifted(&cuts, s.from));
        sections.rows.iter_mut().for_each(|s| s.from = shifted(&cuts, s.from));

        let stay = f.segments.iter().zip(&self.gone).filter(|(s, gone)| s.kind == LOAD && !**gone);
        let mut at = stay.map(|(s, _)| s.end()).max().unwrap_or(0).next_multiple_of(PAGE);
        let first = segments.iter().find(|s| s.kind == LOAD).copied().unwrap_or_default();
        let mut place = shifted(&cuts, last).next_multiple_of(PAGE);
        // kernels before 5.18 expect the table at this distance from the first segment
        let wish = at.wrapping_sub(first.at.wrapping_sub(first.from));
        let is_seen = wish >= place && wish - place < GAP && wish.is_multiple_of(PAGE);
        let mut far = more > 0 && (segments.len() + more > f.rows() || table_lost);
        if far && !is_seen && !table_lost {
            match f.rows().checked_sub(more).and_then(|n| without_notes(&segments, n)) {
                // unwind data alone is worth neither a note nor a program that needs a newer kernel
                _ if !is_needed => (has_frames, far, more) = (false, false, 0),
                Some(fewer) => (segments, far) = (fewer, false),
                None => {}
            }
        }
        if far && is_seen {
            place = wish
        }
        // a static program registers its unwind data itself, and only finds more of it through a segment
        let is_unlisted = has_frames && self.has_exceptions() && f.segment(UNWIND).is_none();
        let gets_row = is_unlisted && (far || segments.len() + more < f.rows());
        more += usize::from(gets_row);
        let head = if far { (segments.len() + more) as u64 * f.shape.segment } else { 0 };
        let (mut kept, mut start) = (0, at + head.next_multiple_of(ALIGN as u64));
        if let Some((t, s)) = tail.zip(f.loads().find(|s| is_tail(s))) {
            (at, place, kept, start) = (t.at, shifted(&cuts, s.from), t.from - t.at, t.from)
        }
        let mut end = start;
        for x in self.pieces.iter_mut().filter(|x| x.moves && x.to == x.at) {
            x.to = end;
            end = (end + x.size() as u64).next_multiple_of(ALIGN as u64)
        }

        let next = |at: u64| at.next_multiple_of(ALIGN as u64);
        let tables = if new.is_empty() { 0 } else { imports::grow(f, &wanted, 0, 0).map_or(0, |g| g.fixed.len()) };
        let mut behind = end + tables as u64;
        let mut frames = None;
        if let Some(old) = self.frames.as_ref().filter(|_| has_frames) {
            let codes = self.pieces.iter().filter(|x| self.describes(x));
            let codes = codes.map(|x| Code { at: x.to, len: x.code, steps: &x.new.unwind });
            let codes: Vec<Code> = codes.collect();
            frames = unwind::build(f, old, next(behind), |i| self.left_of(&old.list[i]), &codes);
            behind = frames.as_ref().map_or(behind, |b| b.table.0 + b.table.1);
            if frames.is_some() && gets_row {
                segments.push(Segment { kind: UNWIND, flags: READ, align: 4, ..Segment::default() })
            }
        }
        let is_new = is_needed || has_frames;
        let rows = if is_new { self.past.after(&self.pieces, |at| self.lost(at), |_| (0, 0)) } else { vec![] };
        let mut record = None;
        if !rows.is_empty() {
            let mut r = Past { rows, ..Past::default() };
            r.place = (next(behind), r.need());
            behind = r.place.0 + r.place.1 as u64;
            record = Some(r)
        }
        let slots = behind.next_multiple_of(PAGE);
        let w = f.w();
        self.added = new.into_iter().zip((0..).map(|i| slots + i * w)).collect();
        Plan { sections, cuts, last, segments, far, is_new, at, place, kept, start, end, frames, record, wanted, slots }
    }

    fn build(mut self, name: &str, p: &Patch, names: &Names, refs: &[Ref]) -> Result<Made, String> {
        let Plan {
            mut sections,
            cuts,
            last,
            mut segments,
            far,
            is_new,
            at,
            place,
            kept,
            start,
            end,
            frames,
            record,
            wanted,
            slots,
        } = self.plan(p);
        let (base, wide, shape) = (self.f.base(), self.f.wide, self.f.shape);
        let mut code = vec![0xcc; (end - start) as usize];
        let mut moved = vec![];
        for x in self.pieces.clone() {
            let b = x.bytes(base, |a| self.target(a));
            self.f.write(x.at, &x.old_place(&b));
            if x.moves {
                moved.push((x.to, b))
            }
        }
        // the old place of one function can have the new code of another one
        for (to, b) in moved {
            match to.checked_sub(start).filter(|o| *o < code.len() as u64) {
                Some(o) => _ = put(&mut code, o as usize, &b),
                None => _ = self.f.write(to, &b),
            }
        }
        for (at, to) in self.past.leads(&self.pieces) {
            self.f.write(at + 1, &(to.wrapping_sub(at + JUMP as u64) as u32).to_le_bytes());
        }
        self.redirect(refs);
        if frames.is_some() {
            self.drop_old_entries()
        }
        if record.is_some() {
            let (at, len) = self.past.place;
            self.f.write(at, &vec![0; len as usize]);
        }
        let entry = p.entry.unwrap_or(self.f.entry());
        if p.entry.is_some() && self.f.place(entry).is_none() {
            return Err(format!("the program has no code at {entry:#x} to start with"));
        }
        let entry = number(self.target(entry), wide);
        put(&mut self.f.b, 24, &entry);

        let f = &self.f;
        let loaded = f.loads().map(|s| s.from + s.len).max().unwrap_or(0).max(f.table().1);
        let ends = f.sections.iter().map(|s| s.from + s.len()).max().unwrap_or(0);
        let rows = f.sections.len() as u64 * shape.section;
        let listed = if rows == 0 { 0 } else { f.num(shape.sections) + rows };
        // data behind everything that the headers know, which programs find from the end of their file
        let behind = f.b[(loaded.max(ends).max(listed) as usize).min(f.b.len())..].to_vec();
        let mut out: Vec<u8> = vec![];
        let mut from = 0;
        for (a, b) in cuts.iter().chain([&(last, last)]) {
            out.extend(f.b.get(from as usize..(*a).min(last) as usize).unwrap_or(&[]));
            from = *b
        }

        let grown = if wanted.is_empty() { None } else { imports::grow(f, &wanted, end, slots) };
        if grown.is_none() && !wanted.is_empty() {
            return Err("the tables of the loader are damaged".into());
        }
        let in_file = |a: u64| place + (a - at);
        let stay = segments.iter().filter(|s| s.kind == LOAD).map(|s| s.at);
        let new_base = stay.fold(at, u64::min) & !(PAGE - 1);
        let mut parts: Vec<(u32, u64, Vec<u8>)> = vec![];
        if is_new {
            let mut b = f.slice(at, kept).unwrap_or(&[]).to_vec();
            b.resize((start - at) as usize, 0);
            b.extend(&code);
            b.extend(grown.iter().flat_map(|g| &g.fixed));
            let mut add = |to: u64, more: &[u8]| {
                b.resize((to - at) as usize, 0);
                b.extend(more)
            };
            if let Some(x) = &frames {
                add(x.frames.0, &x.bytes)
            }
            if let Some(r) = &record {
                add(r.place.0, &r.bytes(new_base))
            }
            parts.push((READ | EXEC, at, b))
        }
        if start < end {
            match kept {
                0 => sections.add(".text", IS_CODE, start, in_file(start), end - start),
                _ => sections.add_code(start, in_file(start), end - start),
            }
        }
        if let Some(x) = &frames {
            for (name, (at, size)) in [(".eh_frame", x.frames), (".eh_frame_hdr", x.table)] {
                sections.move_to(name, at, in_file(at), size)
            }
            if let Some(s) = segments.iter_mut().find(|s| s.kind == UNWIND) {
                let (at, len) = x.table;
                (s.from, s.at, s.len, s.size) = (in_file(at), at, len, len)
            }
        }
        if let Some(r) = &record {
            let (at, len) = r.place;
            sections.add(".rodata", 0, at, in_file(at), len as u64)
        }
        if let Some(g) = &grown {
            parts.push((READ | WRITE, slots, g.written.clone()));
            sections.add(".got", IS_WRITTEN, slots, in_file(slots), wanted.len() as u64 * f.w());
            sections.retell(&g.parts, in_file);
            if let Some(s) = segments.iter_mut().find(|s| s.kind == DYNAMIC) {
                let (at, len) = g.dynamic;
                (s.from, s.at, s.len, s.size) = (in_file(at), at, len, len)
            }
        }
        let next = segments.iter().rposition(|s| s.kind == LOAD).map_or(0, |i| i + 1);
        for (i, (flags, at, b)) in parts.iter().enumerate() {
            let (from, len) = (in_file(*at), b.len() as u64);
            if !wide && at + len > 1 << 32 {
                return Err("there is no room for new code behind the program".into());
            }
            let new = Segment { kind: LOAD, flags: *flags, from, at: *at, len, size: len, align: PAGE };
            segments.insert(next + i, new);
            out.resize(from as usize, 0);
            out.extend(b)
        }
        let table = if far { place } else { shifted(&cuts, f.table().0) };
        put(&mut out, shape.segments, &number(table, wide));
        if far {
            let many = u16::try_from(segments.len()).map_err(|_| "the program has too many segments")?;
            let len = many as u64 * shape.segment;
            put(&mut out, shape.counts + 2, &many.to_le_bytes());
            if let Some(s) = segments.iter_mut().find(|s| s.kind == TABLE) {
                (s.from, s.at, s.len, s.size) = (place, at, len, len)
            }
        } else {
            segments.resize(segments.len().max(f.rows()), Segment::default())
        }
        let bytes: Vec<u8> = segments.iter().flat_map(|s| s.bytes(wide)).collect();
        if !put(&mut out, table as usize, &bytes) {
            return Err("the program header table has no place".into());
        }

        let (names, jumps) = self.names(names);
        let jumps = match &record {
            Some(r) => r.jumps(&names, jumps),
            None => jumps,
        };
        let dead = |at: u64| self.lost(at) || self.pieces.iter().any(|p| p.at == at);
        let described = self.pieces.iter().filter(|x| frames.is_some() && self.describes(x));
        let described: BTreeSet<u64> = described.map(|x| x.to).collect();
        let is_foreign = sections.is_foreign;
        let debug = if is_foreign { vec![] } else { dwarf::write(&names, stem(name), wide, &described) };
        let [table, n, strings] = sections.write(&mut out, &names, &jumps, debug, dead);
        put(&mut out, shape.sections, &number(table, wide));
        put(&mut out, shape.counts + 4, &[shape.section, n, strings].map(|v| (v as u16).to_le_bytes()).concat());
        out.extend(behind);

        let mut notes = std::mem::take(&mut self.notes);
        let gone = self.f.segments.iter().zip(&self.gone).filter(|x| *x.1).map(|x| format!("{:#x}", x.0.at));
        let gone: Vec<String> = gone.collect();
        if !gone.is_empty() {
            notes.push(format!("segments removed: {}", gone.join(", ")))
        }
        let listed = |l: &[Segment]| l.iter().filter(|s| s.kind == NOTE && !self.lost(s.at)).count();
        if listed(&segments) < listed(&self.f.segments) {
            notes.push("a note of the program made room for the new segment, tools may miss what it says".into())
        }
        if !wanted.is_empty() {
            let all = some(&wanted, |x| format!("{} of {}", x.name, x.library));
            let old = if wanted.iter().any(|x| x.version.is_none()) {
                ". Without a version the loader takes the oldest one"
            } else {
                ""
            };
            notes.push(format!("new imports: {all}{old}"))
        }
        // the program only finds the new unwind data through a segment
        let passed = if segments.iter().any(|s| s.kind == UNWIND) { described } else { BTreeSet::new() };
        notes.extend(self.about_exceptions(&passed));
        if is_foreign && names.functions.values().any(|f| !f.lines.is_empty()) {
            let text = lines::file(stem(name));
            notes.push(format!("the debug information of the program stays as it is, {text} has the lines of new code"))
        }
        let beside = script::beside(stem(name), new_base, &names, &jumps);
        // what the caller calls a function, which can be the place of its first jump
        let asked = |at: u64| self.asked.get(&at).copied().unwrap_or(at);
        let moved = self.pieces.iter().filter(|p| p.moves || asked(p.at) != p.to);
        let moved = moved.map(|p| (asked(p.at), p.to)).collect();
        let refused = self.refused.iter().map(|(at, why)| (asked(*at), why.clone())).collect();
        Ok(Made { file: out, beside, moved, stays: self.stays, unused: self.unused, refused, notes })
    }

    /// Functions that an exception does not get through, if the program can have some.
    fn about_exceptions(&self, described: &BTreeSet<u64>) -> Option<String> {
        let new = self.pieces.iter().filter(|x| x.new.back.is_none() && !described.contains(&x.to));
        // nothing is called in code that is only a jump
        let all: Vec<&Piece> = new.filter(|x| x.code > LONGEST_JUMP).collect();
        if all.is_empty() || !self.has_exceptions() {
            return None;
        }
        if described.is_empty() && !all.iter().any(|x| self.handles(x)) {
            return Some("new code has no unwind data, a C++ exception can not pass through it".into());
        }
        let list = some(&all, |x| format!("{:#x}", self.asked.get(&x.at).unwrap_or(&x.at)));
        let why = if all.iter().any(|x| self.handles(x)) { ", the old code handles some itself" } else { "" };
        Some(format!("a C++ exception can not pass through the new code of {list}{why}"))
    }

    fn names(&self, names: &Names) -> (Names, Vec<(u64, String)>) {
        let old = sections::old_symbols(&self.f);
        let known: BTreeMap<u64, &sections::Row> =
            old.iter().filter(|s| s.info & 15 == 2 && s.section != 0).map(|s| (s.at, s)).collect();
        let mut names = names.clone();
        for p in &self.pieces {
            let f = names.functions.entry(p.at).or_default();
            if let Some(s) = known.get(&p.at).filter(|_| f.name.is_empty()) {
                f.name = s.name.clone()
            }
        }
        let there = |at: u64| !self.lost(at) && self.f.loads().any(|s| s.has(at));
        let size = |at: u64, next: u64| {
            let area = || {
                let s = self.f.loads().find(|s| s.flags & EXEC != 0 && at >= s.at && at - s.at < s.len)?;
                let bytes = self.f.b.get(s.from as usize..(s.from + s.len) as usize)?;
                Some(extent(&Area { from: s.at, bytes }, self.f.wide, at, next))
            };
            match known.get(&at) {
                Some(s) if s.size > 0 => s.size as u32,
                _ => area().unwrap_or(0),
            }
        };
        rename(&names, &self.pieces, there, self.starts(), size)
    }
}

/// A place in the file after the ranges before it are gone.
fn shifted(cuts: &[(u64, u64)], o: u64) -> u64 {
    o - cuts.iter().map(|c| c.1.min(o).saturating_sub(c.0)).sum::<u64>()
}

/// At most this many segments, if notes are enough to leave out.
fn without_notes(segments: &[Segment], most: usize) -> Option<Vec<Segment>> {
    let mut left = segments.to_vec();
    while left.len() > most {
        let rank = |s: &Segment| match s.kind {
            // the loader finds the property in the note as well
            PROPERTY if left.iter().any(|n| n.kind == NOTE && n.at == s.at) => Some(0),
            // notes for tools have rows of four bytes, a property of a 64-bit program has eight
            NOTE if s.align < 8 => Some(1),
            NOTE | PROPERTY => Some(2),
            _ => None,
        };
        let (_, i) = left.iter().enumerate().filter_map(|(i, s)| Some((rank(s)?, i))).min()?;
        left.remove(i);
    }
    Some(left)
}
