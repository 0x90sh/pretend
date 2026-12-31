//! A record of all functions with new code, which the program itself holds. With it a later change puts
//! other code in the same place, instead of a jump to a jump and old code that calls still reach.

use super::{u16_at, u32_at, u64_at, Piece, ALIGN, JUMP};
use crate::{Earlier, FixTo, Function, Names, Patch};
use std::collections::{BTreeMap, BTreeSet};

const MAGIC: &[u8; 16] = b"pretend new code";
const VERSION: u32 = 1;
/// Bytes in front of the rows, and of each row.
const HEAD: usize = 36;
const ROW: usize = 24;
/// The record grows in steps, so that a few more functions need no other place for it.
const STEP: u32 = 256;
/// Where the record has the number of symbols, which is only known after everything has its place.
pub const SYMBOLS: u32 = 28;
/// Where the record has its own place, as another program can hold a copy of this one in its data.
const OWN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A function with a jump at its old place, unless that place is not in the program any more.
    Whole,
    /// A function with new code at its old place.
    Here,
    /// Instead of a few instructions of a function. Only its room matters.
    Part,
    /// Where new code was before it had to move again. Something unknown may still lead there.
    Way,
}

/// Places are addresses, except for the unwind data, whose place is a distance from the start of the program.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Row {
    pub kind: Kind,
    /// Where the jump is, or the same as `to`.
    pub at: u64,
    pub to: u64,
    /// Bytes that belong to it, from `to` on. Those of a way are from `at` on.
    pub room: u32,
    /// Length of the instructions, 0 for a way with nothing but the jump.
    pub code: u32,
    /// Place and room of its unwind data, if nothing else uses it.
    pub unwind: (u32, u32),
}

impl Row {
    /// The range that belongs to it.
    pub fn own(&self) -> (u64, u64) {
        let from = if self.kind == Kind::Way { self.at } else { self.to };
        (from, from.saturating_add(self.room as u64))
    }

    fn is_function(&self) -> bool {
        matches!(self.kind, Kind::Whole | Kind::Here)
    }
}

/// What earlier changes left in a program.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Past {
    pub rows: Vec<Row>,
    /// Address and length of the record, whose length is 0 as long as there is none.
    pub place: (u64, u32),
    /// Symbols that the last change added at the end of the table.
    pub symbols: u32,
}

/// A patch for a program with a record.
pub struct Settled {
    /// Functions with new code are at the place of that code here, with all of its room.
    pub patch: Patch,
    /// The address that was asked for, by the one in the patch.
    pub asked: BTreeMap<u64, u64>,
    pub refused: Vec<(u64, String)>,
}

impl Past {
    /// Looks for a record in the parts of a program that are in the file, with their addresses. Only what
    /// the program confirms counts.
    pub fn find(parts: &[(u64, &[u8])], base: u64) -> Past {
        let mut parts = parts.to_vec();
        parts.sort_by_key(|p| p.0);
        for (from, b) in &parts {
            let mut o = (from.wrapping_neg() % 4) as usize;
            while o + HEAD <= b.len() {
                if b[o..].starts_with(MAGIC) {
                    if let Some(past) = read(&parts, base, from.wrapping_add(o as u64), &b[o..]) {
                        return past;
                    }
                }
                o += 4
            }
        }
        Past::default()
    }

    /// Bytes that the record takes with its rows.
    pub fn need(&self) -> u32 {
        ((HEAD + self.rows.len() * ROW) as u32).next_multiple_of(STEP)
    }

    /// The record for its place. No number in it looks like an address.
    pub fn bytes(&self, base: u64) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        let mut words = |list: &[u32]| list.iter().for_each(|v| b.extend((!v).to_le_bytes()));
        let place = |at: u64| at.wrapping_sub(base) as u32;
        words(&[VERSION, self.place.1, self.rows.len() as u32, self.symbols, place(self.place.0)]);
        for r in &self.rows {
            words(&[place(r.at), place(r.to), r.room, r.code << 2 | r.kind as u32, r.unwind.0, r.unwind.1])
        }
        b.resize(b.len().max(self.place.1 as usize), 0);
        b
    }

    pub fn earlier(&self) -> Vec<Earlier> {
        let own = self.rows.iter().filter(|r| r.is_function());
        let mut all: Vec<Earlier> = own.map(|r| Earlier { at: r.at, new: r.to, size: r.code }).collect();
        all.sort_by_key(|e| e.at);
        all
    }

    /// Every address that means a function with new code.
    fn known(&self) -> BTreeMap<u64, &Row> {
        let own = self.rows.iter().filter(|r| r.is_function());
        let mut all: BTreeMap<u64, &Row> = own.flat_map(|r| [(r.at, r), (r.to, r)]).collect();
        let ways = self.rows.iter().filter(|r| r.kind == Kind::Way);
        let ways: Vec<(u64, &Row)> = ways.filter_map(|w| Some((w.at, *all.get(&w.to)?))).collect();
        all.extend(ways);
        all
    }

    /// The patch for the places where the functions are now.
    pub fn patch(&self, p: &Patch) -> Settled {
        let known = self.known();
        let place = |at: u64| known.get(&at).map_or(at, |r| r.to);
        let mut asked: BTreeMap<u64, u64> = BTreeMap::new();
        let (mut refused, mut new) = (vec![], vec![]);
        for n in &p.new {
            let row = known.get(&n.at).filter(|_| n.back.is_none());
            if let Some(first) = row.and_then(|r| asked.get(&r.to)) {
                refused.push((n.at, format!("it is the function at {first:#x}, which gets new code already")));
                continue;
            }
            let mut n = n.clone();
            for x in &mut n.fixes {
                if let FixTo::At(at) = &mut x.to {
                    *at = place(*at)
                }
            }
            if let Some(r) = row {
                asked.insert(r.to, n.at);
                n.room = if r.kind == Kind::Here { n.room.max(r.room) } else { r.room };
                n.at = r.to
            }
            new.push(n)
        }
        let patch = Patch {
            new,
            bytes: p.bytes.clone(),
            imports: p.imports.clone(),
            remove: p.remove.clone(),
            stay: p.stay.clone(),
            entry: p.entry.map(place),
            ..*p
        };
        Settled { patch, asked, refused }
    }

    /// The names with those that the program has from before, where nobody gave another one: address, name,
    /// and whether it is code. A function has its name at its new code, whichever address it was given for.
    pub fn names(&self, names: &Names, old: Vec<(u64, String, bool)>) -> Names {
        let mut out = names.clone();
        let mut jumps: Vec<&Row> = self.rows.iter().filter(|r| r.kind != Kind::Part && r.at != r.to).collect();
        jumps.sort_by_key(|r| r.kind == Kind::Way);
        let is_jump: BTreeSet<u64> = jumps.iter().map(|r| r.at).collect();
        for (at, name, code) in old {
            let place = match code {
                _ if is_jump.contains(&at) => continue,
                true => &mut out.functions.entry(at).or_default().name,
                false => &mut out.data.entry(at).or_default().name,
            };
            if place.is_empty() {
                *place = name
            }
        }
        for r in jumps {
            let mut f = out.functions.remove(&r.at).unwrap_or_default();
            // this is the length of the jump
            f.size = 0;
            let own = out.functions.entry(r.to).or_default();
            if f.name.is_empty() || f.name == format!("j_{}", own.name) {
                f.name = std::mem::take(&mut own.name)
            }
            if f.name.is_empty() {
                f.name = format!("func_{:x}", r.at)
            }
            if is_bare(own) && !is_bare(&f) {
                *own = f
            } else {
                own.name = f.name;
                // a declaration for the old place is one of the function
                own.proto = f.proto.or(own.proto.take());
                if own.note.is_empty() {
                    own.note = f.note
                }
            }
        }
        out
    }

    /// Ranges that these pieces leave to what was there before, or use themselves without moving.
    pub fn taken(&self, pieces: &[Piece]) -> Vec<(u64, u64)> {
        let new = whole(pieces);
        let need = |p: &Piece| if p.moves { JUMP } else { p.room };
        // functions that the record does not know can be in the same part of the program
        let mut out: Vec<(u64, u64)> = pieces.iter().map(|p| (p.at, p.at.saturating_add(need(p) as u64))).collect();
        for r in &self.rows {
            let (from, end) = r.own();
            if r.at != r.to {
                out.push((r.at, r.at.saturating_add(JUMP as u64)))
            }
            let room = match new.get(&from).filter(|_| r.is_function()) {
                Some(p) if !p.moves || p.room < r.room => p.room.max(r.room),
                Some(_) => JUMP,
                None => (end - from) as u32,
            };
            out.push((from, from.saturating_add(room as u64)))
        }
        out.sort();
        out
    }

    /// Jumps to code that moves again, each with its new place. What leads to one of them can go there directly.
    pub fn leads(&self, pieces: &[Piece]) -> Vec<(u64, u64)> {
        let new = whole(pieces);
        let jumps = self.rows.iter().filter(|r| r.kind != Kind::Part && r.at != r.to && !covered(pieces, r.at));
        jumps.filter_map(|r| Some((r.at, new.get(&r.to).filter(|p| p.moves)?.to))).collect()
    }

    /// The rows after this change, when all pieces have their places. `unwind` tells the place and room of
    /// the unwind data for new code at an address.
    pub fn after(&self, pieces: &[Piece], lost: impl Fn(u64) -> bool, unwind: impl Fn(u64) -> (u32, u32)) -> Vec<Row> {
        let new = whole(pieces);
        let new_row = |p: &Piece, kind: Kind, at: u64| Row {
            kind,
            at,
            to: p.to,
            room: if p.moves { (p.size() as u32).next_multiple_of(ALIGN) } else { p.room },
            code: if kind == Kind::Part { p.size() as u32 } else { p.code },
            unwind: unwind(p.to),
        };
        let (mut out, mut done) = (vec![], BTreeSet::new());
        for r in &self.rows {
            let mut r = *r;
            let p = new.get(&r.to).copied();
            if r.kind == Kind::Way {
                r.to = p.filter(|p| p.moves).map_or(r.to, |p| p.to);
                if !lost(r.at) {
                    out.push(r)
                }
                continue;
            }
            if r.at != r.to && (lost(r.at) || covered(pieces, r.at)) {
                r.at = r.to
            }
            let Some(p) = p.filter(|_| r.is_function()) else {
                if !lost(r.to) {
                    out.push(r)
                }
                continue;
            };
            done.insert(p.at);
            if !p.moves {
                out.push(new_row(p, r.kind, r.at));
                continue;
            }
            let at = match r.at != r.to {
                true => r.at,
                false if lost(p.at) => p.to,
                false => p.at,
            };
            out.push(new_row(p, Kind::Whole, at));
            // if something enters the old code behind its start, all of it stays
            let stays = p.room < r.room;
            if r.kind == Kind::Whole && !lost(p.at) && (stays || at != p.at) {
                let (room, code) = if stays { (r.room, r.code) } else { (JUMP, 0) };
                out.push(Row { kind: Kind::Way, at: p.at, to: p.to, room, code, unwind: (0, 0) })
            }
        }
        for p in pieces.iter().filter(|p| p.new.back.is_some() || !done.contains(&p.at)) {
            match p.new.back {
                Some(_) if p.moves => out.push(new_row(p, Kind::Part, p.to)),
                Some(_) => {}
                None if p.moves => out.push(new_row(p, Kind::Whole, if lost(p.at) { p.to } else { p.at })),
                None => out.push(new_row(p, Kind::Here, p.at)),
            }
        }
        out.sort_by_key(|r| r.own());
        without_overlaps(out)
    }

    /// The names of jumps, with those that are there from before. Ways have none.
    pub fn jumps(&self, names: &Names, jumps: Vec<(u64, String)>) -> Vec<(u64, String)> {
        let mut all: BTreeMap<u64, String> = jumps.into_iter().collect();
        for r in self.rows.iter().filter(|r| r.kind == Kind::Way) {
            all.remove(&r.at);
        }
        for r in self.rows.iter().filter(|r| r.kind == Kind::Whole && r.at != r.to) {
            if let Some(f) = names.functions.get(&r.to).filter(|f| !f.name.is_empty()) {
                all.insert(r.at, format!("j_{}", f.name));
            }
        }
        all.into_iter().collect()
    }
}

/// Whether nothing but its name is known.
fn is_bare(f: &Function) -> bool {
    f.proto.is_none() && f.locals.is_empty() && f.lines.is_empty()
}

/// Pieces that are whole functions, by their old place.
fn whole<'p, 'a>(pieces: &'p [Piece<'a>]) -> BTreeMap<u64, &'p Piece<'a>> {
    pieces.iter().filter(|p| p.new.back.is_none()).map(|p| (p.at, p)).collect()
}

/// Whether one of the pieces, which are sorted, writes over this address.
fn covered(pieces: &[Piece], at: u64) -> bool {
    pieces[..pieces.partition_point(|p| p.at <= at)].last().is_some_and(|p| p.covers(at))
}

/// A function inside of another one can have new code where it is. Such a row is only a hint about its
/// room, and one overlap would make the whole record worthless.
fn without_overlaps(mut rows: Vec<Row>) -> Vec<Row> {
    let all: Vec<(u64, u64)> = rows.iter().map(|r| r.own()).collect();
    let (mut i, mut end) = (0, 0);
    rows.retain(|r| {
        let (from, to) = r.own();
        let alone = end <= from && all.get(i + 1).is_none_or(|next| to <= next.0);
        (i, end) = (i + 1, end.max(to));
        alone || r.kind != Kind::Here
    });
    rows
}

fn read(parts: &[(u64, &[u8])], base: u64, at: u64, b: &[u8]) -> Option<Past> {
    let word = |o: usize| !u32_at(b, o);
    let (len, count) = (word(20), word(24) as usize);
    let is_here = base.checked_add(word(OWN) as u64) == Some(at);
    if word(16) != VERSION || !is_here || len as usize > b.len() || count > (len as usize).checked_sub(HEAD)? / ROW {
        return None;
    }
    let one = |i: usize| row(parts, base, &b[HEAD + i * ROW..]);
    let mut rows: Vec<Row> = (0..count).map(one).collect::<Option<_>>()?;
    rows.sort_by_key(|r| r.own());
    let apart = rows.windows(2).all(|w| w[0].own().1 <= w[1].own().0);
    apart.then(|| Past { rows, place: (at, len), symbols: word(SYMBOLS as usize) })
}

fn row(parts: &[(u64, &[u8])], base: u64, b: &[u8]) -> Option<Row> {
    let word = |i: usize| !u32_at(b, i * 4);
    let kind = [Kind::Whole, Kind::Here, Kind::Part, Kind::Way][(word(3) & 3) as usize];
    let place = |i: usize| base.checked_add(word(i) as u64);
    let (at, to, room, code) = (place(0)?, place(1)?, word(2), word(3) >> 2);
    let mut r = Row { kind, at, to, room, code, unwind: (word(4), word(5)) };
    let fits = if kind == Kind::Way { room >= JUMP } else { code > 0 && code <= room };
    if !fits || matches!(kind, Kind::Here | Kind::Part) && at != to {
        return None;
    }
    there(parts, r.own().0, room)?;
    if at != to && jump(parts, at) != Some(to) {
        // the jump was changed by other means: the bytes are still taken, and nothing else is known
        match kind {
            Kind::Way => r.to = at,
            _ => (r.kind, r.at) = (Kind::Part, to),
        }
    }
    Some(r)
}

/// Bytes of the program, whose parts are sorted.
fn there<'a>(parts: &[(u64, &'a [u8])], at: u64, len: u32) -> Option<&'a [u8]> {
    let (from, b) = parts[parts.partition_point(|p| p.0 <= at).checked_sub(1)?];
    let o = usize::try_from(at - from).ok()?;
    b.get(o..o.checked_add(len as usize)?)
}

/// Where the jump at an address leads.
fn jump(parts: &[(u64, &[u8])], at: u64) -> Option<u64> {
    let b = there(parts, at, JUMP).filter(|b| b[0] == 0xe9)?;
    Some(at.wrapping_add(JUMP as u64).wrapping_add(u32_at(b, 1) as i32 as u64))
}

/// Room between ranges that are taken, which are sorted, in a part of the program. Only filler counts as free.
pub fn free(from: u64, bytes: &[u8], taken: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let end = from.saturating_add(bytes.len() as u64);
    let (mut out, mut at) = (vec![], from);
    for (a, b) in taken.iter().copied().filter(|t| t.1 > from && t.0 < end).chain([(end, end)]) {
        let start = at.next_multiple_of(ALIGN as u64);
        if start < a && bytes[(start - from) as usize..(a - from) as usize].iter().all(|b| *b == 0xcc) {
            out.push((start, a))
        }
        at = at.max(b)
    }
    out
}

/// The first place with this much room.
pub fn take(free: &mut [(u64, u64)], size: usize) -> Option<u64> {
    let size = size.next_multiple_of(ALIGN as usize) as u64;
    let r = free.iter_mut().find(|r| r.1.saturating_sub(r.0) >= size)?;
    let at = r.0;
    r.0 += size;
    Some(at)
}

/// Functions with new code in a Linux program.
pub fn in_linux(d: &[u8]) -> Vec<Earlier> {
    let wide = d.get(4) == Some(&2);
    let word = |at: usize| if wide { u64_at(d, at) } else { u32_at(d, at) as u64 };
    let [table, each, count] = if wide { [32, 54, 56] } else { [28, 42, 44] };
    let [from, at, len] = if wide { [8, 16, 32] } else { [4, 8, 16] };
    let (table, each) = (word(table), u16_at(d, each) as u64);
    // rows that all name the same large part of the file are no program
    let (mut parts, mut left) = (vec![], d.len().saturating_mul(2));
    for i in 0..u16_at(d, count) as u64 {
        let place = table.checked_add(i * each).and_then(|o| usize::try_from(o).ok()).filter(|o| *o < d.len());
        let Some(row) = place.filter(|o| u32_at(d, *o) == 1) else { continue };
        let field = |o: usize| usize::try_from(word(row + o)).ok();
        let bytes = field(from).and_then(|o| d.get(o..o.checked_add(field(len)?)?));
        if let Some(b) = bytes.filter(|b| b.len() <= left) {
            left -= b.len();
            parts.push((word(row + at), b))
        }
    }
    let base = parts.iter().map(|p| p.0).min().unwrap_or(0) & !0xfff;
    Past::find(&parts, base).earlier()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Conv, Proto, Type};
    use crate::{Fix, FixKind, New};

    const BASE: u64 = 0x1_4000_0000;

    fn whole_row(at: u64, to: u64, room: u32, code: u32) -> Row {
        Row { kind: Kind::Whole, at: BASE + at, to: BASE + to, room, code, unwind: (0, 0) }
    }

    /// Old code from 1000h on, new code from 2000h on, the record from 3000h on.
    fn program(past: &Past) -> [(u64, Vec<u8>); 3] {
        let mut old = vec![0xcc; 0x100];
        for r in past.rows.iter().filter(|r| r.at != r.to) {
            let o = (r.at - BASE) as usize - 0x1000;
            old[o] = 0xe9;
            old[o + 1..o + 5].copy_from_slice(&(r.to.wrapping_sub(r.at + 5) as u32).to_le_bytes())
        }
        [(BASE + 0x1000, old), (BASE + 0x2000, vec![0xcc; 0x100]), (BASE + 0x3000, past.bytes(BASE))]
    }

    fn found(parts: &[(u64, Vec<u8>)]) -> Past {
        let parts: Vec<(u64, &[u8])> = parts.iter().map(|p| (p.0, &p.1[..])).collect();
        Past::find(&parts, BASE)
    }

    fn two() -> Past {
        let mut past = Past { symbols: 7, ..Past::default() };
        past.rows = vec![whole_row(0x1010, 0x2000, 0x20, 0x11), whole_row(0x1040, 0x2020, 0x10, 0x10)];
        past.rows[1].unwind = (0x4000, 8);
        past.place = (BASE + 0x3000, past.need());
        past
    }

    #[test]
    fn a_record_is_only_believed_if_the_program_fits_to_it() {
        let past = two();
        let good = program(&past);
        assert_eq!(found(&good), past);
        let list = [(0x1010, 0x2000, 0x11), (0x1040, 0x2020, 0x10)];
        assert_eq!(past.earlier(), list.map(|(at, new, size)| Earlier { at: BASE + at, new: BASE + new, size }));

        // the jump leads somewhere else now
        let mut other = good.clone();
        other[0].1[0x11] ^= 0x40;
        assert_eq!((found(&other).rows[0].kind, found(&other).earlier().len()), (Kind::Part, 1));

        // code outside of the program, code in the middle of other code, more rows than there are bytes
        for (row, field, value) in [(0, 1, 0x20f8), (1, 1, 0x2010), (0, 3, 0x21 << 2)] {
            let mut bad = good.clone();
            bad[2].1[HEAD + row * ROW + field * 4..][..4].copy_from_slice(&(!(value as u32)).to_le_bytes());
            assert_eq!(found(&bad), Past::default(), "{field} {value:#x}")
        }
        let mut bad = good.clone();
        bad[2].1[24..28].copy_from_slice(&(!1000u32).to_le_bytes());
        assert_eq!(found(&bad), Past::default());
        // the same program in the data of another one
        let mut bad = good.clone();
        bad[2].0 += 0x100;
        assert_eq!(found(&bad), Past::default());
        // a record that is cut off, and what only begins like one
        for len in [HEAD + ROW, HEAD, MAGIC.len()] {
            let mut bad = good.clone();
            bad[2].1.truncate(len);
            assert_eq!(found(&bad), Past::default())
        }
    }

    #[test]
    fn numbers_of_the_record_are_no_addresses() {
        let b = two().bytes(BASE);
        let words = b[MAGIC.len()..].chunks_exact(4).map(|w| u32_at(w, 0));
        assert!(words.filter(|w| *w != 0).all(|w| w > 0xfff0_0000))
    }

    #[test]
    fn both_addresses_mean_the_same_function() {
        let past = two();
        let fixes = vec![Fix { at: 1, kind: FixKind::Relative { more: 0 }, to: FixTo::At(BASE + 0x1040) }];
        let new = |at: u64| New { at: BASE + at, room: 5, bytes: vec![0xe8, 0, 0, 0, 0, 0xc3], ..New::default() };
        let calls = New { fixes, ..new(0x1010) };
        let part = New { back: Some(BASE + 0x1045), ..new(0x1040) };
        let p = Patch { new: vec![calls, new(0x2000), new(0x1080), part.clone()], loose: true, ..Patch::default() };
        let Settled { patch, asked, refused } = past.patch(&p);
        let places: Vec<(u64, u32)> = patch.new.iter().map(|n| (n.at - BASE, n.room)).collect();
        assert_eq!(places, [(0x2000, 0x20), (0x1080, 5), (0x1040, 5)]);
        assert!(patch.loose && patch.new[0].fixes[0].to == FixTo::At(BASE + 0x2020) && patch.new[2] == part);
        assert_eq!(asked, BTreeMap::from([(BASE + 0x2000, BASE + 0x1010)]));
        assert!(refused.len() == 1 && refused[0].0 == BASE + 0x2000, "{refused:?}")
    }

    #[test]
    fn names_move_to_the_new_code() {
        let past = two();
        let f = |name: &str, size| Function { name: name.into(), size, ..Function::default() };
        let old =
            |name: &str| vec![(BASE + 0x2000, name.to_string(), true), (BASE + 0x1010, format!("j_{name}"), true)];
        let named = |given: &[(u64, Function)]| {
            let functions = given.iter().map(|(at, f)| (BASE + at, f.clone())).collect();
            let out = past.names(&Names { functions, ..Names::default() }, old("first"));
            assert_eq!(out.functions.keys().map(|at| at - BASE).collect::<Vec<_>>(), [0x2000, 0x2020]);
            assert_eq!(out.functions[&(BASE + 0x2020)].name, "func_140001040");
            out.functions[&(BASE + 0x2000)].clone()
        };
        assert_eq!(named(&[]), f("first", 0));
        assert_eq!(named(&[(0x1010, f("second", 5))]), f("second", 0));
        assert_eq!(named(&[(0x2000, f("second", 9))]), f("second", 9));
        // the session takes the name of the jump for the name of the function
        let lifted = Function { lines: vec![(0, 0x2000)], frame: 8, ..f("j_first", 5) };
        assert_eq!(named(&[(0x1010, lifted.clone())]), Function { name: "first".into(), size: 0, ..lifted.clone() });
        // a declaration for the old place, and one that was made up for the new code
        let returns = |ret| Proto { conv: Conv::Plain, ret, params: vec![], more: false, returns: true };
        let [given, made] = [Type::Bool, Type::Void].map(|ty| Some(returns(ty)));
        let new = Function { proto: made.clone(), name: "first".into(), ..lifted };
        assert_eq!(named(&[(0x2000, new.clone())]).proto, made);
        assert_eq!(named(&[(0x1010, Function { proto: given.clone(), ..f("", 0) }), (0x2000, new)]).proto, given)
    }

    #[test]
    fn only_filler_is_free() {
        let mut b = vec![0xcc; 0x80];
        b[0x68] = 1;
        let taken = [(0xff0, 0x1004), (0x1020, 0x1028), (0x1040, 0x1050), (0x1048, 0x1060)];
        assert_eq!(free(0x1000, &b, &taken), [(0x1010, 0x1020), (0x1030, 0x1040)]);
        b[0x68] = 0xcc;
        let mut room = free(0x1000, &b, &taken);
        assert_eq!(room[2], (0x1060, 0x1080));
        assert_eq!(
            [7, 0x11, 16, 1].map(|size| take(&mut room, size)),
            [Some(0x1010), Some(0x1060), Some(0x1030), None]
        );
    }
}
