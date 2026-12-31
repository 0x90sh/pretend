//! The unwind data of Linux programs, read for the starts of their functions and to give it a new place.

use super::file::{File, IS_THERE, UNWIND};
use std::collections::{BTreeMap, BTreeSet};

const MANY: u64 = 1 << 20;
/// Longest text with the parts that a common entry has.
const PARTS: usize = 16;
/// Form of an address that is left out.
const NOTHING: u8 = 0xff;

struct Reader<'a> {
    f: &'a File,
    at: u64,
    /// The table for searching, to which its addresses are relative.
    table: u64,
}

impl Reader<'_> {
    fn num(&mut self, n: u64) -> Option<u64> {
        let mut v = [0; 8];
        v[..n as usize].copy_from_slice(self.f.slice(self.at, n)?);
        self.at = self.at.checked_add(n)?;
        Some(u64::from_le_bytes(v))
    }

    fn byte(&mut self) -> Option<u8> {
        self.num(1).map(|v| v as u8)
    }

    /// A number of any length, seven bits in each byte.
    fn long(&mut self, signed: bool) -> Option<u64> {
        let (mut v, mut shift) = (0u64, 0);
        while shift < 70 {
            let b = self.byte()?;
            v |= ((b & 0x7f) as u64).checked_shl(shift).unwrap_or(0);
            shift += 7;
            if b & 0x80 == 0 {
                let below = signed && b & 0x40 != 0 && shift < 64;
                return Some(if below { v | u64::MAX << shift } else { v });
            }
        }
        None
    }

    /// An address, whose form a byte tells.
    fn pointer(&mut self, kind: u8) -> Option<u64> {
        let from = self.at;
        let v = match kind & 15 {
            0 => self.num(self.f.w())?,
            1 => self.long(false)?,
            2 => self.num(2)?,
            3 => self.num(4)?,
            4 | 12 => self.num(8)?,
            9 => self.long(true)?,
            10 => self.num(2)? as i16 as u64,
            11 => self.num(4)? as i32 as u64,
            _ => return None,
        };
        let base = match kind >> 4 & 7 {
            0 => 0,
            1 => from,
            3 => self.table,
            _ => return None,
        };
        Some(self.f.cut(v.wrapping_add(base)))
    }

    /// Reads an address that moves with its entry. Whether there is one, which 0 means there is not.
    fn moving(&mut self, kind: u8, near: &mut Vec<Near>) -> Option<bool> {
        if kind == NOTHING {
            return Some(false);
        }
        let at = self.at;
        self.pointer(kind)?;
        let field = self.f.slice(at, self.at - at)?;
        let is_there = field.iter().any(|b| *b != 0);
        if is_there && kind >> 4 & 7 == 1 {
            // the others have no sign, or a length that can change
            let can_move = matches!(kind & 15, 0 | 4 | 10 | 11 | 12);
            near.push(Near { at, width: if can_move { field.len() as u8 } else { 0 } })
        }
        Some(is_there)
    }
}

/// The address of a field whose value is relative to that address.
pub struct Near {
    pub at: u64,
    /// 0 if the field cannot get another value.
    pub width: u8,
}

/// What entries have in common.
pub struct Common {
    pub at: u64,
    /// Bytes with the field for their number.
    pub size: u64,
    pub near: Vec<Near>,
    form: u8,
    /// Form of the address of the table for exceptions, if entries have further parts.
    table: Option<u8>,
    /// Everything in front of its steps is known.
    is_clear: bool,
    /// Where the steps start.
    steps: u64,
}

/// The entry of a range of code.
pub struct Entry {
    pub from: u64,
    pub len: u64,
    /// The code does something itself when an exception comes.
    pub handles: bool,
    pub common: usize,
    pub at: u64,
    pub size: u64,
    pub near: Vec<Near>,
    /// Place and width of the length of the code.
    pub count: (u64, u8),
}

#[derive(Default)]
pub struct Frames {
    pub commons: Vec<Common>,
    pub list: Vec<Entry>,
    /// Where the data starts and ends, both 0 if there is none.
    pub start: u64,
    pub end: u64,
}

/// Starts of functions from the table for searching, or from the unwind data itself without one.
pub fn starts(f: &File) -> Vec<u64> {
    let table = f.segment(UNWIND).map(|s| s.at);
    if let Some(list) = table.and_then(|at| searched(f, at)) {
        return list.into_iter().map(|x| x.0).collect();
    }
    let data = table.and_then(|at| entries_of(f, at));
    data.or_else(|| section(f).map(|s| s.0)).map_or(vec![], |at| walked(f, at))
}

/// Address and end of the section with unwind data.
fn section(f: &File) -> Option<(u64, u64)> {
    let s = f.sections.iter().find(|s| s.name == ".eh_frame" && s.flags & IS_THERE != 0 && s.len() > 0)?;
    Some((s.at, s.at.checked_add(s.size)?))
}

/// Where the entries are that a table for searching belongs to.
fn entries_of(f: &File, table: u64) -> Option<u64> {
    Reader { f, at: table.checked_add(4)?, table }.pointer(f.slice(table, 4)?[1])
}

/// Starts of functions and addresses of their entries.
fn searched(f: &File, at: u64) -> Option<Vec<(u64, u64)>> {
    let &[1, data, count, rows] = f.slice(at, 4)? else {
        return None;
    };
    let mut r = Reader { f, at: at.checked_add(4)?, table: at };
    r.pointer(data)?;
    let n = r.pointer(count)?;
    let mut row = || Some((r.pointer(rows)?, r.pointer(rows)?));
    let list: Vec<(u64, u64)> = (0..n.min(MANY)).map_while(|_| row()).collect();
    (!list.is_empty()).then_some(list)
}

/// Goes from one entry to the next.
fn walked(f: &File, mut at: u64) -> Vec<u64> {
    // the form of addresses for each common entry
    let mut kinds: BTreeMap<u64, Option<u8>> = BTreeMap::new();
    let mut out = vec![];
    for _ in 0..MANY {
        let mut r = Reader { f, at, table: 0 };
        let Some((from, next)) = entry(&mut r) else {
            break;
        };
        match r.num(4) {
            Some(0) => {}
            Some(back) => {
                let at = from.wrapping_sub(back);
                let kind = *kinds.entry(at).or_insert_with(|| common(f, at).map(|c| c.form));
                out.extend(kind.and_then(|k| r.pointer(k)))
            }
            None => break,
        }
        at = next
    }
    out
}

/// Where the content of an entry starts and ends. The last one is empty.
fn entry(r: &mut Reader) -> Option<(u64, u64)> {
    let len = match r.num(4)? {
        0 => return None,
        0xffff_ffff => r.num(8)?,
        n => n,
    };
    Some((r.at, r.at.checked_add(len)?))
}

fn common(f: &File, at: u64) -> Option<Common> {
    let mut r = Reader { f, at, table: 0 };
    let (from, end) = entry(&mut r)?;
    r.num(4)?;
    let version = r.byte()?;
    let mut parts = vec![];
    loop {
        match r.byte()? {
            0 => break,
            c if parts.len() < PARTS => parts.push(c),
            _ => return None,
        }
    }
    r.long(false)?;
    r.long(true)?;
    if version == 1 {
        r.byte()?;
    } else {
        r.long(false)?;
    }
    // the longer form of the length is only for sizes that no program has
    let is_clear = from == at + 4 && matches!(version, 1 | 3);
    let mut c = Common { at, size: end - at, near: vec![], form: 0, table: None, is_clear, steps: end };
    if !parts.is_empty() {
        let (b'z', parts) = parts.split_first()? else {
            return None;
        };
        let more = r.long(false)?;
        let behind = r.at.checked_add(more)?;
        (c.table, c.is_clear) = (Some(NOTHING), c.is_clear && behind <= end);
        let mut has_form = false;
        for p in parts {
            match p {
                b'R' => {
                    (c.form, has_form) = (r.byte()?, true);
                    // a length of any size cannot change in place, and no other address is known as a base
                    c.is_clear &= c.form & 7 != 1 && c.form >> 4 < 2
                }
                b'P' => {
                    let kind = r.byte()?;
                    r.moving(kind, &mut c.near)?;
                    c.is_clear &= can_move(&c.near)
                }
                b'L' => c.table = Some(r.byte()?),
                b'S' | b'B' => {}
                _ if has_form => c.is_clear = false,
                _ => return None,
            }
            if !c.is_clear && has_form {
                return Some(c);
            }
        }
        r.at = behind
    }
    c.steps = r.at;
    Some(c)
}

fn can_move(near: &[Near]) -> bool {
    near.iter().all(|n| n.width > 0)
}

/// Whether the steps of an entry are all known, without one that names an address.
fn has_no_addresses(f: &File, from: u64, end: u64) -> bool {
    let mut r = Reader { f, at: from, table: 0 };
    while r.at < end {
        let Some(b) = r.byte() else {
            return false;
        };
        let known = match (b >> 6, b & 63) {
            (1 | 3, _) | (0, 0 | 10 | 11 | 0x2d) => Some(0),
            (0, n @ 2..=4) => r.num(1 << (n - 2)),
            (2, _) | (0, 6 | 7 | 8 | 13 | 14 | 0x13 | 0x2e) => r.long(false),
            (0, 5 | 9 | 12 | 0x11 | 0x12 | 0x14 | 0x15 | 0x2f) => r.long(false).and_then(|_| r.long(false)),
            // expressions with their length
            (0, k @ (15 | 0x10 | 0x16)) => {
                let register = if k == 15 { Some(0) } else { r.long(false) };
                let len = register.and_then(|_| r.long(false));
                r.at = r.at.saturating_add(len.unwrap_or(0));
                len
            }
            _ => None,
        };
        if known.is_none() {
            return false;
        }
    }
    r.at == end
}

/// Everything that a copy of the unwind data at another place needs. Nothing if there is something in
/// it that is not known, or that the loader changes.
pub fn read(f: &File) -> Option<Frames> {
    let table = f.segment(UNWIND).map(|s| s.at);
    let start = match table {
        Some(at) => entries_of(f, at)?,
        None => match section(f) {
            Some(s) => s.0,
            None => return Some(Frames::default()),
        },
    };
    let known_end = section(f).filter(|s| s.0 == start).map(|s| s.1);
    let mut out = Frames { start, end: start, ..Frames::default() };
    let mut commons: BTreeMap<u64, usize> = BTreeMap::new();
    let mut is_whole = false;
    for _ in 0..MANY {
        let at = out.end;
        if known_end.is_some_and(|e| at >= e) {
            is_whole = true;
            break;
        }
        let mut r = Reader { f, at, table: 0 };
        if r.num(4) == Some(0) {
            out.end = at + 4;
            is_whole = known_end.is_none();
            if is_whole {
                break;
            }
            continue;
        }
        r.at = at;
        let next = match entry(&mut r) {
            Some((from, next)) if from == at + 4 && known_end.is_none_or(|e| next <= e) => next,
            _ => break,
        };
        let content = r.at;
        let Some(back) = r.num(4) else { break };
        if back == 0 {
            let is_known = |c: &Common| c.is_clear && has_no_addresses(f, c.steps, next);
            let Some(c) = common(f, at).filter(is_known) else { break };
            commons.insert(at, out.commons.len());
            out.commons.push(c)
        } else {
            let Some(i) = commons.get(&content.wrapping_sub(back)) else { break };
            let Some(e) = range(&mut r, &out.commons[*i], *i, next) else { break };
            out.list.push(e)
        }
        out.end = next
    }
    // without a known end the table for searching tells whether anything is missing
    let listed = table.and_then(|at| searched(f, at));
    let found: BTreeSet<u64> = out.list.iter().map(|e| e.at).collect();
    let all_found = listed.as_ref().is_some_and(|l| l.iter().all(|x| found.contains(&x.1)));
    if !all_found && (listed.is_some() || !is_whole) {
        return None;
    }
    let inside = |at: u64| at >= start && at < out.end;
    let changes = f.relocs().iter().any(|r| inside(r.at)) || f.packed().into_iter().any(inside);
    (!changes).then_some(out)
}

/// The rest of the entry for a range of code, behind the distance to what it has in common with others.
fn range(r: &mut Reader, c: &Common, common: usize, next: u64) -> Option<Entry> {
    let (f, mut near) = (r.f, vec![]);
    let from = Reader { f, at: r.at, table: 0 }.pointer(c.form)?;
    let at = r.at - 8;
    // linkers leave entries with 0 for code that they left out
    let is_there = r.moving(c.form, &mut near)?;
    let place = r.at;
    let len = r.pointer(c.form & 15)?;
    let len = if is_there { len } else { 0 };
    let count = (place, (r.at - place) as u8);
    let mut handles = false;
    if let Some(kind) = c.table {
        let more = r.long(false)?;
        let behind = r.at.checked_add(more)?;
        handles = r.moving(kind, &mut near)?;
        r.at = behind
    }
    let good = r.at <= next && can_move(&near) && has_no_addresses(f, r.at, next);
    good.then_some(Entry { from, len, handles, common, at, size: next - at, near, count })
}
