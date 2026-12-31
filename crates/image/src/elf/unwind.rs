//! Unwind data for new code, in one piece with that of the code that stays: debuggers and most other
//! tools read only one section with it.

use super::file::File;
use super::frames::{Frames, Near};
use crate::piece::{put, put32};

/// Bytes of one step: a place in the code, what changes, a register, and a distance.
const STEP: usize = 10;
/// Forms of addresses with 32 bits and a sign: relative to the field, and to the table for searching.
const NEAR: u8 = 0x1b;
const IN_TABLE: u8 = 0x3b;
/// Form of a number with 32 bits.
const NUMBER: u8 = 3;
const STACK: u8 = 4;

/// New code at its place, and the steps that lead from it to its caller.
pub struct Code<'a> {
    pub at: u64,
    pub len: u32,
    pub steps: &'a [u8],
}

pub struct Built {
    /// The entries and the table for searching.
    pub bytes: Vec<u8>,
    /// Address and length of both.
    pub frames: (u64, u64),
    pub table: (u64, u64),
}

/// Number of a general register in unwind data and symbols.
pub fn register(n: u8, wide: bool) -> u8 {
    const WIDE: [u8; 8] = [0, 2, 1, 3, 7, 6, 4, 5];
    match n {
        0..8 if wide => WIDE[n as usize],
        n => n,
    }
}

pub fn long(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7
    }
    out.push(v as u8)
}

pub fn signed(out: &mut Vec<u8>, mut v: i64) {
    while !(-0x40..0x40).contains(&v) {
        out.push(v as u8 | 0x80);
        v >>= 7
    }
    out.push(v as u8 & 0x7f)
}

/// The steps in the form of unwind data. Nothing if they are not the description of such code.
fn program(steps: &[u8], len: u32, wide: bool) -> Option<Vec<u8>> {
    let (steps, rest) = steps.as_chunks::<STEP>();
    if steps.is_empty() || !rest.is_empty() {
        return None;
    }
    let (word, count) = if wide { (8, 16) } else { (4, 8) };
    let (mut base, mut far, mut place, mut out) = (STACK, word, 0, vec![]);
    for [a, b, c, d, kind, r, e, f, g, h] in steps {
        let at = u32::from_le_bytes([*a, *b, *c, *d]);
        let n = u64::try_from(i32::from_le_bytes([*e, *f, *g, *h])).ok()?;
        if at < place || at >= len || *r >= count {
            return None;
        }
        match at - place {
            0 => {}
            d @ 1..0x40 => out.push(0x40 | d as u8),
            d @ 0x40..0x100 => out.extend([2, d as u8]),
            d @ 0x100..0x1_0000 => out.extend([3, d as u8, (d >> 8) as u8]),
            d => {
                out.push(4);
                out.extend(d.to_le_bytes())
            }
        }
        let own = register(*r, wide);
        match *kind {
            0 => {
                match (*r == base, n == far) {
                    (true, true) => {}
                    (true, false) => out.push(14),
                    (false, true) => out.extend([13, own]),
                    (false, false) => out.extend([12, own]),
                }
                if n != far {
                    long(&mut out, n)
                }
                (base, far) = (*r, n)
            }
            1 if n > 0 && n.is_multiple_of(word) => {
                out.push(0x80 | own);
                long(&mut out, n / word)
            }
            2 => out.push(0xc0 | own),
            _ => return None,
        }
        place = at
    }
    Some(out)
}

/// Bytes of the table for searching.
pub fn table_size(rows: u64) -> u64 {
    12 + 8 * rows
}

pub fn is_known(steps: &[u8], len: u32, wide: bool) -> bool {
    program(steps, len, wide).is_some()
}

/// An entry with its length, filled up with steps that do nothing.
fn entry(out: &mut Vec<u8>, content: &[&[u8]], word: usize) {
    let content = content.concat();
    let size = (content.len() + 4).next_multiple_of(word);
    let at = out.len();
    out.extend((size as u32 - 4).to_le_bytes());
    out.extend(content);
    out.resize(at + size, 0)
}

/// A distance with 32 bits, if it fits.
fn distance(f: &File, to: u64, from: u64) -> Option<[u8; 4]> {
    f.reaches(from, to).then(|| (to.wrapping_sub(from) as u32).to_le_bytes())
}

/// Copies an entry to the end of `out`, which is for `at`. Its fields lead to the same addresses.
fn copy(f: &File, out: &mut Vec<u8>, at: u64, (from, size): (u64, u64), near: &[Near]) -> Option<()> {
    let start = out.len();
    out.extend(f.slice(from, size)?);
    for x in near {
        let (offset, width) = ((x.at - from) as usize, x.width as usize);
        let mut old = [0; 8];
        old[..width].copy_from_slice(out.get(start + offset..start + offset + width)?);
        let unused = 64 - 8 * width as u32;
        let old = (i64::from_le_bytes(old) << unused) >> unused;
        // the target stays, the field moves
        let new = old.wrapping_add(x.at.wrapping_sub(at + (start + offset) as u64) as i64);
        let fits = !f.wide && width >= 4 || (new << unused) >> unused == new;
        if !fits || !put(out, start + offset, &new.to_le_bytes()[..width]) {
            return None;
        }
    }
    Some(())
}

/// The unwind data for `at`: the old entries with the lengths that `keep` gives them, and those of new
/// code. Nothing if a distance does not fit.
pub fn build(f: &File, old: &Frames, at: u64, keep: impl Fn(usize) -> Option<u64>, new: &[Code]) -> Option<Built> {
    let (word, wide) = (f.w() as usize, f.wide);
    let mut b = vec![];
    let mut rows = vec![];
    let mut places: Vec<Option<usize>> = vec![None; old.commons.len()];
    for (i, e) in old.list.iter().enumerate() {
        let Some(len) = keep(i) else { continue };
        let common = match places[e.common] {
            Some(o) => o,
            None => {
                let (o, c) = (b.len(), &old.commons[e.common]);
                copy(f, &mut b, at, (c.at, c.size), &c.near)?;
                places[e.common] = Some(o);
                o
            }
        };
        let o = b.len();
        copy(f, &mut b, at, (e.at, e.size), &e.near)?;
        put32(&mut b, o + 4, (o + 4 - common) as u32);
        if len != e.len {
            let (field, width) = e.count;
            put(&mut b, o + (field - e.at) as usize, &len.to_le_bytes()[..width.min(8) as usize]);
        }
        rows.push((e.from, at + o as u64))
    }
    if !new.is_empty() {
        let common = b.len();
        let (stack, back) = (register(STACK, wide), if wide { 16 } else { 8 });
        // the address to return to is right below the stack pointer of the caller
        let start = [12, stack, word as u8, 0x80 | back, 1];
        let size = (word as u8).wrapping_neg() & 0x7f;
        entry(&mut b, &[&[0, 0, 0, 0, 1], b"zR\0", &[1, size, back, 1, NEAR], &start], word);
        for x in new {
            let o = b.len();
            let from = distance(f, x.at, at + o as u64 + 8)?;
            let content = [&((o + 4 - common) as u32).to_le_bytes()[..], &from, &x.len.to_le_bytes(), &[0]].concat();
            entry(&mut b, &[&content, &program(x.steps, x.len, wide)?], word);
            rows.push((x.at, at + o as u64))
        }
    }
    b.extend([0; 4]);
    let frames = (at, b.len() as u64);
    b.resize(b.len().next_multiple_of(4), 0);

    let table = at + b.len() as u64;
    rows.sort_unstable();
    rows.dedup_by_key(|r| r.0);
    b.extend([1, NEAR, NUMBER, IN_TABLE]);
    b.extend(distance(f, at, table + 4)?);
    b.extend((rows.len() as u32).to_le_bytes());
    for (from, entry) in rows {
        b.extend(distance(f, from, table)?);
        b.extend(distance(f, entry, table)?)
    }
    let size = at + b.len() as u64 - table;
    Some(Built { bytes: b, frames, table: (table, size) })
}
