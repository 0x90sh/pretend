//! Snapshots of a session, stored behind the record in its file so that it opens without a replay.
//! They are trusted, so they only count when this build wrote them on the same machine; any other
//! file is replayed. The recovered functions come behind them in the same way. They are in blocks that are
//! signed one after the other, so a file that was cut off keeps those before.

use crate::brake;
use crate::clean::lift::packed::{News, Packed};
use crate::session::Session;
use crate::timeline;
use hmac::{Hmac, KeyInit, Mac};
use pretend_keep::{pack, In, Out, State, Sum};
use pretend_os::Snap;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

const MARK: &[u8; 8] = b"\nstates2";
const MARK_LIFTS: &[u8; 8] = b"\nlifted1";
const LEAST: u64 = 100_000_000;
const ROOM: usize = 256 << 20;
const MOST: usize = 250 << 20;
const MOST_UNPACKED: usize = 2 << 30;
/// Bytes of functions after which a block ends.
const BLOCK: usize = 1 << 20;

fn build() -> Option<Sum> {
    static ONE: OnceLock<Option<Sum>> = OnceLock::new();
    *ONE.get_or_init(|| {
        let mut s = Sum::default();
        s.add(&std::fs::read(std::env::current_exe().ok()?).ok()?);
        Some(s)
    })
}

/// What every signature begins with: the build and the record.
fn begin(key: &str, record: &[u8]) -> Option<Hmac<Sha256>> {
    let (mut h, s) = (Hmac::<Sha256>::new_from_slice(key.as_bytes()).ok()?, build()?);
    h.update(&s.0.to_le_bytes());
    h.update(&s.1.to_le_bytes());
    h.update(&(record.len() as u64).to_le_bytes());
    h.update(record);
    Some(h)
}

/// The signature of a part. What it is and the signature of the part before go into it, so parts cannot change places.
fn sign(begin: &Hmac<Sha256>, mark: &[u8; 8], before: &[u8], b: &[u8]) -> Hmac<Sha256> {
    let mut h = begin.clone();
    h.update(mark);
    h.update(&(before.len() as u64).to_le_bytes());
    h.update(before);
    h.update(b);
    h
}

/// A part with its signature, and the signature alone.
fn part(begin: &Hmac<Sha256>, mark: &[u8; 8], before: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let tag = sign(begin, mark, before, b).finalize().into_bytes().to_vec();
    ([mark, &(b.len() as u64).to_le_bytes()[..], &tag, b].concat(), tag)
}

/// Signature and content of the part that begins here, and what comes behind it.
fn next<'a>(d: &'a [u8], mark: &[u8; 8]) -> Option<(&'a [u8], &'a [u8], &'a [u8])> {
    let (len, d) = d.strip_prefix(mark)?.split_at_checked(8)?;
    let (tag, d) = d.split_at_checked(32)?;
    let (b, rest) = d.split_at_checked(usize::try_from(u64::from_le_bytes(len.try_into().ok()?)).ok()?)?;
    Some((tag, b, rest))
}

fn first(s: &Session) -> &Snap {
    s.line.branch(0).snaps.values().next().unwrap()
}

pub fn write(s: &Session, record: &[u8], key: &str) -> Vec<u8> {
    if s.line.branches.values().map(|b| b.end - b.first()).sum::<u64>() < LEAST {
        return vec![];
    }
    let (mut o, start) = Out::after(first(s));
    (start.sum.0, start.sum.1).put(&mut o);
    let mut all: Vec<(bool, u64, u32, &Arc<Snap>)> = vec![];
    for b in s.line.branches.values() {
        let last = *b.snaps.keys().next_back().unwrap();
        all.extend(b.snaps.iter().map(|(at, x)| (*at == last || *at == b.first(), *at, b.id, x)))
    }
    all.sort_by_key(|x| std::cmp::Reverse((x.0, x.1)));
    for (needed, at, id, x) in all {
        if needed || o.len() < ROOM {
            true.put(&mut o);
            (id, at, x.clone()).put(&mut o)
        }
        if o.len() > MOST_UNPACKED {
            return vec![];
        }
    }
    false.put(&mut o);
    s.line.branches.values().map(|b| (b.id, b.kept())).collect::<BTreeMap<_, _>>().put(&mut o);
    let b = pack::pack(&o.done());
    Some(b)
        .filter(|b| b.len() < MOST)
        .and_then(|b| Some(part(&begin(key, record)?, MARK, &[], &b).0))
        .unwrap_or_default()
}

/// Writes recovered functions in blocks behind the record, and later only what is new since then.
pub struct Blocks {
    begin: Hmac<Sha256>,
    start: (u64, u64),
    before: Vec<u8>,
    written: BTreeMap<u64, Packed>,
}

impl Blocks {
    pub fn new(s: &Session, record: &[u8], key: &str) -> Option<Blocks> {
        let start = Out::after(first(s)).1.sum;
        Some(Blocks { begin: begin(key, record)?, start: (start.0, start.1), before: vec![], written: BTreeMap::new() })
    }

    /// The blocks with everything that differs from what was written before.
    pub fn next(&mut self, all: BTreeMap<u64, Packed>) -> Vec<u8> {
        let gone = self.written.keys().filter(|at| !all.contains_key(at)).map(|at| (*at, News::Gone));
        let new = all.iter().filter_map(|(at, p)| Some((*at, p.news(self.written.get(at))?)));
        let (mut out, mut list, mut n) = (vec![], vec![], 0);
        for x in gone.chain(new) {
            n += x.1.len();
            list.push(x);
            if n >= BLOCK {
                out.extend(block(&self.begin, self.start, &mut self.before, std::mem::take(&mut list)));
                n = 0
            }
        }
        if !list.is_empty() {
            out.extend(block(&self.begin, self.start, &mut self.before, list))
        }
        self.written = all;
        out
    }
}

fn block(begin: &Hmac<Sha256>, start: (u64, u64), before: &mut Vec<u8>, list: Vec<(u64, News)>) -> Vec<u8> {
    let mut o = Out::default();
    (start, list).put(&mut o);
    let (b, tag) = part(begin, MARK_LIFTS, before, &o.done());
    *before = tag;
    b
}

/// What the blocks say, up to the first one that is not signed by this build on this computer, and whether that was
/// all of them.
pub fn read_lifts(s: &Session, record: &[u8], mut d: &[u8], key: &str) -> (Vec<(u64, News)>, bool) {
    let Some(begin) = begin(key, record) else { return (vec![], false) };
    let (mut all, mut before) = (vec![], &[][..]);
    let start = Out::after(first(s)).1.sum;
    while let Some((tag, b, rest)) = next(d, MARK_LIFTS) {
        if sign(&begin, MARK_LIFTS, before, b).verify_slice(tag).is_err() {
            break;
        }
        let mut i = In::plain(b);
        match <((u64, u64), Vec<(u64, News)>)>::get(&mut i) {
            Ok((of, new)) if of == (start.0, start.1) => all.extend(new),
            _ => break,
        }
        (before, d) = (tag, rest)
    }
    (all, d.is_empty())
}

/// The snapshots and the recovered functions.
pub fn parts(d: &[u8]) -> (&[u8], &[u8]) {
    let n = next(d, MARK).map_or(if d.starts_with(MARK_LIFTS) { 0 } else { d.len() }, |x| d.len() - x.2.len());
    d.split_at(n)
}

pub fn split(d: &[u8]) -> (&[u8], &[u8]) {
    d.split_at(d.iter().position(|b| *b == b'\n').unwrap_or(d.len()))
}

pub fn read(
    s: &Session,
    record: &[u8],
    d: &[u8],
    key: &str,
) -> Option<BTreeMap<u32, (BTreeMap<u64, Arc<Snap>>, timeline::Kept)>> {
    let (tag, b, _) = next(d, MARK)?;
    sign(&begin(key, record)?, MARK, &[], b).verify_slice(tag).ok()?;
    // the bytes and the snapshots made of them need memory at the same time
    let room = (brake::spare() / 2).min(MOST_UNPACKED as u64) as usize;
    let b = pack::unpack(b, room).ok()?;
    let start = Out::after(first(s)).1;
    let sum = start.sum;
    let mut i = In::new(&b, start);
    if <(u64, u64)>::get(&mut i).ok()? != (sum.0, sum.1) {
        return None;
    }
    let mut snaps: BTreeMap<u32, BTreeMap<u64, Arc<Snap>>> = BTreeMap::new();
    while bool::get(&mut i).ok()? {
        let (id, at, x) = <(u32, u64, Arc<Snap>)>::get(&mut i).ok()?;
        snaps.entry(id).or_default().insert(at, x);
    }
    let kept: BTreeMap<u32, timeline::Kept> = State::get(&mut i).ok()?;
    kept.into_iter().map(|(id, k)| Some((id, (snaps.remove(&id)?, k)))).collect()
}
