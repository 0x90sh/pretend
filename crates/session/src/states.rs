//! Snapshots of a session, stored behind the record in its file so that it opens without a replay.
//! They are trusted, so they only count when this build wrote them on the same machine; any other
//! file is replayed.

use crate::brake;
use crate::session::Session;
use crate::timeline::Kept;
use hmac::{Hmac, KeyInit, Mac};
use pretend_keep::{pack, In, Out, State, Sum};
use pretend_os::Snap;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

const MARK: &[u8; 8] = b"\nstates1";
const LEAST: u64 = 100_000_000;
const ROOM: usize = 256 << 20;
const MOST: usize = 250 << 20;
const MOST_UNPACKED: usize = 2 << 30;

fn build() -> Option<Sum> {
    static ONE: OnceLock<Option<Sum>> = OnceLock::new();
    *ONE.get_or_init(|| {
        let mut s = Sum::default();
        s.add(&std::fs::read(std::env::current_exe().ok()?).ok()?);
        Some(s)
    })
}

fn sign(key: &str, record: &[u8], b: &[u8]) -> Option<Hmac<Sha256>> {
    let (mut h, s) = (Hmac::<Sha256>::new_from_slice(key.as_bytes()).ok()?, build()?);
    h.update(&s.0.to_le_bytes());
    h.update(&s.1.to_le_bytes());
    h.update(&(record.len() as u64).to_le_bytes());
    h.update(record);
    h.update(b);
    Some(h)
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
    match sign(key, record, &b).filter(|_| b.len() < MOST) {
        Some(h) => [MARK, &h.finalize().into_bytes()[..], &b].concat(),
        None => vec![],
    }
}

pub fn split(d: &[u8]) -> (&[u8], &[u8]) {
    d.split_at(d.iter().position(|b| *b == b'\n').unwrap_or(d.len()))
}

pub fn read(
    s: &Session,
    record: &[u8],
    d: &[u8],
    key: &str,
) -> Option<BTreeMap<u32, (BTreeMap<u64, Arc<Snap>>, Kept)>> {
    let (tag, b) = d.strip_prefix(MARK)?.split_at_checked(32)?;
    sign(key, record, b)?.verify_slice(tag).ok()?;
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
    let kept: BTreeMap<u32, Kept> = State::get(&mut i).ok()?;
    kept.into_iter().map(|(id, k)| Some((id, (snaps.remove(&id)?, k)))).collect()
}
