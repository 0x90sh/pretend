//! What the Linux and Windows layers share: time, standard streams, pipes, files, network.

use crate::net::Net;
use crate::owner::Owner;
use crate::vfs::{Data, Vfs};
use pretend_keep::Keep;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

pub const SEC: u64 = 1_000_000_000;
/// Units of [`pretend_core::Cpu::tsc`], the only clock. Every other time is derived from it, also the time stamp
/// counter, which has the speed of the processor model.
pub const TSC_PER_NS: u64 = 3;

/// The virtual clock. It advances by one nanosecond per instruction, by more where a real processor
/// or system takes longer, and sleeping skips ahead.
#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Clock {
    pub start: u64,
    pub up: u64,
    pub skipped: u64,
    pub fixed: bool,
    pub shown: u64,
}

impl Default for Clock {
    fn default() -> Self {
        // 2026-03-02 09:14:27 UTC, after 41 minutes of uptime
        Clock { start: 1_772_442_867_318_204_600, up: 2_472 * SEC + 517_400_300, skipped: 0, fixed: false, shown: 0 }
    }
}

impl Clock {
    /// Moves the start beyond the newest file from outside. `make` warns about files from the
    /// future, and Python discards compiled modules whose source times have changed.
    pub fn after(&mut self, newest: u64) {
        const WEEK: u64 = 7 * 86_400 * SEC;
        if newest > self.start && !self.fixed {
            self.start += (newest - self.start).div_ceil(WEEK) * WEEK
        }
    }
}

#[derive(Clone, Default, Keep)]
pub struct Waiting {
    parts: VecDeque<Arc<Vec<u8>>>,
    skip: usize,
    len: usize,
}

impl Waiting {
    fn add(&mut self, b: Arc<Vec<u8>>) {
        if !b.is_empty() {
            self.len += b.len();
            self.parts.push_back(b)
        }
    }

    fn extend(&mut self, b: &[u8]) {
        match self.parts.back_mut().filter(|p| p.len() + b.len() <= 1 << 16).and_then(Arc::get_mut) {
            Some(p) => {
                p.extend(b);
                self.len += b.len()
            }
            None => self.add(Arc::new(b.to_vec())),
        }
    }

    fn pieces(&self) -> impl Iterator<Item = &[u8]> {
        self.parts.iter().enumerate().map(|(i, p)| &p[if i == 0 { self.skip } else { 0 }..])
    }

    fn front(&self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n.min(self.len));
        for p in self.pieces() {
            if v.len() == n {
                break;
            }
            v.extend(&p[..p.len().min(n - v.len())])
        }
        v
    }

    fn drop_front(&mut self, n: usize) {
        let n = n.min(self.len);
        self.skip += n;
        self.len -= n;
        while self.parts.front().is_some_and(|p| self.skip >= p.len()) {
            self.skip -= self.parts.pop_front().unwrap().len()
        }
        // a few remaining bytes must not keep a large chunk alive
        if let Some(p) = self.parts.front_mut().filter(|p| self.skip > p.len() / 2) {
            *p = Arc::new(p[self.skip..].to_vec());
            self.skip = 0
        }
    }

    fn split(&mut self, at: usize) -> Waiting {
        let (mut rest, mut from) = (Waiting::default(), 0);
        for p in std::mem::take(self).pieces() {
            let k = at.saturating_sub(from).min(p.len());
            self.add(Arc::new(p[..k].to_vec()));
            rest.add(Arc::new(p[k..].to_vec()));
            from += p.len()
        }
        rest
    }

    fn own(&self, old: Option<&Waiting>) -> u64 {
        let had: BTreeSet<_> = old.iter().flat_map(|o| &o.parts).map(Arc::as_ptr).collect();
        self.parts.iter().filter(|p| !had.contains(&Arc::as_ptr(p))).map(|p| p.capacity() as u64 + 40).sum()
    }
}

#[derive(Clone, Default, Keep)]
pub struct Pipe {
    pub buf: Arc<Waiting>,
    pub total: u64,
    pub readers: u32,
    pub writers: u32,
    pub cap: usize,
    pub full: bool,
    pub freed: u64,
    pub came: [u64; 2],
    pub packs: Arc<VecDeque<(u64, u64)>>,
}

impl Pipe {
    pub fn new() -> Pipe {
        Pipe { cap: 65536, ..Default::default() }
    }

    pub fn len(&self) -> usize {
        self.buf.len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn room(&self) -> usize {
        self.cap.saturating_sub(self.len())
    }

    pub fn push(&mut self, data: &[u8]) {
        Arc::make_mut(&mut self.buf).extend(data);
        self.total += data.len() as u64;
    }

    pub fn push_all(&mut self, data: Arc<Vec<u8>>) {
        self.total += data.len() as u64;
        Arc::make_mut(&mut self.buf).add(data)
    }

    pub fn pos(&self) -> u64 {
        self.total - self.len() as u64
    }

    pub fn peek(&self, n: usize) -> Vec<u8> {
        self.buf.front(n)
    }

    pub fn front(&self, n: usize) -> (usize, usize) {
        match self.packs.front() {
            Some((from, to)) if *from == self.pos() => (n.min((to - from) as usize), (to - from) as usize),
            Some((from, _)) => (n.min((from - self.pos()) as usize), n.min((from - self.pos()) as usize)),
            None => (n, n),
        }
    }

    pub fn cut(&mut self, n: usize) {
        if self.len() > n {
            self.total -= Arc::make_mut(&mut self.buf).split(n).len as u64
        }
    }

    pub fn take_out(&mut self, at: usize, n: usize) {
        let buf = Arc::make_mut(&mut self.buf);
        let mut rest = buf.split(at);
        rest.drop_front(n);
        rest.pieces().for_each(|p| buf.add(Arc::new(p.to_vec())));
        self.total -= n as u64
    }

    pub fn pull(&mut self, n: usize) -> Vec<u8> {
        let n = n.min(self.len());
        if self.packs.front().is_some_and(|p| p.0 == self.pos()) && n > 0 {
            Arc::make_mut(&mut self.packs).pop_front();
        }
        let v = self.buf.front(n);
        Arc::make_mut(&mut self.buf).drop_front(n);
        if self.full && self.room() >= self.cap / 3 {
            self.full = false;
            self.freed += 1;
        }
        v
    }
}

#[derive(Clone, Default, Keep)]
pub struct Input {
    pub data: Arc<Vec<u8>>,
    pub pos: u64,
    pub starved: bool,
}

type Piece<T> = Arc<BTreeMap<u32, T>>;
const PIECE: u32 = 64;

/// A numbered table that is cheap to clone. Numbers are never reused, and entries are in chunks, so
/// that a change after a clone copies little.
#[derive(Clone)]
pub struct Table<T> {
    pieces: Arc<BTreeMap<u32, Piece<T>>>,
    len: usize,
    next: u32,
}

impl<T> Default for Table<T> {
    fn default() -> Self {
        Table { pieces: Default::default(), len: 0, next: 1 }
    }
}

impl<T: pretend_keep::State + 'static> pretend_keep::State for Table<T> {
    fn put(&self, o: &mut pretend_keep::Out) {
        self.pieces.put(o);
        self.next.put(o)
    }

    fn get(i: &mut pretend_keep::In) -> Result<Self, pretend_keep::Bad> {
        let pieces: Arc<BTreeMap<u32, Piece<T>>> = pretend_keep::State::get(i)?;
        let len = pieces.values().map(|p| p.len()).sum();
        Ok(Table { pieces, len, next: pretend_keep::State::get(i)? })
    }
}

impl<T: Clone> Table<T> {
    pub fn add(&mut self, t: T) -> u32 {
        let id = self.next;
        self.next += 1;
        self.put(id, t);
        id
    }

    pub fn next(&self) -> u32 {
        self.next
    }

    pub fn put(&mut self, id: u32, t: T) {
        let piece = Arc::make_mut(&mut self.pieces).entry(id / PIECE).or_default();
        self.len += Arc::make_mut(piece).insert(id, t).is_none() as usize
    }

    pub fn get(&self, id: u32) -> Option<&T> {
        self.pieces.get(&(id / PIECE))?.get(&id)
    }

    pub fn get_mut(&mut self, id: u32) -> Option<&mut T> {
        self.get(id)?;
        Arc::make_mut(Arc::make_mut(&mut self.pieces).get_mut(&(id / PIECE))?).get_mut(&id)
    }

    pub fn remove(&mut self, id: u32) -> Option<T> {
        self.get(id)?;
        let pieces = Arc::make_mut(&mut self.pieces);
        let piece = Arc::make_mut(pieces.get_mut(&(id / PIECE))?);
        let t = piece.remove(&id);
        if piece.is_empty() {
            pieces.remove(&(id / PIECE));
        }
        self.len -= 1;
        t
    }

    pub fn iter(&self) -> impl Iterator<Item = (u32, &T)> {
        self.pieces.values().flat_map(|p| p.iter()).map(|(k, v)| (*k, v))
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn own(&self, old: &Table<T>) -> u64 {
        let own = |(k, p): (&u32, &Piece<T>)| {
            if old.pieces.get(k).is_some_and(|o| Arc::ptr_eq(o, p)) {
                0
            } else {
                p.len() as u64
            }
        };
        if self.same(old) {
            0
        } else {
            self.pieces.iter().map(own).sum()
        }
    }

    pub fn same(&self, old: &Table<T>) -> bool {
        Arc::ptr_eq(&self.pieces, &old.pieces)
    }

    pub fn changed(&self, old: &Table<T>) -> Vec<u32> {
        if self.same(old) {
            return vec![];
        }
        let mut at: Vec<u32> = self.pieces.keys().chain(old.pieces.keys()).copied().collect();
        at.sort();
        at.dedup();
        let mut out: Vec<u32> = vec![];
        for k in at {
            let (new, old) = (self.pieces.get(&k), old.pieces.get(&k));
            if !matches!((new, old), (Some(a), Some(b)) if Arc::ptr_eq(a, b)) {
                let start = out.len();
                out.extend([new, old].into_iter().flatten().flat_map(|p| p.keys()));
                out[start..].sort()
            }
        }
        out.dedup();
        out
    }

    pub fn go_on(&mut self, from: &Table<T>) {
        self.next = self.next.max(from.next)
    }
}

impl World {
    pub fn own(&self, old: &World) -> u64 {
        let mut n = self.files.own(&old.files) + self.net.conns.own(&old.net.conns) * 300;
        if self.pipes.own(&old.pipes) > 0 {
            for (i, p) in self.pipes.iter() {
                n += 200 + p.buf.own(old.pipes.get(i).map(|o| &*o.buf))
            }
        }
        n
    }
}

#[derive(Clone, Keep)]
pub struct World {
    pub me: Arc<Owner>,
    pub host: Arc<str>,
    pub cpu: Option<&'static str>,
    pub cores: Option<u32>,
    /// Installed memory in bytes.
    pub ram: Option<u64>,
    pub clock: Clock,
    /// How far from their usual place programs are loaded, in units of 64 KB.
    pub away: u64,
    /// Windows programs are loaded at the address in their header. Libraries are not.
    pub preferred: bool,
    pub files: Vfs,
    pub input: Input,
    pub out: [Data; 2],
    pub pipes: Table<Pipe>,
    pub net: Net,
}

impl World {
    /// A new pipe. Once there are very many, new ones get a small buffer, as on Linux.
    pub fn add_pipe(&mut self, mut p: Pipe) -> u32 {
        if self.pipes.len() >= 1024 {
            p.cap = p.cap.min(8192)
        }
        self.pipes.add(p)
    }

    pub fn new(fold: bool) -> World {
        World::of(Owner::usual(fold), fold)
    }

    pub fn of(me: Owner, fold: bool) -> World {
        World {
            host: me.host.as_str().into(),
            me: Arc::new(me),
            cpu: None,
            cores: None,
            ram: None,
            clock: Clock::default(),
            away: 0,
            preferred: false,
            files: Vfs::new(fold),
            input: Input::default(),
            out: Default::default(),
            pipes: Table::default(),
            net: Net::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_in_pieces() {
        let mut x = 0x1234_5678u64;
        let mut rnd = |n: usize| {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (x >> 33) as usize % n
        };
        let (mut p, mut row, mut kept) = (Pipe::new(), vec![], vec![]);
        for i in 0..20_000 {
            let n = rnd(if i % 50 == 0 { 100_000 } else { 300 });
            match rnd(8) {
                0..3 => {
                    let b: Vec<u8> = (0..n).map(|k| (i + k) as u8).collect();
                    if n % 2 == 0 {
                        p.push(&b)
                    } else {
                        p.push_all(Arc::new(b.clone()))
                    }
                    row.extend(b)
                }
                3..6 => {
                    assert_eq!(p.peek(n), row[..n.min(row.len())]);
                    let gone: Vec<u8> = row.drain(..n.min(row.len())).collect();
                    assert_eq!(p.pull(n), gone)
                }
                6 if !row.is_empty() => {
                    let at = rnd(row.len());
                    let n = n.min(row.len() - at);
                    row.drain(at..at + n);
                    p.take_out(at, n)
                }
                _ if row.len() > 200_000 => {
                    p.cut(1000);
                    row.truncate(1000)
                }
                _ => kept.push((p.clone(), row.clone())),
            }
            let takes = p.buf.own(None);
            assert!(p.len() == row.len() && takes <= 4 * row.len() as u64 + (1 << 18), "{takes} for {}", row.len());
        }
        assert!(kept.iter().all(|(p, row)| p.peek(usize::MAX) == *row) && kept.len() > 1000);
    }
}
