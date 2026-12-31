//! The log of a run, in order. It is part of the state, so every snapshot has its own.

use pretend_keep::Keep;
use std::borrow::Cow;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, Keep)]
pub enum Sure {
    Exact,
    /// The answer holds, but omits something the program could notice.
    Partial,
    /// Supplied by the user.
    Yours,
    /// Made up so that the run can continue.
    Guessed,
}

pub type Text = Cow<'static, str>;

#[derive(Clone, Debug, Keep)]
pub enum What {
    Call { name: Text, raw: [u64; 6], args: Box<str>, ret: u64, text: Box<str>, sure: Sure },
    Output { to: u8, from: u64, len: u64 },
    Module { name: Box<str>, base: u64, size: u64 },
    File { what: Text, path: Box<str> },
    Net { text: Box<str> },
    Fault { name: Text, at: u64, handled: bool },
    ThreadStart { id: u32, entry: u64 },
    ThreadEnd { id: u32, code: i64 },
    Process { text: Box<str> },
    OwnCode { page: u64 },
    Note { text: Box<str>, sure: Sure },
    End { text: Box<str> },
}

#[derive(Clone, Debug, Keep)]
pub struct Event {
    pub at: u64,
    /// The clock of the machine, in nanoseconds since 1970.
    pub time: u64,
    pub pid: u32,
    pub thread: u32,
    pub pc: u64,
    pub what: What,
}

impl What {
    pub fn sure(&self) -> Sure {
        match self {
            What::Call { sure, .. } | What::Note { sure, .. } => *sure,
            _ => Sure::Exact,
        }
    }
}

const FULL: usize = 64;
const KEEP: u32 = 1600;
const WEIGHT: u64 = 250;

#[derive(Keep)]
struct Chunk {
    prev: Option<Arc<Chunk>>,
    events: Arc<Vec<Arc<Event>>>,
    numbers: Vec<u64>,
}

#[derive(Clone, Default, Keep)]
struct Chain {
    end: Option<Arc<Chunk>>,
    len: u32,
}

impl Chain {
    fn push(&mut self, events: Arc<Vec<Arc<Event>>>) {
        self.push_with(events, vec![])
    }

    fn push_with(&mut self, events: Arc<Vec<Arc<Event>>>, numbers: Vec<u64>) {
        self.end = Some(Arc::new(Chunk { prev: self.end.take(), events, numbers }));
        self.len += 1
    }

    fn chunks(&self) -> Vec<&Chunk> {
        let mut v: Vec<&Chunk> = std::iter::successors(self.end.as_deref(), |c| c.prev.as_deref()).collect();
        v.reverse();
        v
    }
}

const RARE: u64 = 200_000;

/// An append-only list whose clones share their past. In a very long list the system calls in the
/// middle are dropped, all other events stay.
#[derive(Clone, Default, Keep)]
pub struct Log {
    first: Chain,
    gone: u64,
    kept: u64,
    rare: Chain,
    old: Chain,
    past: Chain,
    last: Arc<Vec<Arc<Event>>>,
    count: u64,
    pub calls: [u64; 4],
}

impl Log {
    pub fn push(&mut self, e: Event) {
        if let What::Call { sure, .. } = &e.what {
            self.calls[*sure as usize] += 1
        }
        Arc::make_mut(&mut self.last).push(Arc::new(e));
        self.count += 1;
        if self.last.len() >= FULL {
            let events = std::mem::take(&mut self.last);
            if self.first.len < KEEP {
                return self.first.push(events);
            }
            self.past.push(events);
            if self.past.len == KEEP {
                let old = std::mem::replace(&mut self.old, std::mem::take(&mut self.past));
                self.forget(old)
            }
        }
    }

    fn forget(&mut self, old: Chain) {
        let start = self.first.len as u64 * FULL as u64 + self.gone;
        self.gone += old.len as u64 * FULL as u64;
        let all = old.chunks().into_iter().flat_map(|c| c.events.iter()).zip(start..);
        let room = RARE.saturating_sub(self.kept) as usize;
        let (events, numbers): (Vec<_>, Vec<_>) =
            all.filter(|(e, _)| !matches!(e.what, What::Call { .. })).map(|(e, n)| (e.clone(), n)).take(room).unzip();
        if !events.is_empty() {
            self.kept += events.len() as u64;
            self.rare.push_with(Arc::new(events), numbers)
        }
    }

    pub fn own(&self, old: &Log) -> u64 {
        (self.count.saturating_sub(old.count) + FULL as u64).min(3 * KEEP as u64 * FULL as u64) * WEIGHT
    }

    pub fn len(&self) -> u64 {
        self.count
    }

    pub fn gone(&self) -> (u64, u64) {
        (self.gone - self.kept, self.first.len as u64 * FULL as u64)
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn since(&self, from: u64) -> impl Iterator<Item = &Event> {
        let start = self.first.len as u64 * FULL as u64;
        let head = if from < start { self.first.chunks() } else { vec![] };
        let head = head.into_iter().flat_map(|c| c.events.iter()).skip(from as usize);
        let rare = if from < start + self.gone { self.rare.chunks() } else { vec![] };
        let rare =
            rare.into_iter().flat_map(|c| c.events.iter().zip(&c.numbers)).filter(move |x| *x.1 >= from).map(|x| x.0);
        let from = from.min(self.count).saturating_sub(start + self.gone) as usize;
        let full = (self.old.len + self.past.len) as usize;
        let want = (full + 1).saturating_sub(from / FULL);
        let mut v = Vec::with_capacity(want);
        v.push(&self.last);
        for c in [&self.past, &self.old] {
            let mut c = &c.end;
            while let Some(x) = c.as_ref().filter(|_| v.len() < want) {
                v.push(&x.events);
                c = &x.prev;
            }
        }
        let tail = v.into_iter().rev().flat_map(|p| p.iter()).skip(from % FULL);
        head.chain(rare).chain(tail).map(|e| &**e)
    }

    pub fn last(&self) -> Option<&Event> {
        let full = [&self.past, &self.old, &self.first].into_iter().find_map(|c| c.end.as_ref()?.events.last());
        self.last.last().or(full).map(|e| &**e)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Event> {
        self.since(0)
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        // a long list must not be dropped by recursion
        let mut p = self.prev.take();
        while let Some(c) = p {
            match Arc::try_unwrap(c) {
                Ok(mut c) => p = c.prev.take(),
                Err(_) => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_shares_and_counts() {
        let mut l = Log::default();
        let ev = |at| Event { at, time: 0, pid: 1, thread: 1, pc: 0, what: What::OwnCode { page: at } };
        for i in 0..1000 {
            l.push(ev(i))
        }
        let old = l.clone();
        for i in 1000..100_000 {
            l.push(ev(i))
        }
        assert_eq!(old.len(), 1000);
        assert_eq!(old.iter().count(), 1000);
        assert!(l.since(700).map(|e| e.at).eq(700..100_000));
        assert_eq!(l.since(100_000).count(), 0);
        assert_eq!((l.last().unwrap().at, l.gone().0), (99_999, 0));
    }

    #[test]
    fn a_log_without_end_stays_small() {
        let mut l = Log::default();
        let call = || What::Call {
            name: "x".into(),
            text: "".into(),
            args: "".into(),
            raw: Default::default(),
            ret: 0,
            sure: Sure::Exact,
        };
        let ev = |at: u64| Event {
            at,
            time: 0,
            pid: 1,
            thread: 1,
            pc: 0,
            what: if at % 1000 == 7 { What::OwnCode { page: at } } else { call() },
        };
        for i in 0..1_000_000 {
            l.push(ev(i));
            let n = l.len();
            if i % 9973 == 0 {
                assert!(l.since(n - n.min(3)).map(|e| e.at).eq(n - n.min(3)..n));
            }
        }
        let (gone, first) = l.gone();
        let rare = l.kept;
        assert!(rare > 700 && gone > 0 && l.iter().count() as u64 == 1_000_000 - gone);
        assert!(l.iter().count() < 3 * KEEP as usize * FULL + rare as usize);
        let end = first + gone + rare;
        let kept = |from: u64| (from..end).filter(|n| n % 1000 == 7);
        assert!(l.since(10).map(|e| e.at).eq((10..first).chain(kept(first)).chain(end..1_000_000)));
        assert!(l.since(first + 5000).map(|e| e.at).eq(kept(first + 5000).chain(end..1_000_000)));
        assert!(l.since(end + 300).map(|e| e.at).eq(end + 300..1_000_000));
        assert_eq!(l.iter().filter(|e| !matches!(e.what, What::Call { .. })).count(), 1000);
    }
}
