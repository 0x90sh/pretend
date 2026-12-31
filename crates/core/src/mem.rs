//! Guest memory: a copy-on-write tree of 4 KB pages and a map of regions. A snapshot is a clone of
//! [`Mem`], and pages exist only once they are touched, so large reservations and mapped files cost
//! nothing.

use crate::cuts::Cut;
use crate::file::File;
use pretend_keep::{Bad, In, Keep, Out, State};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

pub const PAGE: u64 = 4096;
const PG: usize = 4096;
pub const TOP: u64 = 1 << 47;
/// Start of the system half, whose memory all processes share; see [`Mem::take_shared`].
pub const HIGH: u64 = 1 << 63;

pub const R: u8 = 1;
pub const W: u8 = 2;
pub const X: u8 = 4;
pub const GUARD: u8 = 8;
pub const RESERVED: u8 = 16;

#[derive(Clone, Keep)]
#[repr(C, align(64))]
pub struct Page(pub [u8; PG]);

static ZERO: Page = Page([0; PG]);

/// Bit of a stamp: the page was only read since then and still shows its file.
const READ: u32 = 1 << 31;

#[derive(Clone, Keep)]
struct Leaf {
    p: [Option<Arc<Page>>; 64],
    prot: [u8; 64],
    stamp: [u32; 64],
    written: u64,
}

impl Leaf {
    /// Whether the page existed at the stamp `born`, so that another memory may hold it as well.
    fn is_older(&self, i: usize, born: u32) -> bool {
        self.stamp[i] & !READ < born
    }
}

#[derive(Clone, Keep)]
enum Node {
    Inner([Option<Arc<Node>>; 64]),
    Leaf(Leaf),
}

impl Node {
    fn count(&self) -> u64 {
        match self {
            Node::Leaf(l) => l.p.iter().flatten().count() as u64,
            Node::Inner(x) => x.iter().flatten().map(|n| n.count()).sum(),
        }
    }
}

fn pages_of(t: &Option<Arc<BTreeMap<u64, Arc<Node>>>>) -> u64 {
    t.iter().flat_map(|t| t.values()).map(|n| n.count()).sum()
}

fn empty(level: u32) -> Arc<Node> {
    Arc::new(if level == 0 {
        Node::Leaf(Leaf { p: [const { None }; 64], prot: [0; 64], stamp: [0; 64], written: 0 })
    } else {
        Node::Inner([const { None }; 64])
    })
}

const LEVELS: u32 = 6;

#[derive(Clone, Keep)]
pub(crate) struct Tree(Arc<Node>, Option<Arc<BTreeMap<u64, Arc<Node>>>>);

impl Tree {
    pub(crate) fn new() -> Tree {
        Tree(empty(LEVELS - 1), None)
    }

    fn roots(&self) -> impl Iterator<Item = (u64, &Arc<Node>)> {
        std::iter::once((0, &self.0)).chain(self.1.iter().flat_map(|m| m.iter().map(|(h, n)| (h << (6 * LEVELS), n))))
    }

    #[inline]
    fn leaf(&self, vpn: u64) -> Option<&Leaf> {
        let mut n = match vpn >> (6 * LEVELS) {
            0 => &self.0,
            high => self.1.as_ref()?.get(&high)?,
        };
        for level in (0..LEVELS).rev() {
            match &**n {
                Node::Inner(x) => n = x[(vpn >> (6 * level) & 63) as usize].as_ref()?,
                Node::Leaf(l) => return Some(l),
            }
        }
        None
    }

    fn leaf_mut(&mut self, vpn: u64) -> &mut Leaf {
        let mut n = match vpn >> (6 * LEVELS) {
            0 => &mut self.0,
            high => Arc::make_mut(self.1.get_or_insert_default()).entry(high).or_insert_with(|| empty(LEVELS - 1)),
        };
        for level in (0..LEVELS).rev() {
            match Arc::make_mut(n) {
                Node::Inner(x) => n = x[(vpn >> (6 * level) & 63) as usize].get_or_insert_with(|| empty(level - 1)),
                Node::Leaf(l) => return l,
            }
        }
        unreachable!()
    }

    fn leaves(&self, from: u64, to: u64, f: &mut dyn FnMut(u64, &Leaf)) {
        fn go(n: &Node, level: u32, base: u64, from: u64, to: u64, f: &mut dyn FnMut(u64, &Leaf)) {
            match n {
                Node::Leaf(l) => f(base, l),
                Node::Inner(x) => {
                    for (i, c) in x.iter().enumerate() {
                        let b = base + ((i as u64) << (6 * level));
                        if let Some(c) = c {
                            if b < to && b + (1 << (6 * level)) > from {
                                go(c, level - 1, b, from, to, f)
                            }
                        }
                    }
                }
            }
        }
        for (base, n) in self.roots() {
            go(n, LEVELS - 1, base, from, to, f)
        }
    }

    pub(crate) fn page(&self, vpn: u64) -> Option<&Page> {
        self.leaf(vpn)?.p[(vpn % 64) as usize].as_deref()
    }

    pub(crate) fn next(&self, from: u64, to: u64) -> Option<u64> {
        fn go(n: &Node, level: u32, base: u64, from: u64, to: u64) -> Option<u64> {
            let good = |i: usize| {
                let b = base + ((i as u64) << (6 * level));
                (b < to && b + (1 << (6 * level)) > from).then_some(b)
            };
            match n {
                Node::Leaf(l) => (0..64).filter(|i| l.p[*i].is_some()).find_map(good),
                Node::Inner(x) => (0..64).find_map(|i| go(x[i].as_ref()?, level - 1, good(i)?, from, to)),
            }
        }
        self.roots().find_map(|(base, n)| go(n, LEVELS - 1, base, from, to))
    }
}

#[derive(Clone)]
pub enum Back {
    Zero,
    File(File),
    Shared(u32),
    Device(u32),
    Host(usize),
    /// Bytes of an object, where every access by the program asks the host first, as for a device.
    Veil(u32),
}

/// Written by hand, so that a saved state cannot name memory of this process.
impl State for Back {
    fn put(&self, o: &mut Out) {
        match self {
            Back::Zero => o.count(0),
            Back::File(f) => {
                o.count(1);
                f.put(o)
            }
            Back::Shared(n) => (2usize, *n).put(o),
            Back::Device(n) => (3usize, *n).put(o),
            Back::Host(_) => o.count(4),
            Back::Veil(n) => (5usize, *n).put(o),
        }
    }

    fn get(i: &mut In) -> Result<Back, Bad> {
        Ok(match i.count()? {
            0 => Back::Zero,
            1 => Back::File(State::get(i)?),
            2 => Back::Shared(State::get(i)?),
            3 => Back::Device(State::get(i)?),
            5 => Back::Veil(State::get(i)?),
            _ => return Err(Bad),
        })
    }
}

#[derive(Clone, Keep)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub prot: u8,
    pub back: Back,
    pub off: u64,
    pub tag: u32,
    pub base: u64,
}

impl Region {
    /// The place of an address in the file or object. It is behind the end of everything instead of
    /// starting again at 0.
    pub fn offset(&self, at: u64) -> u64 {
        self.off.saturating_add(at - self.start)
    }
}

#[derive(Clone, Keep)]
struct Obj {
    tree: Tree,
    back: Option<File>,
    size: u64,
    own: bool,
}

impl Obj {
    fn has(&self, idx: u64) -> bool {
        idx < self.size.div_ceil(PAGE).min(OBJ_PAGES)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    Unmapped,
    Denied,
    Guard,
    NonCanonical,
    Limit,
    PastEnd,
    Missing,
    Refused,
    Device,
}

pub type Key = u64;
pub const SHARED_KEY: u64 = 1 << 63;
const OBJ_PAGES: u64 = 1 << 36;
pub fn shared_key(obj: u32, idx: u64) -> Key {
    const _: () = assert!(OBJ_PAGES << 27 == SHARED_KEY);
    SHARED_KEY | (obj as u64 & ((1 << 27) - 1)) << 36 | idx.min(OBJ_PAGES - 1)
}

#[derive(Clone, Keep)]
pub struct Mem {
    tree: Tree,
    regions: Arc<BTreeMap<u64, Region>>,
    objs: Arc<BTreeMap<u32, Obj>>,
    dirty: Vec<Key>,
    stamp: u32,
    pub pages: u64,
    shared: u64,
    copies: u64,
    base: u64,
    born: u32,
    pub max_pages: u64,
    pub full: bool,
    /// Pointers to pages that a processor keeps may be out of date.
    pub moved: bool,
    /// The processor uses page tables, so another address may show the same private page.
    pub(crate) aliased: bool,
    /// The private page that was replaced last, if other addresses may still show it.
    pub(crate) replaced: usize,
    counted: Arc<BTreeMap<u64, Counted>>,
    pub wide: bool,
    pub guarded: bool,
    pub(crate) cuts: Arc<BTreeMap<u64, Vec<Cut>>>,
}

#[derive(Clone, Keep)]
struct Counted {
    end: u64,
    written: BTreeSet<u64>,
    /// Pages that were ever used. The first use counts as a write even if it only reads, because the
    /// system creates the page then.
    used: BTreeSet<u64>,
}

impl Default for Mem {
    fn default() -> Self {
        Mem::new()
    }
}

fn is_past(f: &File, off: u64) -> bool {
    off / PAGE >= f.len().div_ceil(PAGE)
}

fn from_file(f: &File, off: u64) -> Page {
    let mut p = Page([0; PG]);
    let s = f.page(off);
    p.0[..s.len()].copy_from_slice(s);
    p
}

impl Mem {
    pub fn new() -> Mem {
        Mem {
            tree: Tree::new(),
            regions: Arc::new(BTreeMap::new()),
            objs: Arc::new(BTreeMap::new()),
            dirty: Vec::new(),
            stamp: 1,
            pages: 0,
            shared: 0,
            copies: 0,
            base: 0,
            born: 0,
            max_pages: 2 << 18, // 2 GB
            full: false,
            moved: false,
            aliased: false,
            replaced: 0,
            counted: Default::default(),
            wide: false,
            guarded: false,
            cuts: Default::default(),
        }
    }

    fn hole(&self, vpn: u64) -> bool {
        vpn >= TOP / PAGE && !self.wide
    }

    /// Takes the shared objects and the system half over from the memory of the process that ran
    /// before; there is only one of each.
    pub fn take_shared(&mut self, from: &mut Mem) {
        self.objs = std::mem::take(&mut from.objs);
        self.shared = std::mem::take(&mut from.shared);
        self.stamp = self.stamp.max(from.stamp);
        if !from.guarded {
            return;
        }
        (self.guarded, self.wide) = (true, true);
        if from.regions.range(HIGH..).next().is_some() {
            let mut high = Arc::make_mut(&mut from.regions).split_off(&HIGH);
            Arc::make_mut(&mut self.regions).append(&mut high)
        }
        let trees = from.tree.1.take();
        let more = pages_of(&trees);
        self.tree.1 = trees;
        from.pages -= more;
        self.pages += more
    }

    fn next_stamp(&mut self) {
        self.stamp = ((self.stamp + 1) & !READ).max(1)
    }

    pub fn fork(&mut self) -> Mem {
        self.next_stamp();
        self.born = self.stamp;
        let mut m = self.clone();
        m.dirty = vec![];
        (m.objs, m.shared) = Default::default();
        if m.guarded {
            m.pages -= pages_of(&m.tree.1.take());
            Arc::make_mut(&mut m.regions).split_off(&HIGH);
        }
        (m.copies, m.base) = (0, m.pages);
        m
    }

    pub fn own(&self) -> u64 {
        (self.pages + self.copies).saturating_sub(self.base)
    }

    pub fn share(&mut self, most: u64, others: u64) {
        self.max_pages = most.saturating_sub(others).saturating_add(self.base)
    }

    pub fn alone(&mut self) {
        (self.copies, self.base, self.born) = (0, 0, 0)
    }

    pub fn recount(&mut self, seen: &mut HashSet<usize>) -> u64 {
        let mut own = 0;
        self.tree.leaves(0, u64::MAX, &mut |_, l| {
            own += l.p.iter().flatten().filter(|p| seen.insert(Arc::as_ptr(p) as usize)).count() as u64
        });
        (self.copies, self.base, self.born) = (0, self.pages.saturating_sub(own), self.stamp);
        own + self.shared
    }

    pub fn lists(&self, old: &Mem) -> u64 {
        let regions = if Arc::ptr_eq(&self.regions, &old.regions) { 0 } else { self.regions.len() };
        let objs = if Arc::ptr_eq(&self.objs, &old.objs) { 0 } else { self.objs.len() };
        500 + 110 * (regions + objs) as u64
    }

    pub fn parts(&self) -> usize {
        self.regions.len()
    }

    pub fn free(&self) -> u64 {
        self.max_pages.saturating_sub(self.pages + self.copies + self.shared)
    }

    /// Lowers the limit so that at most so many pages can still be used.
    pub fn leave(&mut self, pages: u64) {
        self.max_pages -= self.free().saturating_sub(pages)
    }

    fn room(&mut self) -> Result<(), Why> {
        if self.pages + self.copies + self.shared < self.max_pages {
            return Ok(());
        }
        self.full = true;
        Err(Why::Limit)
    }

    pub fn cut(&mut self) -> Vec<Key> {
        self.next_stamp();
        let mut d = std::mem::take(&mut self.dirty);
        d.sort_unstable();
        d.dedup();
        d
    }

    pub fn same_map(&self, m: &Mem) -> bool {
        let one = Arc::ptr_eq(&self.regions, &m.regions)
            && Arc::ptr_eq(&self.counted, &m.counted)
            && Arc::ptr_eq(&self.cuts, &m.cuts);
        let sizes = |(k, o): (&u32, &Obj)| (*k, o.size);
        one && (Arc::ptr_eq(&self.objs, &m.objs) || self.objs.iter().map(sizes).eq(m.objs.iter().map(sizes)))
    }

    pub fn dirty(&self) -> &[Key] {
        &self.dirty
    }

    /// Tracks which pages of this range are written. The caller must drop cached pointers, as for
    /// [`Mem::forget_writes`].
    pub fn count_writes(&mut self, start: u64, len: u64) {
        Arc::make_mut(&mut self.counted).insert(
            start,
            Counted { end: Self::end(start, len), written: Default::default(), used: Default::default() },
        );
    }

    pub fn writes(&self, start: u64, end: u64, most: usize) -> Option<Vec<u64>> {
        let (_, c) = self.counted.range(..=start).next_back()?;
        (end <= c.end).then(|| c.written.range(start / PAGE..end.div_ceil(PAGE)).take(most).map(|p| p * PAGE).collect())
    }

    pub fn forget_writes(&mut self, pages: impl Iterator<Item = u64>) {
        let counted = Arc::make_mut(&mut self.counted);
        for at in pages {
            if let Some((_, c)) = counted.range_mut(..=at).next_back() {
                c.written.remove(&(at / PAGE));
            }
        }
    }

    fn count(&mut self, vpn: u64, write: bool) {
        let at = vpn * PAGE;
        let news = |c: &Counted| at < c.end && !if write { &c.written } else { &c.used }.contains(&vpn);
        if self.counted.range(..=at).next_back().is_some_and(|(_, c)| news(c)) {
            if let Some((_, c)) = Arc::make_mut(&mut self.counted).range_mut(..=at).next_back() {
                c.written.insert(vpn);
                c.used.insert(vpn);
            }
        }
    }

    pub fn regions(&self) -> impl Iterator<Item = &Region> {
        self.regions.values()
    }

    pub fn region(&self, at: u64) -> Option<&Region> {
        self.regions.range(..=at).next_back().map(|(_, r)| r).filter(|r| at < r.end)
    }

    pub fn region_from(&self, at: u64) -> Option<&Region> {
        self.region(at).or_else(|| self.regions.range(at..).next().map(|(_, r)| r))
    }

    pub fn is_free(&self, at: u64, len: u64) -> bool {
        self.region_from(at).is_none_or(|r| r.start >= at.saturating_add(len))
    }

    pub fn find_free(&self, from: u64, to: u64, len: u64, align: u64) -> Option<u64> {
        let mut at = from.checked_next_multiple_of(align)?;
        while at.checked_add(len)? <= to {
            match self.region_from(at) {
                Some(r) if r.start < at + len => at = r.end.checked_next_multiple_of(align)?,
                _ => return Some(at),
            }
        }
        None
    }

    pub fn find_free_down(&self, from: u64, to: u64, len: u64, align: u64) -> Option<u64> {
        let mut at = to.checked_sub(len)? / align * align;
        while at >= from {
            match self.region_from(at) {
                Some(r) if r.start < at + len => at = r.start.checked_sub(len)? / align * align,
                _ => return Some(at),
            }
        }
        None
    }

    fn split(m: &mut BTreeMap<u64, Region>, at: u64) {
        let Some((_, r)) = m.range_mut(..at).next_back() else { return };
        if at < r.end {
            let mut hi = r.clone();
            hi.off = r.offset(at);
            hi.start = at;
            r.end = at;
            m.insert(at, hi);
        }
    }

    /// Merges equal neighbors, so that a program that toggles protections does not fragment the
    /// map.
    fn join(m: &mut BTreeMap<u64, Region>, start: u64, end: u64) {
        let same = |a: &Region, b: &Region| {
            let back = match (&a.back, &b.back) {
                (Back::Zero, Back::Zero) => return true,
                (Back::File(x), Back::File(y)) => x.is(y),
                (Back::Shared(x), Back::Shared(y))
                | (Back::Device(x), Back::Device(y))
                | (Back::Veil(x), Back::Veil(y)) => x == y,
                (Back::Host(x), Back::Host(y)) => x == y,
                _ => false,
            };
            back && a.offset(b.start) == b.off
        };
        let from = m.range(..start).next_back().map_or(start, |r| *r.0);
        let keys: Vec<u64> = m.range(from..=end).map(|r| *r.0).collect();
        let mut last = None;
        for k in keys {
            if let Some((a, b)) = last.and_then(|l| Some((m.get(&l)?, m.get(&k)?))) {
                if a.end == b.start && (a.prot, a.tag, a.base) == (b.prot, b.tag, b.base) && same(a, b) {
                    let (a, end) = (a.start, b.end);
                    m.remove(&k);
                    m.get_mut(&a).unwrap().end = end;
                    continue;
                }
            }
            last = Some(k)
        }
    }

    fn end(start: u64, len: u64) -> u64 {
        start.saturating_add(len.div_ceil(PAGE).saturating_mul(PAGE)) & !(PAGE - 1)
    }

    pub fn map(&mut self, start: u64, len: u64, prot: u8, back: Back, off: u64, tag: u32, base: u64) {
        let end = Self::end(start, len);
        if end <= start {
            return;
        }
        self.unmap(start, end - start);
        let r = Region { start, end, prot, back, off, tag, base };
        Arc::make_mut(&mut self.regions).insert(start, r);
    }

    pub fn map_zero(&mut self, start: u64, len: u64, prot: u8) {
        self.map(start, len, prot, Back::Zero, 0, 0, start)
    }

    pub fn unmap(&mut self, start: u64, len: u64) {
        let end = Self::end(start, len);
        if end <= start || self.is_free(start, end - start) {
            return;
        }
        let m = Arc::make_mut(&mut self.regions);
        Self::split(m, start);
        Self::split(m, end);
        let gone: Vec<u64> = m.range(start..end).map(|(k, _)| *k).collect();
        for k in gone {
            m.remove(&k);
        }
        self.drop_pages(start, end);
        if !self.counted.is_empty() {
            Arc::make_mut(&mut self.counted).retain(|a, c| c.end <= start || *a >= end);
        }
        if !self.cuts.is_empty() {
            Arc::make_mut(&mut self.cuts).retain(|v, _| v * PAGE < start || v * PAGE >= end)
        }
        self.moved = true;
    }

    /// Discards private pages but keeps the region (MADV_DONTNEED, MEM_DECOMMIT).
    pub fn drop_pages(&mut self, start: u64, end: u64) {
        let (from, to) = (start / PAGE, end / PAGE);
        if !self.counted.is_empty() {
            for c in Arc::make_mut(&mut self.counted).values_mut() {
                c.written.retain(|v| !(from..to).contains(v));
                c.used.retain(|v| !(from..to).contains(v))
            }
        }
        let mut found = vec![];
        self.tree.leaves(from, to, &mut |b, l| {
            if (0..64).any(|i| l.p[i].is_some() && (from..to).contains(&(b + i as u64))) {
                found.push(b)
            }
        });
        for b in found {
            let l = self.tree.leaf_mut(b);
            for i in 0..64 {
                if (from..to).contains(&(b + i as u64)) && l.p[i].take().is_some() {
                    l.written &= !(1 << i);
                    self.pages -= 1;
                    self.copies += l.is_older(i, self.born) as u64;
                    if l.stamp[i] != 0 && l.stamp[i] & READ == 0 && l.stamp[i] != self.stamp {
                        l.stamp[i] = self.stamp;
                        self.dirty.push(b + i as u64)
                    }
                }
            }
        }
        self.moved = true;
    }

    pub fn protect(&mut self, start: u64, len: u64, prot: u8) -> bool {
        let end = Self::end(start, len);
        if end <= start {
            return true;
        }
        let mut at = start;
        while at < end {
            match self.region(at) {
                Some(r) => at = r.end,
                None => return false,
            }
        }
        let m = Arc::make_mut(&mut self.regions);
        Self::split(m, start);
        Self::split(m, end);
        for (_, r) in m.range_mut(start..end) {
            r.prot = prot
        }
        Self::join(m, start, end);
        let (from, to) = (start / PAGE, end / PAGE);
        let mut found = vec![];
        self.tree.leaves(from, to, &mut |b, _| found.push(b));
        for b in found {
            let l = self.tree.leaf_mut(b);
            for i in 0..64 {
                if (from..to).contains(&(b + i as u64)) {
                    l.prot[i] = prot
                }
            }
        }
        self.moved = true;
        true
    }

    pub fn retag(&mut self, start: u64, len: u64, tag: u32, base: u64) {
        let end = Self::end(start, len);
        if end <= start {
            return;
        }
        let m = Arc::make_mut(&mut self.regions);
        Self::split(m, start);
        Self::split(m, end);
        for (_, r) in m.range_mut(start..end) {
            (r.tag, r.base) = (tag, base)
        }
        Self::join(m, start, end)
    }

    pub fn new_object(&mut self, size: u64, back: Option<File>) -> u32 {
        let objs = Arc::make_mut(&mut self.objs);
        let id = objs.last_key_value().map_or(1, |(k, _)| k + 1);
        objs.insert(id, Obj { tree: Tree::new(), back, size, own: false });
        id
    }

    pub fn object_size(&self, id: u32) -> Option<u64> {
        self.objs.get(&id).map(|o| o.size)
    }

    pub fn object_resize(&mut self, id: u32, size: u64) {
        let Some(o) = Arc::make_mut(&mut self.objs).get_mut(&id) else { return };
        let old = std::mem::replace(&mut o.size, size);
        o.own |= size != old;
        if size >= old {
            return;
        }
        if let Some(b) = &mut o.back {
            b.cut(size)
        }
        let (from, to) = (size.div_ceil(PAGE), old.div_ceil(PAGE));
        let mut found = vec![];
        o.tree.leaves(from, to, &mut |b, _| found.push(b));
        for b in found {
            let l = o.tree.leaf_mut(b);
            for i in 0..64 {
                if (from..to).contains(&(b + i as u64)) && l.p[i].take().is_some() {
                    self.shared -= 1;
                    if l.stamp[i] != self.stamp {
                        l.stamp[i] = self.stamp;
                        self.dirty.push(shared_key(id, b + i as u64))
                    }
                }
            }
        }
        if size % PAGE != 0 && o.tree.leaf(size / PAGE).is_some_and(|l| l.p[(size / PAGE % 64) as usize].is_some()) {
            self.object_write(id, size, &vec![0; (PAGE - size % PAGE) as usize])
        }
        self.moved = true;
    }

    pub fn object_needs(&self, id: u32, off: u64, n: u64) -> u64 {
        let Some(o) = self.objs.get(&id).filter(|_| n > 0) else { return 0 };
        let there = |i: u64| o.tree.leaf(i).is_some_and(|l| l.p[(i % 64) as usize].is_some());
        (off / PAGE..=off.saturating_add(n - 1) / PAGE).filter(|i| !there(*i)).count() as u64 * PAGE
    }

    pub fn object_file(&self, id: u32) -> Option<(File, u64)> {
        let o = self.objs.get(&id)?;
        if let Some(b) = o.back.as_ref().filter(|b| !o.own && b.len() == o.size) {
            return Some((b.clone(), 0));
        }
        let mut n = 0;
        o.tree.leaves(0, u64::MAX, &mut |_, l| n += l.p.iter().flatten().count() as u64);
        Some((File::pages(o.size, o.tree.clone(), o.back.clone()), n))
    }

    pub fn object_read(&self, id: u32, off: u64, buf: &mut [u8]) {
        let Some(o) = self.objs.get(&id) else { return };
        for (at, n) in split_pages(off, buf.len()) {
            let to = &mut buf[at.wrapping_sub(off) as usize..][..n];
            match o.tree.leaf(at / PAGE).and_then(|l| l.p[(at / PAGE % 64) as usize].as_ref()) {
                Some(p) => to.copy_from_slice(&p.0[(at % PAGE) as usize..][..n]),
                None => match &o.back {
                    Some(f) => f.read(at, to),
                    None => to.fill(0),
                },
            }
        }
    }

    pub fn object_write(&mut self, id: u32, off: u64, buf: &[u8]) {
        for (i, chunk) in split_pages(off, buf.len()) {
            if let Ok(p) = self.obj_page_w(id, i / PAGE, true) {
                let from = i.wrapping_sub(off) as usize;
                unsafe { std::ptr::copy_nonoverlapping(buf[from..].as_ptr(), p.add((i % PAGE) as usize), chunk) };
            }
        }
    }

    fn obj_page_r(&mut self, id: u32, idx: u64) -> Result<*const u8, Why> {
        let o = self.objs.get(&id).ok_or(Why::Unmapped)?;
        if !o.has(idx) {
            return Err(Why::PastEnd);
        }
        if let Some(p) = o.tree.leaf(idx).and_then(|l| l.p[(idx % 64) as usize].as_ref()) {
            return Ok(p.0.as_ptr());
        }
        let Some(f) = o.back.clone().filter(|f| !f.page(idx * PAGE).is_empty()) else { return Ok(ZERO.0.as_ptr()) };
        self.room()?;
        let o = Arc::make_mut(&mut self.objs).get_mut(&id).unwrap();
        let slot = &mut o.tree.leaf_mut(idx).p[(idx % 64) as usize];
        self.shared += 1;
        Ok(slot.insert(Arc::new(from_file(&f, idx * PAGE))).0.as_ptr())
    }

    fn obj_page_w(&mut self, id: u32, idx: u64, force: bool) -> Result<*mut u8, Why> {
        let stamp = self.stamp;
        let there =
            self.objs.get(&id).and_then(|o| o.tree.leaf(idx)).is_some_and(|l| l.p[(idx % 64) as usize].is_some());
        if !there && !force {
            self.room()?
        }
        let o = Arc::make_mut(&mut self.objs).get_mut(&id).ok_or(Why::Unmapped)?;
        if !o.has(idx) {
            return Err(Why::PastEnd);
        }
        o.own = true;
        let back = o.back.clone();
        let l = o.tree.leaf_mut(idx);
        let i = (idx % 64) as usize;
        if l.stamp[i] != stamp {
            l.stamp[i] = stamp;
            self.dirty.push(shared_key(id, idx));
        }
        if l.p[i].is_none() {
            self.shared += 1;
            l.p[i] = Some(Arc::new(back.map_or(Page([0; PG]), |f| from_file(&f, idx * PAGE))));
            self.moved = true; // other mappings may still show the shared zero page
        }
        let p = l.p[i].as_mut().unwrap();
        if Arc::get_mut(p).is_none() {
            self.moved = true; // other mappings of the object must show the copy
        }
        Ok(Arc::make_mut(p).0.as_mut_ptr())
    }

    pub fn key(&self, vpn: u64) -> Key {
        match self.region(vpn * PAGE) {
            Some(r) => match r.back {
                Back::Shared(o) | Back::Veil(o) => shared_key(o, r.offset(vpn * PAGE) / PAGE),
                _ => vpn,
            },
            None => vpn,
        }
    }

    pub fn prot(&self, at: u64) -> Option<u8> {
        if self.cuts_of(at).is_some() {
            return self.cut_at(at).map(|c| c.prot);
        }
        self.region(at).map(|r| r.prot)
    }

    pub fn touched(&self, at: u64) -> bool {
        self.tree.leaf(at / PAGE).is_some_and(|l| l.p[(at / PAGE % 64) as usize].is_some())
    }

    fn check(prot: u8, need: u8) -> Result<(), Why> {
        if prot & RESERVED != 0 {
            Err(Why::Unmapped)
        } else if prot & GUARD != 0 {
            Err(Why::Guard)
        } else if prot & need != need {
            Err(Why::Denied)
        } else {
            Ok(())
        }
    }

    pub fn next_used(&self, from: u64, to: u64, len: u64) -> Option<(u64, u64)> {
        let mut at = from & !(PAGE - 1);
        while at < to {
            let r = self.region_from(at).filter(|r| r.start < to)?;
            at = at.max(r.start);
            let end = r.end.min(to);
            let mine = |at: u64| self.tree.next(at / PAGE, end.div_ceil(PAGE)).map(|v| v * PAGE);
            let file = |f: &File| {
                let off = r.offset(at);
                let place = |x: u64| at.saturating_add(x - off);
                f.next(off, len).map(|(a, b)| (place(a), place(b.div_ceil(PAGE).saturating_mul(PAGE))))
            };
            let first = |own: Option<u64>, f: Option<(u64, u64)>| match (own, f) {
                (Some(own), Some((a, _))) if own < a => (own, None),
                (_, Some((a, b))) => (a, Some(b)),
                (own, None) => (own.unwrap_or(end), None),
            };
            let (a, b) = match &r.back {
                Back::Zero => (mine(at).unwrap_or(end), None),
                Back::File(f) => first(mine(at), file(f)),
                Back::Shared(o) | Back::Veil(o) => match self.objs.get(o) {
                    Some(o) => {
                        let idx = |a: u64| r.offset(a) / PAGE;
                        let n = o.tree.next(idx(at), idx(end - 1) + 1);
                        first(n.map(|n| at + (n - idx(at)) * PAGE), o.back.as_ref().and_then(file))
                    }
                    None => (end, None),
                },
                Back::Device(_) => (end, None),
                Back::Host(_) => (at, Some(end)),
            };
            if a < end && b.is_none_or(|b| b > a) {
                let most = end.min(a.saturating_add(len)).min(b.unwrap_or(u64::MAX));
                let mut b = if b.is_some() { most } else { a + PAGE };
                while b < most && mine(b) == Some(b) {
                    b += PAGE
                }
                return Some((a, b.min(most).max(a + 1)));
            }
            at = end
        }
        None
    }

    pub fn written(&self, at: u64) -> bool {
        self.tree.leaf(at / PAGE).is_some_and(|l| l.written >> (at / PAGE % 64) & 1 != 0)
    }

    /// Whether bytes of code were put there at run time instead of coming unchanged from a mapped file.
    pub fn is_made(&self, at: u64, code: &[u8]) -> bool {
        split_pages(at, code.len()).any(|(a, n)| {
            let Some(r) = self.region(a) else { return false };
            let (off, want) = (r.offset(a), &code[a.wrapping_sub(at) as usize..][..n]);
            let other = |f: &File| {
                let p = f.page(off & !(PAGE - 1));
                want.iter().enumerate().any(|(i, b)| p.get((a % PAGE) as usize + i).copied().unwrap_or(0) != *b)
            };
            match &r.back {
                Back::Zero => true,
                Back::File(f) => self.written(a) && other(f),
                Back::Shared(o) => self.objs.get(o).is_some_and(|o| o.own && o.back.as_ref().is_none_or(other)),
                Back::Device(_) | Back::Host(_) | Back::Veil(_) => false,
            }
        })
    }

    pub fn page_r(&mut self, vpn: u64, need: u8) -> Result<*const u8, Why> {
        if self.hole(vpn) {
            return Err(Why::NonCanonical);
        }
        if self.cuts_of(vpn * PAGE).is_some() {
            return Err(Why::Device);
        }
        let i = (vpn % 64) as usize;
        if let Some(l) = self.tree.leaf(vpn) {
            if let Some(p) = &l.p[i] {
                return Self::check(l.prot[i], need).map(|_| p.0.as_ptr());
            }
        }
        let r = self.region(vpn * PAGE).ok_or(Why::Unmapped)?;
        Self::check(r.prot, need)?;
        let off = r.offset(vpn * PAGE);
        match &r.back {
            Back::Zero => {
                if !self.counted.is_empty() {
                    self.count(vpn, false)
                }
                Ok(ZERO.0.as_ptr())
            }
            Back::Shared(o) => {
                let o = *o;
                self.obj_page_r(o, off / PAGE)
            }
            Back::Device(_) | Back::Veil(_) => Err(Why::Device),
            Back::Host(p) => Ok((*p + off as usize) as *const u8),
            Back::File(f) => {
                let (f, prot) = (f.clone(), r.prot);
                if is_past(&f, off) {
                    return Err(Why::PastEnd);
                }
                if f.page(off).is_empty() {
                    return Ok(ZERO.0.as_ptr());
                }
                self.room()?;
                self.pages += 1;
                let l = self.tree.leaf_mut(vpn);
                if l.stamp[i] != self.stamp {
                    l.stamp[i] = self.stamp | READ
                }
                l.prot[i] = prot;
                Ok(l.p[i].insert(Arc::new(from_file(&f, off))).0.as_ptr())
            }
        }
    }

    /// Copies the page when a snapshot still holds it. `force` skips the check of access rights.
    pub fn page_w(&mut self, vpn: u64, force: bool) -> Result<*mut u8, Why> {
        if self.hole(vpn) {
            return Err(Why::NonCanonical);
        }
        if !force && self.cuts_of(vpn * PAGE).is_some() {
            return Err(Why::Device);
        }
        let i = (vpn % 64) as usize;
        let (mut have, mut copy) = (false, false);
        if let Some(l) = self.tree.leaf(vpn) {
            if l.p[i].is_some() {
                if !force {
                    Self::check(l.prot[i], W)?
                }
                (have, copy) = (true, l.is_older(i, self.born))
            }
        }
        if copy {
            self.room()?;
            self.copies += 1
        }
        let mut fresh = None;
        if !have {
            let r = self.region(vpn * PAGE).ok_or(Why::Unmapped)?;
            if !force {
                Self::check(r.prot, W)?
            } else if r.prot & RESERVED != 0 {
                return Err(Why::Unmapped);
            }
            let off = r.offset(vpn * PAGE);
            let prot = r.prot;
            let page = match &r.back {
                Back::Zero => Page([0; PG]),
                Back::Device(_) => return Err(Why::Device),
                Back::Veil(_) if !force => return Err(Why::Device),
                Back::Host(p) => return Ok((*p + off as usize) as *mut u8),
                Back::Shared(o) | Back::Veil(o) => {
                    let o = *o;
                    return self.obj_page_w(o, off / PAGE, false);
                }
                Back::File(f) => {
                    if is_past(f, off) {
                        return Err(Why::PastEnd);
                    }
                    from_file(f, off)
                }
            };
            self.room()?;
            self.pages += 1;
            fresh = Some((Arc::new(page), prot));
        }
        if !self.counted.is_empty() {
            self.count(vpn, true)
        }
        let stamp = self.stamp;
        let l = self.tree.leaf_mut(vpn);
        if let Some((p, prot)) = fresh {
            l.p[i] = Some(p);
            l.prot[i] = prot;
        }
        l.written |= 1 << i;
        if l.stamp[i] != stamp {
            l.stamp[i] = stamp;
            self.dirty.push(vpn);
        }
        let p = l.p[i].as_mut().unwrap();
        if self.aliased && (!have || Arc::get_mut(p).is_none()) {
            // the other addresses must not go on with the page of zeros or the one of a snapshot
            let old = if have { p.0.as_ptr() } else { ZERO.0.as_ptr() };
            self.moved |= self.replaced != 0;
            self.replaced = old as usize
        }
        Ok(Arc::make_mut(p).0.as_mut_ptr())
    }

    fn look(&self, vpn: u64, need: u8) -> Result<&[u8], Why> {
        if self.hole(vpn) {
            return Err(Why::NonCanonical);
        }
        let i = (vpn % 64) as usize;
        if let Some(l) = self.tree.leaf(vpn) {
            if let Some(p) = &l.p[i] {
                if need != 0 {
                    Self::check(l.prot[i], need)?
                }
                return Ok(&p.0);
            }
        }
        let r = self.region(vpn * PAGE).ok_or(Why::Unmapped)?;
        if need != 0 {
            Self::check(r.prot, need)?
        } else if r.prot & RESERVED != 0 {
            return Err(Why::Unmapped);
        }
        let off = r.offset(vpn * PAGE);
        match &r.back {
            Back::Zero => Ok(&[]),
            Back::Device(_) => Err(Why::Device),
            Back::Veil(_) if need != 0 => Err(Why::Denied),
            Back::Host(p) => Ok(unsafe { std::slice::from_raw_parts((*p + off as usize) as *const u8, PG) }),
            Back::File(f) if is_past(f, off) => Err(Why::PastEnd),
            Back::File(f) => Ok(f.page(off)),
            Back::Shared(o) | Back::Veil(o) => {
                let o = self.objs.get(o).ok_or(Why::Unmapped)?;
                let idx = off / PAGE;
                if !o.has(idx) {
                    return Err(Why::PastEnd);
                }
                let own = o.tree.leaf(idx).and_then(|l| l.p[(idx % 64) as usize].as_ref());
                Ok(own.map_or(o.back.as_ref().map_or(&[], |f| f.page(off)), |p| &p.0[..]))
            }
        }
    }

    /// Reads executable bytes and returns their number. Never allocates pages, so that decoding
    /// leaves no trace in a run.
    pub fn fetch(&self, at: u64, buf: &mut [u8]) -> Result<usize, Why> {
        let mut n = 0;
        while n < buf.len() {
            let a = at.wrapping_add(n as u64);
            let from = (a % PAGE) as usize;
            let part = (PG - from).min(buf.len() - n);
            let there = self.span(a, part, X);
            match self.look(a / PAGE, X) {
                Ok(_) if n + there == 0 => {
                    return Err(if self.cut_at(a).is_some() { Why::Denied } else { Why::Unmapped })
                }
                Ok(p) => part_of(p, from, &mut buf[n..n + there]),
                Err(why) if n == 0 => return Err(why),
                Err(_) => break,
            }
            n += there;
            if there < part {
                break;
            }
        }
        Ok(n)
    }

    pub(crate) fn same_code(&self, m: &Mem, vpn: u64) -> bool {
        match (self.look(vpn, X), m.look(vpn, X)) {
            (Ok(a), Ok(b)) => std::ptr::eq(a, b) || a == b,
            _ => false,
        }
    }

    pub fn holds(&self, at: u64, bytes: &[u8]) -> bool {
        split_pages(at, bytes.len()).all(|(a, n)| {
            let want = &bytes[a.wrapping_sub(at) as usize..][..n];
            let from = (a % PAGE) as usize;
            self.span(a, n, X) == n
                && self.look(a / PAGE, X).is_ok_and(|p| match p.get(from..from + n) {
                    Some(have) => have == want,
                    None => (0..n).all(|i| p.get(from + i).copied().unwrap_or(0) == want[i]),
                })
        })
    }

    pub fn peek(&self, at: u64, buf: &mut [u8]) -> usize {
        for (a, n) in split_pages(at, buf.len()) {
            let from = a.wrapping_sub(at) as usize;
            let there = self.span(a, n, 0);
            match self.look(a / PAGE, 0) {
                Ok(p) => part_of(p, (a % PAGE) as usize, &mut buf[from..from + there]),
                Err(_) => return from,
            }
            if there < n {
                return from + there;
            }
        }
        buf.len()
    }
}

fn part_of(p: &[u8], from: usize, to: &mut [u8]) {
    let have = p.get(from..p.len().min(from + to.len())).unwrap_or(&[]);
    let (a, b) = to.split_at_mut(have.len());
    a.copy_from_slice(have);
    b.fill(0)
}

pub fn split_pages(at: u64, len: usize) -> impl Iterator<Item = (u64, usize)> {
    split(at, len, PAGE)
}

pub fn split(at: u64, len: usize, part: u64) -> impl Iterator<Item = (u64, usize)> {
    let mut a = at;
    let end = at.wrapping_add(len as u64);
    std::iter::from_fn(move || {
        if a == end {
            return None;
        }
        let n = (part - a % part).min(end.wrapping_sub(a));
        let r = (a, n as usize);
        a = a.wrapping_add(n);
        Some(r)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::{Piece, PART};

    #[test]
    fn a_saved_state_names_no_memory_of_this_process() {
        let again = |b: Back| {
            let mut o = Out::default();
            b.put(&mut o);
            Back::get(&mut In::plain(&o.done()))
        };
        assert!(matches!(again(Back::Veil(7)), Ok(Back::Veil(7))));
        assert!(matches!(again(Back::Device(9)), Ok(Back::Device(9))));
        assert!(again(Back::Host(0x1000)).is_err())
    }

    #[test]
    fn neighbours_that_are_the_same_are_one() {
        let mut m = Mem::new();
        let f = File::from(vec![7; 0x8000]);
        m.map(0x10000, 0x8000, R, Back::File(f.clone()), 0x1000, 3, 0x10000);
        m.map(0x18000, 0x8000, R, Back::Zero, 0, 3, 0x10000);
        for i in 0..8 {
            m.protect(0x10000 + i * 0x1000, 0x1000, R | W);
        }
        assert_eq!(m.parts(), 2);
        m.protect(0x12000, 0x8000, R);
        assert_eq!(m.parts(), 3);
        assert_eq!((m.region(0x13000).unwrap().off, m.region(0x13000).unwrap().end), (0x3000, 0x18000));
        m.protect(0x10000, 0x10000, R);
        assert_eq!(m.parts(), 2);
        m.retag(0x10000, 0x4000, 9, 0x10000);
        assert_eq!(m.parts(), 3);
        m.map(0x20000, 0x1000, R, Back::File(f.clone()), 0, 3, 0);
        m.map(0x21000, 0x1000, R, Back::File(f), 0x2000, 3, 0);
        m.protect(0x20000, 0x2000, R);
        assert_eq!(m.parts(), 5);
    }

    #[test]
    fn a_page_of_an_object_has_a_key_of_its_own() {
        let mut m = Mem::new();
        let far = 1 << 48;
        let (a, b) = (m.new_object(far * 4, None), m.new_object(PAGE, None));
        m.map(0x10000, 0x2000, R | W, Back::Shared(a), far - PAGE, 0, 0);
        m.map(0x20000, 0x1000, R | W, Back::Shared(b), 0, 0, 0);
        assert!(m.key(0x11) != m.key(0x20), "{:x} {:x}", m.key(0x11), m.key(0x20));
        m.page_w(0x10, false).unwrap();
        assert_eq!((m.page_w(0x11, false), m.page_r(0x11, R)), (Err(Why::PastEnd), Err(Why::PastEnd)));
        assert_eq!(m.dirty(), [shared_key(a, far / PAGE - 1)]);
        m.object_resize(b, u64::MAX);
        assert!(m.page_w(0x20, false).is_ok())
    }

    #[test]
    fn only_touched_memory_is_looked_through() {
        let mut m = Mem::new();
        m.map_zero(1 << 32, 1 << 45, R | W);
        assert_eq!(m.next_used(0, u64::MAX, 1 << 20), None);
        let far = (1 << 32) + (1 << 44);
        for a in [0, 1, 2, 5] {
            m.page_w(far / PAGE + a, true).unwrap();
        }
        assert_eq!(m.next_used(0, u64::MAX, 1 << 20), Some((far, far + 3 * PAGE)));
        assert_eq!(m.next_used(0, u64::MAX, PAGE), Some((far, far + PAGE)));
        assert_eq!(m.next_used(far + 3 * PAGE, u64::MAX, 1 << 20), Some((far + 5 * PAGE, far + 6 * PAGE)));
        assert_eq!(m.next_used(far + 6 * PAGE, u64::MAX, 1 << 20), None);
        m.map(0x10000, 1 << 30, R, Back::File(vec![1; 5000].into()), 0, 0, 0);
        assert_eq!(m.next_used(0, 1 << 32, 1 << 20), Some((0x10000, 0x12000)));
        assert_eq!(m.next_used(0x12000, 1 << 32, 1 << 20), None);
        let o = m.new_object(1 << 30, None);
        m.map(0, 0x10000, R, Back::Shared(o), 0x3000, 0, 0);
        m.object_write(o, 0x5000, &[1]);
        assert_eq!(m.next_used(0, 0x10000, 1 << 20).map(|x| x.0), Some(0x2000));
        let (at, far) = (1 << 32, (1 << 30) * PART);
        let f = File::parts(far + 1, Arc::new([(1 << 30, Piece::from(vec![1]))].into()));
        m.map(at, far + 1, R | W, Back::File(f), 0, 0, 0);
        assert_eq!(m.next_used(at, u64::MAX, 1 << 20), Some((at + far, at + far + PAGE)));
        m.page_w((at + 5 * PAGE) / PAGE, true).unwrap();
        assert_eq!(m.next_used(at, u64::MAX, 1 << 20), Some((at + 5 * PAGE, at + 6 * PAGE)));
        assert_eq!(m.next_used(at + 6 * PAGE, u64::MAX, 1 << 20), Some((at + far, at + far + PAGE)));
    }

    #[test]
    fn strange_ranges_are_survived() {
        let mut m = Mem::new();
        for (at, len) in
            [(0x1000, u64::MAX), (u64::MAX & !4095, 0x5000), (0x7000, 0), (1 << 63, 1 << 63), (u64::MAX - 4095, 1)]
        {
            m.map_zero(at, len, R);
            m.protect(at, len, W);
            m.retag(at, len, 1, 1);
            m.drop_pages(at, at.saturating_add(len));
            m.unmap(at, len);
        }
        let mut b = [1; 9000];
        assert_eq!(m.peek(u64::MAX - 20, &mut b), 0);
    }

    #[test]
    fn copies_of_children_count() {
        let mut a = Mem::new();
        a.map_zero(0x10000, 0x100_0000, R | W);
        (0..10).for_each(|i| put(&mut a, 0x10000 + i * PAGE, 1));
        let mut b = a.fork();
        assert_eq!((a.own(), b.own()), (10, 0));
        (0..4).for_each(|i| put(&mut b, 0x10000 + i * PAGE, 2));
        put(&mut b, 0x80000, 2);
        put(&mut b, 0x10000, 3);
        assert_eq!((a.own(), b.own()), (10, 5));
        put(&mut a, 0x10000, 3);
        assert!(a.own() + b.own() >= 15);
        let mut seen = HashSet::new();
        assert_eq!((a.recount(&mut seen), b.recount(&mut seen)), (10, 5));
        b.drop_pages(0x10000, 0x100_0000);
        assert_eq!(b.own(), 0);
        (0..5).for_each(|i| put(&mut b, 0x10000 + i * PAGE, 2));
        assert_eq!(b.own(), 5);
        b.drop_pages(0x10000, 0x100_0000);
        b.share(12, a.own());
        put(&mut b, 0x90000, 1);
        put(&mut b, 0x91000, 1);
        assert_eq!((b.page_w(0x92, false).err(), b.full), (Some(Why::Limit), true));
    }

    #[test]
    fn a_page_that_was_only_read_leaves_no_count() {
        let f = File::from(vec![7; PG]);
        for write in [false, true] {
            let mut m = Mem::new();
            m.recount(&mut HashSet::new());
            m.max_pages = 4;
            for _ in 0..10 {
                m.map(0x10000, PAGE, R | W, Back::File(f.clone()), 0, 0, 0);
                m.page_r(0x10, R).unwrap();
                if write {
                    put(&mut m, 0x10000, 1)
                }
                m.unmap(0x10000, PAGE);
                assert_eq!((m.pages, m.own(), m.free()), (0, 0, 4), "{write}")
            }
        }
    }

    #[test]
    fn reading_a_file_is_no_change() {
        let mut m = Mem::new();
        m.map(0x10000, 3 * PAGE, R | W, Back::File(vec![7; 3 * PG].into()), 0, 0, 0);
        m.page_r(0x10, R).unwrap();
        m.page_r(0x11, R).unwrap();
        assert!(m.dirty().is_empty());
        put(&mut m, 0x10000, 1);
        assert_eq!(m.cut(), [0x10]);
        // the child copies one page that both have, and has one page of its own
        let mut child = m.fork();
        put(&mut child, 0x11000, 1);
        child.page_r(0x12, R).unwrap();
        put(&mut child, 0x12000, 1);
        assert_eq!(child.own(), 2);
        assert_eq!(child.cut(), [0x11, 0x12])
    }

    #[test]
    fn the_largest_offsets_are_survived() {
        let mut m = Mem::new();
        let o = m.new_object(u64::MAX, Some(vec![7; 10].into()));
        m.map(0x10000, PAGE, R, Back::Shared(o), 0, 0, 0);
        assert_eq!(get(&mut m, 0x10000), 7);
        let end = u64::MAX - (PAGE - 1);
        for back in [Back::Shared(o), Back::File(vec![7; 10].into())] {
            m.map(0x20000, 3 * PAGE, R, back, end, 0, 0);
            for vpn in 0x20..0x23 {
                assert_eq!(m.page_r(vpn, R), Err(Why::PastEnd), "{vpn:x}");
                assert_eq!(m.peek(vpn * PAGE, &mut [0]), 0)
            }
            assert_eq!(m.next_used(0x20000, 0x30000, PAGE), None);
            m.protect(0x21000, PAGE, R | W);
            m.protect(0x21000, PAGE, R);
            assert_eq!(m.parts(), 2)
        }
        m.map_zero(end - 0xf000, 0xf000, R);
        assert_eq!(m.find_free(end - 0xf000, u64::MAX, PAGE, 0x10000), None)
    }

    fn put(m: &mut Mem, at: u64, v: u8) {
        unsafe { *m.page_w(at / PAGE, false).unwrap().add((at % PAGE) as usize) = v }
    }

    fn get(m: &mut Mem, at: u64) -> u8 {
        let mut b = [0];
        assert_eq!(m.peek(at, &mut b), 1);
        b[0]
    }

    #[test]
    fn a_shrunk_object_forgets_its_end() {
        let mut m = Mem::new();
        let id = m.new_object(10_000, Some(vec![7; 10_000].into()));
        m.object_write(id, 8000, &[9; 1000]);
        m.object_resize(id, 5000);
        m.object_resize(id, 20_000);
        let mut b = vec![1; 20_000];
        m.object_read(id, 0, &mut b);
        assert!(b[..5000].iter().all(|b| *b == 7));
        assert!(b[5000..].iter().all(|b| *b == 0));
    }

    #[test]
    fn what_an_object_held_stays() {
        let mut m = Mem::new();
        let id = m.new_object(3 * PAGE, Some(vec![7; 5000].into()));
        m.object_write(id, 2 * PAGE, &[1, 2]);
        let (f, n) = m.object_file(id).unwrap();
        m.object_write(id, 0, &[9]);
        m.object_resize(id, 1);
        assert_eq!(
            (f.len(), n, f.page(0)[0], f.page(PAGE).len(), &f.page(2 * PAGE)[..3]),
            (3 * PAGE, 1, 7, 5000 - 4096, &[1, 2, 0][..])
        );
        m.object_resize(id, 5000);
        let f = m.object_file(id).unwrap().0;
        assert_eq!((f.page(0)[0], f.page(0).get(1).copied().unwrap_or(0), f.len()), (9, 0, 5000));
    }

    #[test]
    fn snapshots_keep_old_bytes() {
        let mut m = Mem::new();
        m.map_zero(0x10000, 0x4000, R | W);
        put(&mut m, 0x10010, 1);
        let mut old = m.clone();
        m.cut();
        put(&mut m, 0x10010, 2);
        put(&mut m, 0x12000, 3);
        assert_eq!((get(&mut old, 0x10010), get(&mut m, 0x10010)), (1, 2));
        assert_eq!(get(&mut old, 0x12000), 0);
        assert_eq!(m.cut(), vec![0x10, 0x12]);
    }

    #[test]
    fn regions_split_and_free() {
        let mut m = Mem::new();
        m.map_zero(0x10000, 0x5000, R | W);
        put(&mut m, 0x12000, 7);
        assert!(m.protect(0x11000, 0x1000, R));
        assert_eq!(m.page_w(0x11, false).err(), Some(Why::Denied));
        assert!(!m.protect(0x14000, 0x3000, R));
        m.unmap(0x12000, 0x1000);
        assert_eq!(m.page_r(0x12, R).err(), Some(Why::Unmapped));
        assert_eq!(m.find_free(0x10000, 0x100000, 0x1000, 0x1000), Some(0x12000));
        assert_eq!(m.find_free(0x10000, 0x100000, 0x2000, 0x1000), Some(0x15000));
        assert_eq!(m.find_free_down(0, 0x15000, 0x2000, 0x1000), Some(0xe000));
        assert_eq!(m.pages, 0);
    }

    #[test]
    fn shared_objects_alias() {
        let mut m = Mem::new();
        let o = m.new_object(0x2000, None);
        m.map(0x10000, 0x2000, R | W, Back::Shared(o), 0, 0, 0x10000);
        m.map(0x50000, 0x1000, R, Back::Shared(o), 0x1000, 0, 0x50000);
        put(&mut m, 0x11004, 9);
        assert_eq!(get(&mut m, 0x50004), 9);
        let mut old = m.clone();
        put(&mut m, 0x11004, 8);
        assert_eq!((get(&mut old, 0x50004), get(&mut m, 0x50004)), (9, 8));
        assert!(!m.holds(0x50004, &[8]));
        m.protect(0x50000, 0x1000, R | X);
        let mut b = [1; 8];
        assert_eq!((m.fetch(0x50ffc, &mut b), b), (Ok(4), [0, 0, 0, 0, 1, 1, 1, 1]));
        assert!(m.holds(0x50004, &[8, 0]) && !m.holds(0x50004, &[9, 0]) && !m.holds(0x50fff, &[0, 0]));
        assert_eq!(m.key(0x11), m.key(0x50));
    }
}
