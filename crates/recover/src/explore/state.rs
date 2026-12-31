//! Registers and memory at one point of the code. Memory is kept by bytes in pages that states share
//! until one of them writes.

use super::lows::{floor, near_low, Reach};
use super::value::{agree, common, Extent, Extents, Facts, Leaf, Slot, Values, FLAGS, MORE, NO_TOP};
use pretend_core::code::FxMap;
use pretend_ssa::{Op, Ty, Val};
use std::collections::BTreeSet;
use std::rc::Rc;

/// Where memory lies that only this function sees.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum At {
    Stack(i64),
    Private(u64),
}

const SIZE: u64 = 64;
const TOP: u64 = 1 << 63;
const PRIVATE: u64 = 1 << 62;

impl At {
    fn page(self) -> (u64, usize) {
        match self {
            At::Stack(n) => ((n as u64 ^ TOP) / SIZE, (n as u64 % SIZE) as usize),
            At::Private(a) => (PRIVATE | a / SIZE, (a % SIZE) as usize),
        }
    }

    fn of(page: u64, n: usize) -> At {
        if page & PRIVATE != 0 {
            At::Private((page & !PRIVATE) * SIZE + n as u64)
        } else {
            At::Stack((page * SIZE ^ TOP) as i64 + n as i64)
        }
    }

    pub fn plus(self, n: i64) -> At {
        match self {
            At::Stack(a) => At::Stack(a.wrapping_add(n)),
            At::Private(a) => At::Private(a.wrapping_add(n as u64)),
        }
    }

    pub fn slot(self, n: u8) -> Slot {
        match self {
            At::Stack(a) => Slot::Stack(a, n),
            At::Private(a) => Slot::Private(a, n),
        }
    }
}

/// Byte `i` of a value with `n` bytes. Without a value the byte still has its first content, or its
/// content is only in memory.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Cell {
    v: Val,
    i: u8,
    n: u8,
}

const EMPTY: Cell = Cell { v: Val::NONE, i: 0, n: 0 };

#[derive(Clone)]
pub struct Page([Cell; SIZE as usize]);

/// Loads that are remembered.
const MOST_LOADS: usize = 8;

/// Parts of the stack whose address is known elsewhere. Their content is always in memory too.
#[derive(Clone, Default, Debug)]
pub struct Shared {
    pub parts: Vec<(i64, i64)>,
    /// Never part of it.
    pub kept: Vec<(i64, i64)>,
    /// Slots in it that received a register that the caller wants back.
    pub saved: BTreeSet<(i64, u8)>,
    /// The same for vector registers.
    pub vectors: BTreeSet<(i64, u8)>,
    /// The same for addresses above the frame, from which the stack pointer may come back.
    pub tops: BTreeSet<(i64, i64)>,
    /// The same for addresses of the program, to which code may come back.
    pub codes: BTreeSet<(i64, u64)>,
}

impl Shared {
    pub fn has(&self, at: At, n: u32) -> bool {
        let At::Stack(a) = at else { return false };
        self.parts.iter().any(|p| a < p.1 && a.saturating_add(n as i64) > p.0)
    }

    /// Takes a range out for good.
    pub fn keep(&mut self, lo: i64, hi: i64) {
        self.kept.push((lo, hi));
        let old = std::mem::take(&mut self.parts);
        self.parts =
            old.into_iter().flat_map(|(a, b)| [(a, b.min(lo)), (a.max(hi), b)]).filter(|(a, b)| a < b).collect();
        self.parts.sort_unstable();
        self.parts.dedup()
    }

    /// Adds a range except for the parts that are kept. Returns whether something is new.
    pub fn add(&mut self, lo: i64, hi: i64) -> bool {
        let mut new = vec![(lo, hi)];
        for k in self.kept.iter().chain(&self.parts) {
            new =
                new.into_iter().flat_map(|(a, b)| [(a, b.min(k.0)), (a.max(k.1), b)]).filter(|(a, b)| a < b).collect();
            new.dedup()
        }
        if new.is_empty() {
            return false;
        }
        self.parts.extend(new);
        self.parts.sort_unstable();
        let mut all: Vec<(i64, i64)> = vec![];
        for p in &self.parts {
            match all.last_mut() {
                Some(l) if p.0 <= l.1 => l.1 = l.1.max(p.1),
                _ => all.push(*p),
            }
        }
        self.parts = all;
        true
    }
}

pub enum Read {
    Is(Val),
    /// Only memory knows.
    Memory,
}

#[derive(Clone)]
pub struct State {
    pub r: [Val; 16],
    pub f: [Val; 7],
    pub v: [Val; 16],
    /// Places that most code never uses, by [`Slot::more`].
    pub more: Rc<[Val; MORE]>,
    /// The x87 register on top.
    pub top: u8,
    mem: Vec<(u64, Rc<Page>)>,
    pub facts: Facts,
    /// Loads from addresses that are not on the stack, as long as nothing was written after them.
    pub loads: Option<Rc<[(Val, Val)]>>,
    /// Parts of the stack with a size that is not constant.
    pub areas: Extents,
}

impl State {
    pub fn start(g: &mut Values, regs: u8) -> State {
        let mut more = [Val::NONE; MORE];
        for (i, v) in more.iter_mut().enumerate() {
            // the control registers are what they have to be
            let slot = match Slot::of_more(i) {
                Slot::Real(0) => Slot::Control,
                Slot::Real(_) => Slot::Mxcsr,
                s => s,
            };
            let ty = g.slot_type(slot);
            *v = g.leaf(Leaf::Start(slot), ty)
        }
        let none = [Val::NONE; 16];
        let mut s = State {
            r: none,
            f: [Val::NONE; 7],
            v: none,
            more: Rc::new(more),
            top: 0,
            mem: vec![],
            facts: None,
            loads: None,
            areas: None,
        };
        let (ty, full) = (g.word, g.full);
        for i in 0..16u8 {
            s.r[i as usize] = if i < regs { g.leaf(Leaf::Start(Slot::Reg(i)), ty) } else { g.con(ty, 0) };
            s.v[i as usize] = g.leaf(Leaf::Start(Slot::Vec(i)), full)
        }
        s.r[4] = g.op(Op::Stack(0), ty, &[]);
        for i in 0..7 {
            s.f[i as usize] =
                if FLAGS[i as usize] == 10 { g.con(Ty::I1, 0) } else { g.leaf(Leaf::Start(Slot::Flag(i)), Ty::I1) }
        }
        s
    }

    /// What a control register has to be, and what it is.
    pub fn control(&self, which: usize) -> (Val, Val) {
        let at = |s: Slot| s.more().map_or(Val::NONE, |i| self.more[i]);
        (at([Slot::Control, Slot::Mxcsr][which & 1]), at(Slot::Real(which as u8)))
    }

    pub fn top(&self) -> Option<u8> {
        (self.top < NO_TOP).then_some(self.top)
    }

    fn page(&self, k: u64) -> Option<&Rc<Page>> {
        self.mem.binary_search_by_key(&k, |p| p.0).ok().map(|i| &self.mem[i].1)
    }

    /// Whether the function wrote to this byte.
    pub fn is_written(&self, at: At) -> bool {
        self.cell(at) != EMPTY
    }

    /// The words between two places of the stack that the function wrote to.
    pub fn words(&self, lo: i64, hi: i64, word: i64) -> Vec<i64> {
        let mut all = vec![];
        for (k, p) in &self.mem {
            let At::Stack(start) = At::of(*k, 0) else { continue };
            for n in (0..SIZE as i64).step_by(word as usize).filter(|n| (lo..hi).contains(&(start + n))) {
                if p.0[n as usize..(n + word) as usize].iter().any(|c| *c != EMPTY) {
                    all.push(start + n)
                }
            }
        }
        all
    }

    fn cell(&self, at: At) -> Cell {
        let (k, n) = at.page();
        self.page(k).map_or(EMPTY, |p| p.0[n])
    }

    fn cells(&self, at: At, to: &mut [Cell]) {
        let (k, n) = at.page();
        if n + to.len() <= SIZE as usize {
            match self.page(k) {
                Some(p) => to.copy_from_slice(&p.0[n..n + to.len()]),
                None => to.fill(EMPTY),
            }
        } else {
            to.iter_mut().enumerate().for_each(|(i, c)| *c = self.cell(at.plus(i as i64)))
        }
    }

    fn set(&mut self, at: At, from: &[Cell]) {
        let mut i = 0;
        while i < from.len() {
            let (k, n) = at.plus(i as i64).page();
            let m = (SIZE as usize - n).min(from.len() - i);
            let p = match self.mem.binary_search_by_key(&k, |p| p.0) {
                Ok(p) => p,
                Err(p) => {
                    if from[i..i + m].iter().all(|c| *c == EMPTY) {
                        i += m;
                        continue;
                    }
                    self.mem.insert(p, (k, Rc::new(Page([EMPTY; SIZE as usize]))));
                    p
                }
            };
            Rc::make_mut(&mut self.mem[p].1).0[n..n + m].copy_from_slice(&from[i..i + m]);
            i += m
        }
    }

    pub fn write(&mut self, g: &Values, at: At, v: Val) {
        let n = g.ty(v).bytes() as u8;
        let mut c = [EMPTY; SIZE as usize];
        c[..n as usize].iter_mut().enumerate().for_each(|(i, c)| *c = Cell { v, i: i as u8, n });
        self.set(at, &c[..n as usize])
    }

    /// Writes a value to many states and leaves the pages shared that they share. `pages` has the old
    /// and the new form of each.
    pub fn assume(&mut self, g: &Values, at: At, v: Val, pages: &mut FxMap<*const Page, [Rc<Page>; 2]>) {
        let (k, n) = at.page();
        if n + g.ty(v).bytes() as usize > SIZE as usize {
            return self.write(g, at, v);
        }
        let found = self.mem.binary_search_by_key(&k, |p| p.0);
        let old = found.map_or(std::ptr::null(), |p| Rc::as_ptr(&self.mem[p].1));
        if let Some([_, new]) = pages.get(&old) {
            match found {
                Ok(p) => self.mem[p].1 = new.clone(),
                Err(p) => self.mem.insert(p, (k, new.clone())),
            }
            return;
        }
        let before = found.map_or_else(|_| Rc::new(Page([EMPTY; SIZE as usize])), |p| self.mem[p].1.clone());
        self.write(g, at, v);
        if let Ok(p) = self.mem.binary_search_by_key(&k, |p| p.0) {
            pages.insert(old, [before, self.mem[p].1.clone()]);
        }
    }

    /// Makes the content unknown.
    pub fn forget(&mut self, at: At, n: u32) {
        let c = [EMPTY; 32];
        for i in (0..n).step_by(32) {
            self.set(at.plus(i as i64), &c[..(n - i).min(32) as usize])
        }
    }

    /// Places in shared memory between two others with an address of the stack, and where that leads.
    pub fn addresses(&self, g: &Values, shared: &Shared, from: i64, to: i64) -> Vec<(i64, Reach)> {
        let mut all = vec![];
        self.each_shared(shared, from, to, |at, c| {
            if c.v != Val::NONE && g.ty(c.v).bytes() >= g.word.bytes() {
                let at = at - c.i as i64;
                if all.last().is_none_or(|x: &(i64, Val)| *x != (at, c.v)) {
                    all.push((at, c.v))
                }
            }
        });
        let each = |(at, v): (i64, Val)| g.bases_in(v).into_iter().map(move |(k, b)| (at + k, Reach::of(g, v, b)));
        all.into_iter().flat_map(each).collect()
    }

    /// Parts of shared memory between two places whose content is not certain.
    pub fn unknown(&self, shared: &Shared, from: i64, to: i64) -> Vec<(i64, i64)> {
        let mut all = vec![];
        for p in &shared.parts {
            let (mut at, end) = (p.0.max(from), p.1.min(to));
            self.each_shared(shared, at, end, |a, c| {
                if c != EMPTY {
                    if at < a {
                        all.push((at, a))
                    }
                    at = a + 1
                }
            });
            if at < end {
                all.push((at, end))
            }
        }
        all
    }

    /// The cells of shared memory between two places in pages that were written to, upwards.
    fn each_shared(&self, shared: &Shared, from: i64, to: i64, mut each: impl FnMut(i64, Cell)) {
        for p in &shared.parts {
            for (k, page) in &self.mem {
                let At::Stack(start) = At::of(*k, 0) else { continue };
                let (lo, hi) = (p.0.max(start).max(from), p.1.min(start + SIZE as i64).min(to));
                for at in lo..hi {
                    each(at, page.0[(at - start) as usize])
                }
            }
        }
    }

    /// Forgets everything between two places of the stack that is not known elsewhere.
    pub fn drop_part(&mut self, from: i64, to: i64) {
        self.mem.retain(|(k, _)| !matches!(At::of(*k, 0), At::Stack(a) if a >= from && a < to))
    }

    /// Remembers what a load found, and returns what an earlier one from the same address did.
    pub fn note_load(&mut self, at: Val, v: Val) -> Option<Val> {
        let all = self.loads.iter().flat_map(|l| l.iter());
        if let Some(x) = all.clone().find(|x| x.0 == at) {
            return Some(x.1);
        }
        let skip = all.clone().count().saturating_sub(MOST_LOADS - 1);
        self.loads = Some(all.skip(skip).copied().chain([(at, v)]).collect());
        None
    }

    /// Forgets everything that other code can reach and that may have changed.
    pub fn forget_shared(&mut self, shared: &Shared, from: i64, to: i64) {
        self.loads = None;
        for i in 0..self.mem.len() {
            let At::Stack(start) = At::of(self.mem[i].0, 0) else { continue };
            for p in &shared.parts {
                let (lo, hi) = (p.0.max(start).max(from), p.1.min(start + SIZE as i64).min(to));
                if lo < hi {
                    let part = (lo - start) as usize..(hi - start) as usize;
                    if self.mem[i].1 .0[part.clone()].iter().any(|c| *c != EMPTY) {
                        Rc::make_mut(&mut self.mem[i].1).0[part].fill(EMPTY)
                    }
                }
            }
        }
    }

    /// The content of memory, put together from what was written.
    pub fn read(&self, g: &mut Values, shared: &Shared, at: At, ty: Ty) -> Read {
        let n = ty.bytes() as usize;
        let mut c = [EMPTY; 64];
        self.cells(at, &mut c[..n]);
        // numbers of x87 have no parts, memory puts them together
        let long = |v: Val| v != Val::NONE && g.ty(v) == Ty::F80;
        if ty == Ty::F80 || c[..n].iter().any(|c| long(c.v)) {
            let same = (0..n).all(|i| c[i] == Cell { v: c[0].v, i: i as u8, n: 10 });
            return if same && ty == Ty::F80 && long(c[0].v) { Read::Is(c[0].v) } else { Read::Memory };
        }
        let whole = |v: Val, k: u8, size: u8| (0..n).all(|i| c[i] == Cell { v, i: k + i as u8, n: size });
        if c[0].v != Val::NONE && whole(c[0].v, c[0].i, c[0].n) {
            let (v, i) = (c[0].v, c[0].i as u32);
            return Read::Is(if i == 0 && g.ty(v) == ty { v } else { g.lane(v, i, ty) });
        }
        if shared.has(at, n as u32) && c[..n].iter().any(|c| c.v == Val::NONE) {
            return Read::Memory;
        }
        if c[..n].iter().all(|c| c.v == Val::NONE) {
            return first(g, at, ty);
        }
        if let Some(int) = Ty::int(ty.bits()).filter(|_| ty.is_float()) {
            return match self.read(g, shared, at, int) {
                Read::Is(v) => Read::Is(g.raw(v, ty)),
                Read::Memory => Read::Memory,
            };
        }
        // pieces as large as possible, because each one becomes an operation
        let mut parts: Vec<(usize, Val)> = vec![];
        let mut i = 0;
        while i < n {
            let mut size = 16;
            while size > 1 {
                let run = i % size == 0
                    && i + size <= n
                    && (size <= 8 || c[i].v != Val::NONE && g.ty(c[i].v).is_vector())
                    && (0..size).all(|k| {
                        c[i + k].v == c[i].v
                            && (c[i].v == Val::NONE || c[i + k].i == c[i].i + k as u8 && c[i + k].n == c[i].n)
                    });
                if run {
                    break;
                }
                size /= 2
            }
            let ty = Ty::of_bytes(size as u32).unwrap_or(Ty::I8);
            let v = if c[i].v == Val::NONE {
                match first(g, at.plus(i as i64), ty) {
                    Read::Is(v) => v,
                    Read::Memory => return Read::Memory,
                }
            } else {
                g.lane(c[i].v, c[i].i as u32, ty)
            };
            parts.push((i, v));
            i += size
        }
        if !ty.is_int() {
            let mut all = g.b.undef(ty);
            for (i, v) in parts {
                all = g.put(all, i as u32, v)
            }
            return Read::Is(all);
        }
        let mut all = g.con(ty, 0);
        for (i, v) in parts {
            let v = g.op(Op::Zext, ty, &[v]);
            let v = g.with(Op::Shl, v, 8 * i as u64);
            all = g.bin(Op::Or, all, v)
        }
        Read::Is(all)
    }

    /// The value at a place, or nothing if only memory knows it.
    pub fn get(&self, g: &mut Values, shared: &Shared, s: Slot) -> Option<Val> {
        if let Some(i) = s.more() {
            return Some(self.more[i]);
        }
        let (at, n) = match s {
            Slot::Reg(r) => return Some(self.r[r as usize]),
            Slot::Low(r, n) => return Some(g.piece(self.r[r as usize], 0, Ty::of_bytes(n as u32)?)),
            Slot::Flag(f) => return Some(g.settled_flag(self.f[f as usize])),
            Slot::Vec(v) => return Some(self.v[v as usize]),
            Slot::Stack(a, n) => (At::Stack(a), n),
            Slot::Private(a, n) => (At::Private(a), n),
            Slot::Room(n, base) => {
                let a = self.areas.iter().flat_map(|l| l.iter()).find(|a| a.room == n)?;
                return Some(if base { a.base } else { a.value });
            }
            _ => return None,
        };
        match self.read(g, shared, at, Ty::of_bytes(n as u32)?) {
            Read::Is(v) => Some(v),
            Read::Memory => None,
        }
    }

    /// Replaces values everywhere.
    pub fn swap(&mut self, g: &mut Values, new: &mut FxMap<Val, Val>) {
        let Some(least) = new.keys().min().copied() else { return };
        for v in self.r.iter_mut().chain(&mut self.f).chain(&mut self.v) {
            *v = g.swap(*v, new, least)
        }
        if self.more.iter().any(|v| *v >= least) {
            for v in Rc::make_mut(&mut self.more) {
                *v = g.swap(*v, new, least)
            }
        }
        if let Some(list) = &mut self.areas {
            for a in Rc::make_mut(list) {
                a.value = g.swap(a.value, new, least)
            }
        }
        if self.loads.iter().flat_map(|l| l.iter()).any(|x| x.0 >= least || x.1 >= least) {
            let all = self.loads.iter().flat_map(|l| l.iter());
            self.loads = Some(all.map(|x| (g.swap(x.0, new, least), g.swap(x.1, new, least))).collect())
        }
        for (_, p) in &mut self.mem {
            let mut i = 0;
            while i < SIZE as usize {
                let c = p.0[i];
                if c.v == Val::NONE || c.v < least {
                    i += 1;
                    continue;
                }
                let v = g.swap(c.v, new, least);
                if v == c.v {
                    i += 1;
                    continue;
                }
                let all = &mut Rc::make_mut(p).0;
                while i < SIZE as usize && all[i].v == c.v {
                    all[i].v = v;
                    i += 1
                }
            }
        }
    }

    /// Everything that was written and is not in memory already, in pieces of whole values.
    pub fn written(&self, g: &mut Values, shared: &Shared) -> Vec<(At, Val)> {
        let mut all = vec![];
        for (k, p) in &self.mem {
            let mut i = 0;
            while i < SIZE as usize {
                let (c, at) = (p.0[i], At::of(*k, i));
                if c.v == Val::NONE || shared.has(at, 1) {
                    i += 1;
                    continue;
                }
                let mut n = g.full.bytes() as usize;
                while n > 1 {
                    let whole = i + n <= SIZE as usize
                        && (0..n).all(|j| p.0[i + j] == Cell { v: c.v, i: c.i + j as u8, n: c.n })
                        && !shared.has(at, n as u32);
                    if whole {
                        break;
                    }
                    n /= 2
                }
                all.push((at, g.lane(c.v, c.i as u32, Ty::of_bytes(n as u32).unwrap_or(Ty::I8))));
                i += n
            }
        }
        all
    }

    /// The places at which these states differ from the first one.
    fn differ(&self, others: &[&State], most: usize) -> Vec<Slot> {
        let mut all = vec![];
        if others.iter().any(|o| !Rc::ptr_eq(&o.more, &self.more)) {
            let new = (0..MORE).filter(|i| others.iter().any(|o| o.more[*i] != self.more[*i]));
            all.extend(new.map(Slot::of_more))
        }
        for i in 0..16 {
            if others.iter().any(|o| o.r[i] != self.r[i]) {
                all.push(Slot::Reg(i as u8))
            }
            if others.iter().any(|o| o.v[i] != self.v[i]) {
                all.push(Slot::Vec(i as u8))
            }
        }
        for i in 0..7 {
            if others.iter().any(|o| o.f[i] != self.f[i]) {
                all.push(Slot::Flag(i as u8))
            }
        }
        for k in self.pages(others) {
            let own = self.page(k);
            let mut list: Vec<Option<&Rc<Page>>> = vec![own];
            for o in others {
                let p = o.page(k);
                if !list.iter().any(|q| match (p, q) {
                    (Some(p), Some(q)) => Rc::ptr_eq(p, q),
                    (None, None) => true,
                    _ => false,
                }) {
                    list.push(p)
                }
            }
            if list.len() == 1 {
                continue;
            }
            let at = |p: Option<&Rc<Page>>, i: usize| p.map_or(EMPTY, |p| p.0[i]);
            let mut i = 0;
            while i < SIZE as usize {
                let first = at(own, i);
                if list[1..].iter().all(|p| at(*p, i) == first) {
                    i += 1;
                    continue;
                }
                // the widest piece that no way divides
                let cover = |c: Cell| match c.v {
                    Val::NONE => (i & !7, (i & !7) + 8),
                    _ => (i.saturating_sub(c.i as usize), (i + (c.n - c.i) as usize).min(SIZE as usize)),
                };
                let (mut lo, mut hi, mut same) = (0, SIZE as usize, true);
                for p in &list {
                    let (a, b) = cover(at(*p, i));
                    same &= lo == 0 && hi == SIZE as usize || (a, b) == (lo, hi);
                    (lo, hi) = (lo.max(a), hi.min(b))
                }
                let (mut a, mut b) = (lo, hi);
                if !same || !(hi - lo).is_power_of_two() || hi - lo > most || lo < i {
                    let mut n = most;
                    loop {
                        (a, b) = (i & !(n - 1), (i & !(n - 1)) + n);
                        if a >= lo && b <= hi && a == i || n == 1 {
                            break;
                        }
                        n /= 2
                    }
                    if n == 1 {
                        (a, b) = (i, i + 1)
                    }
                }
                all.push(At::of(k, a).slot((b - a) as u8));
                i = b
            }
        }
        all
    }

    fn pages(&self, others: &[&State]) -> Vec<u64> {
        let mut all: Vec<u64> = vec![];
        for s in others {
            let (mut i, mut j) = (0, 0);
            while i < self.mem.len() || j < s.mem.len() {
                let (a, b) = (self.mem.get(i), s.mem.get(j));
                match (a, b) {
                    (Some(a), Some(b)) if a.0 == b.0 => {
                        if !Rc::ptr_eq(&a.1, &b.1) {
                            all.push(a.0)
                        }
                        (i, j) = (i + 1, j + 1)
                    }
                    (Some(a), Some(b)) if a.0 < b.0 => {
                        all.push(a.0);
                        i += 1
                    }
                    (Some(a), None) => {
                        all.push(a.0);
                        i += 1
                    }
                    (_, Some(b)) => {
                        all.push(b.0);
                        j += 1
                    }
                    (None, None) => {}
                }
            }
        }
        all.sort_unstable();
        all.dedup();
        all
    }

    pub fn put(&mut self, g: &Values, s: Slot, v: Val) {
        if let Some(i) = s.more() {
            if self.more[i] != v {
                Rc::make_mut(&mut self.more)[i] = v
            }
            return;
        }
        match s {
            Slot::Reg(r) | Slot::Low(r, _) => self.r[r as usize] = v,
            Slot::Flag(f) => self.f[f as usize] = v,
            Slot::Vec(n) => self.v[n as usize] = v,
            Slot::Stack(a, _) => self.write(g, At::Stack(a), v),
            Slot::Private(a, _) => self.write(g, At::Private(a), v),
            _ => {}
        }
    }
}

/// The content that memory has before anything is written.
fn first(g: &mut Values, at: At, ty: Ty) -> Read {
    match at {
        At::Private(a) => {
            let mut all = [0; 64];
            if !g.w.private(a, &mut all[..ty.bytes() as usize]) {
                return Read::Memory;
            }
            Read::Is(g.constant(ty, all))
        }
        At::Stack(_) if ty.is_float() => {
            let Some(int) = Ty::int(ty.bits()) else { return Read::Memory };
            match first(g, at, int) {
                Read::Is(v) => Read::Is(g.raw(v, ty)),
                Read::Memory => Read::Memory,
            }
        }
        At::Stack(a) => {
            let word = g.word.bytes() as i64;
            let from = a.div_euclid(word) * word;
            if a + ty.bytes() as i64 <= from + word {
                let v = g.leaf(Leaf::Start(Slot::Stack(from, word as u8)), g.word);
                return Read::Is(g.piece(v, 8 * (a - from) as u32, ty));
            }
            if ty.is_int() {
                // a value of 8 bytes in 32-bit code, or one that is not aligned
                let (mut all, mut i) = (g.con(ty, 0), 0);
                while i < ty.bytes() as i64 {
                    let from = (a + i).div_euclid(word) * word;
                    let v = g.leaf(Leaf::Start(Slot::Stack(from, word as u8)), g.word);
                    let v = g.with(Op::Shr, v, 8 * (a + i - from) as u64);
                    let v = if g.ty(v).bits() > ty.bits() { g.piece(v, 0, ty) } else { g.op(Op::Zext, ty, &[v]) };
                    let v = g.with(Op::Shl, v, 8 * i as u64);
                    all = g.bin(Op::Or, all, v);
                    i = from + word - a
                }
                return Read::Is(all);
            }
            let mut all = g.b.undef(ty);
            for i in (0..ty.bytes() as i64).step_by(8) {
                let Read::Is(v) = first(g, At::Stack(a + i), Ty::I64) else { return Read::Memory };
                all = g.put(all, i as u32, v)
            }
            Read::Is(all)
        }
    }
}

/// Joins the states of several ways into the state at the start of node `id`. Places in `old` that
/// were found to differ before stay so.
pub fn join(g: &mut Values, id: u32, old: Option<&State>, ways: &[&State], shared: &Shared) -> State {
    let mut s = ways[0].clone();
    for w in &ways[1..] {
        s.facts = common(&s.facts, &w.facts);
        s.loads = None
    }
    if old.is_some_and(|o| o.loads != s.loads) {
        s.loads = None
    }
    if s.areas.is_some() {
        s.areas = join_areas(g, id, old, ways)
    }
    let mut slots = if ways.len() > 1 { ways[0].differ(&ways[1..], g.full.bytes() as usize) } else { vec![] };
    if let Some(old) = old {
        for s in old.own(g, id, &ways[0].more) {
            if !slots.contains(&s) {
                slots.push(s)
            }
        }
    }
    let mut next = 0;
    while let Some(&slot) = slots.get(next) {
        next += 1;
        if let Slot::Stack(a, n) = slot {
            if shared.has(At::Stack(a), n as u32) {
                for at in (a..a + n as i64).map(At::Stack) {
                    if shared.has(at, 1) {
                        s.forget(at, 1)
                    } else if !slots.contains(&at.slot(1)) {
                        slots.push(at.slot(1))
                    }
                }
                continue;
            }
        }
        // the same value can be made of different parts
        if matches!(slot, Slot::Stack(..) | Slot::Private(..)) {
            let value = ways[0].get(g, shared, slot);
            if let Some(v) =
                value.filter(|_| ways[1..].iter().copied().chain(old).all(|w| w.get(g, shared, slot) == value))
            {
                s.put(g, slot, v);
                continue;
            }
        }
        let ty = g.slot_type(slot);
        let mut v = g.leaf(Leaf::Join(id, slot), ty);
        if let Slot::Reg(r) = slot {
            let had = old.and_then(|o| g.joined(o.r[r as usize], id));
            if let Some(low) = same_low(g, ways, r, had) {
                let whole = v;
                let mask = g.ty(low).mask();
                let rest = g.with(Op::And, v, !mask);
                let part = g.op(Op::Zext, ty, &[low]);
                v = g.bin(Op::Or, rest, part);
                g.mixed.insert(v, (whole, low));
            }
        }
        if let (Slot::Vec(r @ 0..16), true) = (slot, ty.bytes() > 16) {
            let had = old.and_then(|o| g.joined(o.v[r as usize], id));
            if let Some(low) = same_vector(g, ways, r, had) {
                let whole = v;
                v = g.put(whole, 0, low);
                g.mixed.insert(v, (whole, low));
            }
        }
        if ty == g.word {
            for w in ways.iter().copied().chain(old) {
                let Some(x) = w.get(g, shared, slot) else { continue };
                g.falls_from(v, x)
            }
            let (had, mut starts) = (g.bases.remove(&v), g.firsts.remove(&v));
            let mut low = had;
            let mut inner = vec![];
            let lowest = |g: &Values, x: Val| g.base(x).map(|b| near_low(g, x, b).unwrap_or(b));
            // the part of the stack above new memory of any size stays apart from that
            let end = |g: &Values, sp: Val, at: i64| match g.inst(sp).op {
                Op::Stack(n) => Some(floor(g, sp, at).unwrap_or(n)),
                _ => None,
            };
            for w in ways {
                let Some(x) = w.get(g, shared, slot) else { continue };
                starts = g.both_starts(starts, g.starts_at(x));
                match lowest(g, x) {
                    Some(b) => low = Some(low.map_or(b, |l| l.min(b))),
                    None => inner.push((x, w.r[4])),
                }
            }
            if let Some(mut l) = low {
                if let Some(had) = had.filter(|h| l < *h) {
                    let end = ways.iter().filter_map(|w| end(g, w.r[4], had)).min();
                    l = g.lower(v, had, l, end)
                }
                g.bases.insert(v, l);
                if let Some(starts) = starts {
                    g.firsts.insert(v, starts);
                }
                for (x, sp) in inner {
                    // a pointer that moves down can reach everything that the function has reserved
                    if let (true, Some(n)) = (lowest(g, x).is_some_and(|b| b < l), end(g, sp, l)) {
                        g.bases.insert(v, n.min(l));
                    }
                }
            }
        } else if ty.bytes() > g.word.bytes() {
            let mut all = vec![];
            for w in ways {
                let Some(x) = w.get(g, shared, slot) else { continue };
                all.extend(g.bases_in(x))
            }
            let whole = g.mixed.get(&v).map_or(v, |m| m.0);
            for (at, b) in all {
                let key = (whole, at as u32);
                match g.packed.get(&key).copied() {
                    Some(had) if b < had => {
                        let low = g.lower(whole, had, b, None);
                        g.packed.insert(key, low);
                    }
                    Some(_) => {}
                    None => drop(g.packed.insert(key, b)),
                }
            }
        } else if matches!(slot, Slot::Stack(..) | Slot::Private(..)) {
            for w in ways.iter().copied().chain(old) {
                let Some(x) = w.get(g, shared, slot) else { continue };
                g.starts_from(v, x);
            }
        }
        s.put(g, slot, v)
    }
    s
}

fn join_areas(g: &mut Values, id: u32, old: Option<&State>, ways: &[&State]) -> Extents {
    let mut all = vec![];
    for first in ways[0].areas.iter().flat_map(|l| l.iter()) {
        let mut one = |base: bool| {
            let slot = Slot::Room(first.room, base);
            let leaf = g.leaf(Leaf::Join(id, slot), g.word);
            let shared = Shared::default();
            let mut of = |s: &State| s.get(g, &shared, slot);
            let own = of(ways[0])?;
            let mut differs = old.is_some_and(|o| of(o) == Some(leaf));
            for w in &ways[1..] {
                differs |= of(w)? != own
            }
            Some(if differs { leaf } else { own })
        };
        if let (Some(value), Some(base)) = (one(false), one(true)) {
            all.push(Extent { room: first.room, value, base })
        }
    }
    (!all.is_empty()).then(|| Rc::new(all))
}

/// The part of a vector register that conventions keep, if it is the same on all ways. VZEROUPPER
/// on one of them only changes the rest.
fn same_vector(g: &mut Values, ways: &[&State], r: u8, had: Option<(Slot, Option<Val>)>) -> Option<Val> {
    let low = g.lane(ways[0].v[r as usize], 0, Ty::V128);
    let fits = had.is_none_or(|h| h.1 == Some(low));
    (fits && ways[1..].iter().all(|w| g.lane(w.v[r as usize], 0, Ty::V128) == low)).then_some(low)
}

/// The lowest bytes of a register if they are the same on all ways. `had` is what was the same so
/// far.
fn same_low(g: &mut Values, ways: &[&State], r: u8, had: Option<(Slot, Option<Val>)>) -> Option<Val> {
    let most = match had {
        Some((_, None)) => return None,
        Some((_, Some(low))) => g.ty(low).bytes(),
        None => 4,
    };
    for n in [4, 2, 1] {
        if n > most || n == g.word.bytes() {
            continue;
        }
        let ty = Ty::of_bytes(n)?;
        let first = g.piece(ways[0].r[r as usize], 0, ty);
        let fits = had.and_then(|h| h.1).is_none_or(|low| g.piece(low, 0, ty) == first);
        if fits && ways[1..].iter().all(|w| g.piece(w.r[r as usize], 0, ty) == first) {
            return Some(first);
        }
    }
    None
}

impl State {
    /// The places that hold a value which differs between the ways to this node.
    fn own(&self, g: &Values, id: u32, more: &Rc<[Val; MORE]>) -> Vec<Slot> {
        let mut all = vec![];
        let mut add = |v: Val| {
            if let Some((s, _)) = g.joined(v, id).filter(|s| !all.contains(&s.0)) {
                all.push(s)
            }
        };
        self.r.iter().chain(&self.f).chain(&self.v).for_each(|v| add(*v));
        if !Rc::ptr_eq(&self.more, more) {
            self.more.iter().for_each(|v| add(*v))
        }
        for (_, p) in &self.mem {
            let mut last = Val::NONE;
            for c in &p.0 {
                if c.v != last && c.v != Val::NONE {
                    add(c.v)
                }
                last = c.v
            }
        }
        all
    }

    pub fn same(&self, o: &State) -> bool {
        self.same_values(o) && agree(&self.facts, &o.facts) && self.loads == o.loads
    }

    pub fn same_values(&self, o: &State) -> bool {
        self.r == o.r
            && self.f == o.f
            && self.v == o.v
            && (Rc::ptr_eq(&self.more, &o.more) || self.more == o.more)
            && self.areas == o.areas
            && self.pages(&[o]).into_iter().all(|k| match (self.page(k), o.page(k)) {
                (Some(a), Some(b)) => a.0 == b.0,
                (a, b) => a.or(b).is_none_or(|p| p.0.iter().all(|c| *c == EMPTY)),
            })
    }

    /// Whether every place either has the value of this way or was found to differ.
    pub fn covers(&self, g: &mut Values, id: u32, way: &State, shared: &Shared) -> bool {
        let mut fits = |own: Val, v: Val, s: Slot| {
            own == v
                || match g.joined(own, id) {
                    Some((t, None)) => s == t,
                    Some((t, Some(low))) => {
                        let ty = g.ty(low);
                        s == t && low == if ty.is_int() { g.piece(v, 0, ty) } else { g.lane(v, 0, ty) }
                    }
                    None => false,
                }
        };
        for i in 0..16 {
            if !fits(self.r[i], way.r[i], Slot::Reg(i as u8)) || !fits(self.v[i], way.v[i], Slot::Vec(i as u8)) {
                return false;
            }
        }
        if (0..7).any(|i| !fits(self.f[i], way.f[i], Slot::Flag(i as u8))) {
            return false;
        }
        if !Rc::ptr_eq(&self.more, &way.more) && (0..MORE).any(|i| !fits(self.more[i], way.more[i], Slot::of_more(i))) {
            return false;
        }
        if self.facts.as_ref().is_some_and(|f| common(&self.facts, &way.facts).is_none_or(|c| c.deep != f.deep)) {
            return false;
        }
        if self.loads.is_some() && self.loads != way.loads {
            return false;
        }
        for a in self.areas.iter().flat_map(|l| l.iter()) {
            let Some(b) = way.areas.iter().flat_map(|l| l.iter()).find(|b| b.room == a.room) else { return false };
            if !fits(a.value, b.value, Slot::Room(a.room, false)) || !fits(a.base, b.base, Slot::Room(a.room, true)) {
                return false;
            }
        }
        for k in self.pages(&[way]) {
            let (a, b) = (self.page(k), way.page(k));
            for i in 0..SIZE as usize {
                let (x, y) = (a.map_or(EMPTY, |p| p.0[i]), b.map_or(EMPTY, |p| p.0[i]));
                if x == y {
                    continue;
                }
                let at = At::of(k, i);
                if x == EMPTY && shared.has(at, 1) {
                    continue;
                }
                // a way without a value left it in memory, where the place has to be read from then
                let gone = y == EMPTY && shared.has(at, 1);
                if x == EMPTY || gone {
                    return false;
                }
                if !matches!(g.leaf_of(x.v), Some(Leaf::Join(n, _)) if n == id) {
                    let whole = at.plus(-(x.i as i64)).slot(x.n);
                    let own = self.get(g, shared, whole);
                    if own.is_none() || own != way.get(g, shared, whole) {
                        return false;
                    }
                }
            }
        }
        true
    }
}
