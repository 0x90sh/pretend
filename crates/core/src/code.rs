//! Cache of decoded blocks. A block belongs to the bytes it was decoded from and is compared with
//! memory before it runs again whenever code may have changed, so self-modifying code and restored
//! snapshots never run stale code.

use crate::arch::{tables, Arch};
use crate::cpu::{chunks, Access, Cpu, Fault};
use crate::ir::*;
use crate::jit::{Chain, Jit, Lane, Place, Region, Ticket, CHAIN};
use crate::mem::{Key, Mem, Why, TOP};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Arc;

pub type H = unsafe fn(&mut Cpu, &Op) -> bool;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Step {
    pub f: H,
    pub op: Op,
}

pub struct Block {
    pub key: u64,
    pub steps: Box<[Step]>,
    pub marks: Box<[Mark]>,
    pub term: Term,
    pub flow: Flow,
    pub pc: u64,
    pub at: u64,
    pub len: u32,
    pub extra: u8,
    pub bytes: Box<[u8]>,
    pub brk: bool,
    pub touch: OnceCell<crate::shade::Touch>,
    pub touches: OnceCell<Box<[crate::shade::Touch]>>,
    // a hook sees the running block and may run code itself, so everything mutable is in cells
    pub epoch: Cell<u64>,
    pub link: Cell<[*mut Block; 2]>,
    pub ways: RefCell<Vec<u64>>,
    pub heat: Cell<u32>,
    pub need: Cell<u32>,
    pub left: Cell<u32>,
    pub region: Cell<Option<Place>>,
    /// The epoch and the `turn` in which `region` was compared with memory and breakpoints.
    pub checked: Cell<(u64, u64)>,
    pub wait: Cell<Option<Arc<Ticket>>>,
    pub lost: Cell<u8>,
    pub zone: Cell<(u64, u16)>,
    pub noted: Cell<u64>,
    /// Instructions that a region without optimizations has run from here.
    pub(crate) spent: Cell<u64>,
    /// The pages whose lists of live code name this block.
    pub(crate) homes: Cell<[Key; 2]>,
}

const WAYS: usize = 32;
const VERSIONS: usize = 16;
const MOST_BLOCKS: usize = 300_000;
const MOST_BYTES: usize = 256 << 20;
/// Dead blocks are freed once there is one for this many others, because all links have to be looked at first.
const PER_DEAD: usize = 8;
/// Writes to a page without live code after which it counts as data. A program that writes and runs code in turns
/// would otherwise drop all cached writes of shared memory each time.
const IDLE: u32 = 16;

impl Block {
    pub(crate) fn weight(&self) -> usize {
        size_of::<Block>() + size_of_val(&*self.steps) + size_of_val(&*self.marks) + self.bytes.len() + 100
    }

    pub fn n(&self) -> u64 {
        self.marks.len() as u64
    }

    pub fn insn_of(&self, op: usize) -> usize {
        self.marks.partition_point(|m| m.op as usize <= op).max(1) - 1
    }

    pub fn insn_pc(&self, n: usize) -> u64 {
        let at = self.pc.wrapping_add(self.marks.get(n).map_or(self.len as u64, |m| m.off as u64));
        if self.key & NARROW != 0 {
            // 32-bit code goes on at the start of its 4 GB
            self.pc & !0xffff_ffff | at & 0xffff_ffff
        } else {
            at
        }
    }

    pub fn last_pc(&self) -> u64 {
        self.insn_pc(self.marks.len().saturating_sub(1))
    }

    pub fn copy(&self) -> Block {
        // several threads copy the blocks of a region, so not even the count of borrows may change
        let ways = unsafe { &*self.ways.as_ptr() };
        Block {
            key: self.key,
            steps: self.steps.clone(),
            marks: self.marks.clone(),
            term: self.term,
            flow: self.flow,
            pc: self.pc,
            at: self.at,
            len: self.len,
            extra: self.extra,
            bytes: self.bytes.clone(),
            brk: self.brk,
            touch: self.touch.clone(),
            touches: Default::default(),
            epoch: Cell::new(0),
            link: Cell::new([std::ptr::null_mut(); 2]),
            ways: RefCell::new(ways.clone()),
            heat: self.heat.clone(),
            need: Default::default(),
            left: Default::default(),
            region: Default::default(),
            checked: Default::default(),
            wait: Default::default(),
            lost: Default::default(),
            zone: Default::default(),
            noted: Default::default(),
            spent: Default::default(),
            homes: Default::default(),
        }
    }

    fn pages(&self) -> impl Iterator<Item = u64> {
        crate::mem::split_pages(self.at, self.len as usize).map(|(a, _)| a >> 12)
    }

    #[inline(always)]
    pub(crate) fn place(&self) -> Option<&Place> {
        unsafe { (*self.region.as_ptr()).as_ref() }
    }

    pub(crate) fn follow(&self, i: usize, to: *mut Block) {
        let mut l = self.link.get();
        l[i] = to;
        self.link.set(l)
    }

    pub fn kind(&self) -> u64 {
        self.key & !ADDRESS
    }

    pub fn went(&self, pc: u64) {
        let mut w = self.ways.borrow_mut();
        if w.len() < WAYS && !w.contains(&pc) {
            w.push(pc)
        }
    }

    pub fn ops_of(&self, n: usize) -> std::ops::Range<usize> {
        self.marks[n].op as usize..self.marks.get(n + 1).map_or(self.steps.len(), |m| m.op as usize)
    }
}

#[derive(Default)]
pub struct Fx(u64);
impl Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0 ^ self.0 >> 29
    }

    fn write(&mut self, b: &[u8]) {
        for x in b {
            self.write_u64(*x as u64)
        }
    }

    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95)
    }

    fn write_u8(&mut self, v: u8) {
        self.write_u64(v as u64)
    }

    fn write_u32(&mut self, v: u32) {
        self.write_u64(v as u64)
    }

    fn write_usize(&mut self, v: usize) {
        self.write_u64(v as u64)
    }

    fn write_isize(&mut self, v: isize) {
        self.write_u64(v as u64)
    }
}

pub type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<Fx>>;
pub type FxSet<K> = HashSet<K, BuildHasherDefault<Fx>>;

#[derive(Default)]
struct Live {
    blocks: Vec<(u32, u32, *mut Block)>,
    regions: Vec<(u32, u32, Arc<Region>)>,
}

/// A page whose writes are looked at, because code ran there.
#[derive(Default)]
pub(crate) struct Marked {
    /// The parts of 128 bytes that hold code.
    pub parts: u32,
    idle: u32,
}

pub struct Used(Box<[u64]>);

impl Used {
    pub fn new(places: usize) -> Used {
        Used(vec![0; places.div_ceil(64)].into_boxed_slice())
    }

    #[inline(always)]
    pub fn mark(&mut self, i: usize) {
        self.0[i / 64] |= 1 << (i % 64)
    }

    #[inline]
    pub fn each(&self, mut f: impl FnMut(usize)) {
        for (n, w) in self.0.iter().enumerate() {
            let mut w = *w;
            while w != 0 {
                f(n * 64 + w.trailing_zeros() as usize);
                w &= w - 1
            }
        }
    }

    #[inline]
    pub fn take(&mut self, f: impl FnMut(usize)) {
        self.each(f);
        self.0.fill(0)
    }
}

const FAST: usize = 32768;
// keys are stored inverted, so an empty table is all zeros and stays untouched memory
const NIL: (u64, *mut Block) = (0, std::ptr::null_mut());

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum StopAt {
    Name(u32),
    /// Other architectures: the first 4 bytes in memory order, lowest first, compared under `mask`;
    /// only 2 of them with `len` 2.
    Word {
        mask: u32,
        value: u32,
        len: u8,
    },
}

impl StopAt {
    pub fn x86(&self, i: &iced_x86::Instruction) -> bool {
        matches!(self, StopAt::Name(n) if *n == i.mnemonic() as u32 && !i.is_invalid())
    }

    pub fn word(&self, b: &[u8], n: usize) -> bool {
        let StopAt::Word { mask, value, len } = self else { return false };
        let (mut w, want) = ([0; 4], if *len < 4 { 2 } else { 4 });
        let Some(have) = b.get(..n).and_then(|b| b.get(..want)) else { return false };
        w[..want].copy_from_slice(have);
        u32::from_le_bytes(w) & mask == *value
    }
}

/// Addresses in the kernel half that the host answers instead of the code there. A run ends there
/// with [`crate::cpu::Exit::Door`]; the bytes in memory stay unchanged.
#[derive(Default, pretend_keep::Keep)]
pub struct Doors {
    at: HashSet<u64>,
    over: Vec<(u64, u64)>,
    id: u64,
}

impl Doors {
    pub fn new(at: HashSet<u64>) -> Doors {
        let one = |a: &u64| a.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29).wrapping_mul(0xd6e8_feb8_6659_fd93);
        let sum = at.iter().fold(at.len() as u64, |s, a| s.wrapping_add(one(a)));
        Doors { id: if at.is_empty() { 0 } else { sum | 1 }, at, over: vec![] }
    }

    pub fn over(mut self, mut list: Vec<(u64, u64)>) -> Doors {
        list.sort();
        let sum = list.iter().fold(self.id, |s, (a, b)| {
            s.rotate_left(7).wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(a ^ b.rotate_left(32))
        });
        (self.id, self.over) = (if list.is_empty() { self.id } else { sum | 1 }, list);
        self
    }

    pub fn has(&self, at: u64) -> bool {
        let i = self.over.partition_point(|r| r.0 <= at);
        self.at.contains(&at) || i > 0 && at < self.over[i - 1].1
    }
}

pub struct CodeCache {
    pub blocks: FxMap<u64, Vec<*mut Block>>,
    fast: Box<[(u64, *mut Block)]>,
    fast_used: Used,
    pub(crate) marks: FxMap<Key, Marked>,
    live: FxMap<Key, Live>,
    pages: BTreeSet<u64>,
    live_in: u64,
    /// All blocks by the pages of their addresses, whether live or not.
    on_page: FxMap<u64, Vec<*mut Block>>,
    pub breaks: FxSet<u64>,
    /// `breaks` and `points` in order.
    starts: Vec<u64>,
    /// Counts the changes of `starts`. Every region is compared with them again before it runs.
    pub(crate) turn: u64,
    pub(crate) points: Vec<u64>,
    pub(crate) pointed: u64,
    pub stops: Vec<StopAt>,
    /// Identifies this list, 0 when empty. Compiled code is shared by all machines and bound to one
    /// list.
    pub(crate) stops_id: u64,
    pub(crate) doors: std::sync::Arc<Doors>,
    pub count: usize,
    pub(crate) bytes: usize,
    pub jit: Option<Jit>,
    pub hot: u32,
    pub sync: bool,
    /// Blocks that left `blocks`. Their epoch is 0, so links that still lead to one are not followed.
    grave: Vec<*mut Block>,
    /// Compiled code that lost its block, by address and also freed once nothing runs.
    buried: FxMap<usize, Arc<Region>>,
    pub lane: Lane,
    chains: Vec<[u64; 4]>,
    chains_used: Used,
    shared: bool,
}

// the raw pointers never leave the cache, which moves between threads as a whole
unsafe impl Send for CodeCache {}

impl Default for CodeCache {
    fn default() -> Self {
        CodeCache {
            blocks: Default::default(),
            fast: vec![NIL; FAST].into_boxed_slice(),
            fast_used: Used::new(FAST),
            marks: Default::default(),
            live: Default::default(),
            pages: BTreeSet::new(),
            live_in: 0,
            on_page: Default::default(),
            breaks: Default::default(),
            starts: vec![],
            turn: 0,
            points: vec![],
            pointed: 0,
            stops: vec![],
            stops_id: 0,
            doors: Default::default(),
            count: 0,
            bytes: 0,
            jit: None,
            hot: 3000,
            sync: false,
            grave: vec![],
            buried: Default::default(),
            lane: Lane::default(),
            chains: vec![],
            chains_used: Used::new(2 * CHAIN),
            shared: false,
        }
    }
}

impl CodeCache {
    /// Jumps and calls to addresses from registers or memory, and where they went.
    pub fn crossroads(&self) -> Vec<(u64, Flow, Vec<u64>)> {
        let all = self.blocks.values().flatten().map(|b| unsafe { &**b });
        all.filter(|b| matches!(b.term, Term::Reg(_)) && b.flow != Flow::Ret)
            .map(|b| (b.last_pc(), b.flow, b.ways.borrow().clone()))
            .collect()
    }
}

impl Drop for CodeCache {
    fn drop(&mut self) {
        self.clear();
        self.sweep();
    }
}

impl CodeCache {
    pub fn clear(&mut self) {
        for (_, v) in self.blocks.drain() {
            v.iter().for_each(|b| unsafe { (**b).epoch.set(0) });
            self.grave.extend(v)
        }
        self.unchain_all();
        self.marks.clear();
        self.live.clear();
        self.pages.clear();
        self.on_page.clear();
        self.count = 0;
        self.shared = false;
    }

    pub(crate) fn add(&mut self, b: *mut Block) {
        let k = unsafe { &*b };
        (self.count, self.bytes) = (self.count + 1, self.bytes + k.weight());
        self.blocks.entry(k.key).or_default().push(b);
        for p in k.pages() {
            self.on_page.entry(p).or_default().push(b)
        }
    }

    /// From now on the block is compared with memory before it runs.
    fn forget(&mut self, b: *mut Block) {
        let k = unsafe { &*b };
        for key in k.homes.get() {
            if let Some(l) = self.live.get_mut(&key) {
                l.blocks.retain(|x| x.2 != b)
            }
        }
        k.epoch.set(0);
        k.noted.set(0)
    }

    /// Takes out one block. It may be the one that runs, and links may still lead to it.
    fn kill(&mut self, b: *mut Block) {
        self.forget(b);
        let k = unsafe { &*b };
        for p in k.pages() {
            if let Some(v) = self.on_page.get_mut(&p) {
                v.retain(|x| *x != b);
                if v.is_empty() {
                    self.on_page.remove(&p);
                }
            }
        }
        if let Some(v) = self.blocks.get_mut(&k.key) {
            v.retain(|x| *x != b);
            if v.is_empty() {
                self.blocks.remove(&k.key);
            }
        }
        self.count -= 1;
        self.grave.push(b)
    }

    /// Whether writes to a page have to be looked at because of its code.
    pub(crate) fn guards(&mut self, key: Key, epoch: u64) -> bool {
        let Some(m) = self.marks.get_mut(&key) else { return false };
        let live = self.live.get(&key).filter(|_| self.live_in == epoch);
        if live.is_some_and(|l| !l.blocks.is_empty() || !l.regions.is_empty()) {
            m.idle = 0;
            return true;
        }
        m.idle += 1;
        if m.idle < IDLE {
            return true;
        }
        self.marks.remove(&key);
        false
    }

    fn unchain_all(&mut self) {
        let chains = &mut self.chains;
        self.chains_used.take(|i| chains[i] = [0; 4]);
    }

    /// The upper bits of `entry` also name the decode kind; an epoch of 0 matches nothing.
    pub(crate) fn chain(&mut self, pc: u64, kind: u64, new: Option<Chain>) {
        if self.chains.is_empty() {
            self.chains = vec![[0; 4]; 2 * CHAIN];
            self.lane.chain = self.chains.as_mut_ptr() as *mut Chain;
        }
        let i = crate::jit::chain_slot(pc) + if kind & NARROW != 0 { CHAIN } else { 0 };
        const _: () = assert!(size_of::<Chain>() == 32 && align_of::<Chain>() == 8);
        let Some(new) = new else { return };
        let to: [u64; 4] = unsafe { std::mem::transmute(Chain { entry: new.entry | kind & !NARROW, ..new }) };
        if self.chains[i][0] != pc {
            self.chains[i ^ 1] = self.chains[i];
            self.chains_used.mark(i ^ 1)
        }
        self.chains[i] = to;
        self.chains_used.mark(i)
    }

    pub(crate) fn unchain(&mut self, pc: u64, kind: u64) {
        if !self.chains.is_empty() {
            let i = crate::jit::chain_slot(pc) + if kind & NARROW != 0 { CHAIN } else { 0 };
            for i in [i, i ^ 1] {
                if self.chains[i][0] == pc {
                    self.chains[i] = [0; 4]
                }
            }
        }
    }

    /// Only for a processor that runs nothing, because the running code may be among what it frees.
    pub(crate) fn sweep(&mut self) {
        if !self.buried.is_empty() {
            for (_, r) in self.buried.drain() {
                self.bytes -= r.weight()
            }
        }
        if self.grave.is_empty() || self.grave.len() * PER_DEAD < self.count && !self.full() {
            return;
        }
        let dead = |b: *mut Block| !b.is_null() && unsafe { (*b).epoch.get() == 0 };
        let fast = &mut self.fast;
        self.fast_used.each(|i| {
            if dead(fast[i].1) {
                fast[i] = NIL
            }
        });
        for b in self.blocks.values().flatten() {
            let link = unsafe { &(**b).link };
            link.set(link.get().map(|to| if dead(to) { std::ptr::null_mut() } else { to }))
        }
        for b in self.grave.drain(..) {
            let b = unsafe { Box::from_raw(b) };
            self.bytes -= b.weight()
        }
    }

    /// Keeps a region that its block gives up. Compiled code does not own the region it runs in, and
    /// neither does the chain table that led there.
    pub(crate) fn bury(&mut self, r: Arc<Region>) {
        let weight = r.weight();
        if self.buried.insert(Arc::as_ptr(&r) as usize, r).is_none() {
            self.bytes += weight
        }
    }

    pub fn full(&self) -> bool {
        self.count > MOST_BLOCKS || self.bytes > MOST_BYTES
    }

    pub fn set_stops(&mut self, new: Vec<StopAt>) {
        use std::hash::{Hash, Hasher};
        if self.stops != new {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            new.hash(&mut h);
            self.stops_id = if new.is_empty() { 0 } else { h.finish() | 1 };
            self.stops = new;
            self.clear()
        }
    }

    pub fn set_breaks(&mut self, new: HashSet<u64>) {
        self.take_breaks(new.into_iter().collect())
    }

    fn take_breaks(&mut self, new: FxSet<u64>) {
        if new == self.breaks {
            return;
        }
        let changed = new.symmetric_difference(&self.breaks).copied().collect();
        self.breaks = new;
        self.cut_at(changed)
    }

    pub(crate) fn set_points(&mut self, new: Vec<u64>) {
        let changed = new
            .iter()
            .filter(|a| !self.points.contains(a))
            .chain(self.points.iter().filter(|a| !new.contains(a)))
            .copied()
            .collect();
        self.points = new;
        self.cut_at(changed)
    }

    pub(crate) fn begins(&self, at: u64) -> bool {
        self.starts.binary_search(&at).is_ok() || self.is_door(at)
    }

    #[inline]
    pub(crate) fn is_door(&self, at: u64) -> bool {
        self.doors.id != 0 && at >= crate::mem::HIGH && self.doors.has(at)
    }

    pub(crate) fn borders(&self) -> u64 {
        self.stops_id ^ self.doors.id
    }

    /// The breakpoints inside of these pieces of code.
    pub(crate) fn breaks_in(&self, src: &[(u64, Vec<u8>)]) -> Vec<u64> {
        let mut all = vec![];
        for (pc, s) in src.iter().filter(|_| !self.starts.is_empty()) {
            // code at the end of the address space goes on at 0
            let (before, from) = self.starts.split_at(self.starts.partition_point(|a| a < pc));
            let inside = |a: &&u64| a.wrapping_sub(*pc) < s.len() as u64;
            all.extend(from.iter().chain(before).take_while(inside))
        }
        all
    }

    pub fn set_doors(&mut self, new: &std::sync::Arc<Doors>) {
        if !std::sync::Arc::ptr_eq(&self.doors, new) {
            let same = self.doors.id == new.id;
            self.doors = new.clone();
            if !same {
                self.clear()
            }
        }
    }

    /// Drops the blocks that hold one of these addresses. Regions with one in them are found by `turn`.
    fn cut_at(&mut self, changed: Vec<u64>) {
        self.starts = self.breaks.iter().chain(&self.points).copied().collect();
        self.starts.sort_unstable();
        self.starts.dedup();
        for a in changed {
            let there = self.on_page.get(&(a >> 12)).into_iter().flatten().copied();
            let holds = |b: &*mut Block| unsafe { a.wrapping_sub((**b).at) < (**b).len as u64 };
            let hit: Vec<*mut Block> = there.filter(holds).collect();
            hit.into_iter().for_each(|b| self.kill(b))
        }
        self.turn += 1;
        self.unchain_all()
    }
}

pub struct Shelf {
    space: Option<u32>,
    code: CodeCache,
    epoch: u64,
    stale: bool,
    exact: bool,
}

const SHELF: usize = 16;
const SHELF_BYTES: usize = 128 << 20;

/// The address part of a key. The kind replaces the bits above, so a lookup must compare the block's
/// address as well.
pub const ADDRESS: u64 = (1 << 48) - 1;
/// Marks 32 bit code; below it are 11 mode bits and 4 architecture bits.
pub const NARROW: u64 = 1 << 63;

#[inline(always)]
pub fn key(pc: u64, kind: u64) -> u64 {
    pc & ADDRESS | kind
}

impl Cpu {
    pub fn fetch(&mut self, at: u64, buf: &mut [u8]) -> Result<usize, Fault> {
        let gone = |why| Fault::Page { at, access: Access::Run, why };
        if !self.paged() {
            match self.mem.fetch(at, buf) {
                Err(Why::Unmapped) if self.elsewhere(at) => {}
                r => return r.map_err(gone),
            }
        }
        let mut n = 0;
        for (a, part) in self.parts(at, buf.len()).collect::<Vec<_>>() {
            let had = match self.place(a, Access::Run) {
                Ok(real) => self.mem.fetch(real, &mut buf[n..n + part]).map_err(gone),
                Err(f) => Err(f),
            };
            match had {
                Ok(m) => n += m,
                Err(f) if n == 0 => return Err(f),
                Err(_) => break,
            }
        }
        Ok(n)
    }

    fn parts(&self, at: u64, len: usize) -> impl Iterator<Item = (u64, usize)> + '_ {
        let size = |a| if tables::uneven(self, a) { tables::PART } else { 4096 };
        crate::mem::split_pages(at, len).flat_map(move |(a, n)| crate::mem::split(a, n, size(a)))
    }

    pub(crate) fn holds(&self, at: u64, bytes: &[u8]) -> bool {
        if !self.paged() {
            return self.mem.holds(at, bytes);
        }
        self.parts(at, bytes.len()).all(|(a, n)| {
            self.runs_at(a).is_some_and(|real| self.mem.holds(real, &bytes[a.wrapping_sub(at) as usize..][..n]))
        })
    }

    pub(crate) fn mark_code(&mut self, pc: u64, len: u64) {
        for (a, n) in crate::mem::split_pages(pc, len as usize) {
            let vpn = a >> 12;
            let key = self.key_of(vpn);
            let bits = chunks(a, n as u64);
            let m = self.code.marks.entry(key).or_default();
            let first = m.parts == 0;
            (m.parts, m.idle) = (m.parts | bits, 0);
            self.code.shared |= key & crate::mem::SHARED_KEY != 0;
            if first && (key & crate::mem::SHARED_KEY != 0 || self.paged()) {
                self.flush_writes()
            } else if first {
                let e = &mut self.tlb[vpn as usize & (crate::cpu::TLB - 1)];
                (e.w, e.slow) = (u64::MAX, 0)
            }
        }
    }

    fn places(&self, pc: u64, len: usize) -> Vec<(Key, u64, u32, u32)> {
        let one = |(a, n): (u64, usize)| {
            let off = (a & 4095) as u32;
            (self.key_of(a >> 12), a >> 12, off, off + n as u32)
        };
        crate::mem::split_pages(pc, len).map(one).collect()
    }

    fn enlist(&mut self, pc: u64, len: usize, what: Result<*mut Block, &Arc<Region>>) {
        if self.code.live_in != self.epoch {
            self.code.live.clear();
            self.code.pages.clear();
            self.code.live_in = self.epoch;
        }
        let places = self.places(pc, len);
        if let (Ok(b), Some(first), Some(last)) = (&what, places.first(), places.last()) {
            // the instructions of a block never need more than two pages
            unsafe { (**b).homes.set([first.0, last.0]) }
        }
        for (key, vpn, from, to) in places {
            self.code.pages.insert(vpn);
            let l = self.code.live.entry(key).or_default();
            match what {
                Ok(b) => l.blocks.push((from, to, b)),
                Err(r) => l.regions.push((from, to, r.clone())),
            }
        }
    }

    fn block_is_live(&mut self, b: *mut Block) {
        let (pc, len) = unsafe { ((*b).at, (*b).len as usize) };
        self.mark_code(pc, len as u64);
        self.enlist(pc, len, Ok(b))
    }

    pub(crate) fn region_is_live(&mut self, r: &Arc<Region>) {
        for (pc, s) in &r.src {
            self.mark_code(*pc, s.len() as u64);
            let there = self.places(*pc, s.len()).iter().all(|(key, _, from, to)| {
                let l = self.code.live.get(key).filter(|_| self.code.live_in == self.epoch);
                l.is_some_and(|l| l.regions.iter().any(|x| (x.0, x.1) == (*from, *to) && Arc::ptr_eq(&x.2, r)))
            });
            if !there {
                self.enlist(*pc, s.len(), Err(r))
            }
        }
    }

    fn forget_region(&mut self, r: &Arc<Region>) {
        for (pc, s) in &r.src {
            for (key, ..) in self.places(*pc, s.len()) {
                if let Some(l) = self.code.live.get_mut(&key) {
                    l.regions.retain(|x| !Arc::ptr_eq(&x.2, r))
                }
            }
        }
        for pc in &r.entries {
            self.code.unchain(*pc, r.kind);
            for b in self.code.blocks.get(&key(*pc, r.kind)).into_iter().flatten() {
                let k = unsafe { &**b };
                if k.place().is_some_and(|p| Arc::ptr_eq(&p.region, r)) {
                    k.checked.set((0, 0))
                }
            }
        }
    }

    fn forget(&mut self, blocks: Vec<*mut Block>, regions: Vec<Arc<Region>>) -> bool {
        let any = !blocks.is_empty() || !regions.is_empty();
        blocks.into_iter().for_each(|b| self.code.forget(b));
        regions.iter().for_each(|r| self.forget_region(r));
        any
    }

    pub(crate) fn code_written(&mut self, key: Key, from: u32, to: u32) -> bool {
        let Some(l) = self.code.live.get(&key).filter(|_| self.code.live_in == self.epoch) else { return false };
        let blocks = l.blocks.iter().filter(|(a, b, _)| *a < to && *b > from).map(|x| x.2).collect();
        let mut regions: Vec<Arc<Region>> = vec![];
        for (_, _, r) in l.regions.iter().filter(|(a, b, _)| *a < to && *b > from) {
            if !regions.iter().any(|x| Arc::ptr_eq(x, r)) {
                regions.push(r.clone())
            }
        }
        self.forget(blocks, regions)
    }

    pub fn change_memory(&mut self, new: Mem) {
        if self.code.shared || self.code.live_in != self.epoch || self.paged() {
            self.mem = new;
            return self.flush();
        }
        let other: Vec<u64> = self.code.pages.iter().copied().filter(|p| !self.mem.same_code(&new, *p)).collect();
        self.change_code_of(new, other)
    }

    /// The same for a memory that can only differ in these pages, without a look at all others that have code.
    pub fn change_written(&mut self, new: Mem, written: &std::collections::BTreeSet<u64>) {
        if self.code.shared || self.code.live_in != self.epoch || self.paged() {
            self.mem = new;
            return self.flush();
        }
        let code = written.iter().copied().filter(|p| self.code.pages.contains(p));
        let other = code.filter(|p| !self.mem.same_code(&new, *p)).collect();
        self.change_code_of(new, other)
    }

    fn change_code_of(&mut self, new: Mem, other: Vec<u64>) {
        if other.len() > 64 {
            self.epoch += 1
        } else {
            other.into_iter().for_each(|p| _ = self.code_written(self.mem.key(p), 0, 4096))
        }
        self.mem = new;
        self.remapped()
    }

    /// Must be called before memory at these addresses is remapped or changes its rights.
    pub(crate) fn code_moves(&mut self, start: u64, len: u64) {
        let (from, to) = (start >> 12, start.saturating_add(len).div_ceil(4096));
        if from >= to || self.code.live_in != self.epoch || self.code.pages.range(from..to).next().is_none() {
            return;
        }
        let gone: Vec<u64> = self.code.pages.range(from..to).copied().collect();
        let there = gone.iter().filter_map(|p| self.code.on_page.get(p)).flatten().copied();
        let blocks = there.filter(|b| unsafe { (**b).epoch.get() == self.epoch }).collect();
        let hit =
            |pc: u64, len: usize| crate::mem::split_pages(pc, len.max(1)).any(|(a, _)| (from..to).contains(&(a >> 12)));
        let mut regions: Vec<Arc<Region>> = vec![];
        for (.., r) in self.code.live.values().flat_map(|l| &l.regions) {
            if r.src.iter().any(|(pc, s)| hit(*pc, s.len())) && !regions.iter().any(|x| Arc::ptr_eq(x, r)) {
                regions.push(r.clone())
            }
        }
        self.forget(blocks, regions);
        for p in gone {
            self.code.pages.remove(&p);
        }
    }

    pub fn block(&mut self, pc: u64) -> Result<*mut Block, Fault> {
        let k = key(pc, self.regs.kind());
        let slot = (pc ^ pc >> 13) as usize & (FAST - 1);
        let f = self.code.fast[slot];
        if f.0 == !k && unsafe { (*f.1).epoch.get() == self.epoch && (*f.1).pc == pc } {
            return Ok(f.1);
        }
        if pc >= crate::mem::HIGH && self.mem.guarded && self.regs.mode & crate::arch::mode::KERNEL == 0 {
            return Err(Fault::Page { at: pc, access: Access::Run, why: Why::NonCanonical });
        }
        if pc >= TOP && !(self.mem.wide && (self.regs.arch != Arch::X86 || crate::x86sys::canonical(&self.regs, pc))) {
            return Err(Fault::Page { at: pc, access: Access::Run, why: Why::NonCanonical });
        }
        let b = match self.known(pc) {
            Some(b) => b,
            None => {
                let b = match self.from_shelf(pc) {
                    Some(b) => b,
                    None => self.make_block(pc, crate::lift::KEPT)?,
                };
                if let Some(r) = self.ran.as_mut().filter(|r| r.len() < 10_000_000) {
                    r.push((b.at, b.len))
                }
                let b = Box::into_raw(Box::new(b));
                self.code.add(b);
                self.block_is_live(b);
                let oldest = self.code.blocks.get(&k).filter(|v| v.len() > VERSIONS).map(|v| v[0]);
                if let Some(old) = oldest {
                    self.code.kill(old)
                }
                b
            }
        };
        let new = unsafe { &*b };
        if self.fresh.is_some() && new.noted.replace(self.epoch) != self.epoch {
            self.ran_fresh(new.at, &new.bytes, new.kind())
        }
        self.code.fast[slot] = (!k, b);
        self.code.fast_used.mark(slot);
        Ok(b)
    }

    /// Drops all decoded code, so that [`Cpu::ran`] can record blocks as they are decoded, at no
    /// cost to the run.
    pub fn note_code(&mut self) {
        self.code.clear();
        self.shelf.clear();
        self.epoch += 1;
        self.flush_writes();
        self.ran = Some(vec![])
    }

    /// Whether [`Cpu::ran`] has all of these blocks, which are compiled as one piece. Otherwise it would miss
    /// their first run.
    pub(crate) fn is_recorded(&self, blocks: &[Block]) -> bool {
        let has = |b: &Block| {
            let there = self.code.blocks.get(&b.key);
            there.is_some_and(|v| v.iter().any(|x| unsafe { (**x).pc == b.pc && (**x).len >= b.len }))
        };
        // a jump into the middle of a block makes another one of its end
        let inside = |b: &Block, a: &Block| a.at <= b.at && b.at + b.len as u64 <= a.at + a.len as u64;
        self.ran.is_none() || blocks.iter().all(|b| has(b) || blocks.iter().any(|a| inside(b, a) && has(a)))
    }

    fn from_shelf(&self, pc: u64) -> Option<Block> {
        if self.shelf.is_empty() || !self.code.breaks.is_empty() || !self.code.points.is_empty() {
            return None;
        }
        let k = key(pc, self.regs.kind());
        let at = self.regs.arch.code_at(pc);
        let list = self.shelf.iter().rev().take(4).filter(|s| {
            s.code.breaks.is_empty()
                && s.code.points.is_empty()
                && s.code.borders() == self.code.borders()
                && s.exact == self.exact
        });
        let b = list
            .filter_map(|s| s.code.blocks.get(&k))
            .flatten()
            .find(|b| unsafe { (***b).pc == pc && self.holds(at, &(***b).bytes) })?;
        let b = unsafe { (**b).copy() };
        b.epoch.set(self.epoch);
        Some(b)
    }

    pub fn change_code(&mut self, from: Option<u32>, to: u32) {
        let mut s = match self.shelf.iter().position(|s| s.space == Some(to)) {
            Some(i) => self.shelf.remove(i),
            None => match self.shelf.iter().rposition(|s| s.space.is_none()) {
                Some(i) => Shelf { stale: true, ..self.shelf.remove(i) },
                None if self.shelf.len() >= SHELF => Shelf { stale: true, ..self.shelf.remove(0) },
                None => Shelf { space: None, code: CodeCache::default(), epoch: 1, stale: false, exact: self.exact },
            },
        };
        std::mem::swap(&mut self.code, &mut s.code);
        std::mem::swap(&mut self.epoch, &mut s.epoch);
        if let Some(j) = &mut self.fresh {
            j.space = to
        }
        if s.stale || self.code.shared {
            self.epoch += 1
        }
        (self.code.jit, self.code.hot, self.code.sync) = (s.code.jit, s.code.hot, s.code.sync);
        let (a, b) = (&mut self.code.lane, &s.code.lane);
        (a.runs, a.insns, a.fills, a.searches) = (b.runs, b.insns, b.fills, b.searches);
        if std::mem::replace(&mut s.exact, self.exact) != self.exact {
            self.code.clear()
        }
        if self.code.breaks != s.code.breaks {
            self.code.take_breaks(s.code.breaks.clone())
        }
        if self.code.stops != s.code.stops {
            self.code.set_stops(s.code.stops.clone())
        }
        self.code.set_doors(&s.code.doors);
        // the next run takes the breakpoints of the debug registers from the registers again
        self.points = Default::default();
        if from.is_some() {
            self.shelf.iter_mut().filter(|x| x.space == from).for_each(|x| x.space = None)
        }
        (s.space, s.stale) = (from, false);
        self.shelf.push(s);
        // a callback of a run may have put the code of that run on the shelf
        while self.depth == 0
            && self.shelf.len() > 1
            && self.shelf.iter().map(|s| s.code.bytes).sum::<usize>() > SHELF_BYTES
        {
            self.shelf.remove(0);
        }
    }

    pub fn code_ends(&mut self, space: u32) {
        self.shelf.iter_mut().filter(|s| s.space == Some(space)).for_each(|s| s.space = None)
    }

    pub fn shelf_is_old(&mut self) {
        self.shelf.iter_mut().for_each(|s| s.stale = true)
    }

    pub fn stops_at(&mut self, at: u64) -> bool {
        let mut b = [0; 16];
        let Ok(n) = self.fetch(at, &mut b) else { return false };
        if self.regs.arch == Arch::X86 {
            let i = iced_x86::Decoder::with_ip(self.regs.bits, &b[..n.min(15)], at, iced_x86::DecoderOptions::NONE)
                .decode();
            return self.code.stops.iter().any(|s| s.x86(&i));
        }
        self.code.stops.iter().any(|s| s.word(&b, n))
    }

    pub(crate) fn known(&mut self, pc: u64) -> Option<*mut Block> {
        self.code.lane.searches += 1;
        let epoch = self.epoch;
        let versions = self.code.blocks.get(&key(pc, self.regs.kind()))?;
        let b = *versions.iter().find(|b| unsafe {
            (***b).pc == pc && ((***b).epoch.get() == epoch || self.holds((***b).at, &(***b).bytes))
        })?;
        let k = unsafe { &*b };
        if k.epoch.get() != epoch {
            k.epoch.set(epoch);
            self.block_is_live(b);
        }
        Some(b)
    }

    pub(crate) fn live(&self, pc: u64) -> Option<*mut Block> {
        let versions = self.code.blocks.get(&key(pc, self.regs.kind()))?;
        versions.iter().copied().find(|b| unsafe { (**b).pc == pc && (**b).epoch.get() == self.epoch })
    }

    pub fn make_block(&mut self, pc: u64, max: usize) -> Result<Block, Fault> {
        let code = crate::lift::lift(self, pc, max)?;
        let mut bytes = vec![0u8; code.len as usize];
        let at = self.regs.arch.code_at(pc);
        let _ = self.fetch(at, &mut bytes);
        Ok(Block {
            key: key(pc, code.kind),
            steps: code.ops.iter().map(|o| Step { f: crate::interp::handler(o), op: *o }).collect(),
            marks: code.marks.into_boxed_slice(),
            term: code.term,
            flow: code.flow,
            pc,
            at,
            len: code.len,
            extra: code.extra,
            bytes: bytes.into_boxed_slice(),
            brk: self.code.begins(at) || !self.code.stops.is_empty() && self.stops_at(at),
            touch: Default::default(),
            touches: Default::default(),
            epoch: Cell::new(self.epoch),
            link: Cell::new([std::ptr::null_mut(); 2]),
            ways: Default::default(),
            heat: Default::default(),
            need: Default::default(),
            left: Default::default(),
            region: Default::default(),
            checked: Default::default(),
            wait: Default::default(),
            lost: Default::default(),
            zone: Default::default(),
            noted: Default::default(),
            spent: Default::default(),
            homes: Default::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::Exit;
    use crate::mem::{R, X};

    const AT: u64 = 0x40_0000;

    fn machine(code: &[u8]) -> Box<Cpu> {
        let mut mem = Mem::new();
        mem.map_zero(AT, 0x1000, R | X);
        let mut c = Cpu::new(mem);
        c.regs.pc = AT;
        c.poke(AT, code);
        c
    }

    #[test]
    fn code_at_the_end_of_the_address_space() {
        let mut c = machine(&[0x90, 0x90, 0x90, 0xeb, 0xfb]);
        let mut moved = |at: u64, kind: u64| {
            let mut b = c.make_block(AT, 64).unwrap();
            (b.pc, b.at, b.key) = (at, at, key(at, kind));
            b
        };
        let b = moved(0xffff_fffe, NARROW);
        assert_eq!([0, 1, 2, 3, 4].map(|n| b.insn_pc(n)), [0xffff_fffe, 0xffff_ffff, 0, 1, 3]);
        let b = moved(u64::MAX - 1, 0);
        assert_eq!([0, 1, 2, 3, 4].map(|n| b.insn_pc(n)), [u64::MAX - 1, u64::MAX, 0, 1, 3]);

        let b = Box::into_raw(Box::new(b));
        c.code.add(b);
        c.block_is_live(b);
        c.code_moves(0x1000, 0x1000);
        assert_ne!(unsafe { (*b).epoch.get() }, 0);
        c.code_moves(0, 0x1000);
        assert_eq!(unsafe { (*b).epoch.get() }, 0, "its second page was remapped");
        c.code.set_breaks([AT].into());
        assert_eq!(c.code.count, 1);
        c.code.set_breaks([AT, 1].into());
        assert_eq!((c.code.count, c.code.blocks.len()), (0, 0));
    }

    #[test]
    fn a_breakpoint_only_drops_the_code_around_it() {
        const NEXT: u64 = AT + 0x1000;
        let mut c = machine(&[]);
        c.mem.map_zero(NEXT, 0x1000, R | X);
        // the second one goes on in the next page
        let places = [AT, NEXT - 4, NEXT + 0x100];
        places.iter().for_each(|at| _ = c.poke(*at, &[0x90, 0x90, 0x90, 0xeb, 0xfe]));
        let all = |c: &mut Cpu| places.map(|at| c.block(at).unwrap());
        let old = all(&mut c);
        c.code.set_breaks([NEXT, NEXT + 0x200].into());
        assert_eq!((c.code.count, c.code.grave.len()), (2, 1));
        let new = all(&mut c);
        assert_eq!([0, 1, 2].map(|i| old[i] == new[i]), [true, false, true]);
        c.code.set_points(vec![NEXT - 2, NEXT + 0x100]);
        let new = all(&mut c).map(|b| unsafe { ((*b).len, (*b).brk) });
        assert_eq!(new, [(5, false), (2, false), (5, true)]);
        assert_eq!(
            c.code.breaks_in(&[(NEXT - 4, vec![0; 6]), (NEXT + 0x100, vec![0; 5])]),
            [NEXT - 2, NEXT, NEXT + 0x100]
        );
        c.code.set_breaks([].into());
        c.code.set_points(vec![]);
        assert!(all(&mut c).iter().all(|b| unsafe { !(**b).brk }));
    }

    /// `add eax, 0; jmp next`, 19 times `inc rax; jmp next` and `jmp AT`: 21 blocks with 41 instructions.
    fn round() -> Vec<u8> {
        let mut code = vec![0x83, 0xc0, 0, 0xeb, 0];
        code.extend([0x48, 0xff, 0xc0, 0xeb, 0].repeat(19));
        code.extend([0xeb, 0x9a]);
        code
    }

    fn weight(c: &Cpu) -> usize {
        c.code.blocks.values().flatten().map(|b| unsafe { &**b }.weight()).sum()
    }

    #[test]
    fn dead_code_stays_until_no_link_leads_to_it() {
        let mut c = machine(&round());
        let mut sum = 0;
        // all of them are inside of an instruction, so nothing stops there
        for (breaks, dead) in [(vec![], 0), (vec![AT + 7], 1), (vec![AT + 7, AT + 12, AT + 17], 0)] {
            c.code.set_breaks(breaks.into_iter().collect());
            for _ in 0..3 {
                assert_eq!((c.run(c.icount + 41), c.regs.pc), (Exit::Limit, AT));
                sum += 19;
                assert_eq!((c.regs.r[0], c.code.count, c.code.grave.len()), (sum, 21, dead))
            }
        }
        assert_eq!(c.code.bytes, weight(&c))
    }

    #[test]
    fn many_versions_of_one_block_leave_the_others_alone() {
        let mut c = machine(&round());
        assert_eq!(c.run(41), Exit::Limit);
        let (searches, mut sum) = (c.code.lane.searches, 19);
        for n in 1..=100 {
            c.poke(AT + 2, &[n]);
            assert_eq!((c.run(c.icount + 41), c.regs.pc), (Exit::Limit, AT));
            sum += 19 + n as u64;
            assert_eq!(c.regs.r[0], sum)
        }
        assert_eq!(c.code.lane.searches, searches + 100);
        assert_eq!(c.code.count, 20 + VERSIONS);
        assert!(c.code.bytes < weight(&c) * 5 / 4)
    }

    #[test]
    fn another_program_has_the_same_stops() {
        let mut c = machine(&[0x90, 0x0f, 0xa2, 0xeb, 0xfe]);
        c.code.set_stops(vec![StopAt::Name(iced_x86::Mnemonic::Cpuid as u32)]);
        for space in 1..4 {
            c.regs.pc = AT;
            assert_eq!(c.run(c.icount + 50), Exit::Break, "in program {space}");
            assert_eq!(c.regs.pc, AT + 1);
            c.change_code(Some(space - 1), space)
        }
    }

    #[test]
    fn debug_registers_do_not_count_in_another_program() {
        use crate::x86sys::at::DR;
        const GONE: u64 = 0x50_0000;
        let mut c = machine(&[0xeb, 0xfe]);
        (c.regs.sys[DR], c.regs.sys[DR + 7]) = (GONE, 1);
        for space in 1..3 {
            c.regs.pc = GONE;
            assert_eq!(c.run(c.icount + 50), Exit::Fault(Fault::Trap(1)), "in program {space}");
            c.change_code(Some(space - 1), space)
        }
        c.regs.sys = Default::default();
        assert!(matches!(c.run(c.icount + 50), Exit::Fault(Fault::Page { at: GONE, .. })));
    }

    #[test]
    fn code_from_the_shelf_keeps_what_is_asked_for() {
        // two additions, and only the flags of the second one are ever read
        let mut c = machine(&[0x83, 0xc0, 1, 0x83, 0xc0, 2, 0xeb, 0xfe]);
        let flags = |c: &mut Cpu| {
            let b = c.block(AT).unwrap();
            unsafe { &*b }.steps.iter().filter(|s| s.op.fl != 0).count()
        };
        assert_eq!(flags(&mut c), 1);
        c.change_code(Some(0), 1);
        c.keep_all(true);
        assert_eq!(flags(&mut c), 2);
        c.change_code(Some(1), 0);
        assert_eq!(flags(&mut c), 2);
    }

    #[test]
    fn the_shelf_keeps_the_code_of_a_run() {
        let mut c = machine(&[0xeb, 0xfe]);
        c.code.bytes += SHELF_BYTES + 1;
        let there = |c: &Cpu| c.shelf.iter().any(|s| s.space == Some(0));
        c.depth = 1;
        c.change_code(Some(0), 1);
        c.change_code(Some(1), 2);
        assert!(there(&c));
        c.depth = 0;
        c.change_code(Some(2), 3);
        assert!(!there(&c));
    }

    #[test]
    fn words_are_compared_as_far_as_they_are_there() {
        let word = |value, len| StopAt::Word { mask: !0, value, len };
        let b = [1, 2, 3, 4];
        assert!(word(0x0403_0201, 4).word(&b, 4) && word(0x0201, 2).word(&b, 4));
        for n in 0..4 {
            assert_eq!(word(0x0201, 2).word(&b[..n], n), n >= 2);
            assert!(!word(0x0403_0201, 4).word(&b[..n], n) && !word(0x0403_0201, 4).word(&b, n))
        }
    }

    #[test]
    fn long_code_is_cut_the_same_way() {
        use crate::cpu::Exit;
        use crate::mem::{Back, Mem, R, X};
        const AT: u64 = 0x40_0000;
        const N: usize = 100_000;
        let mut mem = Mem::new();
        mem.map(AT, 0x5_0000, R | X, Back::Zero, 0, 0, AT);
        let mut c = Cpu::new(mem);
        (c.regs.bits, c.regs.pc) = (64, AT);
        let mut b = [0x48, 0xff, 0xc0].repeat(N - 1);
        b.push(0xe9);
        b.extend((-(b.len() as i32) - 4).to_le_bytes());
        c.poke(AT, &b);
        for i in 1..=400 {
            assert_eq!(c.run(i * 5003), Exit::Limit);
        }
        let rounds = 400 * 5003 / N as u64;
        assert_eq!(c.regs.r[0], 400 * 5003 - rounds);
        assert!(c.code.count < 6 * N / 64, "{} blocks", c.code.count);
    }

    #[test]
    fn doors_count_in_code_of_another_program() {
        use crate::cpu::Exit;
        use crate::mem::{Back, Mem, R, W, X};
        const AT: u64 = 0xffff_8000_0010_0000;
        let mut mem = Mem::new();
        (mem.wide, mem.guarded) = (true, true);
        mem.map(AT, 0x1000, R | W | X, Back::Zero, 0, 0, AT);
        let mut c = Cpu::new(mem);
        c.regs.bits = 64;
        c.regs.mode = crate::arch::mode::KERNEL;
        c.poke(AT, &[0x90, 0xeb, 0x00, 0x90, 0xeb, 0xfe]);
        c.code.set_doors(&std::sync::Arc::new(Doors::new([AT + 3].into())));
        for space in 1..4 {
            c.regs.pc = AT;
            assert_eq!(c.run(c.icount + 50), Exit::Door, "in program {space}");
            assert_eq!(c.regs.pc, AT + 3);
            c.through = AT + 3;
            assert_eq!(c.run(c.icount + 50), Exit::Limit);
            c.change_code(Some(space - 1), space);
        }
    }
}
