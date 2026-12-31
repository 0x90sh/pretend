//! Looks for the places that tell copies of the same code apart where recovery found none or not enough:
//! the position in byte code, that of a machine inside of the machine, the state of flattened code.
//! What a call of the function did names the candidates, and trying them decides.

use crate::say::some;
use pretend_core::code::FxMap;
use pretend_core::Cpu;
use pretend_form::brake::{lock, Brake};
use pretend_recover::Loc;
use pretend_ssa::shape::{Loop, Shape};
use pretend_ssa::{End, Func, Op, Spot, Val};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const MOST_KEYS: usize = 3;
/// Sets of keys that are tried in one round, and pairs among those of the first one.
const TRIES: usize = 16;
const PAIRS: usize = 4;
/// Instructions that recovery may follow for one try. A wrong key often never ends, so all get few of
/// them first, and more only if none of them helped.
const STEPS: [u64; 5] = [15_000, 60_000, 120_000, 250_000, 1_000_000];
/// With the right key recovery follows about what the calls executed, and the ways that they did not take.
const STEPS_OF_RUN: u64 = 4;
/// What one try and all of them together may follow for a function that is closed as it is, in times of
/// what its first result took. Only a part of them reaches the machine inside of the first one, and it
/// takes a few times as much as the outer one alone.
const STEPS_OF_FIRST: u64 = 12;
const ALL_OF_FIRST: u64 = 64;
/// The most of all these tries of one look, unless the first result alone took more.
const MOST_OF_CLOSED: u64 = 2_000_000;
/// What all tries for one function may follow together, and half of it once more for words in memory. Counted
/// in instructions, so that the result does not depend on what else the machine does.
pub const ALL_STEPS: u64 = 4_000_000;
/// With the right key a function becomes small. Larger ones are not simplified, that takes too long.
const MOST_COPIES: usize = 3000;
/// A key that does not close a function has to leave this many of ten parts at most.
const SMALLER: usize = 9;

const MOST_HEADS: usize = 3;
/// Rounds of a loop that say something about it.
const LEAST_ROUNDS: usize = 4;
const MOST_ROUNDS: usize = 3000;
/// Candidates of one loop, and those among them that always change together.
const PLACES: usize = 8;
const ALIKE: usize = 3;
/// Blocks of a round that tell where it went.
const WAY: usize = 12;
/// Comparisons with constants that make a loop a dispatcher.
const DECISIONS: usize = 3;
/// The frame is looked at from this far above the stack pointer at the entry.
pub const ABOVE: u64 = 0x40;
pub const MOST_FRAME: u64 = 0x1000;
pub const MOST_SHOTS: usize = 4000;
pub const MOST_BLOCKS: usize = 300_000;
/// How far below its entry the stack of a function may reach.
pub const DEEPEST: i64 = 1 << 20;
/// Different words of one call whose reads are counted.
pub const MOST_READS: usize = 1 << 17;
/// Words that are looked at in every round, where recovery follows them and elsewhere.
const MOST_WORDS: usize = 32;
const MOST_OUTSIDE: usize = 16;
/// The size of a structure that a register points to.
const MOST_FIELD: i64 = 0x1000;

/// Numbers of the places in a [`Shot`]: registers, words of the frame, halves of vectors, words in memory.
const FRAME: usize = 16;
const VECTORS: usize = 1 << 16;
const WORDS: usize = 1 << 17;

/// Where the code of a function reads.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Cell {
    /// Distance from the stack pointer at the entry.
    Stack(i64),
    /// An address that belongs to hidden code.
    Hidden(u64),
    /// Any other address. Recovery does not follow its content, because other code may change it.
    Outside(u64),
}

/// A place in memory and how many bytes are read there.
pub type Word = (Cell, u8);

impl Cell {
    fn at(self, entry: u64) -> u64 {
        match self {
            Cell::Stack(n) => entry.wrapping_add_signed(n),
            Cell::Hidden(a) | Cell::Outside(a) => a,
        }
    }
}

/// How a call read a word.
#[derive(Clone, Copy, Debug)]
pub struct Reads {
    /// Rounds in which it was read, and the last of them.
    pub rounds: u32,
    pub last: u32,
    pub first: u64,
    pub varies: bool,
}

/// Registers and memory at the start of a block. The words of 32 bits in the frame go downwards.
#[derive(Clone, Default)]
pub struct Shot {
    pub regs: [u64; 16],
    pub frame: Vec<u32>,
    /// The lower half of each vector register.
    vectors: Vec<[u64; 2]>,
    words: Vec<Option<u64>>,
}

fn registers(c: &Cpu) -> [u64; 16] {
    let mask = if c.regs.bits == 64 { u64::MAX } else { u32::MAX as u64 };
    std::array::from_fn(|i| c.regs.r[i] & mask)
}

/// The registers, vectors and these words in a call that began with this stack pointer.
pub fn sight(c: &Cpu, entry: u64, words: &[Option<Word>]) -> Shot {
    let number = |(cell, n): Word| {
        let mut b = [0; 8];
        (c.peek(cell.at(entry), &mut b[..n as usize]) == n as usize).then(|| u64::from_le_bytes(b))
    };
    let count = if c.regs.bits == 64 { 16 } else { 8 };
    Shot {
        regs: registers(c),
        frame: vec![],
        vectors: c.regs.v[..count].iter().map(|v| [v.0[0], v.0[1]]).collect(),
        words: words.iter().map(|w| w.and_then(number)).collect(),
    }
}

/// The registers and the frame in a call that began with this stack pointer.
pub fn shot(c: &Cpu, entry: u64) -> Shot {
    let regs = registers(c);
    let top = entry.wrapping_add(ABOVE);
    let used = Some(top.wrapping_sub(regs[4])).filter(|n| *n <= MOST_FRAME * 16).unwrap_or(0).min(MOST_FRAME) & !3;
    let mut bytes = vec![0; used as usize];
    let n = c.peek(top - used, &mut bytes);
    if n < bytes.len() {
        bytes.clear()
    }
    let frame = bytes.rchunks_exact(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect();
    Shot { regs, frame, ..Shot::default() }
}

/// One call of the function.
#[derive(Clone, Default)]
pub struct Walked {
    /// First address and last instruction of the blocks, in the order in which they ran.
    pub blocks: Vec<(u64, u64)>,
    /// What was there at the wanted blocks, with their number in the list.
    pub shots: Vec<(u32, Shot)>,
    /// The same at blocks that a calculated jump led to.
    pub jumps: Vec<(u32, Shot)>,
    pub reads: FxMap<Word, Reads>,
    pub steps: u64,
}

/// A function as it came out of one try.
pub struct Got<T> {
    pub open: bool,
    pub size: usize,
    /// Instructions that recovery followed.
    pub steps: u64,
    /// A loop that decides by constants what comes next is still there.
    pub again: bool,
    pub what: T,
}

/// What a try needs: the keys, and how many instructions it may follow.
pub type Try<'a, T> = &'a (dyn Fn(&[Loc], u64) -> Option<Got<T>> + Sync);

/// The blocks whose registers and frame are worth a look: those that end with a jump that stayed open,
/// and those that ran most often.
pub fn heads(calls: &[Walked], open: &[u64]) -> Vec<u64> {
    let mut often: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    let mut lost: Vec<u64> = vec![];
    for (i, (at, last)) in calls.iter().flat_map(|c| &c.blocks).enumerate() {
        often.entry(*at).or_insert((0, i)).0 += 1;
        if lost.len() < MOST_HEADS && open.iter().any(|a| a >= at && a <= last) && !lost.contains(at) {
            lost.push(*at)
        }
    }
    let mut all: Vec<_> = often.into_iter().filter(|h| h.1 .0 >= LEAST_ROUNDS).collect();
    all.sort_by_key(|h| (Reverse(h.1 .0), h.1 .1));
    // blocks that follow each other ran equally often, the first one stands for them
    all.dedup_by_key(|h| h.1 .0);
    let mut out: Vec<u64> = all.iter().take(MOST_HEADS).map(|h| h.0).collect();
    lost.retain(|a| !out.contains(a));
    out.extend(lost);
    out
}

/// The words that changed and were read in most rounds. A position in memory is among them, whatever
/// register or pointer leads there.
pub fn words(calls: &[Walked]) -> Vec<Word> {
    let mut all: BTreeMap<Word, u64> = BTreeMap::new();
    for (w, r) in calls.iter().flat_map(|c| &c.reads).filter(|x| x.1.varies && x.1.rounds > 1) {
        *all.entry(*w).or_default() += r.rounds as u64
    }
    let mut all: Vec<(Word, u64)> = all.into_iter().collect();
    all.sort_by_key(|x| (Reverse(x.1), x.0));
    let (outside, followed): (Vec<Word>, Vec<Word>) =
        all.into_iter().map(|x| x.0).partition(|w| matches!(w.0, Cell::Outside(_)));
    followed.into_iter().take(MOST_WORDS).chain(outside.into_iter().take(MOST_OUTSIDE)).collect()
}

type Trace<'a> = Vec<(u64, Option<&'a Shot>)>;

/// What was there when a round began, and where it went.
type Round<'a> = (&'a Shot, u64);

#[derive(Clone, Debug, PartialEq)]
struct Place {
    loc: Loc,
    unit: usize,
    head: u64,
    level: usize,
    /// It comes back to values that it had before and does the same again, unlike a counter.
    comes_back: bool,
    /// An address in constant data that comes back, like the position in byte code.
    position: bool,
    /// The place whose values made the loop that this one decides.
    over: Option<Loc>,
}

impl Shot {
    fn value(&self, unit: usize) -> Option<u64> {
        match unit {
            0..FRAME => Some(self.regs[unit]),
            FRAME..VECTORS => self.frame.get(unit - FRAME).map(|v| *v as u64),
            VECTORS..WORDS => self.vectors.get((unit - VECTORS) / 2).map(|v| v[(unit - VECTORS) % 2]),
            _ => *self.words.get(unit - WORDS)?,
        }
    }

    /// The whole word that starts with this part.
    fn word(&self, unit: usize, bits: u32) -> Option<u64> {
        if unit < FRAME || unit >= VECTORS || bits == 32 {
            return self.value(unit);
        }
        let high = if distance(unit) % 8 == 0 { self.value(unit - 1).filter(|_| unit > FRAME)? } else { return None };
        Some(self.value(unit)? | high << 32)
    }
}

/// From the stack pointer at the entry to a part of the frame.
fn distance(unit: usize) -> i64 {
    ABOVE as i64 - 4 * ((unit - FRAME) as i64 + 1)
}

pub(super) fn hash(x: impl Hash) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}

/// The rounds that begin with a block. The last one leaves the loop, whatever decided about it.
fn rounds<'a>(trace: &[Trace<'a>], head: u64) -> Vec<Round<'a>> {
    let mut out = vec![];
    for call in trace {
        let at: Vec<usize> = (0..call.len()).filter(|i| call[*i].0 == head).collect();
        for w in at.windows(2) {
            let way = &call[w[0] + 1..w[1].min(w[0] + 1 + WAY)];
            if let Some(s) = call[w[0]].1 {
                out.push((s, hash(way.iter().map(|x| x.0).collect::<Vec<_>>())))
            }
        }
    }
    out.truncate(MOST_ROUNDS);
    out
}

/// The rounds of code without a common start: from one calculated jump to the next.
fn hops<'a>(trace: &[Trace<'a>]) -> Vec<Round<'a>> {
    let mut out = vec![];
    for w in trace.iter().flat_map(|call| call.windows(2)) {
        out.extend(w[0].1.map(|s| (s, hash((w[0].0, w[1].0)))))
    }
    out.truncate(MOST_ROUNDS);
    out
}

fn kinds(rounds: &[Round]) -> usize {
    rounds.iter().map(|r| r.1).collect::<HashSet<u64>>().len()
}

/// The rounds in which a place was looked at.
fn seen<'a>(rounds: &[Round<'a>], unit: usize) -> Vec<Round<'a>> {
    rounds.iter().filter(|r| r.0.value(unit).is_some()).copied().collect()
}

/// How well the values of a place say where the rounds went.
struct Fit {
    /// The best first.
    class: u8,
    fits: usize,
    /// The same number for places that always change together.
    order: u64,
    is_address: bool,
    comes_back: bool,
}

fn fit(rounds: &[Round], kinds: usize, unit: usize, bits: u32, fixed: &dyn Fn(u64) -> bool) -> Option<Fit> {
    let first = rounds.first()?.0.value(unit);
    if kinds < 2 || rounds.iter().all(|r| r.0.value(unit) == first) {
        return None;
    }
    let mut by: HashMap<u64, Vec<(u64, usize)>> = HashMap::new();
    let (mut order, mut names) = (vec![], FxMap::default());
    for (s, way) in rounds {
        let v = s.value(unit).unwrap_or(0);
        let ways = by.entry(v).or_default();
        match ways.iter_mut().find(|w| w.0 == *way) {
            Some(w) => w.1 += 1,
            None => ways.push((*way, 1)),
        }
        let new = names.len() as u32;
        order.push(*names.entry(v).or_insert(new))
    }
    // one operation may take two ways, such as a jump of the byte code with a condition
    let fits: usize = by.values().filter_map(|w| w.iter().map(|x| x.1).max()).sum();
    if fits * 10 < rounds.len() * 8 {
        return None;
    }
    let data = |r: &&Round| r.0.word(unit, bits).is_some_and(fixed);
    let is_address = rounds.iter().filter(data).count() * 10 >= rounds.len() * 9;
    let comes_back = fits > by.len();
    // a position has more values than there are operations
    let class = match (is_address, comes_back, by.len() > kinds) {
        (true, true, _) => 0,
        (_, true, true) => 1,
        (true, ..) => 2,
        (_, true, _) => 3,
        _ => 4,
    };
    Some(Fit { class, fits, order: hash(order), is_address, comes_back })
}

/// The class of a place, whether it was looked at before, how many rounds fit, and its number.
type Rank = (u8, bool, Reverse<usize>, usize);

/// The best places of a loop, only a few of those that always change together.
fn best_of(mut found: Vec<(Rank, u64, Place)>) -> Vec<Place> {
    found.sort_by_key(|f| f.0);
    let mut out: Vec<Place> = vec![];
    let mut seen: FxMap<u64, usize> = FxMap::default();
    for (_, order, place) in found {
        let n = seen.entry(order).or_default();
        *n += 1;
        if *n <= ALIKE && out.len() < PLACES {
            out.push(place)
        }
    }
    out
}

/// Places whose value at the head of a loop decided where the round went, the best ones first.
fn deciding(
    rounds: &[Round],
    (head, level, over): (u64, usize, Option<Loc>),
    bits: u32,
    fixed: &dyn Fn(u64) -> bool,
) -> Vec<Place> {
    let units = rounds.iter().map(|r| FRAME + r.0.frame.len()).min().unwrap_or(0);
    let kinds = kinds(rounds);
    let mut found = vec![];
    for unit in (0..units).filter(|u| *u != 4) {
        let Some(f) = fit(rounds, kinds, unit, bits, fixed) else { continue };
        let loc = if unit < FRAME {
            Loc::Spot(Spot::Reg(unit as u8))
        } else {
            Loc::Stack(distance(unit), if f.is_address && bits == 64 { 8 } else { 4 })
        };
        let place = Place { loc, unit, head, level, comes_back: f.comes_back, position: f.class == 0, over };
        found.push(((f.class, false, Reverse(f.fits), unit), f.order, place))
    }
    best_of(found)
}

/// The calls with what was there at the wanted blocks.
fn traces(calls: &[Walked]) -> Vec<Trace<'_>> {
    calls
        .iter()
        .map(|c| {
            let mut t: Trace = c.blocks.iter().map(|b| (b.0, None)).collect();
            c.shots.iter().for_each(|(i, s)| t[*i as usize].1 = Some(s));
            t
        })
        .collect()
}

/// The blocks of the calls that a calculated jump led to.
fn landings(calls: &[Walked]) -> Vec<Trace<'_>> {
    let block = |c: &Walked, i: u32| c.blocks.get(i as usize).map_or(0, |b| b.0);
    calls.iter().map(|c| c.jumps.iter().map(|(i, s)| (block(c, *i), Some(s))).collect()).collect()
}

/// The blocks that were looked at, or for a machine inside of another one the values that came back most
/// often, those with the most rounds first.
fn starts(trace: &[Trace], level: usize) -> Vec<u64> {
    let mut often: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    for (i, x) in trace.iter().flatten().enumerate().filter(|x| x.1 .1.is_some()) {
        often.entry(x.0).or_insert((0, i)).0 += 1
    }
    let mut heads: Vec<_> = often.into_iter().collect();
    heads.sort_by_key(|h| (Reverse(h.1 .0), h.1 .1));
    if level > 0 {
        heads.retain(|h| h.1 .0 >= LEAST_ROUNDS);
        heads.dedup_by_key(|h| h.1 .0);
        heads.truncate(MOST_HEADS)
    }
    heads.into_iter().map(|h| h.0).collect()
}

/// The values of a place in all rounds, as if they were blocks. `head` is where the rounds begin, or nothing
/// if each entry of the trace is one.
fn within<'a>(trace: &[Trace<'a>], head: Option<u64>, unit: usize) -> Vec<Trace<'a>> {
    let values = |t: &Trace<'a>| -> Trace<'a> {
        let at = t.iter().filter(|x| head.is_none_or(|h| x.0 == h)).filter_map(|x| x.1);
        at.map(|s| (s.value(unit).unwrap_or(0), Some(s))).collect()
    };
    trace.iter().map(values).collect()
}

/// The best of every loop first, then the second ones. What decides in a machine inside of a machine is
/// often enough alone.
fn by_loops(out: Vec<Place>) -> Vec<Place> {
    let mut rank: FxMap<(usize, u64), usize> = FxMap::default();
    let mut all: Vec<(usize, Place)> = out
        .into_iter()
        .map(|p| {
            let n = rank.entry((p.level, p.head)).or_default();
            *n += 1;
            (*n, p)
        })
        .collect();
    all.sort_by_key(|x| (x.0, x.1.level));
    let mut out: Vec<Place> = vec![];
    for (_, p) in all {
        if !out.iter().any(|q| q.loc == p.loc) {
            out.push(p)
        }
    }
    out
}

/// Candidates from the calls. With the value of a place that decides taken as the position, the calls are
/// looked at once more: what a machine runs may be a machine again.
fn candidates(calls: &[Walked], bits: u32, fixed: &dyn Fn(u64) -> bool) -> Vec<Place> {
    let mut out: Vec<Place> = vec![];
    let mut work = vec![(traces(calls), 0, None)];
    while let Some((trace, level, over)) = work.pop() {
        for head in starts(&trace, level) {
            let list = deciding(&rounds(&trace, head), (head, level, over), bits, fixed);
            let next = list.iter().filter(|p| p.comes_back).take(if level + 1 < MOST_KEYS { 1 } else { 0 });
            for p in next {
                work.push((within(&trace, Some(head), p.unit), level + 1, Some(p.loc)))
            }
            out.extend(list)
        }
    }
    by_loops(out)
}

/// Whether a loop is left that decides by constants what it does next: the value that it starts a round
/// with is only calculated from constants and constant data, and several comparisons depend on it.
pub fn dispatches(f: &Func, fixed: &dyn Fn(u64) -> bool) -> bool {
    let shape = Shape::of(f);
    shape.loops().iter().any(|l| (0..f.block(l.head).params.len()).any(|i| decides(f, l, i, fixed)))
}

fn decides(f: &Func, l: &Loop, i: usize, fixed: &dyn Fn(u64) -> bool) -> bool {
    let start = f.block(l.head).params[i];
    let constant = |v: Val| matches!(f.op(v), Op::Con(_) | Op::Image(_));
    let address = |v: Val| matches!(f.op(v), Op::Con(a) | Op::Image(a) if fixed(a));
    let mut from: FxMap<Val, Vec<Val>> = FxMap::default();
    let mut points = false;
    for b in f.ids() {
        let inside = l.blocks.binary_search(&b).is_ok();
        for e in f.block(b).end.edges() {
            if e.to == l.head {
                points |= !inside && e.args.get(i).is_some_and(|v| address(*v));
            } else if inside && l.blocks.binary_search(&e.to).is_ok() {
                for (p, v) in f.block(e.to).params.iter().zip(&e.args) {
                    from.entry(*p).or_default().push(*v)
                }
            }
        }
    }
    // values that follow from the start of the round alone, and whether they are addresses of constants
    let mut own: FxMap<Val, bool> = FxMap::default();
    own.insert(start, points);
    loop {
        let before = own.len();
        for b in &l.blocks {
            let block = f.block(*b);
            for p in block.params.iter().filter(|_| *b != l.head) {
                let list = from.get(p).map_or(&[][..], |l| l);
                let leads = !own.contains_key(p) && list.iter().any(|v| own.contains_key(v));
                if leads && list.iter().all(|v| own.contains_key(v) || constant(*v)) {
                    own.insert(*p, list.iter().any(|v| own.get(v) == Some(&true) || address(*v)));
                }
            }
            for v in block.insts.iter().filter(|v| !own.contains_key(v)).copied().collect::<Vec<_>>() {
                let args = f.args(v);
                if !args.iter().any(|a| own.contains_key(a)) {
                    continue;
                }
                let data = args.iter().any(|a| own.get(a) == Some(&true) || address(*a));
                match f.op(v) {
                    Op::Load(_) if data => drop(own.insert(v, false)),
                    op if op.is_pure() && op != Op::Undef => {
                        if args.iter().all(|a| own.contains_key(a) || constant(*a)) {
                            own.insert(v, data && matches!(op, Op::Add | Op::Sub));
                        }
                    }
                    _ => {}
                }
            }
        }
        if own.len() == before {
            break;
        }
    }
    let decisions = l.blocks.iter().map(|b| match &f.block(*b).end {
        End::If(c, ..) if own.contains_key(c) => 1,
        End::Switch(v, cases, _) if own.contains_key(v) => cases.len(),
        _ => 0,
    });
    decisions.sum::<usize>() >= DECISIONS
}

/// Whether a try came out small enough to be simplified and compared with others.
pub fn worth(f: &Func) -> bool {
    f.ids().count() <= MOST_COPIES
}

/// Runs tries side by side, up to the first one in the list that is good enough. What was started
/// behind it does not count, so that the number of threads makes no difference.
fn batch<T: Send>(
    sets: &[Vec<Loc>],
    steps: u64,
    enough: &(dyn Fn(&Got<T>) -> bool + Sync),
    (threads, brake): (usize, &Brake),
    run: Try<T>,
) -> Vec<Option<Got<T>>> {
    let done: Vec<Mutex<Option<Got<T>>>> = sets.iter().map(|_| Mutex::new(None)).collect();
    let (next, last) = (AtomicUsize::new(0), AtomicUsize::new(usize::MAX));
    let work = || {
        while !brake.on() {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(keys) = sets.get(i).filter(|_| i < last.load(Ordering::Relaxed)) else { break };
            let r = run(keys, steps);
            if r.as_ref().is_some_and(enough) {
                last.fetch_min(i, Ordering::Relaxed);
            }
            *lock(&done[i]) = r
        }
    };
    std::thread::scope(|t| {
        for _ in 0..threads.clamp(1, sets.len().max(1)) {
            // recovery of deeply nested values needs more stack than a thread has by default
            let _ = std::thread::Builder::new().stack_size(64 << 20).spawn_scoped(t, work);
        }
    });
    let done = done.into_iter().take(last.into_inner().saturating_add(1));
    done.map(|d| d.into_inner().unwrap_or_else(|p| p.into_inner())).collect()
}

/// Whether a jump that stayed open went to different places in the calls.
fn undecided(calls: &[Walked], open: &[u64]) -> bool {
    open.iter().any(|a| {
        let next = |w: &[(u64, u64)]| (w[0].0 <= *a && *a <= w[0].1).then_some(w[1].0);
        let mut all = calls.iter().flat_map(|c| c.blocks.windows(2).filter_map(next));
        all.next().is_some_and(|first| all.any(|n| n != first))
    })
}

pub struct Search<'a> {
    pub calls: &'a [Walked],
    /// The jumps that stayed open.
    pub open: &'a [u64],
    pub bits: u32,
    /// Whether the memory at an address keeps its value.
    pub fixed: &'a dyn Fn(u64) -> bool,
    /// What all tries together may follow.
    pub most: u64,
    pub threads: usize,
    pub brake: &'a Brake,
}

/// The best keys with what they led to, and all sets of keys that were tried.
type Tried<T> = (Option<(Vec<Loc>, T)>, Vec<Vec<Loc>>);

fn is_in(all: &[Vec<Loc>], keys: &[Loc]) -> bool {
    all.iter().any(|s| s.len() == keys.len() && keys.iter().all(|k| s.contains(k)))
}

/// The places in these sets, each of them once.
pub fn places(sets: &[Vec<Loc>]) -> Vec<Loc> {
    let mut out: Vec<Loc> = vec![];
    for k in sets.iter().flatten() {
        if !out.contains(k) {
            out.push(*k)
        }
    }
    out
}

/// A place of which the calls say nothing.
fn unranked(loc: Loc) -> Place {
    Place { loc, unit: 0, head: 0, level: MOST_KEYS, comes_back: false, position: false, over: None }
}

impl Search<'_> {
    /// Finds keys that close a function or make it clearly smaller, one after the other. Gives the best
    /// result if there is a better one than the first, and all sets that were tried.
    pub fn run<T: Send>(&self, first: &Got<()>, run: Try<T>) -> Tried<T> {
        let mut pool = candidates(self.calls, self.bits, self.fixed);
        if first.open {
            // without a call that says more, every register is worth a try
            let known: Vec<Loc> = pool.iter().map(|p| p.loc).collect();
            let regs = (0..if self.bits == 64 { 16u8 } else { 8 }).filter(|r| *r != 4).map(|r| Loc::Spot(Spot::Reg(r)));
            pool.extend(regs.filter(|l| !known.contains(l)).map(unranked))
        }
        self.among(&pool, &[], first, run)
    }

    /// The same with vectors and words in memory, after the sets in `before` did not help.
    pub fn run_words<T: Send>(&self, words: &[Word], before: &[Vec<Loc>], first: &Got<()>, run: Try<T>) -> Tried<T> {
        let mut pool = self.measured(words);
        let is_new = |p: &Place| !is_in(before, &[p.loc]) || p.over.is_some_and(|over| !is_in(before, &[over, p.loc]));
        // a closed function is right as it is, so only a clear sign is worth more time
        if !pool.iter().any(|p| (first.open || p.position) && is_new(p)) {
            return (None, vec![]);
        }
        let known: Vec<Loc> = pool.iter().map(|p| p.loc).collect();
        pool.extend(places(before).into_iter().filter(|l| !known.contains(l)).map(unranked));
        self.among(&pool, before, first, run)
    }

    /// Candidates among registers, vectors and words in memory, also for code whose rounds have no block in common.
    fn measured(&self, words: &[Word]) -> Vec<Place> {
        let mut out: Vec<Place> = vec![];
        let mut work = vec![(traces(self.calls), true, 0, None), (landings(self.calls), false, 0, None)];
        while let Some((trace, has_heads, level, over)) = work.pop() {
            let heads: Vec<Option<u64>> =
                if has_heads { starts(&trace, level).into_iter().map(Some).collect() } else { vec![None] };
            for head in heads {
                let all = head.map_or_else(|| hops(&trace), |h| rounds(&trace, h));
                let list = self.deciding_words(&all, (head.unwrap_or(0), level, over), words);
                let next = list.iter().filter(|p| p.comes_back).take(if level + 1 < MOST_KEYS { 1 } else { 0 });
                for p in next {
                    work.push((within(&trace, head, p.unit), true, level + 1, Some(p.loc)))
                }
                out.extend(list)
            }
        }
        by_loops(out)
    }

    fn deciding_words(
        &self,
        rounds: &[Round],
        (head, level, over): (u64, usize, Option<Loc>),
        words: &[Word],
    ) -> Vec<Place> {
        let mut found = vec![];
        let units = (0..FRAME).filter(|u| *u != 4).chain(VECTORS..VECTORS + 2 * FRAME);
        for unit in units.chain(WORDS..WORDS + words.len()) {
            let loc = match unit {
                0..FRAME => Loc::Spot(Spot::Reg(unit as u8)),
                FRAME..WORDS => Loc::Spot(Spot::Vec(((unit - VECTORS) / 2) as u8)),
                _ => match words[unit - WORDS] {
                    (Cell::Stack(n), size) => Loc::Stack(n, size),
                    (Cell::Hidden(a), size) => Loc::Private(a, size),
                    (Cell::Outside(_), _) => continue,
                },
            };
            let own = seen(rounds, unit);
            let Some(f) = fit(&own, kinds(&own), unit, self.bits, self.fixed) else { continue };
            let place = Place { loc, unit, head, level, comes_back: f.comes_back, position: f.class == 0, over };
            found.push(((f.class, unit < FRAME, Reverse(f.fits), unit), f.order, place))
        }
        best_of(found)
    }

    /// The word that decided what came next in memory that recovery does not follow, with a register that
    /// leads there.
    pub fn outside(&self, words: &[Word]) -> Option<String> {
        let has_position = self.measured(words).iter().any(|p| p.position);
        let (calls, jumps) = (traces(self.calls), landings(self.calls));
        let mut all: Vec<Vec<Round>> = starts(&calls, 0).into_iter().map(|h| rounds(&calls, h)).collect();
        all.push(hops(&jumps));
        let mut best: Option<((u8, Reverse<usize>), String)> = None;
        for rounds in &all {
            for (i, (cell, size)) in words.iter().enumerate() {
                let Cell::Outside(at) = *cell else { continue };
                let own = seen(rounds, WORDS + i);
                let Some(f) = fit(&own, kinds(&own), WORDS + i, self.bits, self.fixed) else { continue };
                let is_clear = f.class == 0 || f.class == 1 && !has_position;
                let rank = (f.class, Reverse(f.fits));
                if !is_clear || own.len() < LEAST_ROUNDS || best.as_ref().is_some_and(|b| b.0 <= rank) {
                    continue;
                }
                let far = |s: &Shot, r: usize| at.wrapping_sub(s.regs[r]) as i64;
                let leads = |r: &usize| {
                    let first = far(own[0].0, *r);
                    (0..MOST_FIELD).contains(&first) && own.iter().all(|x| far(x.0, *r) == first)
                };
                let place = match (0..FRAME).filter(leads).min_by_key(|r| far(own[0].0, *r)) {
                    Some(r) => format!("{}+{:#x}", Spot::Reg(r as u8), far(own[0].0, r)),
                    None => format!("{at:#x}"),
                };
                best = Some((rank, format!("{} at {place}", some(*size as u64, "byte"))))
            }
        }
        best.map(|b| b.1)
    }

    /// Tries these places alone and together, except for the sets in `before`.
    fn among<T: Send>(&self, pool: &[Place], before: &[Vec<Loc>], first: &Got<()>, run: Try<T>) -> Tried<T> {
        let ran: u64 = self.calls.iter().map(|c| c.steps).sum();
        let (mut left, mut most_steps) = (self.most, ran.saturating_mul(STEPS_OF_RUN));
        if !first.open {
            let all = first.steps.saturating_mul(ALL_OF_FIRST).max(STEPS[0] * TRIES as u64);
            left = left.min(all).min(first.steps.max(MOST_OF_CLOSED));
            most_steps = most_steps.min(first.steps.saturating_mul(STEPS_OF_FIRST)).min(left / 2)
        }
        let most_steps = most_steps.max(STEPS[0]);
        // a jump that always goes to one place is open for a reason that no key takes away
        let hopeful = !first.open || undecided(self.calls, self.open) || pool.iter().any(|p| p.position);
        let mut best: Option<(Vec<Loc>, Got<T>)> = None;
        let mut tried: Vec<Vec<Loc>> = vec![];
        let (mut open, mut size, mut again) = (first.open, first.size, first.again);
        for round in 0..MOST_KEYS {
            if !(open || again) || !hopeful && round > 0 || left == 0 || self.brake.on() {
                break;
            }
            let bases: Vec<Vec<Loc>> = match (&best, round) {
                (Some(b), _) => vec![b.0.clone()],
                (None, 0) => vec![vec![]],
                // no key alone was enough, so the likely ones are taken together
                _ => pool.iter().filter(|p| p.level == 0).take(3).map(|p| vec![p.loc]).collect(),
            };
            let mut list: Vec<&Place> = pool.iter().collect();
            if round > 0 {
                // what is left is more likely a machine inside of the first one
                list.sort_by_key(|p| if p.level == 0 { MOST_KEYS - 1 } else { p.level })
            }
            let mut sets: Vec<Vec<Loc>> = vec![];
            for p in &list {
                for b in bases.iter().filter(|b| !b.contains(&p.loc)) {
                    let mut new = b.clone();
                    new.push(p.loc);
                    if !is_in(before, &new) && !is_in(&sets, &new) {
                        sets.push(new)
                    }
                }
            }
            if round == 0 && open {
                let pairs = pool.iter().filter_map(|p| Some(vec![p.over?, p.loc]));
                let pairs = pairs.filter(|s| !is_in(before, s)).take(PAIRS);
                let at = sets.len().min(PAIRS);
                sets.splice(at..at, pairs);
            }
            sets.truncate(TRIES);
            tried.extend(sets.iter().cloned());
            // if no key alone closes it, something has to be left for two of them
            let keep = if open && round == 0 { left / 2 } else { 0 };
            let helps = |g: &Got<T>| !g.open && (open || g.size * 10 <= size * SMALLER);
            let mut got: Vec<Option<Got<T>>> = sets.iter().map(|_| None).collect();
            let steps = if hopeful { &STEPS[..] } else { &STEPS[..1] };
            let bounds = (0..steps.len()).filter(|i| *i == 0 || steps[i - 1] < most_steps);
            // with one more key recovery follows no less than without it
            let least = best.as_ref().map_or(if open { 0 } else { first.steps }, |b| b.1.steps);
            let enough = |g: &Got<T>| helps(g) && !g.again && (open || g.size * 2 <= size);
            for most in bounds.map(|i| steps[i].min(most_steps)).filter(|s| *s >= least) {
                let mut open: Vec<usize> = (0..sets.len()).filter(|i| got[*i].is_none()).collect();
                open.truncate(((left - keep) / most) as usize);
                if open.is_empty() || got.iter().flatten().any(helps) || self.brake.on() {
                    break;
                }
                let list: Vec<Vec<Loc>> = open.iter().map(|i| sets[*i].clone()).collect();
                let new = batch(&list, most, &enough, (self.threads, self.brake), run);
                left -= new.iter().map(|g| g.as_ref().map_or(most, |g| g.steps.min(most))).sum::<u64>();
                open.into_iter().zip(new).for_each(|(i, g)| got[i] = g)
            }
            let good = got.into_iter().enumerate().filter_map(|(i, g)| Some((i, g.filter(helps)?)));
            let Some((i, g)) = good.min_by_key(|(i, g)| (g.size, *i)) else {
                if open && round == 0 {
                    continue;
                }
                break;
            };
            (open, size, again) = (false, g.size, g.again);
            best = Some((sets.swap_remove(i), g))
        }
        (best.map(|b| (b.0, b.1.what)), tried)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shot(regs: &[(usize, u64)], frame: &[u32]) -> Shot {
        let mut r = [0; 16];
        regs.iter().for_each(|(n, v)| r[*n] = *v);
        Shot { regs: r, frame: frame.to_vec(), ..Shot::default() }
    }

    fn names(l: &[Place]) -> Vec<Loc> {
        l.iter().map(|p| p.loc).collect()
    }

    /// A machine with the position in rsi, a counter in rcx, a value in rdx, and one part of the frame
    /// that holds the position of a machine inside of it.
    fn call(rounds: usize) -> Walked {
        // the inner operations take 3 or 4 of the outer ones, the first outer one is the same for all
        let inner: [&[u64]; 4] = [&[0, 1, 2], &[0, 3, 4, 5], &[0, 1, 6], &[0, 7]];
        let mut c = Walked { blocks: vec![(0x1000, 0x1008)], steps: 1000, ..Walked::default() };
        for n in 0..rounds {
            for (k, at) in inner[n % 4].iter().enumerate() {
                let frame = [7, (n % 4) as u32 * 8 + 100, 9];
                c.shots
                    .push((c.blocks.len() as u32, shot(&[(1, (n * 9 + k) as u64), (2, 5), (6, 0x5000 + at)], &frame)));
                c.blocks.extend([(0x1010, 0x1018), (0x2000 + 16 * at, 0x2008 + 16 * at)])
            }
        }
        c
    }

    #[test]
    fn the_run_names_the_position_and_the_one_inside() {
        let calls = [call(12)];
        assert_eq!(heads(&calls, &[0x1016]), [0x1010, 0x2000, 0x2010]);
        let list = candidates(&calls, 64, &|a| a >> 12 == 5);
        assert_eq!((list[0].loc, list[0].level), (Loc::Spot(Spot::Reg(6)), 0));
        let inner = list.iter().find(|p| p.level == 1).expect("nothing inside");
        assert_eq!(inner.loc, Loc::Stack(ABOVE as i64 - 8, 4));
        assert!(!names(&list).contains(&Loc::Spot(Spot::Reg(2))));
        assert!(candidates(&[], 64, &|_| false).is_empty());
    }

    /// Operations that jump to each other. The position is in a word in memory and in the upper half of xmm1, whose
    /// lower half counts.
    fn hopping(ops: &[u64], times: usize) -> Walked {
        let mut c = Walked { steps: 1000, ..Walked::default() };
        for n in 0..ops.len() * times {
            let (block, at) = (0x2000 + 16 * ops[n % ops.len()], 0x5000 + (n % ops.len()) as u64);
            let (vectors, words) = (vec![[0; 2], [n as u64, at]], vec![Some(at)]);
            c.jumps.push((n as u32, Shot { vectors, words, ..shot(&[(1, n as u64)], &[]) }));
            c.blocks.push((block, block + 8))
        }
        c
    }

    #[test]
    fn operations_that_jump_to_each_other_have_rounds() {
        let (brake, fixed) = (Brake::default(), |a: u64| a >> 12 == 5);
        let deep = (Cell::Stack(-0x12000), 8);
        let keys = [Loc::Spot(Spot::Vec(1)), Loc::Stack(-0x12000, 8)];
        // a loop, and a machine that runs each operation once
        for (calls, comes_back) in [([hopping(&[0, 1, 0, 2], 3)], true), ([hopping(&[0, 1, 2, 3], 1)], false)] {
            let s = Search {
                calls: &calls,
                open: &[],
                bits: 64,
                fixed: &fixed,
                most: ALL_STEPS,
                threads: 2,
                brake: &brake,
            };
            assert!(candidates(&calls, 64, &fixed).is_empty());
            let list = s.measured(&[deep]);
            assert_eq!(names(&list[..2]), keys);
            assert!(list[..2].iter().all(|p| p.position == comes_back));
            let run = |keys: &[Loc], _: u64| {
                let open = !keys.contains(&Loc::Stack(-0x12000, 8));
                Some(Got { open, size: 10, steps: 9, again: false, what: () })
            };
            let first = |open: bool| Got { open, size: 100, steps: 9, again: true, what: () };
            // the word was only tried together with the vector so far
            let before = [vec![keys[0]], vec![keys[0], keys[1]]];
            let (best, tried) = s.run_words(&[deep], &before, &first(true), &run);
            assert_eq!(best, Some((vec![keys[1]], ())));
            assert!(!tried.iter().any(|s| is_in(&before, s)));
            // without a clear sign no time goes into a function that is closed
            let (best, tried) = s.run_words(&[deep], &before, &first(false), &run);
            assert_eq!((best.is_some(), tried.is_empty()), (comes_back, !comes_back));
        }
    }

    #[test]
    fn words_count_by_the_rounds_that_read_them() {
        let read = |rounds: u32, varies: bool| Reads { rounds, last: rounds, first: 0, varies };
        let mut c = Walked::default();
        c.reads.insert((Cell::Stack(-8), 8), read(9, false));
        c.reads.insert((Cell::Stack(-16), 8), read(1, true));
        c.reads.insert((Cell::Stack(-24), 4), read(5, true));
        c.reads.insert((Cell::Hidden(0x7000), 8), read(6, true));
        for i in 0..100 {
            c.reads.insert((Cell::Outside(0x9000 + 8 * i), 8), read(100, true));
        }
        let list = words(&[c.clone(), c]);
        assert_eq!(list[..2], [(Cell::Hidden(0x7000), 8), (Cell::Stack(-24), 4)]);
        assert_eq!(list.len(), 2 + MOST_OUTSIDE)
    }

    #[test]
    fn a_closed_function_gets_as_much_as_its_size_is_worth() {
        let long = [Walked { steps: 1 << 40, ..call(12) }];
        let brake = Brake::default();
        let fixed = |a: u64| a >> 12 == 5;
        let s = Search { calls: &long, open: &[], bits: 64, fixed: &fixed, most: ALL_STEPS, threads: 2, brake: &brake };
        let inner = Loc::Stack(ABOVE as i64 - 8, 4);
        // the machine inside takes four times as much as the outer one
        let all = std::sync::atomic::AtomicU64::new(0);
        let run = |keys: &[Loc], most: u64| {
            all.fetch_add(most, Ordering::Relaxed);
            let g = Got { open: false, size: 10, steps: 90_000, again: false, what: () };
            (keys == [inner] && most >= g.steps).then_some(g)
        };
        let first = |steps: u64| Got { open: false, size: 100, steps, again: true, what: () };
        assert_eq!(s.run(&first(22_000), &run).0, Some((vec![inner], ())));
        assert!(all.swap(0, Ordering::Relaxed) <= MOST_OF_CLOSED);
        // no try has an end that is worth it
        assert_eq!(s.run(&first(500), &run).0, None);
        assert!(all.swap(0, Ordering::Relaxed) <= STEPS[0] * TRIES as u64);
        for steps in [1_500_000, 3_000_000] {
            assert_eq!(s.run(&first(steps), &run).0, None);
            assert_eq!(all.load(Ordering::Relaxed), 0)
        }
    }

    /// A loop over a position that chooses between operations by what stands there.
    const MACHINE: &str = "\
func 0x1000 64
abi (rcx: i64) -> (rax: i32) keeps 0 0
b0(v0: i64)
  v1: i64 = con 0x5000
  jump b1(v1)
b1(v2: i64)
  v3: i32 = load v2
  v4: i64 = con 0x4
  v5: i64 = add v2 v4
  switch v3 0x0: b1(v5) 0x1: b1(v0) 0x2: b2() 0x3: b3() else b2()
b2()
  jump b1(v5)
b3()
  ret v3
";

    #[test]
    fn a_loop_that_runs_constants_is_seen() {
        let f = pretend_ssa::text::parse(MACHINE).unwrap();
        assert!(dispatches(&f, &|a| a >> 12 == 5));
        assert!(!dispatches(&f, &|_| false));
    }

    #[test]
    fn keys_are_added_while_they_help() {
        let calls = [call(12)];
        let brake = Brake::default();
        let fixed = |a: u64| a >> 12 == 5;
        let s = Search {
            calls: &calls,
            open: &[0x1016],
            bits: 64,
            fixed: &fixed,
            most: ALL_STEPS,
            threads: 2,
            brake: &brake,
        };
        let outer = Loc::Spot(Spot::Reg(6));
        let inner = Loc::Stack(ABOVE as i64 - 8, 4);
        let run = |keys: &[Loc], _: u64| {
            let (a, b) = (keys.contains(&outer), keys.contains(&inner));
            Some(Got { open: !a, size: if b { 10 } else { 100 }, steps: 9, again: !b, what: keys.len() })
        };
        let first = Got { open: true, size: 90, steps: 9, again: true, what: () };
        let (best, tried) = s.run(&first, &run);
        assert_eq!(best, Some((vec![outer, inner], 2)));
        assert!(is_in(&tried, &[outer]) && is_in(&tried, &[inner, outer]));
        assert_eq!(places(&tried).iter().filter(|k| **k == outer).count(), 1);
        // nothing that stays open or is no smaller takes the place of the first result
        let never = |_: &[Loc], _: u64| Some(Got { open: true, size: 1, steps: 9, again: true, what: 0 });
        assert_eq!(s.run(&first, &never).0, None);
        let closed = Got { open: false, size: 100, steps: 9, again: true, what: () };
        let same = |_: &[Loc], _: u64| Some(Got { open: false, size: 95, steps: 9, again: false, what: 0 });
        assert_eq!(s.run(&closed, &same).0, None);
        // tries that come to no end have a limit together, and the user can stop them
        let long = Walked { steps: 1 << 40, ..call(12) };
        let s = Search { calls: &[long], ..s };
        let all = std::sync::atomic::AtomicU64::new(0);
        let endless = |_: &[Loc], most: u64| {
            all.fetch_add(most, Ordering::Relaxed);
            None::<Got<usize>>
        };
        assert_eq!(s.run(&first, &endless).0, None);
        let used = all.swap(0, Ordering::Relaxed);
        assert!(used <= ALL_STEPS && used > ALL_STEPS / 2, "{used}");
        brake.pull("the user");
        assert_eq!(s.run(&first, &endless).0, None);
        assert_eq!(all.into_inner(), 0);
    }
}
