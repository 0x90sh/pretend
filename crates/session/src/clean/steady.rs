//! Runs the recorded calls of a function once more, as they were and with other clocks and random
//! numbers, to find out whether a value that depends on them always is the same. Code that no call
//! came to is started where the clock is read, with random numbers for everything that is not known.

mod falls;
mod layers;

use super::check::Dice;
use super::scene::Scene;
use super::seen::{thread_of, word_at, Arrival};
use super::used::Ranges;
use falls::Falls;
use layers::Layers;
use pretend_core::code::Block;
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::Op;
use pretend_core::Cpu;
use pretend_form::brake::{lock, Brake};
use pretend_os::machine::{Image, Machine, Stop, Watcher};
use pretend_recover::world::{Ask, Known, Setup, Source, Steady};
use pretend_recover::Loc;
use pretend_ssa::Spot;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Other clocks that a value is compared with. There are more as long as a place is not reached often
/// enough, which happens if the clock also chooses the way there.
const CLOCKS: u64 = 32;
const MOST_CLOCKS: u64 = 128;
/// The first ones, because most values that change do so with every clock.
const FIRST_CLOCKS: u64 = 4;
const ENOUGH: u32 = 8;
/// Instructions of one call, and of all calls for one question.
const MOST_STEPS: u64 = 60_000_000;
const MOST_IN_ALL: u64 = 400_000_000;
/// Clocks that code is started with, and the sets of random numbers for what is not known. Each set is
/// tried once first, and the others only if a value was the same until then.
const STARTED: u64 = 64;
const SETS: u64 = 8;
/// Instructions of code that is started like that, and those after the last time it came to a place,
/// beside twice as many as it took to get there.
const MOST_STARTED: u64 = 2_000_000;
const QUIET: u64 = 100_000;
/// Instructions of all code that is started for one function.
pub const MOST_STARTS: u64 = 400_000_000;
/// Addresses whose content is changed to see whether an answer depends on it.
const MOST_INPUTS: usize = 256;

/// What code that was started by itself shows, and the instructions that this took.
type Answers = (Vec<Steady>, u64);
/// Where code starts, and what is asked about it.
pub type Start = (Setup, Vec<Ask>);
/// Whether memory keeps its value.
type Still<'a> = &'a (dyn Fn(u64, usize) -> bool + Sync);
/// What a run loaded first from each address: the number of bytes, at most 8, and their value.
type Inputs = BTreeMap<u64, (u8, u64)>;
type Input = (u64, (u8, u64));
/// For each instruction the constants that it loaded.
type Loaded = BTreeMap<u64, Ranges>;

/// The threads that work for one command at the same time. Those that follow functions always run, and the
/// replays only take what is left.
#[derive(Clone)]
pub struct Crew {
    most: usize,
    busy: Arc<AtomicUsize>,
}

/// Threads of a [`Crew`] that count until this is dropped.
#[must_use]
pub struct Shift(Arc<AtomicUsize>, usize);

impl Crew {
    pub fn new(most: usize) -> Crew {
        Crew { most, busy: Default::default() }
    }

    /// Counts threads that run in any case.
    pub fn join(&self, threads: usize) -> Shift {
        self.busy.fetch_add(threads, Ordering::Relaxed);
        Shift(self.busy.clone(), threads)
    }

    /// Takes as many threads as are free, up to a number.
    fn borrow(&self, threads: usize) -> Shift {
        let free = |busy: usize| self.most.saturating_sub(busy).min(threads);
        let take = |busy: usize| Some(busy + free(busy));
        let was = self.busy.fetch_update(Ordering::Relaxed, Ordering::Relaxed, take);
        Shift(self.busy.clone(), was.map_or(0, free))
    }
}

impl Drop for Shift {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::Relaxed);
    }
}

pub struct Replay {
    pub calls: Vec<Arrival>,
    pub images: Arc<Vec<Image>>,
    pub brake: Brake,
    /// The most threads for one question, as far as the crew has them.
    pub threads: usize,
    pub crew: Crew,
    /// Whether the machines may run compiled code.
    compiled: bool,
    /// Machines that no replay uses right now. They keep the code that they have decoded.
    idle: Arc<Mutex<Vec<Machine>>>,
    known: Mutex<BTreeMap<Ask, Steady>>,
    started: Mutex<BTreeMap<Start, Answers>>,
    loaded: Mutex<Loaded>,
    /// What the calls show about exceptions and about code that changes, once that was asked for.
    fell: Mutex<Option<Arc<Falls>>>,
    layers: Mutex<Option<Arc<Layers>>>,
}

/// What one call showed about one question.
#[derive(Clone, Copy, Default)]
struct Shown {
    value: Option<u64>,
    times: u64,
    /// It had another value, or something else than constant memory went into it.
    bad: Option<Steady>,
}

/// How a run differs from the recorded call.
#[derive(Clone, Copy)]
struct Change<'a> {
    /// Another clock and other random numbers, or 0 for its own.
    clock: u64,
    /// Where code is started instead of the entry.
    from: Option<&'a Setup>,
    /// Memory that begins with other content if it still has this one when the call starts.
    inputs: &'a [Input],
    /// The registers begin with other values.
    regs: bool,
    most: u64,
}

impl Change<'_> {
    fn clock(clock: u64) -> Change<'static> {
        Change { clock, from: None, inputs: &[], regs: false, most: MOST_STEPS }
    }
}

/// What one run showed about all questions.
struct Ran {
    shown: Vec<Shown>,
    /// For each question what its loads read from memory that is not constant.
    inputs: Vec<Inputs>,
    steps: u64,
}

struct Look<'a> {
    asks: &'a [Ask],
    still: Still<'a>,
    /// All addresses that matter.
    watch: Vec<u64>,
    shown: Vec<Shown>,
    fs: u64,
    sp: u64,
    mine: bool,
    pc: u64,
    /// The registers fit, and the next load is the value.
    waits: Vec<bool>,
    /// The instruction has loaded the value already.
    taken: Vec<bool>,
    /// Loads so far, how many there were when something came from outside, and the last one from memory
    /// that is not constant.
    loads: u64,
    since: Vec<Vec<Option<u64>>>,
    changing: Vec<Option<u64>>,
    inputs: Vec<Inputs>,
    loaded: Loaded,
    /// The stack of the thread.
    stack: (u64, u64),
    /// The number of instructions at the start, and where to stop, which gets closer with the first place.
    first: u64,
    until: u64,
}

impl Look<'_> {
    fn fits(&self, c: &Cpu, ask: &Ask) -> bool {
        let value = |k: &Known| match k {
            Known::Is(v) => *v,
            Known::Stack(n) => self.sp.wrapping_add_signed(*n),
        };
        let own = if c.regs.bits == 64 { u64::MAX } else { u32::MAX as u64 };
        ask.known.iter().all(|(r, k)| c.regs.r[*r as usize] & own == value(k) & own)
            && ask.words.iter().all(|(place, k)| {
                let (at, n) = match place {
                    Loc::Stack(a, n) => (self.sp.wrapping_add_signed(*a), *n as usize),
                    Loc::Private(a, n) => (*a, *n as usize),
                    Loc::Spot(_) => return false,
                };
                let part = if n < 8 { (1 << (8 * n)) - 1 } else { u64::MAX };
                number_at(c, at, n) == value(k) & part
            })
    }

    fn show(&mut self, i: usize, value: u64) {
        let start = self.since[i].iter().flatten().min().copied();
        let clean = start.is_some_and(|s| self.changing[i].is_none_or(|n| n <= s));
        let x = &mut self.shown[i];
        x.times += 1;
        if !clean {
            x.bad = Some(Steady::Unknown)
        } else if *x.value.get_or_insert(value) != value {
            x.bad = x.bad.or(Some(Steady::Differs))
        }
    }

    /// Whether nothing that comes later can change what this run says.
    fn is_decided(&self) -> bool {
        self.shown.iter().all(|x| x.bad.is_some())
    }

    /// Whether what an instruction reads matters.
    fn wants_reads(&self) -> bool {
        self.asks.iter().any(|a| a.place == Source::Load(self.pc) || a.loads.contains(&self.pc))
    }

    fn arrive(&mut self, c: &mut Cpu) {
        for i in 0..self.asks.len() {
            let ask = &self.asks[i];
            if ask.at == self.pc && self.fits(c, ask) {
                if self.until != u64::MAX {
                    self.until = (c.icount + 2 * (c.icount - self.first) + QUIET).min(self.first + MOST_STARTED)
                }
                let word = c.regs.bits as usize / 8;
                match ask.place {
                    Source::Load(_) => self.waits[i] = true,
                    Source::Place(Loc::Spot(Spot::Reg(r))) => {
                        let v = c.regs.r[r as usize];
                        self.show(i, v)
                    }
                    Source::Place(Loc::Stack(at, n)) => {
                        let v = number_at(c, self.sp.wrapping_add_signed(at), n as usize);
                        self.show(i, v)
                    }
                    Source::Place(Loc::Private(at, n)) => {
                        let v = number_at(c, at, (n as usize).min(word));
                        self.show(i, v)
                    }
                    Source::Place(_) => self.shown[i].bad = Some(Steady::Unknown),
                }
            }
            for (k, at) in self.asks[i].outside.iter().enumerate() {
                if *at == self.pc {
                    self.since[i][k] = Some(self.loads)
                }
            }
        }
    }
}

fn number_at(c: &Cpu, at: u64, n: usize) -> u64 {
    let mut b = [0; 8];
    c.peek(at, &mut b[..n.min(8)]);
    u64::from_le_bytes(b)
}

/// Only used for single instructions, because everything between the watched ones runs without it.
impl Observer for Look<'_> {
    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        self.mine = thread_of(c) == self.fs;
        self.pc = b.insn_pc(n);
        self.taken.fill(false);
        false
    }

    fn after(&mut self, _: &mut Cpu, _: &Op, seen: &[Seen]) {
        if !self.mine || self.watch.binary_search(&self.pc).is_err() {
            return;
        }
        let matters = self.asks.iter().any(|a| a.loads.contains(&self.pc));
        for x in seen.iter().filter(|x| !x.write) {
            let on_stack = self.stack.0 <= x.at && x.at < self.stack.1;
            let still = matters && !on_stack && (self.still)(x.at, x.len as usize);
            if still {
                self.loaded.entry(self.pc).or_default().add(x.at, x.at.saturating_add(x.len as u64))
            }
            // an instruction such as `movs` may have changed the memory by now
            let value = x.old.0[0];
            for i in 0..self.asks.len() {
                if self.asks[i].loads.contains(&self.pc) {
                    if !on_stack {
                        self.loads += 1;
                        if !still {
                            self.changing[i] = Some(self.loads)
                        }
                    }
                    if !still && self.inputs[i].len() < MOST_INPUTS {
                        self.inputs[i].entry(x.at).or_insert((x.len.min(8), value));
                    }
                }
                if self.asks[i].place != Source::Load(self.pc) {
                    continue;
                }
                if std::mem::take(&mut self.waits[i]) {
                    self.taken[i] = true;
                    self.show(i, value)
                } else if self.taken[i] {
                    // nothing tells which of two loads is meant
                    self.shown[i].bad = Some(Steady::Unknown)
                }
            }
        }
    }
}

impl Watcher for Look<'_> {}

impl Replay {
    pub fn new(
        calls: Vec<Arrival>,
        images: Arc<Vec<Image>>,
        brake: Brake,
        (threads, crew): (usize, Crew),
        compiled: bool,
    ) -> Replay {
        let (idle, known, started, loaded, fell, layers) = Default::default();
        Replay { calls, images, brake, threads, crew, compiled, idle, known, started, loaded, fell, layers }
    }

    /// The same runs once it is known that the function itself writes to these units. Answers that may come from
    /// there are looked for again, and the others stay.
    pub(crate) fn without(&self, units: &[u64]) -> Replay {
        let is_there = |x: &(u64, Ranges)| units.iter().any(|u| x.1.has_any(*u, u.saturating_add(8)));
        // the runs for the new answers note again what still is constant
        let (hit, loaded): (Loaded, Loaded) = lock(&self.loaded).clone().into_iter().partition(is_there);
        let is_hit = |a: &Ask| a.loads.iter().any(|at| hit.contains_key(at));
        let known = lock(&self.known).iter().filter(|x| !is_hit(x.0)).map(|(a, s)| (a.clone(), *s)).collect();
        let started = lock(&self.started)
            .iter()
            .filter(|x| !x.0 .1.iter().any(is_hit))
            .map(|(start, answers)| (start.clone(), answers.clone()))
            .collect();
        Replay {
            calls: self.calls.clone(),
            images: self.images.clone(),
            brake: self.brake.clone(),
            threads: self.threads,
            crew: self.crew.clone(),
            compiled: self.compiled,
            idle: self.idle.clone(),
            known: Mutex::new(known),
            started: Mutex::new(started),
            loaded: Mutex::new(loaded),
            // which memory is constant only matters for the first one
            fell: Mutex::default(),
            layers: Mutex::new(lock(&self.layers).clone()),
        }
    }

    /// The constants that these instructions loaded for any question so far.
    pub fn loaded_by(&self, code: &BTreeSet<u64>) -> Ranges {
        let (all, mut out) = (lock(&self.loaded), Ranges::default());
        code.iter().filter_map(|at| all.get(at)).for_each(|new| out.extend(new));
        out
    }

    /// What took the exceptions in the calls. `still` tells whether memory keeps its value.
    pub fn falls(&self, s: &Scene, still: Still) -> Arc<Falls> {
        let mut known = lock(&self.fell);
        if let Some(all) = &*known {
            return all.clone();
        }
        let all = Arc::new(falls::find(self, s, still));
        // a run that was cut short may have missed another way
        if !self.brake.on() {
            *known = Some(all.clone())
        }
        all
    }

    /// The contents that code had in the calls, beside that of the scene.
    pub fn layers(&self, s: &Scene) -> Arc<Layers> {
        let mut known = lock(&self.layers);
        if let Some(all) = &*known {
            return all.clone();
        }
        let all = Arc::new(layers::find(self, s));
        if !self.brake.on() {
            *known = Some(all.clone())
        }
        all
    }

    /// Drops the machines that no replay uses. The next question makes new ones.
    pub(crate) fn rest(&self) {
        let idle = std::mem::take(&mut *lock(&self.idle));
        drop(idle)
    }

    fn side_by_side<A: Sync, B: Send>(&self, list: &[A], run: impl Fn(&A) -> Option<B> + Sync) -> Vec<Option<B>> {
        // the thread that asks waits in the meantime, so one is always free
        let more = self.crew.borrow(self.threads.min(list.len()).saturating_sub(1));
        super::lift::side_by_side(list, 1 + more.1, run)
    }

    /// What the runs say about each question. `still` tells whether memory keeps its value.
    pub fn answer(&self, all: &[Ask], still: Still) -> Vec<Steady> {
        let old: Vec<Option<Steady>> = all.iter().map(|a| lock(&self.known).get(a).copied()).collect();
        let new: Vec<Ask> = all.iter().zip(&old).filter(|x| x.1.is_none()).map(|x| x.0.clone()).collect();
        let answers = if new.is_empty() { vec![] } else { self.find(&new, still) };
        if self.brake.on() {
            // a run that was cut short may have missed another value
            return vec![Steady::Unknown; all.len()];
        }
        lock(&self.known).extend(new.into_iter().zip(answers.iter().copied()));
        let mut answers = answers.into_iter();
        old.into_iter().map(|o| o.or_else(|| answers.next()).unwrap_or(Steady::Unknown)).collect()
    }

    /// The same for code that is started by itself, with the number of instructions that it took. It is
    /// the same number if the answer was there already, so that a limit does not depend on the order.
    pub fn answer_from(&self, m: &Setup, all: &[Ask], still: Still) -> Answers {
        let key = (m.clone(), all.to_vec());
        if let Some(old) = lock(&self.started).get(&key) {
            return old.clone();
        }
        let mut runs: Vec<(Change, Ran)> = vec![];
        let mut steps = 0;
        for clocks in [1..=SETS, SETS + 1..=STARTED] {
            let clocks: Vec<Change> =
                clocks.map(|c| Change { from: Some(m), most: MOST_STARTED, ..Change::clock(c) }).collect();
            let more = self.side_by_side(&clocks, |c| Some(self.run(0, *c, all, &[], still)));
            for (clock, ran) in clocks.into_iter().zip(more) {
                let Some(ran) = ran else { continue };
                steps += ran.steps;
                runs.push((clock, ran))
            }
            if !(0..all.len()).any(|i| matches!(joined(runs.iter().map(|r| r.1.shown[i])), Steady::Same { .. })) {
                break;
            }
        }
        let count = |i: usize| runs.iter().filter(|r| r.1.shown[i].times > 0).count() as u32;
        // with the same random numbers only the clock can make a difference
        let decides = |i: usize| {
            let came =
                |set: u64, yes: bool| runs.iter().any(|r| r.0.clock % SETS == set && (r.1.shown[i].times > 0) == yes);
            (0..SETS).any(|set| came(set, true) && came(set, false))
        };
        let mut out: Vec<Steady> = (0..all.len())
            .map(|i| match joined(runs.iter().map(|r| r.1.shown[i])) {
                Steady::Same { value, .. } if count(i) >= ENOUGH && !(all[i].always && decides(i)) => {
                    Steady::Same { value, times: 0, clocks: count(i) }
                }
                Steady::Same { .. } => Steady::Unknown,
                other => other,
            })
            .collect();
        steps += self.doubt(runs.iter().map(|(c, r)| (0, *c, r)), all, &mut out, still);
        if self.brake.on() {
            return (vec![Steady::Unknown; all.len()], steps);
        }
        lock(&self.started).insert(key, (out.clone(), steps));
        (out, steps)
    }

    fn find(&self, asks: &[Ask], still: Still) -> Vec<Steady> {
        let calls: Vec<usize> = (0..self.calls.len()).collect();
        let runs = self.side_by_side(&calls, |call| Some(self.run(*call, Change::clock(0), asks, &[], still)));
        let runs: Vec<Ran> = runs.into_iter().flatten().collect();
        let mut out: Vec<Steady> = (0..asks.len()).map(|i| joined(runs.iter().map(|r| r.shown[i]))).collect();
        let (mut tested, mut left) = (vec![false; asks.len()], MOST_IN_ALL);
        // the call that shows the most of what is still open is run with other clocks, then one that shows the rest
        while !self.brake.on() {
            let new = |r: &Ran| {
                let is_new = |i: &usize| !tested[*i] && matches!(out[*i], Steady::Same { .. }) && r.shown[*i].times > 0;
                (0..asks.len()).filter(is_new).collect::<Vec<usize>>()
            };
            let best = (0..runs.len()).max_by_key(|i| (new(&runs[*i]).len(), std::cmp::Reverse(runs[*i].steps)));
            let Some((best, new)) = best.map(|b| (b, new(&runs[b]))).filter(|b| !b.1.is_empty()) else { break };
            new.iter().for_each(|i| tested[*i] = true);
            left = left.saturating_sub(self.other_clocks((best, &runs[best]), asks, &new, left, &mut out, still))
        }
        self.doubt(runs.iter().enumerate().map(|(i, r)| (i, Change::clock(0), r)), asks, &mut out, still);
        out
    }

    /// Runs a call with other clocks until enough of them came to the places of the questions in `new`. Returns
    /// about how many instructions that took.
    fn other_clocks(
        &self,
        (call, own): (usize, &Ran),
        asks: &[Ask],
        new: &[usize],
        left: u64,
        out: &mut [Steady],
        still: Still,
    ) -> u64 {
        let steps = own.steps.max(1);
        let most = MOST_CLOCKS.min((left / steps).max(FIRST_CLOCKS));
        let mut done = 0;
        while done < most && !self.brake.on() {
            if !new.iter().any(|i| matches!(out[*i], Steady::Same { clocks, .. } if clocks < ENOUGH)) {
                break;
            }
            // most values that change do so at once, and the others need no more questions about them
            let next = if done == 0 { FIRST_CLOCKS } else { (done / CLOCKS + 1) * CLOCKS };
            let others: Vec<Change> = (done + 1..=most.min(next)).map(Change::clock).collect();
            done += others.len() as u64;
            let (open, values): (Vec<usize>, Vec<Option<u64>>) = (0..asks.len())
                .filter_map(|i| if let Steady::Same { value, .. } = out[i] { Some((i, Some(value))) } else { None })
                .unzip();
            let left: Vec<Ask> = open.iter().map(|i| asks[*i].clone()).collect();
            let more = self.side_by_side(&others, |c| Some(self.run(call, *c, &left, &values, still).shown));
            let more: Vec<Vec<Shown>> = more.into_iter().flatten().collect();
            for (k, i) in open.into_iter().enumerate() {
                let Steady::Same { value, clocks, .. } = &mut out[i] else { continue };
                if asks[i].always && own.shown[i].times > 0 && more.iter().any(|m| m[k].times == 0) {
                    out[i] = Steady::Unknown;
                    continue;
                }
                for x in more.iter().map(|m| m[k]).filter(|x| x.times > 0) {
                    if x.bad.is_some() || x.value != Some(*value) {
                        out[i] = x.bad.unwrap_or(Steady::Differs);
                        break;
                    }
                    *clocks += 1
                }
            }
        }
        done * steps
    }

    /// Takes back answers that are only the same because each run began in the same way. The loads that go into
    /// a value also read the stack and, in an earlier round of a loop, memory that changes. That mostly belongs
    /// to something else, so it does not count by itself. A run that begins with other content there, or
    /// with other registers, shows whether it matters. Returns the instructions that this took.
    fn doubt<'r>(
        &self,
        runs: impl Iterator<Item = (usize, Change<'r>, &'r Ran)>,
        asks: &[Ask],
        out: &mut [Steady],
        still: Still,
    ) -> u64 {
        let (mut steps, mut seen) = (0, BTreeSet::new());
        for (call, change, ran) in runs {
            let some: Vec<(usize, u64)> = (0..asks.len())
                .filter(|i| ran.shown[*i].times > 0 && !ran.inputs[*i].is_empty())
                .filter_map(|i| if let Steady::Same { value, .. } = out[i] { Some((i, value)) } else { None })
                .filter(|x| seen.insert(x.0))
                .collect();
            if some.is_empty() || self.brake.on() {
                continue;
            }
            let inputs: Vec<Input> =
                some.iter().flat_map(|x| &ran.inputs[x.0]).map(|(at, loaded)| (*at, *loaded)).collect();
            let most = (2 * ran.steps + QUIET).min(change.most);
            let memory = Change { inputs: &inputs, most, ..change };
            let regs = Change { regs: true, most, ..change };
            // code that is started by itself has other registers each time
            let ways = if change.from.is_some() { vec![memory] } else { vec![memory, regs] };
            let (list, values): (Vec<Ask>, Vec<Option<u64>>) =
                some.iter().map(|(i, value)| (asks[*i].clone(), Some(*value))).unzip();
            let more = self.side_by_side(&ways, |way| Some(self.run(call, *way, &list, &values, still)));
            for r in more.into_iter().flatten() {
                steps += r.steps;
                for ((i, _), x) in some.iter().zip(&r.shown) {
                    if x.times > 0 && x.bad.is_some() {
                        out[*i] = Steady::Unknown
                    }
                }
            }
        }
        steps
    }

    /// A machine at the start of a call.
    fn machine(&self, call: usize) -> Machine {
        let snap = &self.calls[call].snap;
        let idle = lock(&self.idle).pop();
        match idle {
            Some(mut m) => {
                m.restore(snap);
                m
            }
            None => {
                let mut m = crate::acts::machine(snap, self.compiled, &self.brake);
                m.images = self.images.clone();
                m
            }
        }
    }

    /// One call with a change. With the values that were seen before it ends as soon as all of them are
    /// different.
    fn run(&self, call: usize, change: Change, asks: &[Ask], values: &[Option<u64>], still: Still) -> Ran {
        let Change { clock, from, .. } = change;
        let mut m = self.machine(call);
        if clock > 0 {
            let far = clock.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            m.cpu.profile.tsc0 = m.cpu.profile.tsc0.wrapping_add(far >> 8);
            m.cpu.profile.rng ^= far
        }
        let sp = m.cpu.regs.sp();
        let back = word_at(&mut m.cpu, sp);
        let is_first = |x: &&Input| x.0 != sp && number_at(&m.cpu, x.0, x.1 .0 as usize) == x.1 .1;
        let first_content: Vec<&Input> = change.inputs.iter().filter(is_first).collect();
        // a small difference, so that the code still finds its way
        for (at, (_, value)) in first_content {
            m.cpu.poke(*at, &[*value as u8 ^ 1]);
        }
        if change.regs {
            (0..16).filter(|r| *r != 4).for_each(|r| m.cpu.regs.r[r] ^= 1)
        }
        if let Some(from) = from {
            set(&mut m.cpu, from, sp, clock % SETS)
        }
        let first = m.cpu.icount;
        let mut watch: Vec<u64> = asks
            .iter()
            .flat_map(|a| {
                let load = if let Source::Load(at) = a.place { Some(at) } else { None };
                a.outside.iter().chain(&a.loads).copied().chain([a.at]).chain(load)
            })
            .collect();
        watch.sort_unstable();
        watch.dedup();
        let stops: HashSet<u64> = watch.iter().copied().chain([back]).collect();
        m.cpu.code.set_breaks(stops);
        let shown = |i| Shown { value: values.get(i).copied().flatten(), ..Shown::default() };
        let mut look = Look {
            asks,
            still,
            watch,
            shown: (0..asks.len()).map(shown).collect(),
            fs: thread_of(&m.cpu),
            sp,
            mine: true,
            pc: 0,
            waits: vec![false; asks.len()],
            taken: vec![false; asks.len()],
            loads: 0,
            since: asks.iter().map(|a| vec![None; a.outside.len()]).collect(),
            changing: vec![None; asks.len()],
            inputs: vec![Inputs::new(); asks.len()],
            loaded: Loaded::new(),
            stack: m.cpu.mem.region(sp).map_or((sp, sp), |g| (g.start, g.end)),
            first,
            until: from.map_or(u64::MAX, |_| first + MOST_STARTED),
        };
        let limit = first.saturating_add(change.most);
        let mut arrived = None;
        while !look.is_decided() && m.cpu.icount < limit && m.cpu.icount <= look.until {
            // the instruction here has not run yet
            (look.pc, look.mine) = (m.cpu.regs.at(), thread_of(&m.cpu) == look.fs);
            if look.mine && look.pc == back && m.cpu.regs.sp() > sp {
                break;
            }
            let is_watched = look.mine && look.watch.binary_search(&look.pc).is_ok();
            // a run can also stop before the instruction that it was told to pass
            if is_watched && arrived.replace(m.cpu.icount) != Some(m.cpu.icount) {
                look.arrive(&mut m.cpu)
            }
            m.pass = true;
            let stop = if is_watched && look.wants_reads() {
                let next = m.cpu.icount + 1;
                m.run_watched(next, &mut look)
            } else {
                m.run(limit.min(look.until.saturating_add(1)))
            };
            match stop {
                Stop::Break | Stop::Event | Stop::Watch { .. } | Stop::Limit | Stop::Ticks(_) if !self.brake.on() => {}
                _ => break,
            }
        }
        let steps = m.cpu.icount - first;
        lock(&self.idle).push(m);
        let mut loaded = lock(&self.loaded);
        look.loaded.iter().for_each(|(at, new)| loaded.entry(*at).or_default().extend(new));
        Ran { shown: look.shown, inputs: look.inputs, steps }
    }
}

/// Puts everything that is known in its place, and a random number for what is not.
fn set(c: &mut Cpu, m: &Setup, sp: u64, seed: u64) {
    let mut dice = Dice(seed);
    let mut number = |k: Option<Known>| match k {
        Some(Known::Is(v)) => v,
        Some(Known::Stack(n)) => sp.wrapping_add_signed(n),
        None => dice.next(),
    };
    let mask = if c.regs.bits == 64 { u64::MAX } else { u32::MAX as u64 };
    for (r, k) in &m.regs {
        c.regs.r[*r as usize & 15] = number(*k) & mask
    }
    for (place, k) in &m.words {
        let (at, n) = match place {
            Loc::Stack(a, n) => (sp.wrapping_add_signed(*a), *n),
            Loc::Private(a, n) => (*a, *n),
            _ => continue,
        };
        c.poke(at, &number(*k).to_le_bytes()[..(n as usize).min(8)]);
    }
    c.regs.pc = m.at
}

/// What several calls with the clock of the run say together.
fn joined(all: impl Iterator<Item = Shown>) -> Steady {
    let (mut value, mut times) = (None, 0);
    for x in all.filter(|x| x.times > 0) {
        if let Some(bad) = x.bad {
            return bad;
        }
        if value.is_some() && value != x.value {
            return Steady::Differs;
        }
        value = x.value;
        times += x.times
    }
    value.map_or(Steady::Unknown, |value| Steady::Same { value, times, clocks: 0 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};
    use serde_json::json;

    const AT: u64 = 0x40_1040;
    const DATA: u64 = 0x40_1100;
    /// mov edi, 9; push 9; push 9; call 401040h; pop rax; pop rax
    const START: &[u8] = &[0xbf, 9, 0, 0, 0, 0x6a, 9, 0x6a, 9, 0xe8, 0x32, 0, 0, 0, 0x58, 0x58];

    /// The recorded calls of 401040h in a program that ends behind them.
    fn recorded(start: &[u8], code: &[u8], data: &[u8]) -> Replay {
        let mut all = vec![0xcc; 0x140];
        let mut put = |at: usize, b: &[u8]| all[at..at + b.len()].copy_from_slice(b);
        put(0, start);
        // xor edi, edi; mov eax, 60; syscall
        put(start.len(), &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        put(0x40, code);
        put(0x100, data);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, all).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        s.arrivals(tip, &[AT], 4).unwrap();
        let calls = s.clean.seen.all[&AT].clone();
        Replay::new(calls, s.m.images.clone(), Brake::default(), (2, Crew::new(4)), false)
    }

    fn ask(at: u64, place: Source, outside: u64, loads: &[u64]) -> Ask {
        let (known, words) = Default::default();
        Ask { at, place, known, words, outside: vec![outside], loads: loads.to_vec(), always: false }
    }

    fn reg(r: u8) -> Source {
        Source::Place(Loc::Spot(Spot::Reg(r)))
    }

    fn same(value: u64) -> Steady {
        Steady::Same { value, times: 1, clocks: 32 }
    }

    /// Two rounds of rdtsc; xor eax, eax; add esi, [rcx*4+401100h], or mov in place of add.
    fn rounds(op: u8) -> Vec<u8> {
        let first = [0x31, 0xc9, 0x31, 0xf6, 0x0f, 0x31, 0x31, 0xc0];
        [&first[..], &[op, 0x34, 0x8d, 0, 0x11, 0x40, 0, 0xff, 0xc1, 0x83, 0xf9, 2, 0x75, 0xee, 0xc3]].concat()
    }

    #[test]
    fn what_every_run_begins_with_is_no_constant() {
        // rdtsc; and eax, 1; mov eax, [rsp+rax*8+8]; ret
        let passed: &[u8] = &[0x0f, 0x31, 0x83, 0xe0, 1, 0x8b, 0x44, 0xc4, 8, 0xc3];
        let r = recorded(START, passed, &[]);
        assert_eq!(r.answer(&[ask(AT + 9, reg(0), AT, &[AT + 5])], &|_, _| true), [Steady::Unknown]);
        // mov [rsp-8], edi; mov [rsp-10h], edi; rdtsc; and eax, 1; mov eax, [rsp+rax*8-10h]; ret
        let spilled: &[u8] =
            &[0x89, 0x7c, 0x24, 0xf8, 0x89, 0x7c, 0x24, 0xf0, 0x0f, 0x31, 0x83, 0xe0, 1, 0x8b, 0x44, 0xc4, 0xf0, 0xc3];
        let r = recorded(START, spilled, &[]);
        assert_eq!(r.answer(&[ask(AT + 0x11, reg(0), AT + 8, &[AT + 0xd])], &|_, _| true), [Steady::Unknown]);
        // the first number of the table changes, and it is a part of the sum
        let r = recorded(START, &rounds(0x03), &[3, 0, 0, 0, 4, 0, 0, 0]);
        assert_eq!(r.answer(&[ask(AT + 0x16, reg(6), AT + 4, &[AT + 8])], &|at, _| at != DATA), [Steady::Unknown]);
    }

    #[test]
    fn loads_that_belong_to_something_else_do_not_matter() {
        // only the last number stays
        let r = recorded(START, &rounds(0x8b), &[3, 0, 0, 0, 4, 0, 0, 0]);
        assert_eq!(r.answer(&[ask(AT + 0x16, reg(6), AT + 4, &[AT + 8])], &|at, _| at != DATA), [same(4)]);
        // rdtsc; lea rsi, [rsp+8]; mov ecx, 2; then twice mov eax, [rsi]; mov esi, 401100h; dec ecx; jne; ret
        let both: &[u8] = &[
            0x0f, 0x31, 0x48, 0x8d, 0x74, 0x24, 8, 0xb9, 2, 0, 0, 0, 0x8b, 0x06, 0xbe, 0, 0x11, 0x40, 0, 0xff, 0xc9,
            0x75, 0xf5, 0xc3,
        ];
        let r = recorded(START, both, &[5, 0, 0, 0]);
        assert_eq!(r.answer(&[ask(AT + 0x17, reg(0), AT, &[AT + 0xc])], &|_, _| true), [same(5)]);
        assert!(!lock(&r.idle).is_empty());
        r.rest();
        assert!(lock(&r.idle).is_empty())
    }

    #[test]
    fn a_value_of_another_call_is_tried_with_other_clocks_too() {
        // xor edi, edi; call 401040h; mov edi, 1; call 401040h
        let start: &[u8] = &[0x31, 0xff, 0xe8, 0x39, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0xe8, 0x2f, 0, 0, 0];
        // test edi, edi; jne 401050h; rdtsc; mov eax, 5; ret, and rdtsc; ret at 401050h
        let code: &[u8] =
            &[0x85, 0xff, 0x75, 0xc, 0x0f, 0x31, 0xb8, 5, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0x0f, 0x31, 0xc3];
        let r = recorded(start, code, &[]);
        assert_eq!(r.calls.len(), 2);
        let first = |n: u8| ask(AT + 0xb, reg(n), AT + 4, &[]);
        let asks = [first(0), first(7), ask(AT + 0x12, reg(0), AT + 0x10, &[])];
        assert_eq!(r.answer(&asks, &|_, _| true), [same(5), same(0), Steady::Differs]);
    }

    #[test]
    fn copies_are_told_apart_by_memory_too() {
        // the first round has 3 in esi and the second one 4, and [rsp-8] says which one it is
        let mut code = rounds(0x8b);
        // mov [rsp-8], ecx in place of xor eax, eax
        code.splice(6..8, [0x89, 0x4c, 0x24, 0xf8]);
        code[0x17] = 0xec;
        let r = recorded(START, &code, &[3, 0, 0, 0, 4, 0, 0, 0]);
        let mut second = ask(AT + 0x11, reg(6), AT + 4, &[AT + 0xa]);
        assert_eq!(r.answer(&[second.clone()], &|_, _| true), [Steady::Differs]);
        second.words = vec![(Loc::Stack(-8, 4), Known::Is(1))];
        assert_eq!(r.answer(&[second], &|_, _| true), [same(4)])
    }

    #[test]
    fn a_load_is_what_was_read() {
        // rdtsc; mov esi, 401100h; mov edi, 401101h; movsd; ret
        let copies = [0x0f, 0x31, 0xbe, 0, 0x11, 0x40, 0, 0xbf, 1, 0x11, 0x40, 0, 0xa5, 0xc3];
        let load = [ask(AT + 7, Source::Load(AT + 0xc), AT, &[AT + 0xc])];
        let r = recorded(START, &copies, &[7, 0, 0, 0, 0]);
        assert_eq!(r.answer(&load, &|_, _| true), [same(7)]);
        // mov edi, 401104h; cmpsd, which loads two numbers
        let mut compares = copies;
        (compares[8], compares[0xc]) = (4, 0xa7);
        let r = recorded(START, &compares, &[7, 0, 0, 0, 8, 0, 0, 0]);
        assert_eq!(r.answer(&load, &|_, _| true), [Steady::Unknown])
    }

    #[test]
    fn answers_from_memory_that_the_function_writes_are_not_used_again() {
        let r = recorded(START, &rounds(0x8b), &[3, 0, 0, 0, 4, 0, 0, 0]);
        let sum = [ask(AT + 0x16, reg(6), AT + 4, &[AT + 8])];
        assert_eq!(r.answer(&sum, &|_, _| true), [same(4)]);
        let (by, mut both) = (BTreeSet::from([AT + 8]), Ranges::default());
        both.add(DATA, DATA + 8);
        assert_eq!((r.loaded_by(&by), r.loaded_by(&BTreeSet::from([AT]))), (both.clone(), Ranges::default()));
        // nothing counts as constant any more, but only one of them asks again
        let [behind, own] = [DATA + 8, DATA].map(|u| r.without(&[u]));
        assert_eq!((behind.answer(&sum, &|_, _| false), behind.loaded_by(&by)), (vec![same(4)], both));
        assert_eq!((own.answer(&sum, &|_, _| false), own.loaded_by(&by)), (vec![Steady::Unknown], Ranges::default()))
    }

    #[test]
    fn a_run_that_was_cut_short_says_nothing() {
        let r = recorded(START, &rounds(0x8b), &[3, 0, 0, 0, 4, 0, 0, 0]);
        // the second round has another number there
        let each = [ask(AT + 0xf, reg(6), AT + 4, &[AT + 8])];
        let ends = |at: u64, _: usize| {
            if at == DATA + 4 {
                r.brake.pull("your request")
            }
            true
        };
        assert_eq!(r.answer(&each, &ends), [Steady::Unknown]);
        r.brake.free();
        assert_eq!(r.answer(&each, &|_, _| true), [Steady::Differs])
    }

    #[test]
    fn replays_only_take_threads_that_are_free() {
        let crew = Crew::new(4);
        let follows = crew.join(3);
        let more = crew.borrow(5);
        assert_eq!((more.1, crew.borrow(5).1), (1, 0));
        drop(follows);
        assert_eq!(crew.borrow(2).1, 2);
        assert_eq!(crew.borrow(5).1, 3)
    }
}
