//! Searches for calls of a function that go where no call went so far. A call is followed with a formula
//! for everything that its arguments and the memory behind them decide. Then one decision is turned
//! around, the one nearest to a goal first, and the input that does this makes the next call.

use super::check::{areas, first_calls, room, AREA, AREAS};
use super::choose::hash;
use super::lift::Lift;
use super::scene::{within, Scene};
use super::seen::{thread_of, word_at, Arrival};
use super::stage::{Start, MOST_USED};
use super::world::units;
use crate::brake::Brake;
use crate::dag::{Dag, F, N};
use crate::few;
use crate::follow::{Cond, Follower, Kind};
use crate::labels::{From, Source, VECTORS};
use crate::linear;
use crate::say::hex;
use crate::session::Session;
use crate::smt::{self, Answer, Byte, Solver, Verdict};
use crate::solve::{mix, Seen};
use crate::timeline::Moment;
use iced_x86::{Decoder, DecoderOptions, FlowControl};
use pretend_core::code::Block;
use pretend_core::cpu::Seen as Touched;
use pretend_core::interp::Observer;
use pretend_core::ir::{Op as Step, Term};
use pretend_core::mem::{Back, Mem as Memory, PAGE, R, W, X};
use pretend_core::Cpu;
use pretend_os::event::What;
use pretend_os::machine::{Flow, Image, Stop, Watcher};
use pretend_os::{Machine, Snap};
use pretend_recover::{Area, World};
use pretend_ssa::{Bb, Func, Mem, Op, Part, Spot};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

/// Calls that the search begins with, and how many of them may be calls of the run.
const SEEDS: usize = 4;
const RECORDED: usize = 2;
/// Instructions after a fault. A handler of the program may go on, but the system takes very long.
const AFTER_A_FAULT: u64 = 50_000;
/// Instructions after which the number of formulas is looked at.
const SLICE: u64 = 20_000;
/// Formulas of one call, about 25 MB.
const MOST_NODES: usize = 1 << 18;
const MOST_CONDITIONS: usize = 1 << 14;
/// Decisions of one call that are looked at, that are turned around, and that z3 is asked about.
const MOST_ASKED: usize = 36;
const MOST_TURNS: usize = 12;
const MOST_HARD: usize = 4;
/// The work of z3 for one question, as it counts it.
const HARD_WORK: u64 = 1_000_000;
const MOST_ROOTS: usize = 2000;
/// Formulas for one question that are solved here, and the steps for that.
const MOST_CONE: usize = 1 << 12;
const LINEAR: u64 = 1 << 18;
const MOST_BYTES: usize = 64;
/// Two bytes with so many formulas are tried completely.
const FEW_NODES: usize = 48;
const MOST_TARGETS: usize = 64;
/// Open bits of a target up to which it counts as one of a few.
const FEW_BITS: u32 = 12;
const MOST_QUEUED: usize = 1000;
/// Bytes of memory that a call may choose, those behind an address, and addresses that lead to more.
const MOST_READ: usize = 2048;
const WINDOW: u64 = 1024;
const MOST_WINDOWS: usize = 40;
const MOST_WRITTEN: usize = 1 << 16;
const MOST_WENT: usize = 1 << 12;
const MOST_WORDS: usize = 1 << 12;
/// Words of one call that get an address because their value was none.
const MOST_MENDED: usize = 6;
/// Calls that are handed out for the same goal. Code that several blocks share does not tell which of
/// them was entered.
const MOST_TIMES: u32 = 6;
/// The distance of code that leads to no goal.
const FAR: u32 = 64;

/// How much a search may cost.
#[derive(Clone, Copy)]
pub struct Limit {
    /// Calls that are made, and the instructions of all of them.
    pub calls: usize,
    pub steps: u64,
    /// Values of formulas that are calculated.
    pub work: u64,
    /// Starts of z3.
    pub asks: usize,
}

impl Limit {
    pub const CHECK: Limit = Limit { calls: 48, steps: 24_000_000, work: 1 << 26, asks: 3 };
    pub const OPEN: Limit = Limit { calls: 16, steps: 8_000_000, work: 1 << 24, asks: 1 };
}

/// Bytes that a call has otherwise than the one that it comes from.
pub type Set = BTreeMap<Source, u8>;
/// The number of a call that the search begins with, and what is different.
pub type Input = (usize, Set);

/// Calls that were found for goals and that the original and the recovered function did in the same way.
#[derive(Clone)]
pub struct Sought {
    pub calls: Vec<Input>,
    /// The search for them ended at its limit.
    pub stopped: bool,
}

/// A call that comes to a goal: to a block of the original, or from an open jump to a new target.
pub struct Found {
    pub goal: u64,
    pub start: Start,
    pub input: Input,
}

/// A call to begin with, and memory for words that have to be addresses.
struct Seed {
    snap: Arc<Snap>,
    what: String,
    areas: [u64; AREAS],
}

/// The other way out of a decision.
#[derive(Clone, Copy)]
struct Turn {
    pc: u64,
    /// The value of the condition there, or the highest number for a jump that has many targets.
    to: u64,
    /// The instruction of the recovered function that it leads to, or that it comes from with `more` 1.
    place: Option<u64>,
    more: u32,
}

/// A call that is still to be made.
struct Trial {
    seed: usize,
    set: Set,
    /// The call that it comes from, and the place of the decision there.
    run: usize,
    order: usize,
    turn: Option<Turn>,
    mended: usize,
}

/// A call that was made.
struct Ran {
    input: Input,
    /// One bit for each instruction of the function.
    been: Vec<u64>,
    went: BTreeSet<(u64, u64)>,
    usable: bool,
    given: bool,
}

/// A decision that was too hard or one too many for its call while it led to no goal.
struct Later {
    /// The call, by its place in `runs`.
    run: usize,
    mended: usize,
    turn: Turn,
    asked: u64,
}

struct Question {
    roots: Vec<N>,
    goes: N,
    order: usize,
    turn: Turn,
}

enum Got {
    Is(Vec<(u32, u8)>),
    Never,
    Open,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Over {
    Back,
    Ended,
    Crashed,
    Long,
    /// It waits for something, or needs what the machine does not have.
    Stuck,
}

/// Where a word came from.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Word {
    Reg(u8),
    Mem(u64),
}

pub struct Seeker<'a> {
    pub l: &'a Lift,
    s: &'a Scene,
    code: &'a [u64],
    brake: Brake,
    left: Limit,
    /// Instructions of one call.
    most: u64,
    images: Arc<Vec<Image>>,
    m: Option<Machine>,
    calls: Vec<Arc<Snap>>,
    /// When these calls were made, or the moment of `base` if there is none.
    moments: Vec<Moment>,
    base: Arc<Snap>,
    begun: bool,
    seeds: Vec<Seed>,
    params: Vec<Part>,
    /// Data of the program that the function reads by its address and that is no constant.
    globals: Vec<(u64, u64)>,
    /// Units that counted as constant. With other content there the function would be another one.
    kept: BTreeSet<u64>,
    jumps: BTreeSet<u64>,
    known: BTreeSet<(u64, u64)>,
    /// Addresses of the recovered function, and how many blocks are between them and the goals.
    places: BTreeSet<u64>,
    near: HashMap<u64, u32>,
    runs: Vec<Ran>,
    queue: Vec<Trial>,
    made: HashSet<Input>,
    /// Where decisions went, by the way there.
    ways: HashMap<u64, Vec<u64>>,
    asked: HashSet<u64>,
    /// The same by the instruction alone, and how often another way out of it was tried.
    edges: HashSet<(u64, u64)>,
    tried: HashMap<(u64, u64), u32>,
    times: HashMap<u64, u32>,
    /// Decisions, by the way there, that were one too many for their call and that no other call took over.
    waiting: HashSet<u64>,
    /// The same for those that led to no goal. Their call is made once more when they lead to one.
    later: BTreeMap<u64, Later>,
    left_out: bool,
    lacks: bool,
    /// The search ended at its limit, so there may be more.
    pub stopped: bool,
}

impl<'a> Seeker<'a> {
    /// Begins with a few of these calls, and with made-up ones in the machine of `base`.
    pub fn new(
        l: &'a Lift,
        calls: &[Arrival],
        base: Arc<Snap>,
        limit: Limit,
        images: &Arc<Vec<Image>>,
        brake: &Brake,
    ) -> Seeker<'a> {
        let own: Vec<&Arrival> = calls.iter().filter(|a| a.scene.is_none()).take(RECORDED).collect();
        let moments = if own.is_empty() { vec![l.scene.at] } else { own.iter().map(|a| a.at).collect() };
        Seeker {
            l,
            s: &l.scene,
            code: l.found.code(),
            brake: brake.clone(),
            left: limit,
            most: limit.steps / 8,
            images: images.clone(),
            m: None,
            calls: own.iter().map(|a| a.snap.clone()).collect(),
            moments,
            base,
            begun: false,
            seeds: vec![],
            params: vec![],
            globals: vec![],
            kept: BTreeSet::new(),
            jumps: BTreeSet::new(),
            known: BTreeSet::new(),
            places: BTreeSet::new(),
            near: HashMap::new(),
            runs: vec![],
            queue: vec![],
            made: HashSet::new(),
            ways: HashMap::new(),
            asked: HashSet::new(),
            edges: HashSet::new(),
            tried: HashMap::new(),
            times: HashMap::new(),
            waiting: HashSet::new(),
            later: BTreeMap::new(),
            left_out: false,
            lacks: false,
            stopped: false,
        }
    }

    /// What the inputs that are found refer to: the calls to begin with, and the parameters. With others the same
    /// input leads somewhere else.
    pub fn origin(&self) -> u64 {
        hash((&self.moments, &self.l.f.abi.params))
    }

    /// Goes on until a call comes to at least one of the goals. There is none if the limit is used up or
    /// nothing is left to try. A goal may be asked for again if the call was of no use.
    pub fn look(&mut self, goals: &[u64]) -> Vec<Found> {
        let is_left = |g: &u64| self.times.get(g).is_none_or(|n| *n < MOST_TIMES);
        let (goals, often): (BTreeSet<u64>, BTreeSet<u64>) = goals.iter().copied().partition(is_left);
        // another block with the same code may still be without a call
        self.stopped |= !often.is_empty();
        if goals.is_empty() {
            return vec![];
        }
        self.begin();
        let ends = goals.iter().map(|g| self.before(*g).unwrap_or(*g)).collect();
        self.near = distances(&self.l.raw, &ends);
        if goals.contains(&self.l.at) {
            // every way comes from there, and none has to lead back
            self.near.clear()
        }
        loop {
            let out = self.give(&goals);
            if !out.is_empty() {
                return out;
            }
            let Some(t) = self.next() else { return vec![] };
            self.make(t)
        }
    }

    /// Whether a call that was handed out ran the instruction at an address.
    pub fn entered(&self, at: u64) -> bool {
        self.runs.iter().any(|r| r.given && r.usable && r.was_at(self.code, at))
    }

    /// The same call as before.
    pub fn again(&mut self, input: &Input) -> Option<Start> {
        self.begin();
        if input.0 >= self.seeds.len() {
            return None;
        }
        let snap = self.snap(input);
        Some(Start { what: self.what(input, &snap), snap, random: true })
    }

    fn begin(&mut self) {
        if std::mem::replace(&mut self.begun, true) {
            return;
        }
        let (l, s) = (self.l, self.s);
        for p in l.raw.abi.params.iter().chain(&l.f.abi.params) {
            match self.params.iter_mut().find(|q| q.at == p.at) {
                Some(q) if q.ty.bytes() < p.ty.bytes() => *q = *p,
                Some(_) => {}
                None => self.params.push(*p),
            }
        }
        self.kept.extend(l.assumed.iter().chain(&l.trusted.units).chain(&l.found.assumed));
        // what all calls did may depend on such data, and nothing notes on which
        let by_calls = !l.trusted.checks.is_empty() || l.found.view.used.is_by_calls();
        if l.want.constant.is_empty() && l.trusted.ruled.is_empty() && !by_calls {
            self.globals = globals(l, &self.kept)
        }
        self.jumps = l.open.iter().map(|o| o.from).collect();
        for from in &self.jumps {
            self.known.extend(l.found.view.went(*from).into_iter().map(|to| (*from, to)))
        }
        super::each(&l.raw, |v| _ = self.places.insert(l.raw.inst(v).from));
        self.places.extend(l.raw.blocks.iter().map(|b| b.from));
        self.places.remove(&0);
        for (i, snap) in std::mem::take(&mut self.calls).into_iter().enumerate() {
            let mut m = self.machine(&snap);
            if let Some(place) = room(&m, s.bits) {
                let areas = areas(place);
                areas.iter().for_each(|a| m.cpu.mem.map_zero(*a, AREA, R | W));
                m.cpu.flush();
                self.seeds.push(Seed { snap: Arc::new(m.snap()), what: format!("call {} of the run", i + 1), areas })
            }
            self.m = Some(m)
        }
        for (start, areas) in first_calls(s, &l.f, &self.base, &self.brake, SEEDS - self.seeds.len()) {
            self.seeds.push(Seed { snap: start.snap, what: start.what, areas })
        }
        for seed in 0..self.seeds.len() {
            self.add(Trial { seed, set: Set::new(), run: 0, order: SEEDS - seed, turn: None, mended: 0 })
        }
    }

    fn add(&mut self, t: Trial) {
        if self.queue.len() == MOST_QUEUED {
            self.left_out = true
        } else if self.made.insert((t.seed, t.set.clone())) {
            self.queue.push(t)
        }
    }

    /// Calls that were made and not handed out yet, one for each goal that they came to.
    fn give(&mut self, goals: &BTreeSet<u64>) -> Vec<Found> {
        let mut served: BTreeSet<u64> = BTreeSet::new();
        let mut out = vec![];
        for k in 0..self.runs.len() {
            let r = &self.runs[k];
            let is_new =
                |x: &&(u64, u64)| goals.contains(&x.0) && !self.known.contains(*x) && self.s.area(x.1) != Area::None;
            let is_there = |g: &&u64| !self.jumps.contains(*g) && !served.contains(*g) && r.was_at(self.code, **g);
            let goal = match r.went.iter().find(is_new) {
                Some(x) => Some(x.0),
                None if r.usable && !r.given => goals.iter().find(is_there).copied(),
                None => None,
            };
            let Some(goal) = goal else { continue };
            let reached: Vec<u64> = goals.iter().copied().filter(|g| r.was_at(self.code, *g)).collect();
            let (input, went) = (r.input.clone(), r.went.clone());
            self.runs[k].given = true;
            self.known.extend(went);
            for g in reached.into_iter().filter(|g| !self.jumps.contains(g)) {
                *self.times.entry(g).or_default() += 1;
                served.insert(g);
            }
            if let Some(start) = self.again(&input) {
                out.push(Found { goal, start, input })
            }
        }
        out
    }

    fn next(&mut self) -> Option<Trial> {
        let rank = |t: &Trial| (self.rank(t.turn.as_ref()), Reverse(t.run), Reverse(t.order));
        // the others stay for other goals
        let of_use = (0..self.queue.len()).filter(|i| self.leads(self.queue[*i].turn.as_ref()));
        let best = of_use.min_by_key(|i| rank(&self.queue[*i]));
        let is_left = best.is_some() || self.later.values().any(|x| self.leads(Some(&x.turn)));
        let is_over = self.left.calls == 0 || self.left.steps == 0 || self.brake.on();
        if is_left && !is_over {
            return best.map(|i| self.queue.remove(i)).or_else(|| self.once_more());
        }
        self.stopped |= is_left || self.left_out || !self.waiting.is_empty() || self.brake.on();
        None
    }

    /// A call from before with decisions that were left because they led to no goal, and that lead to one now.
    fn once_more(&mut self) -> Option<Trial> {
        let due = self.later.values().filter(|x| self.leads(Some(&x.turn)));
        let run = due.min_by_key(|x| (self.rank(Some(&x.turn)), Reverse(x.run)))?.run;
        let due = self.later.iter().filter(|x| x.1.run == run && self.leads(Some(&x.1.turn)));
        let mut mended = 0;
        for key in due.map(|x| *x.0).collect::<Vec<_>>() {
            if let Some(x) = self.later.remove(&key) {
                self.asked.remove(&x.asked);
                mended = x.mended
            }
        }
        let (seed, set) = self.runs[run].input.clone();
        Some(Trial { seed, set, run, order: 0, turn: None, mended })
    }

    fn leave(&mut self, key: u64, x: Later) {
        if self.later.len() < MOST_CONDITIONS {
            self.later.insert(key, x);
        } else {
            self.left_out = true
        }
    }

    /// Whether the recovered function has a way from there to a goal. One that nothing is known about may have.
    fn leads(&self, t: Option<&Turn>) -> bool {
        self.near.is_empty() || t.and_then(|t| t.place).is_none_or(|p| self.near.contains_key(&p))
    }

    /// Calls to begin with and repaired ones come first, then what leads closer to a goal. A way that is
    /// known already counts less, and so does one that was tried often, which ends loops.
    fn rank(&self, t: Option<&Turn>) -> u32 {
        let Some(t) = t else { return 0 };
        let far = t.place.and_then(|p| self.near.get(&p)).map_or(FAR, |d| (d + t.more).min(FAR));
        let seen = self.edges.contains(&(t.pc, t.to)) as u32;
        let tried = self.tried.get(&(t.pc, t.to)).copied().unwrap_or(0);
        1 + far + 2 * seen + (1 + tried).ilog2()
    }

    /// Makes a call and finds the input for others from its decisions.
    fn make(&mut self, t: Trial) {
        let input = (t.seed, t.set.clone());
        let snap = self.snap(&input);
        let w = self.walk(&t, &snap);
        self.left.calls -= 1;
        self.left.steps = self.left.steps.saturating_sub(w.steps);
        if let Some(x) = &t.turn {
            *self.tried.entry((x.pc, x.to)).or_default() += 1
        }
        // one that is made once more does the same again
        let run = self.runs.iter().position(|r| r.input == input).unwrap_or(self.runs.len());
        if run == self.runs.len() {
            let usable = matches!(w.over, Over::Back | Over::Ended);
            self.runs.push(Ran { input, been: w.been, went: w.went, usable, given: false })
        }
        if let Some(word) = w.lost {
            self.mend(&t, word, run)
        }
        self.left_out |= w.over == Over::Long;
        // what comes from a call without an end mostly has none either
        let is_useless = matches!(w.over, Over::Long | Over::Stuck) && self.jumps.is_empty();
        let from = self.inputs(&w.read);
        if from.is_empty() {
            return;
        }
        if is_useless || self.left.work == 0 || self.brake.on() {
            self.left_out = true;
            return;
        }
        let f = self.follow(&snap, w.until, from);
        self.left_out |= f.full || f.dag.len() >= MOST_NODES || f.conds.len() > MOST_CONDITIONS;
        self.left.steps = self.left.steps.saturating_sub(w.steps);
        self.turn(&t, run, Seen::new(f), &w.sites)
    }

    /// Lets a word that led to a fault point to memory of its own.
    fn mend(&mut self, t: &Trial, word: Word, run: usize) {
        if t.mended == MOST_MENDED {
            self.left_out = true;
            return;
        }
        // arguments have the first areas
        let to = self.seeds[t.seed].areas[AREAS - 1 - t.mended % AREAS].to_le_bytes();
        let place = |i: u64| match word {
            Word::Reg(r) => Source::Reg(r, i),
            Word::Mem(at) => Source::Mem(at.wrapping_add(i)),
        };
        let mut set = t.set.clone();
        set.extend((0..self.s.word()).map(|i| (place(i as u64), to[i])));
        self.add(Trial { seed: t.seed, set, run, order: 0, turn: None, mended: t.mended + 1 })
    }

    /// Turns decisions of a call around and adds the calls that result.
    fn turn(&mut self, t: &Trial, run: usize, mut s: Seen, sites: &HashMap<u64, u64>) {
        let conds: Vec<Cond> = s.f.conds.iter().take(MOST_CONDITIONS).copied().collect();
        let mut way = mix(1, t.seed as u64);
        let mut turns: Vec<(usize, u64, Turn)> = vec![];
        for (i, c) in conds.iter().enumerate().filter(|c| c.1.kind == Kind::Way) {
            let key = mix(way, c.pc);
            way = mix(key, c.went);
            self.edges.insert((c.pc, c.went));
            let ways = self.ways.entry(key).or_default();
            if !ways.contains(&c.went) {
                ways.push(c.went)
            }
            let all = if c.goes == 0 { 2 } else { MOST_TARGETS };
            if ways.len() >= all {
                self.waiting.remove(&key);
                self.later.remove(&key);
            } else if !self.asked.contains(&mix(key, ways.len() as u64)) {
                turns.push((i, key, self.turn_of(c, sites)))
            }
        }
        turns.sort_by_cached_key(|(i, _, x)| (self.rank(Some(x)), Reverse(*i)));
        let (mut hard, mut values, mut turned) = (vec![], vec![], 0);
        for (n, (order, key, turn)) in turns.into_iter().enumerate() {
            if self.brake.on() {
                return;
            }
            let (leads, ways) = (self.leads(Some(&turn)), self.ways[&key].clone());
            let left = Later { run, mended: t.mended, turn, asked: mix(key, ways.len() as u64) };
            if n >= MOST_ASKED || turned == MOST_TURNS {
                if leads {
                    self.waiting.insert(key);
                } else {
                    self.leave(key, left)
                }
                continue;
            }
            let c = conds[order];
            self.asked.insert(left.asked);
            self.waiting.remove(&key);
            self.later.remove(&key);
            let d = &mut s.f.dag;
            let root = match c.goes {
                0 => d.not(c.n),
                to if selects(d, to) => other_than(d, to, &ways),
                _ => continue,
            };
            if d.number(root) == Some(0) {
                continue;
            }
            let q = Question { roots: held(&mut s, root, &conds[..order]), goes: c.goes, order, turn };
            match solved(&s, &q.roots, &mut self.left.work, &mut values) {
                Got::Is(new) => {
                    turned += 1;
                    self.child(t, run, &s, &q, &new)
                }
                // z3 takes long to start
                Got::Open if leads => {
                    turned += 1;
                    hard.push(q)
                }
                Got::Open => self.leave(key, left),
                Got::Never => {}
            }
        }
        if hard.is_empty() {
            return;
        }
        if self.left.asks == 0 || self.lacks || Solver::find().is_none() {
            self.lacks |= self.left.asks > 0;
            self.left_out = true;
            return;
        }
        self.left_out |= hard.len() > MOST_HARD;
        hard.truncate(MOST_HARD);
        self.left.asks -= 1;
        let mut all = vec![];
        for q in &hard {
            let d = &mut s.f.dag;
            all.push(q.roots.iter().fold(d.con(1, 1), |all, n| d.and(all, *n)))
        }
        for (q, (said, _)) in hard.iter().zip(smt::each(&s.f.dag, &all, HARD_WORK, &self.brake)) {
            match said {
                Verdict::Is(v) => {
                    let new: Vec<(u32, u8)> = v.into_iter().map(|(i, b)| (i, b as u8)).collect();
                    self.child(t, run, &s, q, &new)
                }
                Verdict::Never => {}
                Verdict::Open | Verdict::Stopped => self.left_out = true,
            }
        }
    }

    fn child(&mut self, t: &Trial, run: usize, s: &Seen, q: &Question, new: &[(u32, u8)]) {
        let d = &s.f.dag;
        let now = |i: u32| d.val(s.f.inputs[i as usize].1) as u8;
        if q.goes != 0 {
            let value = |i: u32| new.iter().find(|x| x.0 == i).map_or_else(|| now(i), |x| x.1);
            let mut v = vec![];
            d.eval(&d.cone(&[q.goes]), value, &mut v);
            if self.s.area(v[q.goes as usize]) == Area::None {
                return;
            }
        }
        let mut set = t.set.clone();
        set.extend(new.iter().filter(|(i, b)| now(*i) != *b).map(|(i, b)| (s.f.inputs[*i as usize].0, *b)));
        self.add(Trial { seed: t.seed, set, run, order: q.order, turn: Some(q.turn), mended: t.mended })
    }

    fn turn_of(&self, c: &Cond, sites: &HashMap<u64, u64>) -> Turn {
        let (place, more) = match self.code.binary_search(&c.pc) {
            Ok(_) => match self.land(c.other) {
                Some(p) => (Some(p), 0),
                None => (self.before(c.pc), 1),
            },
            Err(_) => (sites.get(&c.pc).and_then(|p| self.before(*p)), 1),
        };
        Turn { pc: c.pc, to: if c.goes == 0 { 1 ^ c.went } else { u64::MAX }, place, more }
    }

    /// The first instruction from an address on that is in the recovered function. Jumps, for example,
    /// are not.
    fn land(&self, mut at: u64) -> Option<u64> {
        for _ in 0..16 {
            if at == 0 || self.places.contains(&at) {
                break;
            }
            let i = Decoder::with_ip(self.s.bits, &self.s.read(at, 15), at, DecoderOptions::NONE).decode();
            at = match i.flow_control() {
                FlowControl::Next => i.next_ip(),
                FlowControl::UnconditionalBranch => i.near_branch_target(),
                _ => return None,
            }
        }
        Some(at).filter(|a| self.places.contains(a))
    }

    /// The instruction of the recovered function at an address or closely before it.
    fn before(&self, at: u64) -> Option<u64> {
        self.places.range(..=at).next_back().copied().filter(|p| at - p < 16)
    }

    fn machine(&mut self, snap: &Snap) -> Machine {
        if let Some(mut m) = self.m.take() {
            m.restore(snap);
            m.cpu.mem.leave(MOST_USED);
            return m;
        }
        let mut m = crate::acts::machine(snap, false, &self.brake);
        m.cpu.mem.leave(MOST_USED);
        m.images = self.images.clone();
        m.want = Some(Arc::new(|e| matches!(e.what, What::Fault { .. })));
        m
    }

    fn snap(&mut self, input: &Input) -> Arc<Snap> {
        let first = self.seeds[input.0].snap.clone();
        if input.1.is_empty() {
            return first;
        }
        let mut m = self.machine(&first);
        for (place, b) in &input.1 {
            match *place {
                Source::Reg(r, i) if r < 16 => {
                    let (v, k) = (&mut m.cpu.regs.r[r as usize], 8 * (i & 7));
                    *v = *v & !(0xff << k) | (*b as u64) << k
                }
                Source::Reg(r, i) => {
                    m.cpu.regs.v[r.wrapping_sub(VECTORS) as usize & 15].bytes_mut()[i as usize & 31] = *b
                }
                Source::Mem(at) => _ = m.cpu.poke(at, &[*b]),
                _ => {}
            }
        }
        let new = Arc::new(m.snap());
        self.m = Some(m);
        new
    }

    fn what(&self, input: &Input, snap: &Snap) -> String {
        let mut parts: Vec<String> = vec![];
        let (mut regs, mut memory): (BTreeSet<u8>, Vec<(u64, Vec<u8>)>) = Default::default();
        for (place, b) in &input.1 {
            match (*place, memory.last_mut()) {
                (Source::Reg(r, _), _) => _ = regs.insert(r),
                (Source::Mem(at), Some(l)) if l.0.wrapping_add(l.1.len() as u64) == at => l.1.push(*b),
                (Source::Mem(at), _) => memory.push((at, vec![*b])),
                _ => {}
            }
        }
        for r in regs {
            parts.push(match r.checked_sub(VECTORS) {
                None => format!("{} = {:#x}", Spot::Reg(r), snap.regs.r[r as usize & 15]),
                Some(n) => format!("{} = {}", Spot::Vec(n), hex(&snap.regs.v[n as usize & 15].bytes()[..16])),
            })
        }
        for (at, b) in memory {
            let more = if b.len() > 16 { " .." } else { "" };
            parts.push(format!("{at:#x}: {}{more}", hex(&b[..b.len().min(16)])))
        }
        let what = &self.seeds[input.0].what;
        match parts.len() {
            0 => what.clone(),
            n => format!("{what}, but {}{}", parts[..n.min(6)].join(", "), if n > 6 { ", .." } else { "" }),
        }
    }

    /// What a call may choose: its arguments, and the memory that it reads through them.
    fn inputs(&self, read: &BTreeSet<u64>) -> Vec<From> {
        let one = |p: &Part| match p.at {
            Spot::Reg(n) if n < 16 && n != 4 && p.ty.is_int() => Some(From::Reg(n, 0, p.ty.bytes() as u8)),
            Spot::Vec(n) if n < 16 => Some(From::Vec(n, 0, p.ty.bytes().min(32) as u8)),
            _ => None,
        };
        let mut parts: Vec<(u64, u64)> = vec![];
        for at in read {
            match parts.last_mut() {
                Some(p) if p.0.wrapping_add(p.1) == *at => p.1 += 1,
                _ => parts.push((*at, 1)),
            }
        }
        let regs = self.params.iter().filter_map(one);
        regs.chain(parts.into_iter().map(|(at, n)| From::Mem(at, n))).collect()
    }

    /// Makes a call without formulas to see where it goes and what it reads.
    fn walk(&mut self, t: &Trial, snap: &Snap) -> Walked {
        let mut m = self.machine(snap);
        let (sp, size) = (m.cpu.regs.sp(), self.s.word() as u64);
        let back = word_at(&mut m.cpu, sp);
        let mut may = self.globals.clone();
        may.extend(self.seeds[t.seed].areas.iter().map(|a| (*a, a + AREA)));
        let mut words = vec![];
        for p in &self.params {
            let (v, word) = match p.at {
                Spot::Reg(n) if n < 16 && p.ty.is_int() => (m.cpu.regs.r[n as usize], Word::Reg(n)),
                Spot::Stack(n) => {
                    let at = sp.wrapping_add_signed(n as i64);
                    may.push((at, at.saturating_add(p.ty.bytes() as u64)));
                    (word_at(&mut m.cpu, at), Word::Mem(at))
                }
                _ => continue,
            };
            if p.ty.bytes() as u64 == size {
                words.push((v, word));
                may.extend(behind(self.s, &m.cpu.mem, sp, v))
            }
        }
        let mut w = Walk {
            s: self.s,
            code: self.code,
            jumps: &self.jumps,
            kept: &self.kept,
            told: &self.l.want.constant,
            thread: thread_of(&m.cpu),
            back,
            sp,
            mine: true,
            done: false,
            blocks: HashSet::new(),
            been: vec![0; self.code.len().div_ceil(64)],
            went: BTreeSet::new(),
            own: self.l.at,
            sites: HashMap::new(),
            may,
            read: BTreeSet::new(),
            wrote: HashSet::new(),
            words,
        };
        let (from, logged) = (m.cpu.icount, m.sys.log.len());
        // the kernel stops the computer without such an event
        let crash = |m: &Machine| {
            let c = m.sys.ended.as_ref()?.crash.as_ref()?;
            Some((m.cpu.icount, c.pc, c.at?))
        };
        let fault = |m: &Machine| {
            m.sys.log.since(logged).find_map(|e| match e.what {
                What::Fault { at, .. } => Some((e.at, e.pc, at)),
                _ => None,
            })
        };
        let mut end = from.saturating_add(self.most);
        let mut over = loop {
            if m.cpu.icount >= end {
                break Over::Long;
            }
            m.pass = true;
            match m.run_watched(end, &mut w) {
                Stop::Asked if w.done => break Over::Back,
                Stop::Ended if m.sys.ended.as_ref().is_some_and(|e| e.crash.is_some()) => break Over::Crashed,
                Stop::Ended => break Over::Ended,
                Stop::Event if fault(&m).is_some() => end = end.min(m.cpu.icount.saturating_add(AFTER_A_FAULT)),
                Stop::Event | Stop::Limit | Stop::Break | Stop::Watch { .. } => {}
                Stop::Asked => break Over::Long,
                _ => break Over::Stuck,
            }
        };
        let first = fault(&m).or_else(|| crash(&m));
        if matches!(over, Over::Long | Over::Stuck) && first.is_some() {
            over = Over::Crashed
        }
        let first = first.filter(|_| over == Over::Crashed);
        let until = first.map_or(m.cpu.icount, |f| f.0);
        let steps = m.cpu.icount.saturating_sub(from);
        let is_code = |at: u64| m.cpu.mem.prot(at).is_some_and(|p| p & X != 0);
        let lost = first.and_then(|(_, pc, at)| match at == pc {
            // instead of the address 0 the system may name the instruction
            true if is_code(pc) => w.lost(0),
            true => None,
            false => w.lost(at),
        });
        let Walk { been, went, sites, read, .. } = w;
        self.m = Some(m);
        Walked { been, went, sites, read, over, until, steps, lost }
    }

    /// Makes the same call once more, up to an instruction, with formulas for what depends on its input.
    fn follow(&mut self, snap: &Snap, until: u64, from: Vec<From>) -> Follower {
        let mut m = self.machine(snap);
        let mut f = Follower::new(from, &mut m);
        f.start(&mut m.cpu);
        while m.cpu.icount < until && f.dag.len() < MOST_NODES && !f.full {
            m.pass = true;
            let next = until.min(m.cpu.icount.saturating_add(SLICE));
            match m.run_watched(next, &mut f) {
                Stop::Limit | Stop::Event | Stop::Break | Stop::Watch { .. } => {}
                _ => break,
            }
        }
        f.stop(&mut m.cpu);
        self.m = Some(m);
        f
    }
}

impl Ran {
    fn was_at(&self, code: &[u64], at: u64) -> bool {
        code.binary_search(&at).is_ok_and(|k| self.been[k / 64] >> (k % 64) & 1 != 0)
    }
}

/// What a call did.
struct Walked {
    been: Vec<u64>,
    went: BTreeSet<(u64, u64)>,
    sites: HashMap<u64, u64>,
    read: BTreeSet<u64>,
    over: Over,
    /// The number of instructions at its end or its first fault.
    until: u64,
    steps: u64,
    /// The word that was used as an address and is none.
    lost: Option<Word>,
}

struct Walk<'a> {
    s: &'a Scene,
    code: &'a [u64],
    jumps: &'a BTreeSet<u64>,
    kept: &'a BTreeSet<u64>,
    /// Memory that the user called constant.
    told: &'a [(u64, u64)],
    thread: u64,
    back: u64,
    sp: u64,
    mine: bool,
    done: bool,
    blocks: HashSet<(u64, u64)>,
    been: Vec<u64>,
    /// Open jumps and where they went.
    went: BTreeSet<(u64, u64)>,
    /// The last jump or call of the function itself, and for blocks of other code the one that led there.
    own: u64,
    sites: HashMap<u64, u64>,
    /// Memory that the search may choose, the bytes of it that were read first, and those that the call set.
    may: Vec<(u64, u64)>,
    read: BTreeSet<u64>,
    wrote: HashSet<u64>,
    /// Words that can be addresses, the last ones at the end.
    words: Vec<(u64, Word)>,
}

impl Walk<'_> {
    fn is_in(&self, at: u64) -> bool {
        self.may.iter().any(|w| w.0 <= at && at < w.1)
    }

    fn is_constant(&self, at: u64) -> bool {
        self.kept.contains(&(at & !7)) || self.told.iter().any(|c| c.0 <= at && at < c.1)
    }

    fn sets(&mut self, x: &Touched) {
        if self.wrote.len() < MOST_WRITTEN && self.is_in(x.at) {
            self.wrote.extend(x.at..x.at.saturating_add(x.len as u64))
        }
    }

    /// The word whose value led to a fault at an address. For an address that no memory can have, the
    /// system does not tell which one it was.
    fn lost(&self, at: u64) -> Option<Word> {
        let is_near = |x: &&(u64, Word)| at.wrapping_sub(x.0) < PAGE;
        let is_odd = |x: &&(u64, Word)| self.s.bits == 64 && !matches!(x.0 >> 47, 0 | 0x1_ffff);
        let mut last = self.words.iter().rev();
        last.clone().find(is_near).or_else(|| last.find(is_odd)).map(|x| x.1)
    }
}

impl Observer for Walk<'_> {
    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        if n > 0 {
            return false;
        }
        self.mine = thread_of(c) == self.thread && c.regs.bits == self.s.bits;
        if !self.mine {
            return false;
        }
        if b.pc == self.back && c.regs.sp() > self.sp {
            self.done = true;
            return true;
        }
        let last = b.last_pc();
        if self.code.binary_search(&b.pc).is_err() {
            self.sites.insert(last, self.own);
            return false;
        }
        self.own = last;
        if self.blocks.insert((b.pc, b.n())) {
            for i in 0..b.marks.len() {
                if let Ok(k) = self.code.binary_search(&b.insn_pc(i)) {
                    self.been[k / 64] |= 1 << (k % 64)
                }
            }
        }
        false
    }

    fn after(&mut self, c: &mut Cpu, _: &Step, seen: &[Touched]) {
        if !self.mine {
            return;
        }
        for x in seen {
            if x.write {
                self.sets(x);
                continue;
            }
            if !self.is_in(x.at) {
                continue;
            }
            for a in x.at..x.at.saturating_add(x.len as u64) {
                if self.read.len() < MOST_READ && !self.wrote.contains(&a) && !self.is_constant(a) {
                    self.read.insert(a);
                }
            }
            if x.len as usize != self.s.word() || !self.read.contains(&x.at) || self.wrote.contains(&x.at) {
                continue;
            }
            let v = x.old.0[0];
            if self.words.len() == MOST_WORDS {
                self.words.drain(..MOST_WORDS / 2);
            }
            self.words.push((v, Word::Mem(x.at)));
            if self.may.len() < MOST_WINDOWS && !self.is_in(v) {
                self.may.extend(behind(self.s, &c.mem, self.sp, v))
            }
        }
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        if let (true, Term::Reg(r)) = (self.mine, b.term) {
            let from = b.last_pc();
            if self.jumps.contains(&from) && self.went.len() < MOST_WENT {
                self.went.insert((from, c.regs.r[r as usize]));
            }
        }
    }
}

impl Watcher for Walk<'_> {
    fn system(&mut self, _: &mut Machine, seen: &[Touched], _: &[Flow]) {
        seen.iter().filter(|x| x.write).for_each(|x| self.sets(x))
    }
}

/// Memory behind an address that a call may find with other content: data of the program that it made while
/// it ran, but nothing of its files, of hidden code, or of the frame of the function.
fn behind(s: &Scene, m: &Memory, sp: u64, at: u64) -> Option<(u64, u64)> {
    let g = m.region(at)?;
    let is_frame = g.start <= sp && sp < g.end && at < sp + s.word() as u64;
    let is_plain = g.prot & (R | W) == R | W && matches!(g.back, Back::Zero);
    let may = is_plain && !is_frame && !s.is_inside(at) && !within(&s.hidden, at);
    may.then(|| (at, g.end.min(at.saturating_add(WINDOW))))
}

/// Data of the program that a function reads by its address, as long as nothing counts as constant there.
fn globals(l: &Lift, kept: &BTreeSet<u64>) -> Vec<(u64, u64)> {
    let (f, s) = (&*l.f, &l.scene);
    let mut out = vec![];
    super::each(f, |v| {
        if f.op(v) != Op::Load(Mem::FLAT) || out.len() == MOST_WINDOWS / 2 {
            return;
        }
        let (Op::Con(a) | Op::Image(a)) = f.op(f.args(v)[0]) else { return };
        let n = f.ty(v).bytes() as usize;
        let is_data = s.is_inside(a) && !within(&s.hidden, a) && s.rights(a, n) & W != 0 && !s.is_slot(a);
        let part = (a, a.saturating_add(n as u64));
        if is_data && !units(a, n).any(|u| kept.contains(&u)) && !out.contains(&part) {
            out.push(part)
        }
    });
    out
}

/// For each instruction how many blocks there are to the nearest one with one of these addresses.
fn distances(f: &Func, ends: &BTreeSet<u64>) -> HashMap<u64, u32> {
    let mut back: Vec<Vec<Bb>> = vec![vec![]; f.blocks.len()];
    let mut far: Vec<Option<u32>> = vec![None; f.blocks.len()];
    let mut next = VecDeque::new();
    for b in f.ids() {
        f.edges(b).iter().for_each(|e| back[e.to.0 as usize].push(b));
        let x = f.block(b);
        if ends.contains(&x.from) || x.insts.iter().any(|v| ends.contains(&f.inst(*v).from)) {
            far[b.0 as usize] = Some(0);
            next.push_back((b, 0))
        }
    }
    while let Some((b, d)) = next.pop_front() {
        for p in &back[b.0 as usize] {
            if far[p.0 as usize].is_none() {
                far[p.0 as usize] = Some(d + 1);
                next.push_back((*p, d + 1))
            }
        }
    }
    let mut out = HashMap::new();
    for b in f.ids() {
        let Some(d) = far[b.0 as usize] else { continue };
        let x = f.block(b);
        for at in x.insts.iter().map(|v| f.inst(*v).from).chain([x.from]) {
            let old = out.entry(at).or_insert(d);
            *old = d.min(*old)
        }
    }
    out
}

/// Whether a target is one of a few, such as an entry of a table. Where the input itself is the target, it
/// can go anywhere, which says nothing about the function.
fn selects(d: &Dag, n: N) -> bool {
    if d.open(n).count_ones() <= FEW_BITS {
        return true;
    }
    let (mut work, mut had) = (vec![n], HashSet::new());
    while let Some(n) = work.pop() {
        if !had.insert(n) {
            continue;
        }
        let x = d.at(n);
        match x.f {
            F::Con | F::Table => {}
            F::Pick => work.extend([x.b, x.c]),
            F::In => return false,
            _ if had.len() > MOST_CONE => return false,
            _ => work.extend(x.parts()),
        }
    }
    true
}

fn other_than(d: &mut Dag, n: N, values: &[u64]) -> N {
    let w = d.width(n);
    let mut all = d.con(1, 1);
    for v in values {
        let v = d.con(*v, w);
        let is = d.eq(n, v);
        let no = d.not(is);
        all = d.and(all, no)
    }
    all
}

/// A condition with those before it that have inputs in common with it, directly or through others.
fn held(s: &mut Seen, root: N, before: &[Cond]) -> Vec<N> {
    s.grow();
    let (mut roots, mut set) = (vec![root], s.of[root as usize]);
    let mut left: Vec<N> = before.iter().map(|c| c.n).collect();
    while roots.len() < MOST_ROOTS {
        let (was, mut rest) = (set, vec![]);
        for n in left {
            let own = s.of[n as usize];
            if s.share(set, own) {
                set = s.sets.union(set, own);
                roots.push(n)
            } else {
                rest.push(n)
            }
        }
        left = rest;
        if set == was {
            break;
        }
    }
    roots
}

/// Input with which all formulas are 1, with the first one that does not hold yet: one byte that changes,
/// then equations and a search with a limit. `v` is only room for values.
fn solved(s: &Seen, roots: &[N], work: &mut u64, v: &mut Vec<u64>) -> Got {
    let d = &s.f.dag;
    let value = |i: u32| d.val(s.f.inputs[i as usize].1) as u8;
    let cone = d.cone(roots);
    let inputs: Vec<u32> = cone.iter().map(|n| d.at(*n)).filter(|x| x.f == F::In).map(|x| x.a).collect();
    let ranges = s.sets.ranges(s.of[roots[0] as usize]).to_vec();
    let own: Vec<u32> = inputs.iter().copied().filter(|i| ranges.iter().any(|r| r.0 <= *i && *i < r.1)).collect();
    if own.is_empty() {
        return Got::Never;
    }
    if cone.len() > 4 * MOST_CONE {
        return Got::Open;
    }
    d.eval(&cone, value, v);
    for i in own.into_iter().take(MOST_BYTES) {
        let one = s.sets.one(i);
        let part: Vec<N> = cone.iter().copied().filter(|n| s.share(s.of[*n as usize], one)).collect();
        let cost = (256 * part.len() + cone.len()) as u64;
        if part.len() > MOST_CONE || *work < cost {
            break;
        }
        *work -= cost;
        // the nearest value is the smallest change
        let mut near: Vec<u8> = (0..=255).filter(|b| *b != value(i)).collect();
        near.sort_by_key(|b| b.abs_diff(value(i)));
        for b in near {
            d.eval(&part, |k| if k == i { b } else { value(k) }, v);
            if roots.iter().all(|r| v[*r as usize] == 1) {
                return Got::Is(vec![(i, b)]);
            }
        }
        d.eval(&part, value, v)
    }
    let cost = LINEAR + 256 * cone.len() as u64;
    if cone.len() > MOST_CONE || *work < cost {
        return Got::Open;
    }
    *work -= cost;
    let bytes: Vec<Byte> = inputs.iter().map(|i| Byte { i: *i, name: i.to_string(), wish: None }).collect();
    match linear::solve(d, roots, &bytes, LINEAR) {
        Answer::Is(v) => Got::Is(v.iter().filter_map(|(n, b)| Some((n.parse().ok()?, *b))).collect()),
        Answer::Never => Got::Never,
        Answer::Open(_) if inputs.len() <= 2 && cone.len() <= FEW_NODES => {
            match few::find(d, roots, &inputs, &value, None) {
                Some(Some(v)) => Got::Is(v),
                Some(None) => Got::Never,
                None => Got::Open,
            }
        }
        Answer::Open(_) => Got::Open,
    }
}

impl Session {
    /// Calls of a function that come to goals: addresses of its original blocks, or open jumps, for which
    /// every new target counts. A call that was found begins like a random one.
    pub(super) fn seek(&mut self, l: &Lift, goals: &[u64], limit: Limit, brake: &Brake) -> Vec<Found> {
        let calls = self.clean.seen.all.get(&l.at).cloned().unwrap_or_default();
        let base = match calls.first() {
            Some(a) => Ok(a.snap.clone()),
            None => self.alive(&l.scene),
        };
        let Ok(base) = base else { return vec![] };
        let mut s = Seeker::new(l, &calls, base, limit, &self.m.images, brake);
        let (mut left, mut out) = (goals.to_vec(), vec![]);
        while !left.is_empty() {
            let new = s.look(&left);
            if new.is_empty() {
                break;
            }
            // an open jump can have more targets
            left.retain(|g| s.jumps.contains(g) || !new.iter().any(|f| f.goal == *g));
            out.extend(new)
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::super::check::tests::{tiny, CALLS, EXIT};
    use super::*;
    use crate::brake::lock;
    use pretend_recover::Check;
    use pretend_ssa::{Abi, Build, End, Ty, Val, ENTRY};

    /// cmp edi, 12345678h; jne over the next one; mov dword [4010b8h], 5; ret
    const MAGIC: &[u8] =
        &[0x81, 0xff, 0x78, 0x56, 0x34, 0x12, 0x75, 11, 0xc7, 4, 0x25, 0xb8, 0x10, 0x40, 0, 5, 0, 0, 0, 0xc3];
    /// test rdi, rdi; je to the end; mov rax, [rdi+8]; test rax, rax; je to the end
    const FIELD: &[u8] =
        &[0x48, 0x85, 0xff, 0x74, 23, 0x48, 0x8b, 0x47, 8, 0x48, 0x85, 0xc0, 0x74, 14, 0x81, 0x38, 0x44, 0x43];
    /// cmp dword [rax], 41424344h; jne to the end; mov eax, 1; ret; xor eax, eax; ret
    const FIELD_END: &[u8] = &[0x42, 0x41, 0x75, 6, 0xb8, 1, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3];

    #[test]
    fn a_number_that_no_random_call_has_is_found() {
        // once with a call of the run, once without one
        for start in [&[CALLS, EXIT].concat()[..], EXIT] {
            let (_e, mut s, scene) = tiny(&[(0, start), (0x40, MAGIC)]);
            let l = s.lifted(&scene, 0x401040).unwrap();
            let c = s.compare(&l, l.code.as_ref().ok(), 0).unwrap();
            assert!(c.sought == 0 && !c.text().contains("search"), "{}", c.text());
            for _ in 0..2 {
                // the second time the found calls are only made again
                let c = s.compare(&l, l.code.as_ref().ok(), 5).unwrap();
                let text = c.text();
                assert!(text.ends_with(" and 1 call that a search found, which reached 1 more block"), "{text}");
                assert_eq!((c.missed.unwrap().blocks.0, c.bad, c.stopped), (0, None, false));
                assert_eq!(lock(&l.found.sought).values().map(|x| x.calls.len()).collect::<Vec<_>>(), [1])
            }
        }
    }

    #[test]
    fn memory_behind_a_pointer_in_memory_is_chosen() {
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, &[FIELD, FIELD_END].concat())]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let c = s.compare(&l, l.code.as_ref().ok(), 5).unwrap();
        assert!(c.sought > 0 && c.missed.as_ref().is_some_and(|m| m.blocks.0 == 0), "{}", c.text())
    }

    #[test]
    fn a_text_is_found_letter_by_letter() {
        // cmp byte [rdi+n], letter; jne to the end
        let letter = |n: u8, b: u8, to: u8| [0x80, 0x7f, n, b, 0x75, to];
        let all = [letter(0, b'k', 24), letter(1, b'e', 18), letter(2, b'y', 12), letter(3, 0, 6)].concat();
        let end: &[u8] = &[0xb8, 1, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3];
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, &[&all[..], end].concat())]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let brake = s.brake.clone();
        let found = s.seek(&l, &[0x401058], Limit::CHECK, &brake);
        assert_eq!(found.iter().map(|f| f.goal).collect::<Vec<_>>(), [0x401058]);
        let (snap, mut text) = (&found[0].start.snap, [0; 4]);
        snap.mem.peek(snap.regs.r[7], &mut text);
        assert_eq!(&text, b"key\0");
        assert!(found[0].start.random && found[0].start.what.contains("6b 65 79"), "{}", found[0].start.what)
    }

    #[test]
    fn data_of_the_program_is_chosen_unless_it_is_constant() {
        // mov dword [4010b0h], 1
        let sets: &[u8] = &[0xc7, 4, 0x25, 0xb0, 0x10, 0x40, 0, 1, 0, 0, 0];
        // cmp dword [4010b0h], 7; jne over the next one; mov dword [4010b8h], 5; ret
        let reads: &[u8] =
            &[0x83, 0x3c, 0x25, 0xb0, 0x10, 0x40, 0, 7, 0x75, 11, 0xc7, 4, 0x25, 0xb8, 0x10, 0x40, 0, 5, 0, 0, 0, 0xc3];
        let start = [sets, EXIT].concat();
        let (_e, mut s, scene) = tiny(&[(0, &start), (0x40, reads), (0xb0, &[0; 8])]);
        let mut l = (*s.lifted(&scene, 0x401040).unwrap()).clone();
        let c = s.compare(&l, l.code.as_ref().ok(), 5).unwrap();
        assert!(c.sought == 1 && c.missed.as_ref().is_some_and(|m| m.blocks.0 == 0), "{}", c.text());
        let check = Check { at: 0x401040, value: 0, times: 1, clocks: 0, memory: true };
        // the same if something is only known because it was so in all calls
        for (assumed, checks) in [(vec![0x4010b0], vec![]), (vec![], vec![check])] {
            lock(&l.found.sought).clear();
            (l.assumed, l.trusted.checks) = (assumed, checks);
            let c = s.compare(&l, l.code.as_ref().ok(), 5).unwrap();
            assert!(c.sought == 0 && c.text().contains("not reached"), "{}", c.text())
        }
    }

    #[test]
    fn a_side_of_a_choice_is_searched_as_well() {
        // cmp edi, 12345678h; jne over the next two; mov eax, 5; ret; xor eax, eax; ret
        let old = [&MAGIC[..7], &[6, 0xb8, 5, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3]].concat();
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, &old)]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let mut other = (*l).clone();
        // the simplified function without a branch: N for that number, and 0 for all others
        for (n, right) in [(5, true), (6, false)] {
            let rets = vec![Part { at: Spot::Reg(0), ty: Ty::I32 }];
            let mut f = Func { abi: Abi { rets, ..l.f.abi.clone() }, ..Func::new(l.at, 64) };
            let list: Vec<Val> = l.f.abi.params.iter().map(|p| f.new_param(ENTRY, p.ty)).collect();
            let mut b = Build::new(&mut f, ENTRY);
            let x = b.fit(list[0], Ty::I32);
            let [number, some, none] = [0x1234_5678, n, 0].map(|v| b.con(Ty::I32, v));
            let is = b.bin(Op::Eq, x, number);
            let v = b.select(is, some, none);
            f.block_mut(ENTRY).end = End::Ret(vec![v]);
            other.f = Arc::new(f);
            let c = s.compare(&other, None, 5).unwrap();
            assert_eq!((c.bad.is_none(), c.led), (right, 0), "{}", c.text());
            assert!(!right || c.sought > 0 && !c.text().contains("which reached"), "{}", c.text())
        }
    }

    #[test]
    fn a_difference_that_random_calls_miss_is_found() {
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, MAGIC)]);
        let mut l = (*s.lifted(&scene, 0x401040).unwrap()).clone();
        for f in [&mut l.raw, &mut l.f] {
            let mut g = (**f).clone();
            g.insts.iter_mut().filter(|i| i.op == Op::Con(5)).for_each(|i| i.op = Op::Con(6));
            *f = Arc::new(g)
        }
        let c = s.compare(&l, None, 20).unwrap();
        let text = c.text();
        assert!(text.starts_with("DIFFERS with ") && text.contains("12345678: ") && text.contains("0x4010b8"), "{text}")
    }

    #[test]
    fn an_open_jump_shows_all_of_its_targets() {
        // mov byte [4010a0h], 58h, so that the table is no constant
        let sets: &[u8] = &[0xc6, 4, 0x25, 0xa0, 0x10, 0x40, 0, 0x58];
        // mov eax, edi; and eax, 3; jmp [rax*8+4010a0h], and four times mov eax, N; ret
        let jumps: &[u8] = &[0x89, 0xf8, 0x83, 0xe0, 3, 0xff, 0x24, 0xc5, 0xa0, 0x10, 0x40, 0];
        let ends: Vec<u8> = (0..4).flat_map(|n| [0xb8, n, 0, 0, 0, 0xc3, 0xcc, 0xcc]).collect();
        let table: Vec<u8> = [0x401050u64, 0x401060, 0x401068, 0x401070].iter().flat_map(|a| a.to_le_bytes()).collect();
        let start = [sets, EXIT].concat();
        let (_e, mut s, scene) = tiny(&[(0, &start), (0x40, jumps), (0x58, &ends), (0xa0, &table)]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        assert_eq!(l.open.iter().map(|o| o.from).collect::<Vec<_>>(), [0x401045]);
        let mut went = BTreeSet::new();
        for (_, t) in s.led_on(&l).unwrap() {
            assert!(t.came_back);
            went.extend(t.went[&0x401045].iter().copied())
        }
        // each call shows another one, and none that is known already
        assert!(l.found.view.went(0x401045).iter().all(|to| !went.contains(to)));
        went.extend(l.found.view.went(0x401045));
        assert_eq!(went.into_iter().collect::<Vec<_>>(), [0x401058, 0x401060, 0x401068, 0x401070])
    }

    #[test]
    fn a_target_that_the_caller_gives_says_nothing() {
        // push rbx; jmp rdi
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, &[0x53, 0xff, 0xe7])]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        assert!(!l.open.is_empty() && s.led_on(&l).unwrap().is_empty())
    }

    #[test]
    fn memory_that_the_user_called_constant_stays() {
        // cmp byte [rdi], 6bh; jne to the end; mov eax, 1; ret; xor eax, eax; ret
        let code: &[u8] = &[0x80, 0x3f, 0x6b, 0x75, 6, 0xb8, 1, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3];
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, code)]);
        let mut l = (*s.lifted(&scene, 0x401040).unwrap()).clone();
        let base = s.alive(&scene).unwrap();
        for (constant, found) in [(vec![], true), (vec![(0x4000_0000_0000, 0x6000_0000_0000)], false)] {
            l.want.constant = constant;
            let mut x = Seeker::new(&l, &[], base.clone(), Limit::CHECK, &s.m.images, &s.brake);
            assert_eq!(!x.look(&[0x401045]).is_empty(), found)
        }
    }

    #[test]
    fn ways_that_lead_to_no_goal_wait_for_another_one() {
        // test edi, edi; je to the last two; test esi, esi; je over the next two
        let first: &[u8] = &[0x85, 0xff, 0x74, 0x10, 0x85, 0xf6, 0x74, 6];
        // three times mov eax, N; ret
        let last: Vec<u8> = (1..4).flat_map(|n| [0xb8, n, 0, 0, 0, 0xc3]).collect();
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, &[first, &last[..]].concat())]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let base = s.alive(&scene).unwrap();
        let mut x = Seeker::new(&l, &[], base, Limit::CHECK, &s.m.images, &s.brake);
        // all calls that it begins with have numbers that are not 0
        let found = (0..9).take_while(|_| !x.look(&[0x401054]).is_empty()).count();
        assert_eq!((found, x.runs.len(), x.stopped), (SEEDS, 2 * SEEDS, false));
        assert!(!x.look(&[0x40104e]).is_empty())
    }

    /// cmp dword [4010f0h], 12345678h; je over the next two; xor eax, eax; ret; mov dword [401100h], 5
    const FIRST: &[u8] = &[
        0x81, 0x3c, 0x25, 0xf0, 0x10, 0x40, 0, 0x78, 0x56, 0x34, 0x12, 0x74, 3, 0x31, 0xc0, 0xc3, 0xc7, 4, 0x25, 0,
        0x11, 0x40, 0, 5, 0, 0, 0,
    ];

    /// Searches for the store in [`FIRST`] and then for one behind it, in a function without arguments. Returns
    /// whether both were found, how many calls were made, and whether the search ended at its limit.
    fn one_after_another(more: &[u8], second: u64, limit: Limit) -> ([bool; 2], usize, bool) {
        // mov qword [4010f0h], 1; mov dword [4010f8h], 64h, so that neither is a constant
        let sets: &[u8] = &[0x48, 0xc7, 4, 0x25, 0xf0, 0x10, 0x40, 0, 1, 0, 0, 0];
        let start = [sets, &[0xc7, 4, 0x25, 0xf8, 0x10, 0x40, 0, 0x64, 0, 0, 0], EXIT].concat();
        let (_e, mut s, scene) = tiny(&[(0, &start), (0x40, &[FIRST, more].concat()), (0xf0, &[0; 0x20])]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let base = s.alive(&scene).unwrap();
        let mut x = Seeker::new(&l, &[], base, limit, &s.m.images, &s.brake);
        let found = [0x401050, second].map(|goal| !x.look(&[goal]).is_empty());
        assert_eq!(x.seeds.len(), 1);
        (found, x.runs.len(), x.stopped)
    }

    #[test]
    fn a_decision_that_was_one_too_many_is_asked_for_a_later_goal() {
        // cmp dword [4010f4h], 12345678h; jne over the next one; mov dword [401104h], 6
        let second: &[u8] = &[
            0x81, 0x3c, 0x25, 0xf4, 0x10, 0x40, 0, 0x78, 0x56, 0x34, 0x12, 0x75, 11, 0xc7, 4, 0x25, 4, 0x11, 0x40, 0,
            6, 0, 0, 0,
        ];
        // movzx eax, byte [4010f8h]; mov ecx, [4010fch]
        let third: &[u8] = &[0x0f, 0xb6, 4, 0x25, 0xf8, 0x10, 0x40, 0, 0x8b, 0x0c, 0x25, 0xfc, 0x10, 0x40, 0];
        // cmp al, n; jne over the next one; inc ecx
        let many: Vec<u8> = (1..=MOST_TURNS as u8).flat_map(|n| [0x3c, n, 0x75, 2, 0xff, 0xc1]).collect();
        // mov [401108h], ecx; ret
        let last: &[u8] = &[0x89, 0x0c, 0x25, 8, 0x11, 0x40, 0, 0xc3];
        let more = [second, third, &many[..], last].concat();
        assert_eq!(one_after_another(&more, 0x401068, Limit::CHECK), ([true, true], 3, false))
    }

    #[test]
    fn a_decision_that_is_too_hard_is_a_limit_for_a_later_goal() {
        let mixed = |x: u32| {
            let x = x.wrapping_mul(0x9e37_79b1);
            (x ^ x >> 15).wrapping_mul(0x85eb_ca77)
        };
        // mov eax, [4010f4h]; imul eax, eax, 9e3779b1h; mov ecx, eax; shr ecx, 15; xor eax, ecx
        let first: &[u8] = &[
            0x8b, 4, 0x25, 0xf4, 0x10, 0x40, 0, 0x69, 0xc0, 0xb1, 0x79, 0x37, 0x9e, 0x89, 0xc1, 0xc1, 0xe9, 15, 0x31,
            0xc8,
        ];
        // imul eax, eax, 85ebca77h; cmp eax, N; jne over the next one; mov dword [401104h], 6; ret
        let number = mixed(0x89ab_cdef).to_le_bytes();
        let last: &[u8] = &[0x75, 11, 0xc7, 4, 0x25, 4, 0x11, 0x40, 0, 6, 0, 0, 0, 0xc3];
        let more = [first, &[0x69, 0xc0, 0x77, 0xca, 0xeb, 0x85, 0x3d], &number, last].concat();
        // without z3, which may or may not be there
        let limit = Limit { asks: 0, ..Limit::CHECK };
        assert_eq!(one_after_another(&more, 0x40107c, limit), ([true, false], 2, true))
    }

    #[test]
    fn code_that_was_entered_often_is_a_limit() {
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, MAGIC)]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let base = s.alive(&scene).unwrap();
        let mut x = Seeker::new(&l, &[], base, Limit::CHECK, &s.m.images, &s.brake);
        let found = (0..9).take_while(|_| !x.look(&[0x401040]).is_empty()).count();
        assert_eq!((found, x.stopped), (MOST_TIMES as usize, true))
    }

    #[test]
    fn found_calls_are_searched_again_once_the_run_has_more_calls() {
        // twice mov edi, 4010b0h; call 401080h
        let calls = [0xbf, 0xb0, 0x10, 0x40, 0, 0xe8, 0x76, 0, 0, 0, 0xbf, 0xb0, 0x10, 0x40, 0, 0xe8, 0x6c, 0, 0, 0];
        // cmp dword [rdi], 6b636170h; jne over the next one; mov dword [4010b8h], 5; ret
        let code: &[u8] =
            &[0x81, 0x3f, 0x70, 0x61, 0x63, 0x6b, 0x75, 11, 0xc7, 4, 0x25, 0xb8, 0x10, 0x40, 0, 5, 0, 0, 0, 0xc3];
        let (_e, mut s, scene) = tiny(&[(0, &[&calls[..], EXIT].concat()), (0x80, code)]);
        let l = s.lifted(&scene, 0x401080).unwrap();
        let all = s.recorded(&l).unwrap();
        for n in 1..=2 {
            s.clean.seen.all.insert(l.at, all[..n].to_vec());
            let c = s.compare(&l, l.code.as_ref().ok(), 5).unwrap();
            let left = c.missed.as_ref().map(|m| m.blocks.0);
            assert_eq!((c.recorded, c.sought, left), (n as u64, 1, Some(0)), "{}", c.text())
        }
        let origin = |l: &Lift| Seeker::new(l, &all, all[0].snap.clone(), Limit::CHECK, &s.m.images, &s.brake).origin();
        let (mut other, mut f) = ((*l).clone(), (*l.f).clone());
        f.abi.params[0].ty = Ty::I32;
        other.f = Arc::new(f);
        assert_ne!(origin(&l), origin(&other))
    }

    #[test]
    fn a_call_that_waits_is_a_limit() {
        // cmp edi, 12345678h; je to the end; mov eax, 34 (pause); syscall; ret
        let code = [&MAGIC[..6], &[0x74, 7, 0xb8, 34, 0, 0, 0, 0x0f, 0x05, 0xc3]].concat();
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, &code)]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let base = s.alive(&scene).unwrap();
        let mut x = Seeker::new(&l, &[], base, Limit::CHECK, &s.m.images, &s.brake);
        assert!(x.look(&[0x40104f]).is_empty() && x.stopped)
    }

    #[test]
    fn a_call_that_takes_too_long_is_a_limit() {
        // cmp edi, 12345678h; jne to itself; ret
        let code = [&MAGIC[..6], &[0x75, 0xfe, 0xc3]].concat();
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, &code)]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let base = s.alive(&scene).unwrap();
        let limit = Limit { steps: 80_000, ..Limit::CHECK };
        let mut x = Seeker::new(&l, &[], base, limit, &s.m.images, &s.brake);
        assert!(x.look(&[0x401048]).is_empty() && x.stopped)
    }

    #[test]
    fn a_search_says_that_it_ended_at_its_limit() {
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, MAGIC)]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        let base = s.alive(&scene).unwrap();
        for (calls, stopped) in [(1, true), (48, false)] {
            let limit = Limit { calls, ..Limit::CHECK };
            let mut x = Seeker::new(&l, &[], base.clone(), limit, &s.m.images, &s.brake);
            assert_eq!((x.look(&[0x401048]).is_empty(), x.stopped), (stopped, stopped), "{calls}");
            // nothing more is left to turn around
            assert!(x.look(&[0x401000]).is_empty() && x.runs.len() <= calls)
        }
        let mut x = Seeker::new(&l, &[], base, Limit::CHECK, &s.m.images, &s.brake);
        while !x.look(&[0x401048]).is_empty() {}
        assert!(!x.stopped);
        // what was cut off may have had more to try
        s.brake.pull("a test");
        assert!(x.look(&[0x401048]).is_empty() && x.stopped)
    }

    #[test]
    fn blocks_between_an_instruction_and_a_goal_are_counted() {
        let (_e, mut s, scene) = tiny(&[(0, EXIT), (0x40, &[FIELD, FIELD_END].concat())]);
        let l = s.lifted(&scene, 0x401040).unwrap();
        // mov rax, [rdi+8] has one more decision before the goal than cmp dword [rax], N
        let near = distances(&l.raw, &BTreeSet::from([0x401056]));
        assert_eq!((near.get(&0x401045), near.get(&0x40104e), near.get(&0x401056)), (Some(&2), Some(&1), Some(&0)));
        assert_eq!(near.get(&0x40105c), None)
    }

    #[test]
    fn targets_from_a_table_are_told_from_free_ones() {
        let mut d = Dag::default();
        let b: Vec<N> = (0..8).map(|i| d.input(i, 0)).collect();
        let free = b[1..].iter().fold(b[0], |l, h| d.cat(*h, l));
        let entry = d.table(b[0], (0..256).map(|i| 0x40_1000 ^ i * 0x1_2345).collect(), 32);
        let entry = d.sext(entry, 64);
        let base = d.con(0x7ff6_0000_0000, 64);
        let to = d.add(entry, base);
        assert!(selects(&d, to) && !selects(&d, free));
        let mixed = d.add(to, free);
        assert!(!selects(&d, mixed))
    }
}
