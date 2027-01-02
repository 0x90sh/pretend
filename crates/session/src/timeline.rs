//! Moments and branches. A moment is a branch and an instruction count; it is visited by restoring
//! the nearest snapshot and replaying from there with the recorded edits, and a change to the past
//! starts a new branch.

use crate::brake::{limit, lock, Brake};
use crate::expr::{Env, Expr};
use pretend_core::arch::{tricore, Arch, Slot};
use pretend_core::code::Block;
use pretend_core::cpu::{reg, Gate, Regs, Seen, Watch};
use pretend_core::fresh::Fresh;
use pretend_core::interp::Observer;
use pretend_core::mem::Key;
use pretend_core::Cpu;
use pretend_keep::Keep;
use pretend_os::event::{Event, Sure, What};
use pretend_os::machine::{Flow, Limit, Place, Watcher};
use pretend_os::net::{Mode, Rule};
use pretend_os::vfs::{Data, Kind, Node};
use pretend_os::{Answer, Machine, Snap, Stop, Unknown};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, Keep)]
pub struct Moment {
    pub branch: u32,
    pub at: u64,
}

#[derive(Clone, Debug)]
pub enum Edit {
    /// General register, shift, width in bytes, value.
    Reg(u8, u8, u8, u64),
    Named(String, u64),
    Pc(u64),
    Flags(u64),
    /// Vector register, first byte, bytes.
    Vec(u8, u8, Vec<u8>),
    Mem(u64, Vec<u8>),
    /// Where a Linux program has its arguments and variables now, for what the system says about it.
    Start {
        stack: u64,
        arg_at: [u64; 4],
        auxv: Vec<u8>,
    },
    /// Bytes of the standard input from a position on. `None` appends.
    Input(Option<u64>, Vec<u8>),
    InputAll(Vec<u8>),
    File(String, Option<Vec<u8>>),
    /// The date of a file, in nanoseconds since 1970.
    Date(String, u64),
    Patch(String, u64, Vec<u8>),
    /// Consumes bytes of the input. The address is where they went, 0 for nowhere.
    Take(u64, u64),
    /// Output made by a rule: stream (1 or 2), bytes, source address.
    Print(u8, Vec<u8>, u64),
    Keep(String, Option<String>),
    Exit(i64),
    Pause(String),
    Answer(Answer),
    /// Leaves the function that was just entered. `pop` is the size of the arguments it takes off
    /// the stack.
    Return {
        value: u64,
        pop: u64,
    },
    Enter(u64),
    Interrupt(u32),
    Outside(String, String, Option<u64>, Option<Vec<u8>>),
    Say {
        name: String,
        args: String,
        ret: u64,
        text: String,
        sure: Sure,
    },
    Remark(String),
    Net {
        conn: u32,
        data: Vec<u8>,
        close: bool,
    },
    Call {
        port: u16,
        data: Vec<u8>,
    },
    Rules(Vec<Rule>, Mode),
    Guess(bool),
    Thread(u32),
    Order(u64),
    Map(u64, u64, u8),
    Plays(Vec<(u64, u64)>),
    Act(pretend_os::windows::screen::Act),
    Free(u32),
}

#[derive(Clone, Debug)]
pub struct Step {
    pub at: u64,
    pub edits: Vec<Edit>,
}

#[derive(Clone, Debug)]
pub enum State {
    Ready,
    Unknown(Box<Unknown>),
    Ended,
    Stuck(String),
}

#[derive(Clone, Keep)]
pub struct Cut {
    pub from: u64,
    pub to: u64,
    pub keys: Vec<(u32, Key)>,
}

pub struct Branch {
    pub id: u32,
    pub from: Option<Moment>,
    pub steps: Vec<Arc<Step>>,
    pub snaps: BTreeMap<u64, Arc<Snap>>,
    pub cuts: Vec<Cut>,
    pub end: u64,
    pub state: State,
    pub what: String,
    pub rules: usize,
    pub made: crate::managed::List,
    /// Code that ran and did not come from a file, in the order of its first execution.
    pub fresh: Arc<Fresh>,
    /// Snapshots at the first code of an area. They stay when others are dropped.
    areas: BTreeSet<u64>,
    spacing: u64,
    bytes: u64,
    drawn: u64,
}

#[derive(Keep)]
pub struct Kept {
    fresh: Arc<Fresh>,
    cuts: Vec<Cut>,
    spacing: u64,
    bytes: u64,
    drawn: u64,
}

const FIRST_SPACING: u64 = 1_000_000;
const MAX_SPACING: u64 = 1 << 30;
const MAX_SNAPS: usize = 160;
/// Snapshots that a branch keeps when memory is scarce.
pub const FEW: usize = 8;

impl Branch {
    pub fn new(id: u32, from: Option<Moment>, first: Arc<Snap>, what: String) -> Branch {
        let at = first.icount;
        Branch {
            id,
            from,
            steps: vec![],
            snaps: BTreeMap::from([(at, first)]),
            cuts: vec![],
            end: at,
            state: State::Ready,
            what,
            rules: 0,
            made: Default::default(),
            fresh: Default::default(),
            areas: Default::default(),
            spacing: FIRST_SPACING,
            bytes: 0,
            drawn: 0,
        }
    }

    pub fn tip(&self) -> Moment {
        Moment { branch: self.id, at: self.end }
    }

    pub fn first(&self) -> u64 {
        self.from.map_or(0, |f| f.at)
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn shrink(&mut self) {
        self.areas.clear();
        self.only(|i, last| i == 0 || last)
    }

    fn only(&mut self, wanted: impl Fn(usize, bool) -> bool) {
        let (n, mut i) = (self.snaps.len(), 0);
        self.snaps.retain(|at, _| {
            i += 1;
            wanted(i - 1, i == n) || self.areas.contains(at)
        });
        for v in [&mut self.bytes, &mut self.drawn] {
            *v = *v * self.snaps.len() as u64 / n as u64
        }
    }

    pub fn mark(&mut self, m: &mut Machine) {
        let from = self.cuts.last().map_or(self.first(), |c| c.to);
        let keys = m.cut();
        self.bytes += keys.len() as u64 * 4096;
        self.cuts.push(Cut { from, to: m.cpu.icount, keys })
    }

    pub fn kept(&self) -> Kept {
        Kept {
            fresh: self.fresh.clone(),
            cuts: self.cuts.clone(),
            spacing: self.spacing,
            bytes: self.bytes,
            drawn: self.drawn,
        }
    }

    pub fn put_back(&mut self, snaps: BTreeMap<u64, Arc<Snap>>, k: Kept) {
        self.state =
            if snaps.values().next_back().is_some_and(|s| s.sys.ended.is_some()) { State::Ended } else { State::Ready };
        (self.snaps, self.cuts, self.fresh) = (snaps, k.cuts, k.fresh);
        (self.spacing, self.bytes, self.drawn) = (k.spacing, k.bytes, k.drawn)
    }

    fn save(&mut self, m: &mut Machine, max: u64) {
        let n = m.cpu.icount;
        let keys = m.cut();
        self.bytes += keys.len() as u64 * 4096;
        if !keys.is_empty() || self.cuts.last().is_none_or(|c| c.to != n) {
            let from = self.cuts.last().map_or(self.first(), |c| c.to);
            self.cuts.push(Cut { from, to: n, keys });
        }
        let s = Arc::new(m.snap_small());
        if let Some(old) = self.snaps.values().next_back() {
            self.bytes += s.own(old);
            self.drawn += s.drawn(old)
        }
        self.snaps.insert(n, s);
        // half of what this branch has and what is free, so that the rest of the computer has room
        let max = max.min(self.bytes / 2 + crate::brake::spare() / 2);
        if self.snaps.len() > MAX_SNAPS || self.bytes > max || self.drawn > max / 4 {
            self.thin()
        }
    }

    /// Drops every second snapshot. Going back gets slower but stays exact.
    pub fn thin(&mut self) {
        self.only(|i, last| i % 2 == 0 || last);
        self.spacing = (self.spacing * 2).min(MAX_SPACING);
    }
}

type Filter = Arc<dyn Fn(&Event) -> bool + Send + Sync>;

#[derive(Clone, Default)]
pub struct Until {
    pub count: Option<u64>,
    pub addrs: HashSet<u64>,
    pub cond: Option<Expr>,
    pub hit: u64,
    pub event: Option<Filter>,
    pub watch: Vec<Watch>,
}

#[derive(Clone)]
pub struct Limits {
    pub time: Duration,
    pub count: u64,
    pub snaps: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { time: Duration::from_secs(60), count: 10_000_000_000, snaps: 1 << 30 }
    }
}

#[derive(Clone, Debug)]
pub enum Halt {
    Reached(Hit),
    Count,
    Ended,
    Unknown(Box<Unknown>),
    Stuck(String),
    Limit(String),
    Full { what: String, before: bool },
    Failed(String),
    Paused(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Hit {
    Addr(u64),
    Event,
    Watch { at: u64, write: bool },
}

pub trait Hooks: Send {
    fn addrs(&mut self, _m: &mut Machine) -> HashSet<u64> {
        HashSet::new()
    }

    fn wanted(&mut self, _m: &mut Machine) -> HashSet<u64> {
        HashSet::new()
    }

    fn calls(&self) -> Arc<BTreeSet<String>> {
        Default::default()
    }

    fn at(&mut self, _m: &mut Machine) -> Result<Option<Vec<Edit>>, String> {
        Ok(None)
    }

    fn whens(&self, _at: u64) -> Option<Vec<Arc<Expr>>> {
        None
    }

    /// Called before something without a rule, or before one of `calls`. No edits means the built-in
    /// rule applies.
    fn unknown(&mut self, _m: &mut Machine, _u: &Unknown) -> Result<Option<Vec<Edit>>, String> {
        Ok(None)
    }

    fn network(&mut self, _m: &mut Machine) -> Result<Option<Vec<Edit>>, String> {
        Ok(None)
    }

    fn chosen(&mut self, _m: &mut Machine) -> bool {
        false
    }

    fn compiled(&mut self, _all: &crate::managed::List, _new: usize) {}
    fn prepare(&mut self, _m: &mut Machine) -> Option<Vec<Edit>> {
        None
    }

    fn copy(&self) -> Box<dyn Hooks>;
}

impl Hooks for () {
    fn copy(&self) -> Box<dyn Hooks> {
        Box::new(())
    }
}

pub struct Search<'a> {
    pub until: &'a Until,
    pub limits: &'a Limits,
    brake: Brake,
    addrs: HashSet<u64>,
    hits: Arc<AtomicU64>,
    plain: Vec<u64>,
    quiet: Vec<(u64, Vec<Arc<Expr>>)>,
    started: Instant,
    from: u64,
}

impl<'a> Search<'a> {
    pub fn new(until: &'a Until, limits: &'a Limits, brake: &Brake, m: &Machine) -> Search<'a> {
        let (from, addrs) = (m.cpu.icount, until.addrs.clone());
        Search {
            until,
            limits,
            brake: brake.clone(),
            addrs,
            hits: Arc::default(),
            plain: vec![],
            quiet: vec![],
            started: Instant::now(),
            from,
        }
    }

    fn enough(&mut self) -> bool {
        self.hits.fetch_add(1, Ordering::Relaxed) + 1 >= self.until.hit.max(1)
    }

    fn gate(&self, m: &Machine) -> Option<Gate> {
        let u = self.until;
        let each = u.cond.as_ref().is_some_and(|c| c.of_thread()) || u.cond.is_none() && u.hit < 2;
        let plain = if each { vec![] } else { self.plain.clone() };
        if plain.is_empty() && self.quiet.is_empty() {
            return None;
        }
        let (quiet, cond, hits, hit, env) =
            (self.quiet.clone(), u.cond.clone(), self.hits.clone(), u.hit.max(1), Env::of(m));
        Some(Box::new(move |c| {
            let at = c.regs.at();
            if let Some((_, w)) = quiet.iter().find(|q| q.0 == at) {
                return w.iter().all(|e| e.eval_in(c, &env).is_none_or(|v| v == 0));
            }
            if !plain.contains(&at) {
                return false;
            }
            if cond.as_ref().is_some_and(|e| e.eval_in(c, &env).is_none_or(|v| v == 0)) {
                return true;
            }
            let more = hits.load(Ordering::Relaxed) + 1 < hit;
            hits.fetch_add(more as u64, Ordering::Relaxed);
            more
        }))
    }

    fn bound(&self) -> u64 {
        self.until.count.unwrap_or(u64::MAX)
    }

    /// How far new code may run. What was recorded has an end, so it is replayed without this limit.
    fn most(&self) -> u64 {
        self.from.saturating_add(self.limits.count)
    }

    fn over(&self, m: &Machine) -> Option<Halt> {
        let n = m.cpu.icount;
        if self.until.count.is_some_and(|c| n >= c) {
            return Some(Halt::Count);
        }
        if self.started.elapsed() > self.limits.time {
            return Some(Halt::Limit(limit(self.limits.time)));
        }
        self.brake.on().then(|| Halt::Limit(self.brake.why()))
    }

    fn here(&mut self, m: &mut Machine, alone: bool) -> bool {
        let pc = m.cpu.regs.at();
        if alone && self.until.event.is_none() && self.addrs.contains(&pc) && !self.plain.contains(&pc) {
            self.plain.push(pc)
        }
        self.until.event.is_none()
            && (self.each() || self.addrs.contains(&pc))
            && self.until.cond.as_ref().is_none_or(|c| c.is_true(m))
            && self.enough()
    }

    fn goal(&self) -> bool {
        let u = self.until;
        u.count.is_some()
            || u.cond.is_some()
            || u.event.is_some()
            || !u.addrs.is_empty()
            || !u.watch.is_empty()
            || !self.addrs.is_empty()
    }

    fn each(&self) -> bool {
        self.until.cond.is_some() && self.addrs.is_empty() && self.until.event.is_none() && self.until.watch.is_empty()
    }

    fn piece(&mut self, m: &mut Machine, to: u64) -> Result<Option<Halt>, Stop> {
        let user = self.until.event.clone();
        m.want = Some(Arc::new(move |e| {
            matches!(e.what, What::Module { .. } | What::Net { .. }) || user.as_ref().is_some_and(|u| u(e))
        }));
        let old = m.sys.log.len();
        if self.each() {
            let cond = self.until.cond.as_ref().unwrap();
            let mut w = Each { cond, env: Env::of(m), skip: true, hit: false };
            let s = m.run_watched(to, &mut w);
            return self.judge(m, s, old);
        }
        m.cpu.gate = self.gate(m);
        let s = m.run(to);
        m.cpu.gate = None;
        self.judge(m, s, old)
    }

    fn judge(&mut self, m: &mut Machine, s: Stop, old: u64) -> Result<Option<Halt>, Stop> {
        let cond = |m: &mut Machine| self.until.cond.as_ref().is_none_or(|c| c.is_true(m));
        match s {
            Stop::Limit | Stop::Break | Stop::Asked => Ok(None),
            Stop::Event if !m.sys.log.since(old).any(|e| self.until.event.as_ref().is_some_and(|u| u(e))) => Ok(None),
            Stop::Event => Ok((cond(m) && self.enough()).then_some(Halt::Reached(Hit::Event))),
            Stop::Watch { at, write } => {
                Ok((cond(m) && self.enough()).then_some(Halt::Reached(Hit::Watch { at, write })))
            }
            Stop::Ended => Ok(Some(Halt::Ended)),
            Stop::Stuck(w) => Ok(Some(Halt::Stuck(w))),
            Stop::Ticks(w) => {
                Ok(if self.goal() && !w.starts_with(pretend_os::net::SILENT) { None } else { Some(Halt::Stuck(w)) })
            }
            Stop::Full { what, before } => {
                let what = match what {
                    Limit::Memory => format!("the memory limit of {} MB", crate::say::count(m.sys.max_pages >> 8)),
                    Limit::Disk => format!(
                        "the limit of {} MB for written files",
                        crate::say::count(m.sys.world.files.max_written >> 20)
                    ),
                };
                Ok(Some(Halt::Full { what, before }))
            }
            Stop::Unknown(u) => Err(Stop::Unknown(u)),
        }
    }
}

struct Each<'a> {
    cond: &'a Expr,
    env: Env<'a>,
    skip: bool,
    hit: bool,
}

impl Observer for Each<'_> {
    const OPS: bool = false;
    fn insn(&mut self, c: &mut Cpu, _b: &Block, n: usize) -> bool {
        if std::mem::take(&mut self.skip) {
            return false;
        }
        self.env.ahead = n as u64;
        self.hit = self.cond.eval_in(c, &self.env).is_some_and(|v| v != 0);
        self.hit
    }
}

impl Watcher for Each<'_> {
    const SEES: bool = false;
    fn system(&mut self, m: &mut Machine, _: &[pretend_core::cpu::Seen], _: &[pretend_os::machine::Flow]) {
        self.env = Env::of(m)
    }
}

const PIECE: u64 = 20_000_000;

pub struct Timeline {
    pub branches: BTreeMap<u32, Branch>,
    pub next: u32,
    left: Mutex<Option<(Moment, Arc<Fresh>, Arc<Fresh>)>>,
}

impl Timeline {
    /// The changes on the way to a moment, the last one first.
    pub fn changes_before(&self, to: Moment) -> Vec<(Moment, Arc<Step>)> {
        let (mut all, mut b, mut end) = (vec![], self.branch(to.branch), to.at);
        loop {
            let own = b.steps.iter().rev().filter(|s| s.at < end);
            all.extend(own.map(|s| (Moment { branch: b.id, at: s.at }, s.clone())));
            let Some(f) = b.from else { return all };
            (b, end) = (self.branch(f.branch), f.at.min(end))
        }
    }

    pub fn done(&self, at: Moment) -> u64 {
        let (mut n, mut b, mut end) = (0, at.branch, at.at);
        loop {
            let x = self.branch(b);
            n += x.steps.iter().filter(|s| s.at < end).count() as u64;
            match x.from {
                Some(f) => (b, end) = (f.branch, f.at.min(end)),
                None => return n,
            }
        }
    }

    pub fn new(m: &mut Machine) -> Timeline {
        m.cut();
        let first = Arc::new(m.snap());
        let first = Branch::new(0, None, first, String::new());
        Timeline { branches: BTreeMap::from([(0, first)]), next: 1, left: Default::default() }
    }

    pub fn branch(&self, id: u32) -> &Branch {
        self.branches.get(&id).unwrap_or_else(|| &self.branches[&0])
    }

    pub fn nearest(&self, to: Moment) -> &Arc<Snap> {
        let mut to = to;
        loop {
            let b = self.branch(to.branch);
            if to.at >= b.first() {
                if let Some((_, s)) = b.snaps.range(..=to.at).next_back() {
                    return s;
                }
            }
            let f = b.from.expect("the first branch has a snapshot at its start");
            to = Moment { branch: f.branch, at: to.at.min(f.at) };
        }
    }

    pub fn begins(&self, branch: u32, mut at: u64) -> u64 {
        loop {
            let (b, _) = self.part(branch, at);
            if b.id == 0
                || b.first() != at
                || at >= self.branch(branch).end
                || b.steps.first().is_none_or(|s| s.at != at)
            {
                return at;
            }
            at += 1
        }
    }

    pub fn made(&self, at: Moment) -> crate::managed::List {
        let b = self.branch(at.branch);
        match b.made.partition_point(|x| x.0 < at.at) {
            n if n == b.made.len() => b.made.clone(),
            n => Arc::new(b.made[..n].to_vec()),
        }
    }

    /// The new code that ran before a moment. A branch that begins there continues this list.
    pub fn fresh(&self, at: Moment) -> Arc<Fresh> {
        let all = &self.branch(at.branch).fresh;
        let seen = all.place.and_then(|p| p.1);
        if all.list.last().is_none_or(|p| p.when < at.at) && seen.is_none_or(|n| n < at.at) {
            return all.clone();
        }
        let mut left = lock(&self.left);
        match &*left {
            Some((m, from, part)) if *m == at && Arc::ptr_eq(from, all) => part.clone(),
            _ => {
                let part = Arc::new(all.until(at.at));
                *left = Some((at, all.clone(), part.clone()));
                part
            }
        }
    }

    fn part(&self, branch: u32, n: u64) -> (&Branch, u64) {
        let mut b = self.branch(branch);
        let mut leave = b.end;
        while let Some(f) = b.from.filter(|f| n < f.at) {
            leave = f.at;
            b = self.branch(f.branch);
        }
        (b, leave)
    }

    pub fn go(&self, m: &mut Machine, here: Option<Moment>, to: Moment) -> Result<(), String> {
        let s = self.nearest(to);
        let near = here.is_some_and(|h| h.branch == to.branch && h.at <= to.at && h.at >= s.icount);
        if !near {
            m.restore(s)
        }
        self.replay::<()>(m, to, None)?;
        m.cut();
        Ok(())
    }

    pub fn replay<O: Watcher>(&self, m: &mut Machine, to: Moment, mut obs: Option<&mut O>) -> Result<(), String> {
        m.cpu.code.set_breaks(HashSet::new());
        if !m.cpu.watch.is_empty() {
            m.cpu.set_watch(vec![]);
        }
        (m.own, m.want) = Default::default();
        while m.cpu.icount < to.at {
            let n = m.cpu.icount;
            let (b, leave) = self.part(to.branch, n);
            let i = b.steps.partition_point(|s| s.at < n);
            let mut stop = to.at.min(leave);
            if let Some(s) = b.steps.get(i).filter(|s| s.at < stop) {
                if s.at == n {
                    let (input, out) = (m.sys.world.input.pos, [m.sys.world.out[0].len(), m.sys.world.out[1].len()]);
                    alter(m, s)?;
                    if let Some(o) = &mut obs {
                        let flows: Vec<Flow> = s
                            .edits
                            .iter()
                            .filter_map(|e| match e {
                                Edit::Take(_, at) if *at != 0 => Some(Flow {
                                    at: *at,
                                    len: m.sys.world.input.pos - input,
                                    into: true,
                                    place: Place::Input(input),
                                }),
                                Edit::Print(to, b, at) if *at != 0 => Some(Flow {
                                    at: *at,
                                    len: b.len() as u64,
                                    into: false,
                                    place: Place::Out(*to, out[(*to != 1) as usize]),
                                }),
                                _ => None,
                            })
                            .filter(|f| f.len > 0)
                            .collect();
                        let mut seen = vec![];
                        for e in &s.edits {
                            if let Edit::Mem(at, b) = e {
                                seen.extend((0..b.len()).step_by(32).map(|i| Seen {
                                    at: at + i as u64,
                                    len: (b.len() - i).min(32) as u8,
                                    write: true,
                                    old: Default::default(),
                                }))
                            }
                        }
                        o.system(m, &seen, &flows)
                    }
                    settle(m, obs.as_deref_mut())?;
                    continue;
                }
                stop = s.at
            }
            if stop <= n {
                return Err(format!("the branch ends at {}, before this moment", crate::say::count(n)));
            }
            let r = match &mut obs {
                Some(o) => m.run_watched(stop, *o),
                None => m.run(stop),
            };
            match r {
                Stop::Limit | Stop::Event | Stop::Full { before: false, .. } => {}
                Stop::Ended if m.cpu.icount >= to.at => {}
                Stop::Stuck(_) if m.cpu.icount >= stop => {}
                Stop::Ticks(_) => {}
                Stop::Asked if m.cpu.ask.load(Ordering::Relaxed) => {
                    return Err("the replay to this moment was interrupted".into())
                }
                Stop::Asked if obs.is_some() => return Ok(()),
                r => return Err(format!("the replay diverged at {}: {r:?}", crate::say::count(m.cpu.icount))),
            }
        }
        Ok(())
    }

    pub fn rebuild(&mut self, m: &mut Machine, id: u32, limits: &Limits) -> Result<(), String> {
        let first = self.branch(id).first();
        self.go(m, None, Moment { branch: id, at: first })?;
        let space = m.thread().space;
        m.cpu.note_fresh(self.branch(id).fresh.clone(), space);
        loop {
            let (at, end) = (m.cpu.icount, self.branch(id).end);
            let to = end.min(at.saturating_add(self.branch(id).spacing));
            if at < to {
                self.replay::<()>(m, Moment { branch: id, at: to }, None)?
            }
            let b = self.branches.get_mut(&id).unwrap();
            b.save(m, limits.snaps);
            b.fresh = m.cpu.noted_fresh();
            if to == end {
                b.state = if m.sys.ended.is_some() { State::Ended } else { State::Ready };
                return Ok(());
            }
        }
    }

    pub fn history(
        &self,
        m: &mut Machine,
        branch: u32,
        s: &mut Search,
        hooks: &mut dyn Hooks,
    ) -> Result<Option<Halt>, String> {
        (m.own, m.want) = Default::default();
        let mut modules = u32::MAX;
        m.cpu.set_watch(s.until.watch.clone());
        let end = self.branch(branch).end;
        let mut fresh = true;
        while m.cpu.icount < end {
            if modules != m.sys.modules {
                modules = m.sys.modules;
                s.addrs.extend(hooks.wanted(m));
                m.cpu.code.set_breaks(s.addrs.clone());
            }
            let pc = m.cpu.regs.at();
            if !fresh && s.addrs.contains(&pc) && hooks.chosen(m) {
                s.addrs.remove(&pc);
                s.addrs.extend(hooks.wanted(m));
                m.cpu.code.set_breaks(s.addrs.clone())
            } else if !fresh && s.here(m, true) {
                return Ok(Some(Halt::Reached(Hit::Addr(pc))));
            }
            if let Some(h) = s.over(m) {
                return Ok(Some(h));
            }
            let n = m.cpu.icount;
            let (b, leave) = self.part(branch, n);
            let i = b.steps.partition_point(|s| s.at < n);
            let mut stop = end.min(leave).min(s.bound()).min(n + PIECE);
            if let Some(x) = b.steps.get(i).filter(|x| x.at < stop) {
                if x.at == n {
                    let old = m.cpu.regs.at();
                    apply(m, x)?;
                    modules = u32::MAX;
                    // an edit at the same place is not a second arrival
                    fresh = m.cpu.regs.at() == old;
                    continue;
                }
                stop = x.at
            }
            fresh = false;
            match s.piece(m, stop) {
                Ok(None) => {}
                Ok(Some(Halt::Stuck(_))) if m.cpu.icount >= stop && stop < end => {}
                Ok(h) => return Ok(h),
                Err(r) => return Err(format!("the replay diverged at {}: {r:?}", crate::say::count(m.cpu.icount))),
            }
        }
        if !fresh && s.here(m, true) {
            return Ok(Some(Halt::Reached(Hit::Addr(m.cpu.regs.at()))));
        }
        s.from = s.from.max(m.cpu.icount);
        m.cut();
        Ok(None)
    }
}

pub fn live(b: &mut Branch, m: &mut Machine, s: &mut Search, hooks: &mut dyn Hooks) -> Halt {
    m.own = hooks.calls();
    let space = m.thread().space;
    m.cpu.note_fresh(std::mem::take(&mut b.fresh), space);
    m.cpu.set_watch(s.until.watch.clone());
    if let Some(e) = hooks.prepare(m).filter(|_| m.sys.ended.is_none()) {
        if let Err(e) = record(b, m, e) {
            b.fresh = m.cpu.noted_fresh();
            return Halt::Failed(e);
        }
    }
    m.cpu.stop_at_new_areas(true);
    let mut rules = HashSet::new();
    let mut modules = u32::MAX;
    let mut watch = crate::managed::Watch::new(&b.made);
    hooks.compiled(&b.made, 0);
    let mut fresh = true;
    let mut failed: Result<(), String> = Ok(());
    let mut asked = pause(b, m).is_some();
    let mut scarce = crate::brake::scarce();
    let others = s.brake.held().saturating_sub(b.bytes);
    let halt = loop {
        if let Err(e) = &failed {
            break Halt::Failed(e.clone());
        }
        b.end = m.cpu.icount;
        let pc = m.cpu.regs.at();
        let known = b.made.len();
        if !watch.idle() && watch.breaks().any(|a| a == pc) && watch.step(m, &mut b.made) {
            hooks.compiled(&b.made, known);
            modules = u32::MAX
        }
        if !fresh && (s.addrs.contains(&pc) || rules.contains(&pc)) && hooks.chosen(m) {
            s.addrs.remove(&pc);
            modules = u32::MAX
        } else if !fresh && s.here(m, !rules.contains(&pc) && !watch.breaks().any(|a| a == pc)) {
            break Halt::Reached(Hit::Addr(pc));
        }
        if m.sys.ended.is_some() {
            b.state = State::Ended;
            break Halt::Ended;
        }
        if let Some(t) = pause(b, m).filter(|_| !asked) {
            break Halt::Paused(t);
        }
        if let Some(h) = s.over(m) {
            break h;
        }
        if m.cpu.icount >= s.most() {
            break Halt::Limit(format!("the limit of {} instructions", crate::say::count(s.limits.count)));
        }
        if modules != m.sys.modules {
            modules = m.sys.modules;
            watch.loaded(m, &mut b.made);
            rules = hooks.addrs(m);
            s.plain.clear();
            s.quiet.clear();
            s.addrs.extend(hooks.wanted(m));
            let mut all = &rules | &s.addrs;
            all.extend(watch.breaks());
            m.cpu.code.set_breaks(all);
        }
        if m.sys.world.net.turn.is_some() {
            match hooks.network(m) {
                Ok(Some(e)) => {
                    failed = record(b, m, e);
                    if failed.is_err() {
                        continue;
                    }
                }
                Ok(None) => m.sys.world.net.turn = None,
                Err(e) => break Halt::Failed(e),
            }
        }
        if rules.contains(&m.cpu.regs.at()) && !std::mem::take(&mut asked) {
            match hooks.at(m) {
                Ok(Some(e)) => {
                    let pc = m.cpu.regs.at();
                    failed = record(b, m, e);
                    if failed.is_err() || m.cpu.regs.at() != pc || pause(b, m).is_some() {
                        fresh = false;
                        continue;
                    }
                }
                Ok(None) => {
                    let pc = m.cpu.regs.at();
                    if !s.addrs.contains(&pc) && !watch.breaks().any(|a| a == pc) && !s.quiet.iter().any(|q| q.0 == pc)
                    {
                        s.quiet.extend(hooks.whens(pc).map(|w| (pc, w)))
                    }
                }
                Err(e) => break Halt::Failed(e),
            }
        }
        let last = *b.snaps.keys().next_back().unwrap();
        let mut to = last + b.spacing;
        let area = std::mem::take(&mut m.cpu.new_area) && m.cpu.icount > last;
        if area {
            _ = b.areas.insert(m.cpu.icount)
        }
        if area || m.cpu.icount >= to {
            b.save(m, s.limits.snaps);
            to = m.cpu.icount + b.spacing
        }
        if std::mem::replace(&mut scarce, crate::brake::scarce()) != scarce && b.snaps.len() > FEW {
            b.thin()
        }
        s.brake.holds(others + b.bytes);
        fresh = false;
        match s.piece(m, to.min(s.bound()).min(s.most()).min(m.cpu.icount + PIECE)) {
            Ok(None) => {}
            Ok(Some(h)) => {
                b.end = m.cpu.icount;
                match &h {
                    Halt::Ended => b.state = State::Ended,
                    Halt::Stuck(w) => b.state = State::Stuck(w.clone()),
                    _ => {}
                }
                break h;
            }
            Err(Stop::Unknown(u)) => {
                b.end = m.cpu.icount;
                match hooks.unknown(m, &u) {
                    Ok(Some(e)) if e.is_empty() => {
                        m.skip_own = true;
                        fresh = true;
                    }
                    Ok(Some(e)) => {
                        failed = record(b, m, e);
                        fresh = true;
                    }
                    Ok(None) => {
                        b.state = State::Unknown(u.clone());
                        break Halt::Unknown(u);
                    }
                    Err(e) => {
                        b.state = State::Unknown(u);
                        break Halt::Failed(e);
                    }
                }
            }
            Err(r) => break Halt::Failed(format!("{r:?}")),
        }
    };
    b.fresh = m.cpu.noted_fresh();
    m.cpu.stop_at_new_areas(false);
    // an edit that failed half way leaves the machine in no state of the branch
    if failed.is_ok() && b.snaps.keys().next_back() != Some(&b.end) {
        b.save(m, s.limits.snaps)
    }
    halt
}

fn pause(b: &Branch, m: &Machine) -> Option<String> {
    let s = b.steps.last().filter(|s| s.at + 1 == m.cpu.icount)?;
    s.edits.iter().find_map(|e| if let Edit::Pause(t) = e { Some(t.clone()) } else { None })
}

pub fn record(b: &mut Branch, m: &mut Machine, edits: Vec<Edit>) -> Result<(), String> {
    let step = Arc::new(Step { at: m.cpu.icount, edits });
    apply(m, &step)?;
    b.steps.push(step);
    b.end = m.cpu.icount;
    b.state = State::Ready;
    Ok(())
}

pub fn apply(m: &mut Machine, s: &Step) -> Result<(), String> {
    alter(m, s)?;
    settle::<()>(m, None)
}

fn alter(m: &mut Machine, s: &Step) -> Result<(), String> {
    if m.sys.ended.is_some() {
        return Err("the program has ended at this moment, choose an earlier one".into());
    }
    for e in &s.edits {
        change(m, e)?
    }
    m.cpu.icount += 1;
    m.cpu.watch_hit = None;
    Ok(())
}

/// Pending thread switches belong to the moment of a change. A thread that waited for it can get its data here,
/// so whoever watches the run has to see this too.
fn settle<O: Watcher>(m: &mut Machine, obs: Option<&mut O>) -> Result<(), String> {
    let now = m.cpu.icount;
    let r = match obs {
        Some(o) => m.run_watched(now, o),
        None => m.run(now),
    };
    match r {
        Stop::Limit | Stop::Event | Stop::Ended | Stop::Stuck(_) | Stop::Ticks(_) | Stop::Full { .. } => Ok(()),
        r => Err(format!("the change stopped the machine: {r:?}")),
    }
}

pub fn change_regs(regs: &mut Regs, e: &Edit) -> Result<(), String> {
    match e {
        Edit::Reg(r, shift, w, v) => {
            // a write to the lower half clears the upper one, as on the processor
            let clears = matches!(regs.arch, Arch::X86 | Arch::Arm64) || regs.bits == 32;
            let x = &mut regs.r[*r as usize];
            let mask = pretend_core::cpu::mask(*w);
            *x = if *w == 4 && clears { v & mask } else { *x & !(mask << shift) | (v & mask) << shift };
        }
        Edit::Named(n, v) => {
            let s = regs.family().slot(n).ok_or_else(|| format!("there is no register {n}"))?;
            regs.write_slot(s, *v as u128)
        }
        Edit::Pc(v) if regs.arch == Arch::X86 => regs.pc = *v,
        // the lowest bit may select the instruction set
        Edit::Pc(v) => regs.write_slot(Slot::Pc, *v as u128),
        Edit::Flags(v) => regs.set_eflags(*v),
        Edit::Vec(r, at, b) => {
            let slot = *r as usize % reg::VECS;
            let from = *at as usize + if *r as usize >= reg::VECS { 32 } else { 0 };
            let most = if regs.arch == Arch::X86 { 64 } else { 32 };
            let mut v = regs.zmm(slot);
            if from + b.len() > most {
                return Err("too many bytes for a vector register".into());
            }
            for (i, x) in b.iter().enumerate() {
                v[(from + i) / 32].bytes_mut()[(from + i) % 32] = *x
            }
            regs.set_zmm(slot, v)
        }
        _ => {}
    }
    Ok(())
}

pub fn change(m: &mut Machine, e: &Edit) -> Result<(), String> {
    match e {
        Edit::Reg(..) | Edit::Named(..) | Edit::Pc(_) | Edit::Flags(_) | Edit::Vec(..) => {
            change_regs(&mut m.cpu.regs, e)?
        }
        Edit::Free(id) => {
            let i = m.sys.threads.iter().position(|t| t.id == *id && !t.dead).ok_or("there is no such thread")?;
            m.switch(i);
            m.sys.threads[i].wait = None;
            if let pretend_os::Os::Windows(w) = &mut m.sys.os {
                Arc::make_mut(w).free(*id);
                if let Some(r) = pretend_os::windows::wow::front(m) {
                    m.cpu.regs = r
                }
            }
            m.with_os(|os, m| match os {
                pretend_os::Os::Windows(w) if w.ke.is_some() => Arc::make_mut(w).takes_core(m),
                _ => {}
            })
        }
        Edit::Mem(at, b) => {
            let n = m.cpu.poke(*at, b);
            if n < b.len() {
                return Err(format!("nothing is mapped at {:#x}", at.wrapping_add(n as u64)));
            }
        }
        Edit::Start { stack, arg_at, auxv } => m.with_os(|os, m| {
            if let pretend_os::Os::Linux(k) = os {
                Arc::make_mut(k).moved_arguments(m, *stack, *arg_at, auxv)
            }
        }),
        Edit::Input(at, b) => {
            let i = &mut m.sys.world.input;
            let d = Arc::make_mut(&mut i.data);
            let at = at.map_or(d.len(), |a| a as usize);
            if at.saturating_add(b.len()) > 1 << 28 {
                return Err("too much input, the limit is 256 MB".into());
            }
            if d.len() < at + b.len() {
                d.resize(at + b.len(), 0)
            }
            d[at..at + b.len()].copy_from_slice(b);
            m.input_came()
        }
        Edit::InputAll(b) => {
            m.sys.world.input.data = Arc::new(b.clone());
            m.input_came()
        }
        Edit::Exit(code) => m.end(*code, format!("a rule ended it with code {code}"), None),
        Edit::Pause(_) => {}
        Edit::Take(n, _) => {
            let i = &mut m.sys.world.input;
            let left = (i.data.len() as u64).saturating_sub(i.pos);
            i.starved |= *n > left;
            i.pos += left.min(*n)
        }
        Edit::Print(to, b, _) => {
            m.may_write(b.len() as u64).map_err(|_| "the disk of the machine is full")?;
            let out = &mut m.sys.world.out[(*to != 1) as usize];
            let from = out.len();
            out.write(from, b);
            m.event(What::Output { to: *to, from, len: b.len() as u64 })
        }
        Edit::Keep(n, v) => {
            let k = Arc::make_mut(&mut m.sys.kept);
            match v {
                Some(v) => _ = k.insert(n.clone(), v.clone()),
                None => _ = k.remove(n),
            }
        }
        Edit::Patch(p, at, b) => {
            let f = &m.sys.world.files;
            let id = f.find(&f.meant(p)).ok_or_else(|| format!("there is no file {p}"))?;
            let mut d = m.file_whole(id).ok_or_else(|| format!("{p} cannot be changed"))?.to_vec();
            let len = d.len();
            let part = usize::try_from(*at).ok().and_then(|at| d.get_mut(at..at.checked_add(b.len())?));
            part.ok_or_else(|| format!("{p} has {len} bytes, {at} is past its end"))?.copy_from_slice(b);
            m.sys.world.files.get_mut(id).unwrap().kind = Kind::File(Data::Whole(Arc::new(d)))
        }
        Edit::Date(p, at) => {
            let f = &mut m.sys.world.files;
            let id = f.find(&f.meant(p)).ok_or_else(|| format!("there is no file {p}"))?;
            f.get_mut(id).unwrap().times = [*at; 4]
        }
        Edit::File(p, data) => {
            let now = m.file_time();
            let f = &mut m.sys.world.files;
            let p = &f.meant(p);
            match data {
                Some(b) => {
                    let old = f.find(p);
                    if let Some(n) = old.and_then(|id| f.get_mut(id)).filter(|n| !n.is_dir()) {
                        n.kind = Kind::File(Data::Whole(Arc::new(b.clone())));
                        n.times = [n.times[0], now, now, n.times[3]]
                    } else {
                        let mut n = Node::file(b.clone(), if f.fold { 0x20 } else { 0o644 });
                        n.times = [now; 4];
                        f.put_own(p, n).map_err(|e| format!("cannot create {p}: {e:?}"))?;
                    }
                }
                None => {
                    let w = f
                        .walk(pretend_os::vfs::ROOT, p.as_bytes(), false)
                        .map_err(|e| format!("no file {p}: {e:?}"))?;
                    f.unlink(w.dir, &w.name, false).map_err(|e| format!("cannot remove {p}: {e:?}"))?
                }
            }
            if let pretend_os::Os::Windows(w) = &mut m.sys.os {
                Arc::make_mut(w).add_drives(&m.sys.world.files)
            }
        }
        Edit::Answer(a) => m.sys.answer = Some(Arc::new(a.clone())),
        Edit::Return { value, pop } => {
            let to = match m.cpu.regs.arch {
                Arch::Tricore => tricore::leave(&mut m.cpu).ok_or("this function has no caller")?,
                _ => crate::expr::return_address(&mut m.cpu).ok_or("there is no return address on the stack")?,
            };
            let r = &mut m.cpu.regs;
            let ret = r.family().ret as usize;
            r.r[ret] = *value;
            if r.link().is_none() {
                let sp = r.sp_reg();
                r.r[sp] = r.r[sp].wrapping_add(r.word() as u64).wrapping_add(*pop)
            }
            match r.arch {
                Arch::X86 => r.pc = to,
                _ => r.write_slot(Slot::Pc, to as u128),
            }
        }
        Edit::Enter(back) => {
            if !tricore::enter(&mut m.cpu, *back) {
                return Err("there is no free area for the registers a call saves (fcx)".into());
            }
        }
        Edit::Interrupt(n) => pretend_os::bare::interrupt(m, *n)?,
        Edit::Outside(word, what, n, b) => {
            m.kernel_do(&pretend_os::kernel::outside::Do::of(word, what, *n, b.as_deref())?)?
        }
        Edit::Say { name, args, ret, text, sure } => m.event(What::Call {
            name: name.clone().into(),
            raw: [0; 6],
            args: args.as_str().into(),
            ret: *ret,
            text: text.as_str().into(),
            sure: *sure,
        }),
        Edit::Remark(t) => m.note(t.clone(), Sure::Exact),
        Edit::Net { conn, data, close } => {
            if m.sys.world.net.conns.get(*conn).is_none() {
                return Err(format!("there is no connection {conn}"));
            }
            pretend_os::net::answer(m, *conn, data, *close)
        }
        Edit::Call { port, data } => {
            let conn = pretend_os::net::call(m, *port)?;
            if !data.is_empty() {
                pretend_os::net::say(m, conn, data);
            }
        }
        Edit::Rules(r, mode) => (m.sys.world.net.rules, m.sys.world.net.mode) = (Arc::new(r.clone()), *mode),
        Edit::Guess(g) => m.sys.guess = *g,
        Edit::Map(at, len, prot) => {
            if at % 4096 != 0 || *len == 0 || at.checked_add(*len).is_none_or(|e| e > pretend_core::mem::TOP) {
                let why = if at % 4096 != 0 { ", the address must be a multiple of 0x1000" } else { "" };
                return Err(format!("{at:#x} with {len} bytes is not a valid memory range{why}"));
            }
            let len = len.next_multiple_of(4096);
            let device = prot & pretend_os::bare::DEVICE != 0;
            m.cpu.map(
                *at,
                len,
                *prot & 7,
                if device { pretend_core::mem::Back::Device(1) } else { pretend_core::mem::Back::Zero },
                0,
                0,
                *at,
            );
            if !device && (*at..*at + len).contains(&0xe000_e000) {
                m.sys.system = None
            }
        }
        Edit::Plays(v) => {
            if let Some(s) = &mut m.sys.system {
                s.plays = v.clone()
            }
        }
        Edit::Act(a) => pretend_os::windows::screen::act_on(m, a)?,
        Edit::Order(n) => m.set_order(*n),
        Edit::Thread(id) => m.give_turn(*id)?,
    }
    Ok(())
}
