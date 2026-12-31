//! The machine: processor, threads, processes and operating system as one value. Time is the
//! instruction count, and a count N names exactly one state of a run: the one after everything the
//! system does at N.

use crate::event::{Event, Log, Sure, Text, What};
use crate::linux::Linux;
use crate::windows::Windows;
use crate::world::{World, TSC_PER_NS};
use pretend_core::cpu::{Fault, Profile, Regs, Seen};
use pretend_core::file::File;
use pretend_core::interp::Observer;
use pretend_core::mem::{Key, Mem, Why, PAGE};
use pretend_core::{Cpu, Exit};
use pretend_keep::Keep;
use std::collections::{BTreeMap, BTreeSet};

use std::net::SocketAddr;
use std::sync::Arc;

pub const TURN: u64 = 50_000;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Need {
    Word(u64),
    End(u32),
    Object(u32),
}

const MOST_LOOKS: usize = 20_000_000;

#[derive(Clone, Keep)]
pub struct Thread {
    pub id: u32,
    pub pid: u32,
    pub space: u32,
    pub regs: Arc<Regs>,
    pub wait: Option<Wait>,
    pub dead: bool,
}

#[derive(Clone, Debug, Keep)]
pub struct Wait {
    pub until: Option<u64>,
    pub on: Box<str>,
    pub what: Arc<[u64]>,
}

#[derive(Clone, Debug, Keep)]
pub struct End {
    pub code: i64,
    pub text: String,
    pub crash: Option<Crash>,
}

#[derive(Clone, Debug, Keep)]
pub struct Crash {
    pub what: String,
    pub pc: u64,
    pub at: Option<u64>,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Unknown {
    pub kind: &'static str,
    pub name: String,
    pub nr: u64,
    pub args: Vec<Arg>,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct Arg {
    pub name: Text,
    pub value: u64,
    pub text: String,
}

#[derive(Clone, Debug, Default, Keep)]
pub struct Answer {
    pub ret: u64,
    pub writes: Vec<(u64, Vec<u8>)>,
    pub last_error: Option<u32>,
    pub text: String,
    pub guessed: bool,
}

#[derive(Clone, Debug)]
pub enum Stop {
    Limit,
    Break,
    Watch {
        at: u64,
        write: bool,
    },
    Unknown(Box<Unknown>),
    Ended,
    Stuck(String),
    /// Like `Stuck`, except that timers keep waking the program without any change. The run can
    /// continue, and the next report takes longer.
    Ticks(String),
    Event,
    /// A limit of the machine is reached. `before` means the next instruction cannot continue
    /// because of it, otherwise the program has already received an error.
    Full {
        what: Limit,
        before: bool,
    },
    Asked,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Limit {
    Memory,
    Disk,
}

pub enum Reply {
    Done,
    Wait(Wait),
    Unknown(Box<Unknown>),
}

#[derive(Clone, Keep)]
pub enum Os {
    Bare,
    Raw(Arc<crate::bare::Raw>),
    Linux(Arc<Linux>),
    Windows(Arc<Windows>),
}

#[derive(Clone, Keep)]
pub struct Sys {
    pub threads: Vec<Thread>,
    pub cur: usize,
    pub turn_end: u64,
    pub wake: u64,
    /// 0 for turns of equal length, otherwise the state of a generator that varies them.
    pub order: u64,
    pub pace: u32,
    pub parked: Arc<BTreeMap<u32, Mem>>,
    pub max_pages: u64,
    left: u64,
    store: (u64, u64),
    pub world: World,
    pub os: Os,
    pub log: Log,
    pub modules: u32,
    pub ended: Option<Arc<End>>,
    pub guess: bool,
    pub within: u32,
    pub answer: Option<Arc<Answer>>,
    pub gave: Vec<u64>,
    pub held: (bool, u64),
    pub kept: Arc<BTreeMap<String, String>>,
    pub go: (u64, u64),
    pub lines: Vec<u32>,
    pub system: Option<pretend_core::arch::arm::system::System>,
    rest: Rest,
}

#[derive(Clone, Default, Keep)]
struct Rest {
    events: u64,
    since: u64,
    times: u64,
    told: u32,
}

pub const ASLEEP: &str = "wakes up every";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Place {
    Input(u64),
    Out(u8, u64),
    File(u64, u64),
    Stream(u32, u64),
    Typed(u64),
    Random,
    Time,
}

#[derive(Clone, Copy, Debug)]
pub struct Flow {
    pub at: u64,
    pub len: u64,
    pub into: bool,
    pub place: Place,
}

pub trait Watcher: Observer {
    const SEES: bool = true;
    fn system(&mut self, _m: &mut Machine, _seen: &[Seen], _flows: &[Flow]) {}
}

impl Watcher for () {
    const SEES: bool = false;
}

type Filter = dyn Fn(&Event) -> bool + Send + Sync;

/// File numbers from here on belong to an [`Image`].
pub const IMAGES: crate::vfs::Id = 1 << 62;

/// A program or library that exists only in memory. It is a description for answers, no part of the state.
#[derive(Clone, Debug)]
pub struct Image {
    pub name: Arc<str>,
    pub pid: u32,
    pub base: u64,
    pub size: u64,
    pub bias: u64,
    pub file: crate::vfs::Id,
    /// The content as a file.
    pub bytes: Arc<Vec<u8>>,
    /// From this instruction count on it is the program, in place of the file that unpacked it.
    pub leads: Option<u64>,
    /// Code around it that only served to unpack it.
    pub packer: Arc<Vec<(u64, u64)>>,
}

pub struct Machine {
    pub cpu: Box<Cpu>,
    pub sys: Sys,
    pub flows: Option<Vec<Flow>>,
    pub pass: bool,
    pub want: Option<Arc<Filter>>,
    pub images: Arc<Vec<Image>>,
    wanted: bool,
    pub own: Arc<BTreeSet<String>>,
    pub skip_own: bool,
    asks: Option<Box<Unknown>>,
    stirred: bool,
}

impl Snap {
    pub fn drawn(&self, old: &Snap) -> u64 {
        match (&self.sys.os, &old.sys.os) {
            (Os::Windows(a), Os::Windows(b)) if !Arc::ptr_eq(&a.draw, &b.draw) => a.draw.own(&b.draw),
            _ => 0,
        }
    }

    pub fn own(&self, old: &Snap) -> u64 {
        let (a, b) = (&self.sys, &old.sys);
        let mut n =
            self.mem.lists(&old.mem) + 2000 * a.threads.len() as u64 + a.world.own(&b.world) + a.log.own(&b.log);
        for (space, m) in a.parked.iter() {
            n += b.parked.get(space).map_or(110 * m.parts() as u64, |o| m.lists(o))
        }
        n + match (&a.os, &b.os) {
            (Os::Linux(a), Os::Linux(b)) if !Arc::ptr_eq(a, b) => a.own(b),
            (Os::Windows(a), Os::Windows(b)) if !Arc::ptr_eq(a, b) => a.own(b),
            _ => 0,
        }
    }
}

#[derive(Clone, Keep)]
pub struct Snap {
    pub icount: u64,
    pub regs: Arc<Regs>,
    pub mem: Mem,
    pub profile: Profile,
    pub sys: Sys,
}

impl Machine {
    pub fn new(mem: Mem, os: Os, world: World) -> Machine {
        let mem_limit = mem.max_pages;
        let mut cpu = Cpu::new(mem);
        cpu.profile.tsc0 = world.clock.up * TSC_PER_NS;
        Machine::with(
            cpu,
            Sys {
                threads: vec![Thread { id: 1, pid: 1, space: 1, regs: Default::default(), wait: None, dead: false }],
                cur: 0,
                turn_end: u64::MAX,
                wake: u64::MAX,
                order: 0,
                pace: 1,
                max_pages: mem_limit,
                left: 0,
                store: (0, 0),
                parked: Default::default(),
                world,
                os,
                log: Log::default(),
                modules: 0,
                ended: None,
                guess: false,
                within: 0,
                go: (0, 0),
                answer: None,
                gave: vec![],
                lines: vec![],
                system: None,
                rest: Rest::default(),
                held: (false, 0),
                kept: Default::default(),
            },
        )
    }

    fn with(cpu: Box<Cpu>, sys: Sys) -> Machine {
        Machine {
            cpu,
            sys,
            flows: None,
            pass: true,
            want: None,
            images: Default::default(),
            wanted: false,
            own: Default::default(),
            skip_own: false,
            asks: None,
            stirred: false,
        }
    }

    pub fn snap(&mut self) -> Snap {
        self.cpu.flush_writes();
        Snap {
            icount: self.cpu.icount,
            regs: Arc::new(self.cpu.regs.clone()),
            mem: self.cpu.mem.clone(),
            profile: self.cpu.profile.clone(),
            sys: self.sys.clone(),
        }
    }

    pub fn snap_small(&mut self) -> Snap {
        if let Os::Windows(w) = &mut self.sys.os {
            Arc::make_mut(w).draw().pack()
        }
        let mut s = self.snap();
        if let Os::Windows(w) = &mut s.sys.os {
            Arc::make_mut(w).draw().fold()
        }
        s
    }

    fn unfold(&mut self) {
        if let Os::Windows(w) = &mut self.sys.os {
            if w.draw.folded {
                Arc::make_mut(w).draw().unfold()
            }
        }
    }

    pub fn restore(&mut self, s: &Snap) {
        self.cpu.icount = s.icount;
        self.cpu.regs = (*s.regs).clone();
        self.cpu.outside.answers.clear();
        self.cpu.outside.hold((false, 0));
        // what would have stopped the run that is left behind does not stop the next one
        (self.wanted, self.cpu.watch_hit) = (false, None);
        let old = self.thread().space;
        self.sys = s.sys.clone();
        self.unfold();
        let new = self.thread().space;
        let kind = |p: &pretend_core::cpu::Profile| (p.avx, p.avx512, p.feat, p.model, p.tsc_mul);
        let same = old == new && kind(&self.cpu.profile) == kind(&s.profile);
        let decodes = |p: &pretend_core::cpu::Profile| (p.avx, p.avx512, p.feat);
        if decodes(&self.cpu.profile) != decodes(&s.profile) {
            // decoded blocks are only compared by their bytes, not by the features they were decoded with
            self.cpu.code.clear();
            self.cpu.shelf.clear()
        }
        self.cpu.profile = s.profile.clone();
        if same {
            self.cpu.change_memory(s.mem.clone())
        } else {
            self.cpu.mem = s.mem.clone();
            if old != new {
                self.cpu.change_code(Some(old), new)
            }
            self.cpu.flush()
        }
        self.cpu.shelf_is_old();
        self.set_doors()
    }

    fn set_doors(&mut self) {
        let none = Default::default();
        let d = match &self.sys.os {
            Os::Windows(w) => w.doors().unwrap_or(&none),
            _ => &none,
        };
        self.cpu.code.set_doors(d)
    }

    pub fn from_snap(s: &Snap) -> Machine {
        let mut cpu = Cpu::new(s.mem.clone());
        cpu.icount = s.icount;
        cpu.regs = (*s.regs).clone();
        cpu.profile = s.profile.clone();
        let mut m = Machine::with(cpu, s.sys.clone());
        m.set_doors();
        m.unfold();
        m
    }

    pub fn cut(&mut self) -> Vec<(u32, Key)> {
        let space = self.thread().space;
        let mut v: Vec<(u32, Key)> = self.cpu.mem.cut().into_iter().map(|k| (space, k)).collect();
        if !self.sys.parked.is_empty() {
            for (space, m) in Arc::make_mut(&mut self.sys.parked) {
                v.extend(m.cut().into_iter().map(|k| (*space, k)))
            }
        }
        // the fast address tables must not hide the next first write
        self.cpu.flush_writes();
        v
    }

    pub fn thread(&self) -> &Thread {
        &self.sys.threads[self.sys.cur]
    }

    pub fn pid(&self) -> u32 {
        self.thread().pid
    }

    pub fn tid(&self) -> u32 {
        self.thread().id
    }

    pub fn add_thread(&mut self, id: u32, pid: u32, regs: Regs) {
        let entry = regs.pc;
        let space = self.thread().space;
        self.sys.threads.push(Thread { id, pid, space, regs: Arc::new(regs), wait: None, dead: false });
        self.sys.turn_end = self.sys.turn_end.min(self.cpu.icount + self.turn());
        self.event(What::ThreadStart { id, entry });
    }

    /// Ends threads. They leave the list at the next switch, so the registers of the running one can
    /// still be read until then.
    pub fn end_threads(&mut self, gone: impl Fn(&Thread) -> bool) {
        for t in self.sys.threads.iter_mut().filter(|t| gone(t)) {
            t.dead = true
        }
    }

    pub fn yield_now(&mut self) {
        self.sys.turn_end = self.cpu.icount
    }

    fn turn(&mut self) -> u64 {
        if self.sys.order == 0 {
            return TURN;
        }
        // splitmix64
        self.sys.order = self.sys.order.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.sys.order;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        1 + (z >> 8) % (2 << (z as u32 & 0xff) % self.sys.pace)
    }

    /// Selects another schedule of the threads. Some races need long turns, others a switch between
    /// two neighboring instructions, so each number has its own pace.
    pub fn set_order(&mut self, n: u64) {
        self.sys.order = n.wrapping_mul(0xd6e8_feb8_6659_fd93);
        self.sys.pace = [17, 5, 13, 3, 9, 7][n as usize % 6];
        self.sys.turn_end = self.sys.turn_end.min(self.cpu.icount + self.turn())
    }

    pub fn switch(&mut self, to: usize) {
        let from = self.sys.cur;
        if from == to {
            return;
        }
        let mode = self.cpu.regs.mode;
        self.sys.threads[from].regs = Arc::new(self.cpu.regs.clone());
        self.cpu.regs = (*self.sys.threads[to].regs).clone();
        self.sys.cur = to;
        if self.cpu.mem.guarded && (mode ^ self.cpu.regs.mode) & pretend_core::arch::mode::KERNEL != 0 {
            self.cpu.remapped()
        }
        let (a, b) = (self.sys.threads[from].space, self.sys.threads[to].space);
        if a != b {
            self.swap_memory(a, b)
        }
    }

    pub fn needs(&self, i: usize) -> Option<Need> {
        let t = &self.sys.threads[i];
        let w = t.wait.as_ref().filter(|_| !t.dead)?;
        match &self.sys.os {
            Os::Linux(l) => l.needs(w),
            Os::Windows(x) => x.needs(t.id, w),
            Os::Raw(_) | Os::Bare => None,
        }
    }

    pub fn give_turn(&mut self, id: u32) -> Result<(), String> {
        let Some(i) = self.sys.threads.iter().position(|t| t.id == id && !t.dead) else {
            let all: Vec<_> = self.sys.threads.iter().filter(|t| !t.dead).map(|t| t.id.to_string()).collect();
            return Err(format!("there is currently no thread {id}, only {}", all.join(", ")));
        };
        if !self.begins(i) {
            let on =
                self.sys.threads.iter().find(|t| t.id == id).and_then(|t| t.wait.as_ref()).map_or("its end", |w| &w.on);
            return Err(format!("thread {id} is currently waiting for {on}"));
        }
        self.sys.turn_end = self.sys.turn_end.max(self.cpu.icount + TURN);
        Ok(())
    }

    pub fn swap_memory(&mut self, from: u32, to: u32) {
        let parked = Arc::make_mut(&mut self.sys.parked);
        if let Some(mut m) = parked.remove(&to) {
            let kernel = self.cpu.mem.guarded || m.guarded;
            let alive = self.sys.threads.iter().any(|t| !t.dead && (t.space == from || kernel && t.pid == from));
            self.exchange(&mut m, alive.then_some(from), to);
            if alive {
                Arc::make_mut(&mut self.sys.parked).insert(from, m);
            } else {
                self.forget(&m)
            }
            self.share(0)
        }
    }

    pub fn add_memory(&mut self, space: u32, m: Mem) {
        self.cpu.code_ends(space);
        Arc::make_mut(&mut self.sys.parked).insert(space, m);
    }

    pub fn drop_memory(&mut self, space: u32) {
        self.cpu.code_ends(space);
        let parked = Arc::make_mut(&mut self.sys.parked);
        // a thread of a driver that is still attached to the process must not get the memory of another one
        if parked.remove(&space).is_some() && self.sys.threads.iter().any(|t| !t.dead && t.space == space) {
            parked.insert(space, Mem::new());
        }
    }

    pub fn forget(&mut self, m: &Mem) {
        self.sys.left += m.own()
    }

    fn exchange(&mut self, m: &mut Mem, from: Option<u32>, to: u32) {
        m.take_shared(&mut self.cpu.mem);
        m.full |= std::mem::take(&mut self.cpu.mem.full);
        std::mem::swap(&mut self.cpu.mem, m);
        self.cpu.change_code(from, to);
        self.cpu.remapped();
    }

    pub fn in_space<T>(&mut self, space: u32, f: impl FnOnce(&mut Machine) -> T) -> T {
        let here = self.thread().space;
        let parked = &mut self.sys.parked;
        if space == here || !parked.contains_key(&space) {
            return f(self);
        }
        let mut own = Arc::make_mut(parked).remove(&space).unwrap();
        self.exchange(&mut own, Some(here), space);
        self.share(own.own());
        let r = f(self);
        self.exchange(&mut own, Some(space), here);
        Arc::make_mut(&mut self.sys.parked).insert(space, own);
        self.share(0);
        r
    }

    pub fn limit_memory(&mut self, pages: u64) {
        self.sys.max_pages = pages;
        self.share(0)
    }

    pub fn share(&mut self, more: u64) {
        if self.sys.parked.is_empty() && more == 0 {
            self.sys.left = 0;
            self.cpu.mem.alone()
        }
        let others = self.sys.left + self.sys.store.0 + more + self.sys.parked.values().map(|m| m.own()).sum::<u64>();
        self.cpu.mem.share(self.sys.max_pages, others)
    }

    /// Recounts the pages exactly and returns whether there is room. After a fork the running count
    /// can be too high, but never too low.
    fn recount(&mut self) -> bool {
        let held = match &self.sys.os {
            Os::Linux(l) => l.keeps(),
            Os::Windows(w) => w.keeps(),
            _ => 0,
        };
        let less = self.count_store(held);
        if self.sys.parked.is_empty() {
            return less > self.sys.max_pages / 64;
        }
        let mut seen = Default::default();
        let mut all = self.cpu.mem.recount(&mut seen);
        for m in Arc::make_mut(&mut self.sys.parked).values_mut() {
            all += m.recount(&mut seen)
        }
        self.cpu.flush_writes();
        self.sys.left = 0;
        self.share(0);
        all + self.sys.max_pages / 64 < self.sys.max_pages
    }

    fn begins(&mut self, i: usize) -> bool {
        let t = &self.sys.threads[i];
        if t.dead {
            return false;
        }
        let late = t.wait.as_ref().is_some_and(|w| w.until.is_some_and(|u| u <= self.now()));
        let waited = t.wait.is_some();
        if let Os::Windows(w) = &self.sys.os {
            if w.ke.is_some() && !w.has_turn(self, i) {
                return false;
            }
        }
        if waited && !late && !self.with_os(|os, m| os.ready(m, i)) {
            return false;
        }
        self.switch(i);
        if waited {
            match self.with_os(|os, m| os.resume(m, late)) {
                Reply::Wait(w) => {
                    self.sys.threads[i].wait = Some(w);
                    self.stirred |= matches!(&self.sys.os, Os::Windows(w) if w.ke.is_some());
                    return false;
                }
                Reply::Unknown(u) if u.kind == "kernel function" => {
                    self.asks = Some(u);
                    return true;
                }
                _ => self.sys.threads[i].wait = None,
            }
        }
        if !self.thread().dead && self.sys.ended.is_none() {
            self.with_os(|os, m| os.before_run(m));
        }
        if self.sys.ended.is_some() {
            return true;
        }
        if self.thread().dead {
            return false;
        }
        let id = self.tid();
        self.sys.threads.retain(|t| !t.dead);
        self.sys.cur = self.sys.threads.iter().position(|t| t.id == id).unwrap();
        self.sys.turn_end = match (self.sys.threads.len(), self.sys.lines.len()) {
            (1, 0) if self.sys.system.is_some() => self.sys.turn_end,
            (1, 0) => u64::MAX,
            (1, _) => self.cpu.icount + crate::bare::SOON,
            _ => self.cpu.icount + self.turn(),
        };
        let timer = self.with_os(|os, m| os.next_timer(m));
        self.sys.wake = timer.map_or(u64::MAX, |t| t.saturating_mul(TSC_PER_NS).max(self.cpu.tsc() + 1));
        true
    }

    pub fn room(&self) -> u64 {
        (self.cpu.mem.free() * PAGE).saturating_sub(self.sys.store.1)
    }

    /// Reserves `n` bytes that the system holds for the programs, such as data in pipes and sockets.
    /// `held` returns what the system layer holds apart from the pipes; it is polled, so nothing has
    /// to be released.
    pub fn keep(&mut self, n: u64, held: impl FnOnce() -> u64) -> bool {
        const OFTEN: u64 = 16 << 20;
        self.sys.store.1 += n;
        if self.sys.store.1 >= OFTEN {
            self.count_store(held());
            if n > self.room() {
                self.cpu.mem.full = true;
                return false;
            }
            self.sys.store.1 = n
        }
        true
    }

    pub fn charge(&mut self, n: u64) -> bool {
        let good = n <= self.room();
        self.cpu.mem.full |= !good;
        self.sys.store.1 += if good { n } else { 0 };
        good
    }

    fn count_store(&mut self, held: u64) -> u64 {
        let pipes = self.sys.world.pipes.iter().map(|(_, p)| p.len() as u64).sum::<u64>();
        let now = (held + pipes + self.sys.world.net.keeps()).div_ceil(PAGE);
        let old = std::mem::replace(&mut self.sys.store, (now, 0)).0;
        let mem = &mut self.cpu.mem;
        mem.max_pages = (mem.max_pages + old).saturating_sub(now);
        old.saturating_sub(now)
    }

    fn pick(&mut self) -> Result<(), Stop> {
        let (mut looks, mut again) = (0, false);
        while looks < MOST_LOOKS {
            self.stirred = false;
            self.with_os(|os, m| os.timers(m));
            let (n, cur) = (self.sys.threads.len(), self.sys.cur);
            looks += n + 10;
            for k in 1..=n {
                if self.sys.ended.is_some() {
                    return Ok(());
                }
                if self.begins((cur + k) % n) {
                    return self.asks.take().map_or(Ok(()), |u| Err(Stop::Unknown(u)));
                }
            }
            again = self.stirred && !again;
            if again {
                continue;
            }
            match crate::bare::sleeps(self) {
                Some(Ok(())) => continue,
                Some(Err(why)) => return Err(Stop::Ticks(why)),
                None => {}
            }
            let timer = self.with_os(|os, m| os.next_timer(m));
            let next =
                self.sys.threads.iter().filter(|t| !t.dead).filter_map(|t| t.wait.as_ref()?.until).chain(timer).min();
            let next = next.filter(|t| *t < u64::MAX / 4);
            match next {
                Some(t) => {
                    if let Some(user) = crate::windows::screen::only_ticks(self) {
                        return Err(Stop::Ticks(user));
                    }
                    if let Some(other) = crate::net::silent(self, t) {
                        return Err(Stop::Ticks(other));
                    }
                    if let Some(drivers) = crate::kernel::outside::only_timers(self) {
                        return Err(Stop::Ticks(drivers));
                    }
                    if let Some(rest) = self.asleep() {
                        return Err(Stop::Ticks(rest));
                    }
                    self.skip(t.saturating_sub(self.now()))
                }
                None if self.with_os(|os, m| os.nobody(m)) => return Ok(()),
                None => {
                    if let Some(drivers) = crate::kernel::outside::idle(self) {
                        return Err(Stop::Stuck(drivers));
                    }
                    if let Some(user) = crate::windows::screen::waits_for_user(self) {
                        return Err(Stop::Stuck(user));
                    }
                    let live = self.sys.threads.iter().filter(|t| !t.dead);
                    let n = live.clone().count();
                    let mut w: Vec<_> = live
                        .take(20)
                        .map(|t| format!("thread {} waits for {}", t.id, t.wait.as_ref().map_or("", |w| &w.on)))
                        .collect();
                    if n > w.len() {
                        w.push(format!("and {} more", n - w.len()))
                    }
                    return Err(Stop::Stuck(w.join(", ")));
                }
            }
        }
        Err(Stop::Stuck("timers fire repeatedly, but no thread does anything".into()))
    }

    fn asleep(&mut self) -> Option<String> {
        const MINUTE: u64 = 60_000_000_000;
        const WAITS: [&str; 15] = [
            "Wait",
            "Message",
            "Delay",
            "Timer",
            "Yield",
            "Completion",
            "QuerySystemTime",
            "Counter",
            "sleep",
            "poll",
            "select",
            "futex",
            "pause",
            "clock_",
            "time",
        ];
        let waits = |e: &Event| matches!(&e.what, What::Call { name, .. } if WAITS.iter().any(|w| name.contains(w)));
        let (now, log) = (self.now(), &self.sys.log);
        let r = &mut self.sys.rest;
        let new = log.len() - r.events;
        if new > 100 || !log.since(r.events).all(waits) {
            (r.since, r.times, r.told) = (now, 0, 0)
        }
        (r.events, r.times) = (log.len(), r.times + 1);
        let slept = now - r.since;
        if r.times < 50 || slept < 60 * MINUTE << r.told.min(20) {
            return None;
        }
        let every = slept as f64 / r.times as f64 / 1e9;
        let every = if every < 0.95 { format!("{:.0} ms", every * 1000.0) } else { format!("{every:.0} s") };
        (r.since, r.times, r.told) = (now, 0, r.told + 1);
        Some(format!("{ASLEEP} {every} only to wait again, for {} minutes so far", slept / MINUTE))
    }

    pub fn now(&self) -> u64 {
        self.cpu.tsc() / TSC_PER_NS
    }

    pub fn unix(&self) -> u64 {
        let c = &self.sys.world.clock;
        (c.start + self.now()).saturating_sub(c.up)
    }

    /// Timestamp for files. On Windows this is the time of the last clock interrupt, which is also
    /// what the program reads.
    pub fn file_time(&self) -> u64 {
        match self.sys.world.clock.shown {
            0 => self.unix(),
            t => t,
        }
    }

    pub fn busy(&self) -> u64 {
        let c = &self.sys.world.clock;
        self.now().saturating_sub(c.up + c.skipped)
    }

    pub fn skip(&mut self, ns: u64) {
        self.sys.world.clock.skipped = self.sys.world.clock.skipped.saturating_add(ns);
        self.cpu.profile.tsc0 = self.cpu.profile.tsc0.wrapping_add(ns.wrapping_mul(TSC_PER_NS));
    }

    pub fn event(&mut self, mut what: What) {
        if let (What::File { what, .. }, n @ 1..) = (&mut what, self.sys.within) {
            *what = format!("{what} in transaction {n}").into()
        }
        let (pid, thread) = (self.pid(), self.tid());
        let e = Event { at: self.cpu.icount, time: self.unix(), pid, thread, pc: self.cpu.regs.at(), what };
        self.sys.modules += matches!(e.what, What::Module { .. }) as u32;
        self.wanted |= self.want.as_ref().is_some_and(|w| w(&e));
        self.sys.log.push(e);
    }

    pub fn note(&mut self, text: impl Into<String>, sure: Sure) {
        self.event(What::Note { text: text.into().into(), sure })
    }

    pub fn flow(&mut self, at: u64, len: u64, into: bool, place: Place) {
        if let Some(f) = &mut self.flows {
            if len > 0 {
                f.push(Flow { at, len, into, place })
            }
        }
    }

    pub fn end(&mut self, code: i64, text: String, crash: Option<Crash>) {
        self.event(What::End { text: text.clone().into() });
        self.sys.ended = Some(Arc::new(End { code, text, crash }));
    }

    pub fn file_read(&mut self, id: crate::vfs::Id, off: u64, buf: &mut [u8]) -> usize {
        let Some(d) = self.sys.world.files.get(id).and_then(|n| n.data()) else { return 0 };
        match *d {
            crate::vfs::Data::Object { id, len } => {
                let n = (buf.len() as u64).min(len.saturating_sub(off)) as usize;
                self.cpu.mem.object_read(id, off, &mut buf[..n]);
                n
            }
            _ => d.read(off, buf),
        }
    }

    pub fn may_write(&mut self, n: u64) -> Result<(), crate::vfs::No> {
        let f = &mut self.sys.world.files;
        let r = f.may_write(n);
        if r.is_err() && f.full {
            let most = f.max_written >> 20;
            self.note(format!("the disk is full, programs may write at most {most} MB in this run"), Sure::Partial)
        }
        r
    }

    pub fn may_name(&mut self) -> Result<(), crate::vfs::No> {
        self.may_write(crate::vfs::NAME)
    }

    pub fn file_write(&mut self, id: crate::vfs::Id, off: u64, data: &[u8]) -> Result<(), crate::vfs::No> {
        use crate::vfs::{Data, Kind, No};
        let f = &mut self.sys.world.files;
        let len = data.len() as u64;
        off.checked_add(len).ok_or(No::Invalid)?;
        let cost = match f.get(id).and_then(|n| n.data()) {
            Some(Data::Object { id, .. }) => len.max(self.cpu.mem.object_needs(*id, off, len)),
            Some(d) => d.needs(off, len),
            None => len,
        };
        self.may_write(cost)?;
        let now = self.file_time();
        let f = &mut self.sys.world.files;
        let n = f.get_mut(id).ok_or(No::Entry)?;
        (n.times[1], n.times[2]) = (now, now);
        match &mut n.kind {
            Kind::File(Data::Object { id, len }) => {
                *len = (off + data.len() as u64).max(*len);
                let (id, len) = (*id, *len);
                self.cpu.object_resize(id, len);
                self.cpu.object_write(id, off, data);
            }
            Kind::File(d) => d.write(off, data),
            _ => return Err(No::Invalid),
        }
        let p = f.path_of(id);
        f.note(p, "wrote");
        Ok(())
    }

    pub fn file_whole(&mut self, id: crate::vfs::Id) -> Option<Arc<Vec<u8>>> {
        if id >= IMAGES {
            return self.images.iter().find(|i| i.file == id).map(|i| i.bytes.clone());
        }
        let d = self.sys.world.files.get(id)?.data()?.clone();
        if d.len() > 1 << 30 {
            return None;
        }
        use crate::vfs::{Data, Kind};
        if matches!(d, Data::Host(_) | Data::Whole(_)) {
            return Some(d.whole());
        }
        if let Data::Object { id, len } = d {
            if let Some((f, 0)) = self.cpu.mem.object_file(id).filter(|f| f.0.len() == len) {
                if let Some(b) = f.whole() {
                    return Some(b.clone());
                }
            }
        }
        self.sys.world.files.may_write(d.len()).ok()?;
        if let Data::Object { len, .. } = d {
            let mut v = vec![0; len as usize];
            self.file_read(id, 0, &mut v);
            return Some(Arc::new(v));
        }
        let v = d.whole();
        self.sys.world.files.get_mut(id)?.kind = Kind::File(Data::Whole(v.clone()));
        Some(v)
    }

    pub fn file_show(&mut self, id: crate::vfs::Id) -> Option<File> {
        use crate::vfs::{Data, Kind};
        let Kind::File(d) = &mut self.sys.world.files.get_mut(id)?.kind else { return None };
        let Data::Object { id, .. } = *d else { return d.show() };
        let (f, pages) = self.cpu.mem.object_file(id)?;
        self.may_write(pages * PAGE).ok()?;
        Some(f)
    }

    pub fn file_object(&mut self, id: crate::vfs::Id) -> Option<u32> {
        use crate::vfs::{Data, Kind};
        let Kind::File(d) = &mut self.sys.world.files.get_mut(id)?.kind else { return None };
        if let Data::Object { id, .. } = *d {
            return Some(id);
        }
        let len = d.len();
        let obj = self.cpu.mem.new_object(len, d.show());
        *d = Data::Object { id: obj, len };
        Some(obj)
    }

    pub fn file_resize(&mut self, id: crate::vfs::Id, len: u64) -> Result<(), crate::vfs::No> {
        use crate::vfs::{Data, Kind, No};
        let cost = self.sys.world.files.get(id).and_then(|n| n.data()).map_or(0, |d| {
            if len == 0 {
                0
            } else {
                d.resize_needs(len)
            }
        });
        if cost > 0 {
            self.may_write(cost)?
        }
        let now = self.file_time();
        let n = self.sys.world.files.get_mut(id).ok_or(No::Entry)?;
        (n.times[1], n.times[2]) = (now, now);
        match &mut n.kind {
            Kind::File(Data::Object { id, len: l }) => {
                *l = len;
                let id = *id;
                self.cpu.object_resize(id, len)
            }
            Kind::File(d) if len == 0 => *d = Default::default(),
            Kind::File(d) => d.resize(len),
            _ => return Err(No::Invalid),
        }
        Ok(())
    }

    pub fn with_os<T>(&mut self, f: impl FnOnce(&mut Os, &mut Machine) -> T) -> T {
        let mut os = std::mem::replace(&mut self.sys.os, Os::Bare);
        let r = f(&mut os, self);
        self.sys.os = os;
        r
    }

    pub fn run(&mut self, limit: u64) -> Stop {
        self.go::<()>(limit, None)
    }

    pub fn run_watched<O: Watcher>(&mut self, limit: u64, obs: &mut O) -> Stop {
        self.flows = Some(vec![]);
        let r = self.go(limit, Some(obs));
        self.flows = None;
        r
    }

    fn go<O: Watcher>(&mut self, limit: u64, mut obs: Option<&mut O>) -> Stop {
        let mut pass = std::mem::replace(&mut self.pass, true);
        loop {
            if self.sys.ended.is_some() {
                return Stop::Ended;
            }
            // a system call touched watched memory
            if let Some((at, write)) = self.cpu.watch_hit.take() {
                return Stop::Watch { at, write };
            }
            if std::mem::take(&mut self.wanted) {
                return Stop::Event;
            }
            if std::mem::take(&mut self.cpu.mem.full) {
                return Stop::Full { what: Limit::Memory, before: false };
            }
            if std::mem::take(&mut self.sys.world.files.full) {
                return Stop::Full { what: Limit::Disk, before: false };
            }
            if self.thread().wait.is_some()
                || self.thread().dead
                || self.cpu.icount >= self.sys.turn_end
                || self.cpu.tsc() >= self.sys.wake
            {
                self.look(obs.is_some() && O::SEES);
                let r = self.pick();
                self.tell(&mut obs);
                if let Err(why) = r {
                    return why;
                }
                continue;
            }
            if self.cpu.icount >= limit {
                return Stop::Limit;
            }
            if self.cpu.ask.load(std::sync::atomic::Ordering::Relaxed) {
                return Stop::Asked;
            }
            let mut to = limit.min(self.sys.turn_end);
            let asks = !self.sys.gave.is_empty() || self.sys.held != (false, 0);
            if asks {
                self.cpu.outside.answers.clone_from(&self.sys.gave);
                self.cpu.outside.hold(self.sys.held);
                to = self.cpu.icount + 1
            }
            self.cpu.outside.msrs = !self.own.is_empty() && ["rdmsr", "wrmsr"].iter().any(|n| self.own.contains(*n));
            self.cpu.wake = self.sys.wake;
            let listen = match &self.sys.os {
                Os::Windows(w) => w.listens(self),
                _ => self.sys.system.as_ref().is_some_and(|s| s.waits()),
            };
            self.cpu.listen = listen;
            self.cpu.pass = pass;
            pass = false;
            let exit = match &mut obs {
                None => self.cpu.run(to),
                Some(o) => self.cpu.run_observed(to, *o),
            };
            if listen && !self.cpu.listen {
                self.sys.turn_end = self.cpu.icount
            }
            if let Exit::Fault(Fault::Outside(w)) = exit {
                self.sys.gave = std::mem::take(&mut self.cpu.outside.answers);
                self.sys.held = self.cpu.outside.held();
                let asked = match &self.sys.os {
                    Os::Windows(k) if k.ke.is_some() => {
                        self.with_os(
                            |os, m| if let Os::Windows(k) = os { Arc::make_mut(k).kernel_wish(m, w) } else { None },
                        )
                    }
                    _ => crate::bare::wish(self, w),
                };
                if let Some(u) = asked {
                    return Stop::Unknown(Box::new(u));
                }
                self.tell(&mut obs);
                pass = true;
                if std::mem::take(&mut self.wanted) {
                    return Stop::Event;
                }
                continue;
            }
            if asks {
                self.cpu.outside.answers.clear();
                self.sys.gave.clear();
                self.sys.held = (false, 0)
            }
            // a debug register watches the same address: the exception of the program comes first
            let (watch, exit) = match exit {
                Exit::Watch { at, write } if self.cpu.trapped != 0 => (Some(Stop::Watch { at, write }), Exit::Step),
                e => (None, e),
            };
            match exit {
                Exit::Limit => {}
                Exit::Break => return Stop::Break,
                Exit::Watch { at, write } => return Stop::Watch { at, write },
                Exit::Asked => return Stop::Asked,
                Exit::Unknown => return Stop::Unknown(Box::new(self.unknown_instruction())),
                Exit::Door => {
                    if !self.own.is_empty() && self.sys.answer.is_none() && !std::mem::take(&mut self.skip_own) {
                        let call = self.with_os(|os, m| os.asked(m, &exit));
                        if let Some(u) = call.filter(|u| self.own.contains(&u.name)) {
                            return Stop::Unknown(Box::new(u));
                        }
                    }
                    self.look(obs.is_some() && O::SEES);
                    let r = self.with_os(|os, m| os.happened(m, exit));
                    self.tell(&mut obs);
                    pass = true;
                    match r {
                        Reply::Done => {}
                        Reply::Wait(w) => {
                            let c = self.sys.cur;
                            self.sys.threads[c].wait = Some(w)
                        }
                        Reply::Unknown(u) => return Stop::Unknown(u),
                    }
                }
                Exit::Fault(Fault::Page { why: Why::Limit, .. }) => {
                    self.cpu.mem.full = false;
                    if !self.recount() {
                        return Stop::Full { what: Limit::Memory, before: true };
                    }
                    pass = true
                }
                Exit::Fault(_) | Exit::Step | Exit::Syscall | Exit::Sysenter | Exit::Int(_) | Exit::Halt => {
                    if let Exit::Fault(_) = exit {
                        // a fault counts as one step, so that the state before it and the start of
                        // its handler have different numbers
                        self.cpu.icount += 1;
                    }
                    if !self.own.is_empty() && self.sys.answer.is_none() && !std::mem::take(&mut self.skip_own) {
                        let call = self.with_os(|os, m| os.asked(m, &exit));
                        if let Some(u) = call.filter(|u| self.own.contains(&u.name)) {
                            self.undo(&exit);
                            return Stop::Unknown(Box::new(u));
                        }
                    }
                    self.look(obs.is_some() && O::SEES);
                    let r = self.with_os(|os, m| os.happened(m, exit));
                    self.tell(&mut obs);
                    match r {
                        Reply::Done => {}
                        Reply::Wait(w) => {
                            let c = self.sys.cur;
                            self.sys.threads[c].wait = Some(w)
                        }
                        Reply::Unknown(u) => {
                            self.undo(&exit);
                            return Stop::Unknown(u);
                        }
                    }
                    match exit {
                        Exit::Syscall | Exit::Sysenter | Exit::Int(0x2e | 0x80) => self.cpu.spend(150, 63),
                        _ => self.cpu.spend(2300, 1023),
                    }
                }
            }
            if let Some(w) = watch {
                return w;
            }
        }
    }

    fn undo(&mut self, e: &Exit) {
        self.cpu.icount -= 1;
        if !matches!(e, Exit::Fault(_)) {
            let [pc, rcx, r11] = self.cpu.sys_old;
            self.cpu.regs.pc = pc;
            (self.cpu.regs.r[1], self.cpu.regs.r[11]) = (rcx, r11);
        }
    }

    fn look(&mut self, yes: bool) {
        if yes {
            self.cpu.seen = Some(vec![])
        }
    }

    fn tell<O: Watcher>(&mut self, obs: &mut Option<&mut O>) {
        if let Some(o) = obs {
            let seen = self.cpu.seen.take().unwrap_or_default();
            let flows = std::mem::take(self.flows.get_or_insert_default());
            o.system(self, &seen, &flows);
        }
    }

    fn unknown_instruction(&mut self) -> Unknown {
        let mut b = [0u8; 15];
        let pc = self.cpu.regs.pc;
        if self.cpu.regs.arch != pretend_core::arch::Arch::X86 {
            let mut b = [0u8; 24];
            let n = self.cpu.peek(self.cpu.regs.arch.code_at(pc), &mut b);
            let (r, feat) = (&self.cpu.regs, self.cpu.profile.feat);
            let known = pretend_text::read(r, feat, pc, &b[..n]).map(|i| (i.text, i.len));
            let (name, len) = known
                .or_else(|| Some((pretend_text::foreign(r, pc, &b[..n])?, pretend_text::step(r))))
                .unwrap_or(("an unknown instruction".into(), pretend_text::step(r)));
            let hex: Vec<String> = b[..len.min(n)].iter().map(|x| format!("{x:02x}")).collect();
            return Unknown {
                kind: "instruction",
                name,
                nr: 0,
                args: vec![],
                note: format!("bytes {}", hex.join(" ")),
            };
        }
        let n = self.cpu.fetch(pc, &mut b).unwrap_or(0);
        let i = iced_x86::Decoder::with_ip(self.cpu.regs.bits, &b[..n], pc, 0).decode();
        let mut s = String::new();
        iced_x86::Formatter::format(&mut iced_x86::NasmFormatter::new(), &i, &mut s);
        let hex: Vec<String> = b[..i.len()].iter().map(|x| format!("{x:02x}")).collect();
        Unknown { kind: "instruction", name: s, nr: 0, args: vec![], note: format!("bytes {}", hex.join(" ")) }
    }
}

impl Machine {
    pub fn input_came(&mut self) {
        let mut os = std::mem::replace(&mut self.sys.os, Os::Bare);
        if let Os::Windows(w) = &mut os {
            crate::windows::typed::keys_changed(Arc::make_mut(w), self, 1)
        }
        self.sys.os = os
    }
}

impl Os {
    /// Handles a system call or fault. `pc` is behind the instruction for calls and at it for
    /// faults.
    pub fn happened(&mut self, m: &mut Machine, e: Exit) -> Reply {
        match self {
            Os::Linux(l) => Arc::make_mut(l).happened(m, e),
            Os::Windows(w) => Arc::make_mut(w).happened(m, e),
            Os::Raw(r) => crate::bare::happened(r, m, e),
            Os::Bare => {
                let text = match e {
                    Exit::Fault(f) => fault_text(&f),
                    e => format!("{e:?} without a system"),
                };
                let at = match e {
                    Exit::Fault(Fault::Page { at, .. }) => Some(at),
                    _ => None,
                };
                let crash = Crash { what: "fault".into(), pc: m.cpu.regs.at(), at, text: text.clone() };
                m.end(-1, text, Some(crash));
                Reply::Done
            }
        }
    }

    fn asked(&mut self, m: &mut Machine, e: &Exit) -> Option<Unknown> {
        match self {
            Os::Linux(l) => l.asked(m, e),
            Os::Windows(w) => w.asked(m, e),
            Os::Raw(_) => crate::bare::asked(m, e).map(|u| Unknown { note: "answered by a rule".into(), ..u }),
            Os::Bare => None,
        }
    }

    fn ready(&mut self, m: &mut Machine, i: usize) -> bool {
        match self {
            Os::Linux(l) => Arc::make_mut(l).ready(m, i),
            Os::Windows(w) => Arc::make_mut(w).ready(m, i),
            Os::Raw(_) => crate::bare::wakes(m),
            Os::Bare => false,
        }
    }

    fn resume(&mut self, m: &mut Machine, late: bool) -> Reply {
        match self {
            Os::Linux(l) => Arc::make_mut(l).resume(m, late),
            Os::Windows(w) => Arc::make_mut(w).resume(m, late),
            Os::Bare | Os::Raw(_) => Reply::Done,
        }
    }

    fn before_run(&mut self, m: &mut Machine) {
        match self {
            Os::Linux(l) => Arc::make_mut(l).before_run(m),
            Os::Windows(w) => Arc::make_mut(w).before_run(m),
            Os::Raw(_) => crate::bare::lines(m),
            Os::Bare => {}
        }
    }

    fn nobody(&mut self, m: &mut Machine) -> bool {
        match self {
            Os::Linux(l) => l.nobody(m),
            Os::Windows(w) => w.nobody(m),
            _ => false,
        }
    }

    pub(crate) fn called(
        &mut self,
        m: &mut Machine,
        conn: u32,
        from: SocketAddr,
        to: SocketAddr,
    ) -> Result<(), String> {
        match self {
            Os::Linux(l) => Arc::make_mut(l).called(m, conn, from, to),
            Os::Windows(w) => Arc::make_mut(w).called(m, conn, from, to),
            Os::Bare | Os::Raw(_) => Err(crate::net::no_listener(to.port(), vec![])),
        }
    }

    pub(crate) fn packet(&mut self, m: &mut Machine, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        match self {
            Os::Linux(l) => _ = Arc::make_mut(l).arrives(m, from, to, data, [0; 3]),
            Os::Windows(w) => _ = Arc::make_mut(w).arrives(m, from, to, data.to_vec()),
            Os::Bare | Os::Raw(_) => {}
        }
    }

    fn next_timer(&mut self, m: &mut Machine) -> Option<u64> {
        match self {
            Os::Linux(l) => l.next_timer(m),
            Os::Windows(w) => w.next_timer(m),
            Os::Bare | Os::Raw(_) => None,
        }
    }

    fn timers(&mut self, m: &mut Machine) {
        if self.next_timer(m).is_some_and(|t| t <= m.now()) {
            match self {
                Os::Linux(l) => Arc::make_mut(l).timers(m),
                Os::Windows(w) => Arc::make_mut(w).timers(m),
                Os::Bare | Os::Raw(_) => {}
            }
        }
    }
}

pub fn outside_text(w: &pretend_core::outside::Wish) -> String {
    use pretend_core::outside::Wish::*;
    match w {
        Read { at, len } => format!("read {len} bytes from a device at {at:#x}, which is not emulated"),
        Write { at, len, value } => {
            format!("wrote {value:#x} ({len} bytes) to a device at {at:#x}, which is not emulated")
        }
        In { port, len } => format!("read {len} bytes from port {port:#x}, which has no emulated device"),
        Out { port, len, value } => {
            format!("wrote {value:#x} ({len} bytes) to port {port:#x}, which has no emulated device")
        }
        Msr { nr, .. } => format!("accessed processor register {nr:#x}, which has no known value"),
        Space { table } => format!("switched to an unknown page table at {table:#x}"),
        Page { at, .. } => format!("the location of the page at {at:#x} is unknown"),
        Tell { at, .. } => format!("accessed memory at {at:#x}"),
        Look => "accessed watched memory".into(),
    }
}

pub fn fault_text(f: &Fault) -> String {
    use pretend_core::cpu::Access;
    use pretend_core::mem::Why;
    match f {
        Fault::Page { at, access, why } => {
            let does = match access {
                Access::Read => "read",
                Access::Write => "write",
                Access::Run => "run code",
            };
            let why = match why {
                Why::Unmapped => "nothing is mapped there",
                Why::Denied => "not allowed there",
                Why::Guard => "guard page",
                Why::NonCanonical => "not a valid address",
                Why::Limit => "memory limit reached",
                Why::PastEnd => "beyond the end of the mapped file",
                Why::Missing => "the page tables have no entry for it",
                Why::Refused => "the page tables deny it",
                Why::Device => "a device is mapped there",
            };
            format!("could not {does} at {at:#x}: {why}")
        }
        Fault::Protection => "general protection fault".into(),
        Fault::Divide => "division by zero or overflow".into(),
        Fault::Invalid => "invalid instruction".into(),
        Fault::X87 | Fault::Simd => "floating point exception".into(),
        Fault::Overflow => "overflow trap".into(),
        Fault::Bound => "bound check failed".into(),
        Fault::Align => "misaligned access".into(),
        Fault::Trap(n) if *n > 0xffff => format!("trap {} with error code {:#x}", n & 0xffff, n >> 16),
        Fault::Trap(n) => format!("trap {n}"),
        Fault::Outside(w) => outside_text(w),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_core::mem::{R, W};

    #[test]
    fn an_event_ends_with_the_run_it_belongs_to() {
        let mut m = Machine::new(Mem::new(), Os::Bare, World::new(false));
        let start = m.snap();
        let fault = || What::Fault { name: "SIGSEGV".into(), at: 0, handled: false };
        m.want = Some(Arc::new(|e| matches!(e.what, What::Fault { .. })));
        m.event(fault());
        assert!(matches!(m.run(0), Stop::Event));
        // a program that dies of a fault has ended before the event is looked at
        m.event(fault());
        m.restore(&start);
        assert!(matches!(m.run(0), Stop::Limit))
    }

    #[test]
    fn a_thread_in_an_ended_process_leaves_the_memory_of_the_others_alone() {
        const AT: u64 = 0x10_0000;
        let memory = || {
            let mut mem = Mem::new();
            (mem.wide, mem.guarded) = (true, true);
            mem.map_zero(AT, PAGE, R | W);
            mem
        };
        let mut m = Machine::new(memory(), Os::Bare, World::new(true));
        m.cpu.poke(AT, &[1]);
        for space in [2, 3] {
            m.add_memory(space, memory());
            m.in_space(space, |m| m.cpu.poke(AT, &[space as u8]));
            m.add_thread(space, space, Regs::default());
            m.sys.threads.last_mut().unwrap().space = space
        }
        // the second thread belongs to the first process and is attached to the one that ends
        m.sys.threads[1].pid = 1;
        m.drop_memory(2);
        let seen = [1, 2, 0, 1, 2].map(|to| {
            m.switch(to);
            let mut b = [0];
            (m.cpu.peek(AT, &mut b) == 1).then_some(b[0])
        });
        assert_eq!(seen, [None, Some(3), Some(1), None, Some(3)])
    }
}
