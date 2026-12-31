//! What happened when a function ran: snapshots of its first calls in the run and in other branches, and one of
//! these calls followed instruction by instruction in a copy of the machine.

use super::check::RECORDED;
use super::lift::Lift;
use super::results::After;
use super::scene::{within, Scene};
use super::used::{has_told, other_code};
use super::world::units;
use crate::names;
use crate::session::{Res, Session};
use crate::timeline::{Branch, Moment, Until};
use pretend_core::code::Block;
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::{Flow, Op, Term};
use pretend_core::mem::X;
use pretend_core::Cpu;
use pretend_os::machine::{Stop, Watcher};
use pretend_os::Snap;
use pretend_recover::Area;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

const MOST_STEPS: u64 = 60_000_000;
const MOST_UNITS: usize = 1 << 20;
const MOST_GONE: usize = 64;
/// Other branches that are looked through, and their instructions together.
const MOST_BRANCHES: usize = 16;
const MOST_ELSEWHERE: u64 = 500_000_000;
/// Calls of a function that are kept of each of them, and that are compared even if the run alone has enough.
const FEW: usize = 4;
/// Instructions of a call in another branch that are followed.
const FEWER_STEPS: u64 = 10_000_000;
/// Bytes of a function that have to be the same for its calls to count.
const MOST_BODY: u64 = 1 << 16;

/// A moment at which a function was called.
#[derive(Clone)]
pub struct Arrival {
    pub at: Moment,
    pub snap: Arc<Snap>,
    /// What is known there, if it is in another branch than the function.
    pub scene: Option<Arc<Scene>>,
}

/// What a branch has besides the run: its number, and its moments from the first to the last one.
pub type Rest = (u32, u64, u64);

#[derive(Default)]
pub struct Arrivals {
    /// The calls in the run.
    pub all: BTreeMap<u64, Vec<Arrival>>,
    /// Addresses that were looked for, with how many calls were wanted.
    pub looked: BTreeMap<u64, usize>,
    pub others: BTreeMap<Rest, Elsewhere>,
    /// For each function a call in another branch that ran other code, and the first instruction that differs.
    pub patched: BTreeMap<u64, (Moment, u64)>,
    /// The calls that each function was compared with, by the branch in which they ran.
    pub compared: BTreeMap<u64, Vec<Moment>>,
}

/// The same for the rest of another branch.
#[derive(Default)]
pub struct Elsewhere {
    pub all: BTreeMap<u64, Vec<Arrival>>,
    looked: BTreeSet<u64>,
    end: Option<End>,
}

/// The last moment of a branch, and whether the program itself had begun by then.
#[derive(Clone)]
pub struct End {
    pub snap: Arc<Snap>,
    pub begun: bool,
}

/// The scene that calls in another branch are looked for in, and those with the code that came in that branch.
struct Homes {
    scene: Arc<Scene>,
    more: Vec<(Vec<(u64, u64)>, Arc<Scene>)>,
}

/// One call of a function, from its first instruction until it came back.
#[derive(Default, Debug)]
pub struct Trail {
    pub steps: u64,
    /// Instructions outside of the code of the program and its libraries.
    pub hidden: u64,
    pub came_back: bool,
    /// Units of 8 bytes in hidden memory that hidden code wrote.
    pub wrote: BTreeSet<u64>,
    /// Units of hidden memory that other code used.
    pub shared: BTreeSet<u64>,
    pub went: BTreeMap<u64, BTreeSet<u64>>,
    /// The jump that it came back with, and the place in the caller that this led to.
    pub back: Option<(u64, u64)>,
    pub pops: BTreeMap<u64, u32>,
    /// Functions that were called and went on somewhere else than behind the call.
    pub lost: BTreeSet<u64>,
    /// Where hidden code was entered.
    pub entered: Option<u64>,
    /// What the caller did with the registers after the call.
    pub after: Option<After>,
}

struct Follow<'a> {
    s: &'a Scene,
    first: u64,
    t: Trail,
    fs: u64,
    back: u64,
    sp: u64,
    own: Area,
    mine: bool,
    /// No number was on the x87 stack at the start.
    empty: bool,
    /// The last instruction was a call.
    called: bool,
    /// Calls that did not come back yet: stack pointer, return address, function.
    calls: Vec<(u64, u64, u64)>,
}

/// A thread is recognized by the memory it has for itself, which an observer can read.
pub fn thread_of(c: &Cpu) -> u64 {
    use pretend_core::cpu::reg;
    c.regs.r[reg::FSB as usize] ^ c.regs.r[reg::GSB as usize].rotate_left(1)
}

pub fn word_at(c: &mut Cpu, at: u64) -> u64 {
    let n = if c.regs.bits == 64 { 8 } else { 4 };
    let mut b = [0; 8];
    c.peek(at, &mut b[..n]);
    u64::from_le_bytes(b)
}

impl Observer for Follow<'_> {
    fn insn(&mut self, c: &mut Cpu, b: &Block, n: usize) -> bool {
        if n == 0 {
            // the system below a program with 32 bits has code with 64 bits and a stack of its own
            self.mine = thread_of(c) == self.fs && c.regs.bits == self.s.bits;
            if self.mine && self.t.after.is_none() {
                self.own = self.s.area(b.pc);
                let sp = c.regs.sp();
                let word = c.regs.word() as u64;
                let done = b.pc == self.back && sp > self.sp;
                while self.calls.last().is_some_and(|x| sp > x.0) {
                    let (at, back, f) = self.calls.pop().unwrap();
                    if self.t.pops.len() + self.t.lost.len() > MOST_UNITS {
                        continue;
                    }
                    if back == b.pc {
                        self.t.pops.insert(f, (sp - at - word).min(1 << 16) as u32);
                    } else if f != self.first {
                        self.t.lost.insert(f);
                    }
                }
                if done {
                    self.t.came_back = true;
                    self.t.after = Some(After::new(self.s, self.empty && c.regs.x87.used != 0));
                    return !self.goes_on(c, b.pc);
                }
                if (std::mem::take(&mut self.called) || self.s.is_start(b.pc)) && self.calls.len() < 1 << 16 {
                    let back = word_at(c, sp);
                    self.calls.push((sp, back, b.pc))
                }
                if self.own == Area::Hidden && self.t.entered.is_none() {
                    self.t.entered = Some(b.pc)
                }
            }
        }
        if let Some(a) = &self.t.after {
            // the caller may wait for other threads
            return a.is_late(c) || self.mine && !self.goes_on(c, b.insn_pc(n));
        }
        self.t.steps += 1;
        self.t.hidden += (self.mine && self.own == Area::Hidden) as u64;
        false
    }

    fn after(&mut self, _: &mut Cpu, _: &Op, seen: &[Seen]) {
        if self.t.after.is_some() {
            return;
        }
        for x in seen {
            if !within(&self.s.hidden, x.at) || self.t.wrote.len() + self.t.shared.len() > MOST_UNITS {
                continue;
            }
            if !self.mine || self.own != Area::Hidden {
                self.t.shared.extend(units(x.at, x.len as usize))
            } else if x.write {
                self.t.wrote.extend(units(x.at, x.len as usize))
            }
        }
    }

    fn end(&mut self, c: &mut Cpu, b: &Block) {
        if !self.mine || self.t.after.is_some() {
            return;
        }
        self.called = b.flow == Flow::Call;
        if self.own == Area::Library {
            return;
        }
        if let Term::Reg(r) = b.term {
            let (from, to) = (b.last_pc(), c.regs.r[r as usize]);
            let l = self.t.went.entry(from).or_default();
            if l.len() < MOST_GONE {
                l.insert(to);
            }
            if to == self.back && c.regs.sp() > self.sp {
                self.t.back = Some((from, to))
            }
        }
    }
}

impl Follow<'_> {
    fn goes_on(&mut self, c: &mut Cpu, at: u64) -> bool {
        self.t.after.as_mut().is_some_and(|a| a.step(self.s, c, at))
    }
}

impl Watcher for Follow<'_> {}

impl Session {
    /// The end of the run that a moment belongs to. Calls made by hand at its end continue it.
    pub(super) fn end_of_run(&self, at: Moment) -> Moment {
        let tip = self.line.branch(at.branch).tip();
        let last = self.called.filter(|c| c.0 == tip && self.line.branches.contains_key(&c.1.branch));
        last.map_or(tip, |c| c.1)
    }

    /// The first calls of every given function, in one pass over the run.
    pub(super) fn arrivals(&mut self, at: Moment, wanted: &[u64], most: usize) -> Res<()> {
        let tip = self.end_of_run(at);
        if self.clean.seen_key != Some(tip) {
            self.clean.seen_key = Some(tip);
            // what was compared stays, like the result of it
            let seen = &mut self.clean.seen;
            (seen.all, seen.looked) = Default::default();
            self.clean.trails.clear();
        }
        let looked = &self.clean.seen.looked;
        let new: Vec<u64> = wanted
            .iter()
            .copied()
            .filter(|a| looked.get(a).is_none_or(|n| *n < most))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if new.is_empty() || tip.at == 0 {
            return Ok(());
        }
        let back = self.here_now();
        let r = self.aside(|s| s.look_for(Moment { at: 0, ..tip }, true, &new, most, None));
        self.goto(back)?;
        let (found, whole) = r?;
        for (a, l) in found {
            self.clean.seen.all.insert(a, l);
        }
        if whole {
            self.clean.seen.looked.extend(new.iter().map(|a| (*a, most)))
        }
        Ok(())
    }

    /// The calls from a moment to the end of its branch, and whether nothing ended the search before. With `is_start`
    /// one that begins at this moment counts too.
    fn look_for(
        &mut self,
        mut from: Moment,
        mut is_start: bool,
        wanted: &[u64],
        most: usize,
        mut homes: Option<&mut Homes>,
    ) -> Res<(BTreeMap<u64, Vec<Arrival>>, bool)> {
        let mut out: BTreeMap<u64, Vec<Arrival>> = BTreeMap::new();
        let mut left: HashSet<u64> = wanted.iter().copied().collect();
        let whole = self.part(|s| {
            while !left.is_empty() {
                s.goto(from)?;
                // a search does not count the place where it begins
                let is_here = std::mem::take(&mut is_start) && left.contains(&s.m.cpu.regs.at());
                let found = match is_here {
                    true => Some(from),
                    false => s.search(from, &Until { addrs: left.clone(), ..Until::default() })?,
                };
                let Some(m) = found else { break };
                let pc = s.m.cpu.regs.at();
                // the kernel is the same in every process
                if left.contains(&pc) && (pc >> 63 != 0 || s.m.pid() == s.program()) {
                    let scene = homes.as_mut().map(|h| s.scene_there(m, h));
                    let l = out.entry(pc).or_default();
                    l.push(Arrival { at: m, snap: Arc::new(s.m.snap()), scene });
                    if l.len() >= most {
                        left.remove(&pc);
                    }
                }
                if m == from && !is_here {
                    // the same place again without progress
                    left.remove(&pc);
                }
                from = m;
                if s.is_changed_at(m) {
                    // registers or memory were changed at the start of the function, which makes it another call
                    from.at += 1;
                    is_start = true
                }
            }
            Ok(())
        })?;
        Ok((out, whole.is_some()))
    }

    /// Whether something was changed from outside at a moment. The next one has the change.
    fn is_changed_at(&self, m: Moment) -> bool {
        let mut b = self.line.branch(m.branch);
        while let Some(f) = b.from.filter(|f| m.at < f.at) {
            b = self.line.branch(f.branch)
        }
        b.steps.binary_search_by_key(&m.at, |s| s.at).is_ok()
    }

    /// The scene of a call in another branch, where the machine is now.
    fn scene_there(&mut self, at: Moment, h: &mut Homes) -> Arc<Scene> {
        let regions = self.m.cpu.mem.regions().filter(|g| g.prot & X != 0 && h.scene.area(g.start) == Area::None);
        let new: Vec<(u64, u64)> = regions.map(|g| (g.start, g.end)).collect();
        if new.is_empty() {
            return h.scene.clone();
        }
        if let Some(x) = h.more.iter().find(|x| x.0 == new) {
            return x.1.clone();
        }
        let (mods, fresh) = (names::modules(&self.m), self.line.branch(at.branch).fresh.clone());
        // another process can have code of its own at the same address
        let space = self.m.thread().space;
        let is_new = |g: &(u64, u64)| {
            fresh.list.iter().any(|p| (p.space == 0 || p.space == space) && (g.0..g.1).contains(&p.at))
        };
        let is_library = |g: &(u64, u64)| mods.iter().any(|x| x.has(g.0)) || !is_new(g);
        let more: Vec<(u64, u64, Area)> =
            new.iter().map(|g| (g.0, g.1, if is_library(g) { Area::Library } else { Area::Hidden })).collect();
        let exports = self.exports();
        let made = Arc::new(h.scene.with_code((at, self.m.cpu.mem.clone()), &more, exports));
        h.more.push((new, made.clone()));
        made
    }

    /// The branches of the run that a moment belongs to, and up to where each of them does.
    fn run_of(&self, at: Moment) -> BTreeMap<u32, u64> {
        let (mut run, mut up) = (BTreeMap::new(), Some(self.end_of_run(at)));
        while let Some(m) = up {
            run.insert(m.branch, m.at);
            up = self.line.branch(m.branch).from
        }
        run
    }

    /// What other branches have besides the run that a moment belongs to, the newest first, and how many of them are
    /// not looked at because it would be too much.
    pub(super) fn rests(&self, at: Moment) -> (Vec<Rest>, usize) {
        let run = self.run_of(at);
        // a branch begins with what is changed there
        let rest = |b: &Branch| match run.get(&b.id) {
            Some(to) => (*to < b.end).then_some((b.id, *to, b.end)),
            None => (b.first() < b.end).then_some((b.id, b.first() + 1, b.end)),
        };
        let all: Vec<Rest> = self.line.branches.values().rev().filter_map(rest).collect();
        let (many, mut left) = (all.len(), MOST_ELSEWHERE);
        let fits = |r: &Rest| {
            let long = r.2 - r.1;
            let fits = long <= left;
            left -= if fits { long } else { 0 };
            fits
        };
        let some: Vec<Rest> = all.into_iter().filter(fits).take(MOST_BRANCHES).collect();
        let more = many - some.len();
        (some, more)
    }

    /// Looks for calls of functions in other branches as well. Returns those that were looked through.
    pub(super) fn arrivals_elsewhere(&mut self, scene: &Arc<Scene>, wanted: &[u64]) -> Res<Vec<Rest>> {
        let (list, run) = (self.rests(scene.at).0, self.run_of(scene.at));
        self.clean.seen.others.retain(|r, _| list.contains(r));
        let mut homes = Homes { scene: scene.clone(), more: vec![] };
        for r in &list {
            let known = self.clean.seen.others.entry(*r).or_default();
            let new: Vec<u64> = wanted.iter().copied().filter(|a| !known.looked.contains(a)).collect();
            if new.is_empty() {
                continue;
            }
            let (back, from) = (self.here_now(), Moment { branch: r.0, at: r.1 });
            let is_start = !run.contains_key(&r.0);
            let found = self.aside(|s| s.look_for(from, is_start, &new, FEW, Some(&mut homes)));
            self.goto(back)?;
            // one that cannot be replayed shows nothing
            let (all, whole) = match found {
                Err(e) if self.brake.on() => return Err(e),
                found => found.unwrap_or((BTreeMap::new(), true)),
            };
            let known = self.clean.seen.others.entry(*r).or_default();
            known.all.extend(all);
            if whole {
                known.looked.extend(new)
            }
        }
        Ok(list)
    }

    /// The calls of a function that were found in other branches, one of each branch first.
    pub(super) fn calls_elsewhere(&self, at: u64) -> Vec<Arrival> {
        let of = |r: &Elsewhere, k: usize| r.all.get(&at).and_then(|l| l.get(k)).cloned();
        let others = &self.clean.seen.others;
        (0..FEW).flat_map(|k| others.values().rev().filter_map(move |r| of(r, k))).collect()
    }

    /// The calls that a function is compared with: those of its run, and of other branches that ran the same code.
    pub(super) fn recorded(&mut self, l: &Lift) -> Res<Vec<Arrival>> {
        self.arrivals(l.scene.at, &[l.at], RECORDED + 1)?;
        self.arrivals_elsewhere(&l.scene, &[l.at])?;
        let (mut others, mut patched) = (vec![], None);
        for a in self.calls_elsewhere(l.at).into_iter().filter(|a| has_told(l, &a.snap.mem)) {
            let Some(at) = other_code(l, &a.snap.mem) else {
                others.push(a);
                continue;
            };
            // hidden code may only be there once it ran
            match self.last_of(&l.scene, a.at.branch)? {
                Some(e) if other_code(l, &e.snap.mem).is_none() => others.push(a),
                _ => patched = Some((self.home(a.at), at)),
            }
        }
        let own = self.clean.seen.all.get(&l.at).cloned().unwrap_or_default();
        let all = mixed(own, others);
        let compared = all.iter().take(RECORDED).map(|a| self.home(a.at)).collect();
        let seen = &mut self.clean.seen;
        seen.compared.insert(l.at, compared);
        seen.patched.remove(&l.at);
        seen.patched.extend(patched.map(|p| (l.at, p)));
        Ok(all)
    }

    /// The branches with these moments that are not in the run that another moment belongs to, the newest first.
    pub(super) fn apart_from(&self, at: Moment, all: &[Moment]) -> Vec<u32> {
        let run = self.run_of(at);
        let is_apart = |m: &&Moment| run.get(&m.branch).is_none_or(|to| m.at > *to);
        let list: BTreeSet<u32> = all.iter().filter(is_apart).map(|m| m.branch).collect();
        list.into_iter().rev().collect()
    }

    /// The end of another branch, if it can be reached.
    pub(super) fn last_of(&mut self, scene: &Scene, branch: u32) -> Res<Option<End>> {
        let known = self.clean.seen.others.iter().find(|r| r.0 .0 == branch).map(|r| (*r.0, r.1.end.clone()));
        let (rest, end) = match known {
            Some((_, Some(e))) => return Ok(Some(e)),
            Some((r, None)) => (r, Moment { branch, at: r.2 }),
            None => return Ok(None),
        };
        let back = self.here_now();
        let found = self.aside(|s| -> Res<End> {
            s.goto_in(s.program(), end)?;
            let snap = Arc::new(s.m.snap());
            let same = s.shared_with(scene.at, branch);
            let begun = same >= scene.began.at
                || match scene.began.main {
                    Some(main) => s.arrival_since(Moment { branch, at: same }, main)?.is_some(),
                    None => false,
                };
            Ok(End { snap, begun })
        });
        self.goto(back)?;
        match found {
            Err(e) if self.brake.on() => Err(e),
            Err(_) => Ok(None),
            Ok(e) => {
                self.clean.seen.others.entry(rest).or_default().end = Some(e.clone());
                Ok(Some(e))
            }
        }
    }

    /// Up to which moment a branch is the same as the run of another moment.
    fn shared_with(&self, at: Moment, branch: u32) -> u64 {
        let (run, mut m) = (self.run_of(at), self.line.branch(branch).tip());
        loop {
            if let Some(n) = run.get(&m.branch) {
                return m.at.min(*n);
            }
            match self.line.branch(m.branch).from {
                Some(f) => m = f,
                None => return 0,
            }
        }
    }

    /// Follows one call in a copy of the machine.
    pub(super) fn trail_of(&mut self, scene: &Arc<Scene>, a: &Arrival) -> Res<Arc<Trail>> {
        let (scene, most) = a.scene.as_ref().map_or((scene, MOST_STEPS), |s| (s, FEWER_STEPS));
        let own = Arc::downgrade(scene);
        if let Some(t) = self.clean.trails.get(&a.at).filter(|t| t.0.ptr_eq(&own)) {
            return Ok(t.1.clone());
        }
        let t = Arc::new(self.trail_from(scene, &a.snap, most)?);
        self.clean.trails.insert(a.at, (own, t.clone()));
        Ok(t)
    }

    /// The same for a call that nobody made. No caller goes on behind it, so it says nothing about results.
    pub(super) fn trail_alone(&self, scene: &Scene, snap: &Snap, most: u64) -> Res<Trail> {
        Ok(Trail { after: None, ..self.trail_from(scene, snap, most)? })
    }

    fn trail_from(&self, scene: &Scene, snap: &Snap, most: u64) -> Res<Trail> {
        let mut m = crate::acts::machine(snap, false, &self.brake);
        m.images = self.m.images.clone();
        let sp = m.cpu.regs.sp();
        let back = word_at(&mut m.cpu, sp);
        let mut f = Follow {
            first: m.cpu.regs.at(),
            s: scene,
            t: Trail::default(),
            fs: thread_of(&m.cpu),
            back,
            sp,
            own: Area::None,
            mine: true,
            empty: m.cpu.regs.x87.used == 0,
            called: false,
            calls: vec![],
        };
        let limit = m.cpu.icount.saturating_add(most);
        loop {
            m.pass = true;
            match m.run_watched(limit, &mut f) {
                Stop::Break | Stop::Event | Stop::Watch { .. } => {}
                Stop::Ticks(_) => {}
                _ => break,
            }
        }
        self.brake.check()?;
        Ok(f.t)
    }
}

/// Whether the function that is called has the same bytes as where it is recovered.
pub(super) fn is_same_body(s: &Scene, a: &Arrival) -> bool {
    let at = a.snap.regs.at();
    let len = s.end_of(at).map_or(16, |e| (e - at).min(MOST_BODY)) as usize;
    let (mut old, mut new) = (vec![0; len], vec![0; len]);
    let n = s.mem.peek(at, &mut old);
    n > 0 && a.snap.mem.peek(at, &mut new) == n && old == new
}

/// The first calls of the run with some of other branches between them, so that both are there if only a few of them
/// can be compared.
fn mixed(own: Vec<Arrival>, others: Vec<Arrival>) -> Vec<Arrival> {
    let most = RECORDED + 1;
    let room = most.saturating_sub(own.len()).max(FEW);
    let (mut own, mut others) = (own.into_iter(), others.into_iter().take(room));
    let mut all: Vec<Arrival> = (0..FEW).flat_map(|_| [own.next(), others.next()]).flatten().collect();
    all.extend(others.chain(own));
    all.truncate(most);
    all
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};
    use crate::timeline::Edit;
    use serde_json::json;

    /// The function that [`calls_if_set`] calls.
    pub const CALLED: u64 = 0x40_1080;

    /// A program that has ended, with this code at distances from its start. It calls a function with the number at
    /// 402000h if that is not 0.
    pub fn calls_if_set(number: u8, code: &[(usize, &[u8])]) -> (Engine, Session, Moment) {
        let mut all = [vec![0xcc; 0x1000], vec![0; 0x100]].concat();
        let mut put = |at: usize, b: &[u8]| all[at..at + b.len()].copy_from_slice(b);
        // mov eax, [402000h]; test eax, eax; jz $+9; mov edi, eax; call 401080h
        put(0, &[0x8b, 0x04, 0x25, 0, 0x20, 0x40, 0, 0x85, 0xc0, 0x74, 7, 0x89, 0xc7, 0xe8, 0x6e, 0, 0, 0]);
        // xor edi, edi; mov eax, 60; syscall
        put(0x12, &[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        put(0x1000, &[number]);
        code.iter().for_each(|(at, b)| put(*at, b));
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, all).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        (e, s, tip)
    }

    /// Runs the program once more from its start, in a branch with other bytes at some places. Returns its end.
    pub fn run_with(s: &mut Session, memory: &[(u64, &[u8])]) -> Moment {
        let edits = memory.iter().map(|(at, b)| Edit::Mem(*at, b.to_vec())).collect();
        s.edit(Moment { branch: 0, at: 0 }, edits, "other memory".into()).unwrap();
        s.cmd_run(&json!({})).unwrap();
        s.line.branch(s.cur.branch).tip()
    }

    /// lea eax, [rdi+rdi*2]; ret
    pub const TRIPLE: &[u8] = &[0x8d, 0x04, 0x7f, 0xc3];
    /// lea eax, [rdi+rdi]; ret
    pub const DOUBLE: &[u8] = &[0x8d, 0x04, 0x3f, 0xc3];

    #[test]
    fn calls_in_another_branch_are_compared() {
        let (_e, mut s, first) = calls_if_set(0, &[(0x80, TRIPLE)]);
        let second = run_with(&mut s, &[(0x40_2000, &[5][..])]);
        assert_eq!(s.rests(first), (vec![(second.branch, 1, second.at)], 0));
        assert_eq!(s.rests(second), (vec![(0, 0, first.at)], 0));
        let scene = s.scene(first, None).unwrap();
        let l = s.lifted(&scene, CALLED).unwrap();
        let all = s.recorded(&l).unwrap();
        let seen: Vec<_> = all.iter().map(|a| (a.at.branch, a.snap.regs.r[7], a.scene.is_some())).collect();
        assert_eq!(seen, [(second.branch, 5, true)]);
        let c = s.settled(l, 0).unwrap().1;
        assert_eq!((c.recorded, c.bad), (1, None));
        let r = s.cmd_lift(&json!({"functions": ["0x401080"], "at": "main"})).unwrap();
        assert!(r.text().contains("calls in other branches were compared as well: t1"), "{}", r.text());
        // for the other branch it is a call of the run
        let r = s.cmd_lift(&json!({"functions": ["0x401080"], "at": "t1"})).unwrap();
        assert!(!r.text().contains("other branches"), "{}", r.text());
        let scene = s.scene(second, None).unwrap();
        let l = s.lifted(&scene, CALLED).unwrap();
        let all = s.recorded(&l).unwrap();
        assert!(all.len() == 1 && all[0].scene.is_none())
    }

    #[test]
    fn calls_of_other_code_do_not_count() {
        let (_e, mut s, first) = calls_if_set(3, &[(0x80, TRIPLE)]);
        run_with(&mut s, &[(CALLED, DOUBLE)]);
        let scene = s.scene(first, None).unwrap();
        let l = s.lifted(&scene, CALLED).unwrap();
        assert_eq!(s.calls_elsewhere(CALLED).len(), 1);
        assert_eq!(s.recorded(&l).unwrap().iter().map(|a| a.at.branch).collect::<Vec<u32>>(), [0]);
        assert_eq!(s.clean.seen.patched.get(&CALLED).map(|p| (p.0.branch, p.1)), Some((1, CALLED)));
        for (at, other) in [("main", "t1"), ("t1", "main"), ("main", "t1")] {
            let r = s.cmd_lift(&json!({"functions": ["0x401080"], "at": at})).unwrap();
            assert!(r.text().contains(&format!("{other} has other code at 0x401080")), "{}", r.text())
        }
    }

    #[test]
    fn only_some_branches_are_looked_at() {
        let (_e, mut s, first) = calls_if_set(0, &[(0x80, TRIPLE)]);
        for n in 0..MOST_BRANCHES as u64 + 4 {
            s.edit(Moment { branch: 0, at: 0 }, vec![Edit::Reg(3, 0, 8, n)], "another number".into()).unwrap();
        }
        let (list, left) = s.rests(first);
        assert_eq!((list.len(), list[0].0, left), (MOST_BRANCHES, MOST_BRANCHES as u32 + 4, 4))
    }

    #[test]
    fn some_calls_of_every_branch_are_among_the_first() {
        let (_e, mut s, _) = calls_if_set(3, &[(0x80, TRIPLE)]);
        let snap = Arc::new(s.m.snap());
        let calls = |branch: u32, n: u64| -> Vec<Arrival> {
            (0..n).map(|at| Arrival { at: Moment { branch, at }, snap: snap.clone(), scene: None }).collect()
        };
        let order = |l: Vec<Arrival>| l.iter().map(|a| a.at.branch).collect::<Vec<u32>>();
        assert_eq!(order(mixed(calls(0, 3), vec![])), [0; 3]);
        assert_eq!(order(mixed(vec![], calls(1, 9))), [1; 9]);
        assert_eq!(order(mixed(calls(0, 3), calls(1, 5))), [0, 1, 0, 1, 0, 1, 1, 1]);
        let all = order(mixed(calls(0, 17), calls(1, 9)));
        assert_eq!((all.len(), all.iter().filter(|b| **b == 1).count()), (RECORDED + 1, FEW));
        assert_eq!(all[..8], [0, 1, 0, 1, 0, 1, 0, 1])
    }

    #[test]
    fn a_call_with_other_arguments_counts() {
        let (_e, mut s, first) = calls_if_set(3, &[(0x80, TRIPLE)]);
        s.arrivals(first, &[CALLED], 5).unwrap();
        let at = s.clean.seen.all[&CALLED][0].at;
        s.edit(at, vec![Edit::Reg(7, 0, 8, 9)], "another argument".into()).unwrap();
        s.cmd_run(&json!({})).unwrap();
        let second = s.line.branch(s.cur.branch).tip();
        let numbers = |l: &[Arrival]| l.iter().map(|a| a.snap.regs.r[7]).collect::<Vec<u64>>();
        // in the branch, the function begins twice at the same place
        s.arrivals(second, &[CALLED], 5).unwrap();
        assert_eq!(numbers(&s.clean.seen.all[&CALLED]), [3, 9]);
        let scene = s.scene(first, None).unwrap();
        let l = s.lifted(&scene, CALLED).unwrap();
        assert_eq!(numbers(&s.recorded(&l).unwrap()), [3, 9]);
        let c = s.settled(l, 0).unwrap().1;
        assert_eq!((c.recorded, c.bad), (2, None));
        // seen from the branch, the changed call belongs to the run, and nothing else is new
        for (at, more) in [(first, vec![1]), (second, vec![])] {
            assert_eq!(s.apart_from(at, &s.clean.seen.compared[&CALLED]), more)
        }
    }

    #[test]
    fn the_start_of_the_run_is_one_call() {
        let (_e, mut s, first) = calls_if_set(3, &[(0x80, TRIPLE)]);
        s.arrivals(first, &[0x40_1000, CALLED], 5).unwrap();
        assert_eq!([0x40_1000, CALLED].map(|a| s.clean.seen.all[&a].len()), [1, 1])
    }

    #[test]
    fn what_comes_after_a_call_is_only_followed_for_a_while() {
        // arch_prctl(ARCH_SET_FS, 401000h), so that the rest looks like another thread
        let other: &[u8] = &[0xbf, 2, 0x10, 0, 0, 0xbe, 0, 0x10, 0x40, 0, 0xb8, 158, 0, 0, 0, 0x0f, 0x05];
        // mov ecx, 80000h; loop to itself; xor edi, edi; mov eax, 60; syscall
        let waits: &[u8] = &[0xb9, 0, 0, 8, 0, 0xe2, 0xfe, 0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
        let (_e, mut s, tip) = calls_if_set(3, &[(0x12, &[other, waits].concat()), (0x80, TRIPLE)]);
        let scene = s.scene(tip, None).unwrap();
        s.arrivals(tip, &[CALLED], 1).unwrap();
        let snap = s.clean.seen.all[&CALLED][0].snap.clone();
        let mut m = crate::acts::machine(&snap, false, &s.brake);
        let (from, sp) = (m.cpu.icount, m.cpu.regs.sp());
        let mut f = Follow {
            first: CALLED,
            s: &scene,
            t: Trail::default(),
            fs: thread_of(&m.cpu),
            back: word_at(&mut m.cpu, sp),
            sp,
            own: Area::None,
            mine: true,
            empty: true,
            called: false,
            calls: vec![],
        };
        m.pass = true;
        assert!(matches!(m.run_watched(from + 0x4_0000, &mut f), Stop::Asked));
        assert!(f.t.came_back && m.cpu.icount - from < 0x2_0000, "{}", m.cpu.icount - from)
    }

    #[test]
    fn a_stack_of_other_code_does_not_end_calls() {
        let mut code = vec![0xcc; 0x80];
        let mut put = |at: usize, b: &[u8]| code[at..at + b.len()].copy_from_slice(b);
        // call outer; xor ebx, ebx; mov eax, 1; int 0x80
        put(0, &[0xe8, 0x0b, 0, 0, 0, 0x31, 0xdb, 0xb8, 1, 0, 0, 0, 0xcd, 0x80]);
        // outer: call inner; ret
        put(0x10, &[0xe8, 0x0b, 0, 0, 0, 0xc3]);
        // inner: jmp 0x33:0x401040
        put(0x20, &[0xea, 0x40, 0x10, 0x40, 0, 0x33, 0]);
        // mov rcx, rsp; add rsp, 0x100; jmp $+2; mov rsp, rcx; push 0x23; push 0x401060; retfq
        put(0x40, &[0x48, 0x89, 0xe1, 0x48, 0x81, 0xc4, 0, 1, 0, 0, 0xeb, 0]);
        put(0x4c, &[0x48, 0x89, 0xcc, 0x6a, 0x23, 0x68, 0x60, 0x10, 0x40, 0, 0x48, 0xcb]);
        put(0x60, &[0xc3]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 32, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        s.cmd_run(&json!({})).unwrap();
        let tip = s.line.branch(0).tip();
        let scene = s.scene(tip, None).unwrap();
        let (outer, inner) = (0x401010, 0x401020);
        s.arrivals(tip, &[outer], 1).unwrap();
        let first = s.clean.seen.all[&outer][0].clone();
        let t = s.trail_of(&scene, &first).unwrap();
        assert!(t.came_back && t.lost.is_empty(), "{t:?}");
        assert_eq!(t.pops.get(&inner), Some(&0));
        assert_eq!(t.back, Some((0x401015, 0x401005)));
        // the same call, with other code that counts as hidden
        let mut other = (*scene).clone();
        other.code = vec![(inner, inner + 0x10, Area::Hidden)];
        let u = s.trail_of(&Arc::new(other), &first).unwrap();
        assert_eq!((t.hidden, t.entered), (0, None));
        assert_eq!((u.hidden, u.entered), (1, Some(inner)));
    }
}
