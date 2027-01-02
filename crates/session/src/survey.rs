//! One replay of a stretch answers several questions: what the program asked without a system call,
//! which code ran, and which library functions it called. A long stretch is replayed in parts on
//! several cores. The parts depend on nothing but the stretch, and so does the answer.

use crate::acts::machine;
use crate::asks::{Asked, Asking};
use crate::brake::{lock, Brake};
use crate::engine::{fail_at, safe};
use crate::library::{Counts, Found, Home, Watch};
use crate::names::Names;
use crate::session::{Res, Session};
use crate::timeline::{Halt, Moment, Search, Timeline, Until};
use pretend_os::machine::Watcher;
use pretend_os::Machine;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PART: u64 = 50_000_000;
const MOST_PARTS: u64 = 16;
const MOST_WORKERS: usize = 8;
/// A replay of at least this length records everything, because the next question needs it too.
const LONG: u64 = 100_000_000;
const STEP: u64 = 20_000_000;
/// How far a part runs on for the calls that had not returned at its end.
const LATE: u64 = 20_000_000;
const KEPT: usize = 2;

#[derive(Clone, Copy, PartialEq, Default)]
pub struct Wish {
    pub asks: bool,
    pub code: bool,
    pub calls: bool,
}

pub struct Survey {
    from: Moment,
    show: Vec<String>,
    wish: Wish,
    pub to: Moment,
    pub end: Moment,
    pub asked: Asked,
    pub ran: Vec<(u64, u32)>,
    pub calls: Option<Found>,
}

impl Survey {
    /// The library calls, which were asked for.
    pub fn calls(&self) -> &Found {
        self.calls.as_ref().expect("the calls were recorded")
    }

    fn answers(&self, from: Moment, to: Moment, wish: Wish, show: &[String]) -> bool {
        let has = self.wish;
        (self.from, self.end) == (from, to)
            && (!wish.asks || has.asks)
            && (!wish.code || has.code)
            && (!wish.calls || has.calls && self.show == show)
    }
}

struct Part {
    end: u64,
    asked: Asked,
    ran: Vec<(u64, u32)>,
    calls: Option<Watch>,
}

/// What a replay on some machine needs of the session.
pub struct Job<'a> {
    line: &'a Timeline,
    to: Moment,
    brake: &'a Brake,
    since: Instant,
    limit: Duration,
}

impl Job<'_> {
    pub fn over(&self) -> bool {
        self.brake.on() || self.since.elapsed() > self.limit
    }

    /// Goes on under an observer and returns how far it came: less than `to` if the observer or a
    /// limit stopped it.
    pub fn follow<O: Watcher>(&self, m: &mut Machine, to: u64, obs: &mut O) -> Res<u64> {
        while m.cpu.icount < to {
            let next = (m.cpu.icount + STEP / 4).min(to);
            self.line.replay(m, Moment { at: next, ..self.to }, Some(obs))?;
            if m.cpu.icount < next || self.over() {
                break;
            }
        }
        Ok(m.cpu.icount)
    }

    fn step(&self, m: &mut Machine, to: u64, calls: &mut Option<Watch>) -> Res<()> {
        let to = Moment { at: to, ..self.to };
        match calls {
            Some(w) => self.line.replay(m, to, Some(w)),
            None => self.line.replay::<()>(m, to, None),
        }
    }

    fn survey(&self, m: &mut Machine, to: u64, wish: Wish, mut calls: Option<Watch>) -> Res<Part> {
        if wish.code {
            m.cpu.note_code()
        }
        let mut asking = wish.asks.then(|| Asking::start(m));
        if let Some(w) = &mut calls {
            w.start(&mut m.cpu)
        }
        let mut res = Ok(());
        while res.is_ok() && m.cpu.icount < to && !self.over() {
            let step = asking.as_ref().map_or(STEP, |a| a.step());
            let new = taken_over(m, m.cpu.icount, to).first().copied();
            res = self.step(m, (m.cpu.icount + step).min(new.unwrap_or(to)), &mut calls);
            if let Some(w) = calls.as_mut().filter(|_| new == Some(m.cpu.icount)) {
                w.taken_over(m)
            }
            if let Some(a) = &mut asking {
                a.more(m)
            }
        }
        let asked = asking.map(|a| a.stop(m)).unwrap_or_default();
        let ran = m.cpu.ran.take().unwrap_or_default();
        let end = m.cpu.icount;
        if end >= to && to < self.to.at {
            if let Some(w) = &mut calls {
                w.close(m)
            }
            while res.is_ok() && calls.as_ref().is_some_and(|w| !w.is_settled()) && !self.over() {
                let next = (m.cpu.icount + STEP / 20).min(self.to.at).min(to + LATE);
                if next <= m.cpu.icount {
                    break;
                }
                res = self.step(m, next, &mut calls)
            }
        }
        if let Some(w) = &mut calls {
            w.stop(&mut m.cpu)
        }
        res.map(|_| Part { end, asked, ran, calls })
    }
}

/// When an unpacked program starts, between two moments.
fn taken_over(m: &Machine, from: u64, to: u64) -> Vec<u64> {
    let mut v: Vec<u64> = m.images.iter().filter_map(|i| i.leads).filter(|n| from < *n && *n < to).collect();
    v.sort_unstable();
    v.dedup();
    v
}

pub fn is_long(from: u64, to: u64) -> bool {
    to.saturating_sub(from) >= LONG
}

fn cut(from: u64, to: u64) -> Vec<(u64, u64)> {
    let len = to.saturating_sub(from);
    let n = if !is_long(from, to) { 1 } else { (len / PART).clamp(1, MOST_PARTS) };
    let at = |k: u64| from + (len as u128 * k as u128 / n as u128) as u64;
    (0..n).map(|k| (at(k), at(k + 1))).collect()
}

impl Session {
    /// The parts of a stretch, one if it is short or if several processes take turns in it.
    pub fn parts(&mut self, from: Moment, to: Moment) -> Res<Vec<(u64, u64)>> {
        Ok(if self.is_one_process(from, to)? { cut(from.at, to.at) } else { vec![(from.at, to.at)] })
    }

    /// The same, but a new part also begins where an unpacked program starts, because other code belongs
    /// to the program from there on.
    pub fn parts_by_program(&mut self, from: Moment, to: Moment) -> Res<Vec<(u64, u64)>> {
        let parts = self.parts(from, to)?;
        if !self.is_one_process(from, to)? {
            return Ok(parts);
        }
        let mut v = vec![];
        for (a, b) in parts {
            let mut begin = a;
            for n in taken_over(&self.m, a, b) {
                v.push((begin, n));
                begin = n
            }
            v.push((begin, b))
        }
        Ok(v)
    }

    fn is_one_process(&mut self, from: Moment, to: Moment) -> Res<bool> {
        self.goto(to)?;
        let mut pids = self.m.sys.log.iter().filter(|e| e.at >= from.at).map(|e| e.pid);
        let first = pids.next();
        Ok(pids.all(|p| Some(p) == first))
    }

    /// Does some work at the start of each part, on several cores if there are several parts. The
    /// results are in the order of the parts. The last ones are missing if the time was over.
    pub fn each_part<T: Send>(
        &mut self,
        parts: &[(u64, u64)],
        to: Moment,
        work: impl Fn(&Job, usize, &mut Machine, &mut Names) -> Res<T> + Sync,
    ) -> Res<Vec<T>> {
        if let [(from, _)] = parts {
            self.goto(Moment { at: *from, ..to })?;
            self.here = None;
            let Session { m, names, line, brake, limits, .. } = self;
            let job = Job { line, to, brake, since: Instant::now(), limit: limits.time };
            return Ok(vec![work(&job, 0, m, names)?]);
        }
        self.goto(to)?;
        let workers = workers(parts.len());
        let (compiled, images) = (self.m.cpu.code.jit.is_some(), self.m.images.clone());
        let next = AtomicUsize::new(0);
        let (done, broken) = (Mutex::new(vec![]), Mutex::new(None));
        let job = Job { line: &self.line, to, brake: &self.brake, since: Instant::now(), limit: self.limits.time };
        std::thread::scope(|s| {
            for _ in 0..workers {
                let (job, next, done, broken, work) = (&job, &next, &done, &broken, &work);
                let (mut names, images) = (self.names.clone(), images.clone());
                let turn = move || {
                    let mut m: Option<Machine> = None;
                    loop {
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        if k >= parts.len() || job.over() || lock(broken).is_some() {
                            return;
                        }
                        let first = Moment { at: parts[k].0, ..to };
                        let m = m.get_or_insert_with(|| {
                            let mut m = machine(job.line.nearest(first), compiled, job.brake);
                            m.images = images.clone();
                            m
                        });
                        let r = job.line.go(m, None, first).and_then(|_| work(job, k, m, &mut names));
                        lock(done).push((k, r))
                    }
                };
                s.spawn(move || {
                    if let Err(place) = safe(turn) {
                        *lock(broken) = Some(place)
                    }
                });
            }
        });
        if let Some(place) = broken.into_inner().unwrap_or(None) {
            fail_at(place)
        }
        self.brake.check()?;
        let mut done = done.into_inner().unwrap_or_default();
        done.sort_by_key(|d: &(usize, Res<T>)| d.0);
        done.into_iter().enumerate().take_while(|(i, d)| *i == d.0).map(|x| x.1 .1).collect()
    }

    /// The `n`th arrival at an address between two moments. Every part counts on its own, and a part stops
    /// once the earlier ones have found enough.
    pub fn arrival_in_parts(&mut self, from: Moment, to: Moment, addr: u64, n: u64) -> Res<Option<Moment>> {
        let parts = cut(from.at, to.at);
        let first = self.line.nearest(from).icount.max(from.at);
        let limits = self.limits.clone();
        let counts: Vec<AtomicUsize> = parts.iter().map(|_| AtomicUsize::new(0)).collect();
        let done = self.each_part(&parts, to, |job, k, m, _| {
            let mut hits: Vec<u64> = vec![];
            if k == 0 && m.cpu.icount == first && m.cpu.regs.at() == addr {
                hits.push(first)
            }
            let enough = || counts[..k].iter().map(|c| c.load(Ordering::Relaxed) as u64).sum::<u64>() >= n;
            while m.cpu.icount < parts[k].1 && (hits.len() as u64) < n && !job.over() && !enough() {
                let count = Some((m.cpu.icount + 2 * STEP).min(parts[k].1));
                let until = Until { addrs: HashSet::from([addr]), hit: 1, count, ..Default::default() };
                let mut s = Search::new(&until, &limits, job.brake, m);
                let before = m.cpu.icount;
                if let Some(Halt::Reached(_)) = job.line.history(m, to.branch, &mut s, &mut ())? {
                    hits.push(m.cpu.icount);
                    counts[k].store(hits.len(), Ordering::Relaxed)
                } else if m.cpu.icount == before {
                    break;
                }
            }
            let whole = m.cpu.icount >= parts[k].1 || hits.len() as u64 >= n;
            Ok((hits, whole))
        })?;
        let (mut left, mut seen) = (n as usize, 0);
        for (hits, whole) in done {
            if let Some(at) = hits.get(left - 1) {
                return Ok(Some(Moment { at: *at, ..to }));
            }
            if !whole {
                break;
            }
            (left, seen) = (left - hits.len(), seen + 1)
        }
        if seen == parts.len() {
            return Ok(None);
        }
        Err(format!("the search was stopped by {}", crate::brake::limit(limits.time)))
    }

    pub fn survey(&mut self, from: Moment, to: Moment, wish: Wish, show: Vec<String>) -> Res<Arc<Survey>> {
        if let Some(i) = self.surveys.iter().position(|s| s.answers(from, to, wish, &show)) {
            let s = self.surveys.remove(i);
            self.surveys.push(s.clone());
            return Ok(s);
        }
        self.goto(to)?;
        let driver = pretend_os::kernel::is_alone(&self.m) && !crate::names::asked_drivers(&self.m).is_empty();
        let all = is_long(from.at, to.at);
        let wish = Wish {
            asks: wish.asks || all,
            code: wish.code || all && wish.calls,
            calls: wish.calls || all && wish.code && show.is_empty() && !driver,
        };
        let mut part = None;
        // the names of all files are read here once and not by every worker
        let whole = wish.calls && !Watch::new(&mut self.m, &mut self.names, vec![], None, None).is_divisible();
        if all && !whole {
            let parts = self.parts(from, to)?;
            part = self.divided(from, to, &parts, wish, &show)?
        }
        let part = match part {
            Some(p) => p,
            None => {
                let part = self.divided(from, to, &[(from.at, to.at)], wish, &show)?;
                let part = part.ok_or("the replay did not begin in the program")?;
                if part.end == to.at {
                    self.m.cut();
                    self.here = Some(to)
                }
                part
            }
        };
        let end = Moment { at: part.end, ..to };
        let calls = match part.calls {
            Some(w) => Some(self.found(w, from, end)?),
            None => None,
        };
        let s = Arc::new(Survey { from, show, wish, to, end, asked: part.asked, ran: part.ran, calls });
        if self.surveys.len() >= KEPT {
            self.surveys.remove(0);
        }
        self.surveys.push(s.clone());
        Ok(s)
    }

    /// Nothing if the parts cannot be watched on their own.
    fn divided(
        &mut self,
        from: Moment,
        to: Moment,
        parts: &[(u64, u64)],
        wish: Wish,
        show: &[String],
    ) -> Res<Option<Part>> {
        self.goto(from)?;
        let (home, pid) = (Home::of(&mut self.m), self.m.pid());
        let (counts, many) = (Arc::new(Counts::default()), parts.len() > 1);
        let done = self.each_part(parts, to, |job, k, m, names| {
            if m.pid() != pid {
                return Ok(None);
            }
            let part = many.then(|| (k, counts.clone()));
            let calls = wish.calls.then(|| Watch::new(m, names, show.to_vec(), home, part));
            job.survey(m, parts[k].1, wish, calls).map(Some)
        })?;
        let mut all: Option<Part> = None;
        for (part, (_, end)) in done.into_iter().zip(parts) {
            let Some(part) = part else { return Ok(None) };
            let whole = part.end >= *end;
            all = Some(match all {
                None => part,
                Some(mut a) => {
                    a.asked.join(part.asked);
                    a.ran.extend(part.ran);
                    if let (Some(w), Some(later)) = (&mut a.calls, part.calls) {
                        // objects from an earlier part have methods that a later one cannot name
                        if w.has_objects() {
                            return Ok(None);
                        }
                        self.join(w, later, to)?
                    }
                    Part { end: part.end, ..a }
                }
            });
            if !whole {
                break;
            }
        }
        Ok(all)
    }

    /// Adds the calls of the next part, and gives those that began earlier their results.
    fn join(&mut self, all: &mut Watch, mut later: Watch, to: Moment) -> Res<()> {
        for x in later.strays() {
            if let Some(at) = all.returns(&x) {
                self.goto(Moment { at, ..to })?;
                all.take_back(&mut self.m, &x)
            }
        }
        all.append(later);
        Ok(())
    }
}

/// Memory for the decoded code and the changed pages of a machine.
const PER_WORKER: u64 = 400 << 20;

/// How many machines may work at the same time.
pub fn workers(parts: usize) -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get().saturating_sub(2))
        .min((crate::brake::spare() / PER_WORKER) as usize)
        .clamp(1, MOST_WORKERS)
        .min(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_depend_on_the_stretch_only() {
        assert_eq!(cut(5, 99_000_000), [(5, 99_000_000)]);
        let v = cut(7, 7 + 3 * PART + 1);
        assert_eq!((v.len(), v[0].0, v[2].1), (3, 7, 8 + 3 * PART));
        assert!(v.windows(2).all(|w| w[0].1 == w[1].0));
        assert_eq!(cut(0, u64::MAX).len(), MOST_PARTS as usize)
    }
}
