//! Clocks, sleeping and timers.

use super::err::*;
use super::futex::moment;
use super::io::{O_CLOEXEC, O_NONBLOCK, O_RDWR};
use super::order::{Order, Words};
use super::poll::{end_of, write_timeval};
use super::signal::{Info, SIGALRM, SI_TIMER};
use super::{half_closed, no, ok, on, ret, unknown, Abi, Call, Linux, Out, Src, KERNEL, R};
use crate::machine::{Machine, Place, Wait};
use crate::world::SEC;
use pretend_keep::Keep;
use std::sync::Arc;

const COARSE: u64 = 4_000_000;
const MOST_TIMERS: usize = 4096;

#[derive(Clone, Copy, Default, Keep)]
pub struct Alarm {
    at: u64,
    every: u64,
    sent: bool,
}

impl Alarm {
    fn forward(&mut self, now: u64) -> u64 {
        if self.at == 0 || self.at > now {
            return 0;
        }
        if self.every == 0 {
            self.at = 0;
            return 0;
        }
        let n = (now - self.at) / self.every + 1;
        self.at = self.at.saturating_add(n.saturating_mul(self.every));
        n
    }

    /// Time left. A timer that is due but not yet delivered reports the smallest nonzero rest.
    fn left(&self, now: u64) -> u64 {
        let mut a = *self;
        a.forward(now);
        if a.at == 0 {
            0
        } else {
            (a.at - now).max(1)
        }
    }
}

#[derive(Clone, Default, Keep)]
pub struct TimerFd {
    realtime: bool,
    at: u64,
    every: u64,
    pub read: u64,
}

impl TimerFd {
    pub fn fired(&self, now: u64) -> u64 {
        if self.at == 0 || now < self.at {
            return 0;
        }
        let all = 1 + (now - self.at).checked_div(self.every).unwrap_or(0);
        all.saturating_sub(self.read)
    }

    pub fn next(&self, now: u64) -> Option<u64> {
        match self.at {
            0 => None,
            t if t > now => Some(t),
            _ if self.every == 0 => None,
            t => t.checked_add(((now - t) / self.every + 1).checked_mul(self.every)?),
        }
    }

    pub fn text(&self, now: u64) -> String {
        let left = self.next(now).map_or(0, |t| t - now);
        let show = |t: u64| format!("({}, {})", t / SEC, t % SEC);
        format!(
            "clockid: {}\nticks: {}\nsettime flags: 00\nit_value: {}\nit_interval: {}\n",
            !self.realtime as u32,
            self.fired(now),
            show(left),
            show(self.every)
        )
    }
}

#[derive(Clone, Keep)]
pub struct Timer {
    clock: Clock,
    sig: u32,
    value: u64,
    tid: Option<u32>,
    silent: bool,
    alarm: Alarm,
    missed: u32,
}

#[derive(Clone, Copy, PartialEq, Keep)]
enum Clock {
    Real,
    Up,
    Process(u32),
    Thread(u32),
}

fn pair_of(m: &mut Machine, c: &Call, at: u64, unit: u64) -> Result<(u64, u64), Out> {
    let step = if unit == 1 && c.name.ends_with("64") { 16 } else { 2 * c.word() };
    if unit == 1 {
        return Ok((c.time(m, at)?, c.time(m, at + step)?));
    }
    let w = c.word();
    let mut one = |at: u64| {
        let (s, u) = (m.cpu.get_n(at, w as usize)?, m.cpu.get_n(at + w, w as usize)?);
        let s = if w == 4 { s as i32 as i64 } else { s as i64 };
        if s < 0 || u >= 1_000_000 {
            return Err(Out::Err(EINVAL));
        }
        Ok((s as u64).saturating_mul(SEC).saturating_add(u * 1000).min(i64::MAX as u64))
    };
    Ok((one(at)?, one(at + step)?))
}

fn write_pair(m: &mut Machine, c: &Call, at: u64, unit: u64, every: u64, left: u64) -> Result<(), Out> {
    if at == 0 {
        return Ok(());
    }
    if unit == 1 {
        let step = if c.name.ends_with("64") { 16 } else { 2 * c.word() };
        c.write_time(m, at, every)?;
        c.write_time(m, at + step, left)
    } else {
        write_timeval(m, c, at, every)?;
        write_timeval(m, c, at + 2 * c.word(), if left > 0 { left.max(1000) } else { 0 })
    }
}

impl Linux {
    fn clock(&mut self, m: &Machine, id: u64) -> Result<Clock, Out> {
        let id = id as u32;
        Ok(match id {
            0 | 5 | 8 | 11 => Clock::Real,
            1 | 4 | 6 | 7 | 9 => Clock::Up,
            2 => Clock::Process(m.pid()),
            3 => Clock::Thread(m.tid()),
            _ if (id as i32) < 0 => {
                // CPU time of another process, whose ID is encoded in the upper bits
                let who = !((id as i32) >> 3) as u32;
                if id & 3 == 3 {
                    return Err(Out::Err(EINVAL));
                }
                if id & 4 != 0 {
                    let t = if who == 0 { m.tid() } else { who };
                    match self.tasks.get(&t) {
                        Some(x) if x.pid == m.pid() => Clock::Thread(t),
                        _ => return Err(Out::Err(EINVAL)),
                    }
                } else {
                    let p = if who == 0 { m.pid() } else { who };
                    if !self.procs.contains_key(&p) {
                        return Err(Out::Err(EINVAL));
                    }
                    Clock::Process(p)
                }
            }
            _ => return Err(Out::Err(EINVAL)),
        })
    }

    fn read_clock(&self, m: &Machine, c: Clock) -> u64 {
        match c {
            Clock::Real => m.unix(),
            Clock::Up => m.now(),
            Clock::Process(p) => self.process_time(m, p),
            Clock::Thread(t) => self.thread_time(m, t),
        }
    }

    pub(super) fn clock_gettime(&mut self, m: &mut Machine, c: &Call) -> R {
        let [id, at, ..] = c.a;
        let k = self.clock(m, id)?;
        let mut t = self.read_clock(m, k);
        match id {
            5 | 6 => t -= t % COARSE,
            // TAI is ahead by the leap seconds
            11 => t += 37 * SEC,
            _ => {}
        }
        c.write_time(m, at, t)?;
        m.flow(at, 2 * c.word(), true, Place::Time);
        ok()
    }

    pub(super) fn clock_getres(&mut self, m: &mut Machine, c: &Call) -> R {
        let [id, at, ..] = c.a;
        self.clock(m, id)?;
        if at != 0 {
            c.write_time(m, at, if matches!(id, 5 | 6) { COARSE } else { 1 })?
        }
        ok()
    }

    pub(super) fn gettimeofday(&mut self, m: &mut Machine, c: &Call) -> R {
        let [tv, tz, ..] = c.a;
        let now = m.unix();
        write_timeval(m, c, tv, now)?;
        m.flow(tv, if tv == 0 { 0 } else { 2 * c.word() }, true, Place::Time);
        if tz != 0 {
            m.cpu.set_u64(tz, 0)?
        }
        ok()
    }

    pub(super) fn time(&mut self, m: &mut Machine, c: &Call) -> R {
        let t = m.unix() / SEC;
        if c.a[0] != 0 {
            m.cpu.set_n(c.a[0], t, c.word() as usize)?
        }
        ret(t)
    }

    pub(super) fn sleep(&mut self, m: &mut Machine, c: &Call, clock: u64, abs: bool, at: u64) -> R {
        if let Some(w) = &c.old {
            return if w.until.is_some_and(|u| u <= m.now()) { ok() } else { c.wait(w.until, "sleep", &[on::TIME]) };
        }
        let k = self.clock(m, clock)?;
        if matches!(clock, 4..=6) {
            return no(EOPNOTSUPP);
        }
        let t = c.time(m, at)?;
        let until = match k {
            Clock::Thread(_) => return no(EINVAL),
            Clock::Process(_) => return unknown("sleeping until a process has used a given CPU time is not supported"),
            k if abs => moment(m, t, k == Clock::Real),
            _ => m.now().saturating_add(t),
        };
        if until <= m.now() {
            return ok();
        }
        c.wait(Some(until), "sleep", &[on::TIME])
    }

    pub(super) fn sleep_cut(&mut self, m: &mut Machine, c: &Call, w: &Wait) {
        if let [on::PARTNER, pipe, who, _] = &w.what[8..] {
            half_closed(m, *pipe as u32, *who == 2, *who == 1)
        }
        let until = end_of(w);
        let rest = match c.name {
            "nanosleep" => c.a[1],
            "clock_nanosleep" | "clock_nanosleep_time64" if c.a[1] & 1 == 0 => c.a[3],
            _ => return self.time_left(m, c, until),
        };
        if rest != 0 {
            let _ = c.write_time(m, rest, until.unwrap_or(0).saturating_sub(m.now()));
        }
    }

    fn alarm_clock(m: &Machine, which: usize) -> Clock {
        if which == 0 {
            Clock::Up
        } else {
            Clock::Process(m.pid())
        }
    }

    pub(super) fn alarm(&mut self, m: &mut Machine, secs: u64) -> R {
        let now = m.now();
        let a = &mut self.proc(m).alarms[0];
        let left = a.left(now);
        *a = Alarm {
            at: if secs == 0 { 0 } else { now + (secs as u32 as u64).min(i32::MAX as u64) * SEC },
            ..Default::default()
        };
        m.yield_now();
        ret(if left > 0 { ((left + SEC / 2) / SEC).max(1) } else { 0 })
    }

    pub(super) fn getitimer(&mut self, m: &mut Machine, c: &Call) -> R {
        let [which, to, ..] = c.a;
        if which > 2 {
            return no(EINVAL);
        }
        let now = self.read_clock(m, Self::alarm_clock(m, which as usize));
        let a = self.proc(m).alarms[which as usize];
        write_pair(m, c, to, 1000, a.every, a.left(now))?;
        ok()
    }

    pub(super) fn setitimer(&mut self, m: &mut Machine, c: &Call) -> R {
        let [which, new, old, ..] = c.a;
        if which > 2 {
            return no(EINVAL);
        }
        let (every, value) = if new == 0 { (0, 0) } else { pair_of(m, c, new, 1000)? };
        let now = self.read_clock(m, Self::alarm_clock(m, which as usize));
        let was = self.proc(m).alarms[which as usize];
        self.proc(m).alarms[which as usize] =
            Alarm { at: if value == 0 { 0 } else { now.saturating_add(value) }, every, sent: false };
        m.yield_now();
        write_pair(m, c, old, 1000, was.every, was.left(now))?;
        ok()
    }

    pub(super) fn timer_create(&mut self, m: &mut Machine, c: &Call) -> R {
        let [clock, event, to, ..] = c.a;
        let k = self.clock(m, clock)?;
        match clock {
            8 | 9 => return no(EPERM),
            4..=6 => return no(EOPNOTSUPP),
            _ => {}
        }
        let id = (0..).find(|i| !self.proc(m).timers.contains_key(i)).unwrap();
        if id as usize >= MOST_TIMERS {
            return no(EAGAIN);
        }
        let abi = c.abi(m);
        let mut t = Timer {
            clock: k,
            sig: SIGALRM,
            value: abi.as_first(id),
            tid: None,
            silent: false,
            alarm: Alarm::default(),
            missed: 0,
        };
        if event != 0 {
            let w = c.word();
            t.value = m.cpu.get_n(event, w as usize)?;
            t.sig = abi.sig_in(m.cpu.get_u32(event + w)?);
            let how = m.cpu.get_u32(event + w + 4)?;
            match how {
                0 | 2 | 4 => {
                    if t.sig == 0 || t.sig > 64 {
                        return no(EINVAL);
                    }
                    if how == 4 {
                        let tid = m.cpu.get_u32(event + w + 8)?;
                        if self.tasks.get(&tid).is_none_or(|t| t.pid != m.pid()) {
                            return no(EINVAL);
                        }
                        t.tid = Some(tid)
                    }
                }
                1 => t.silent = true,
                _ => return no(EINVAL),
            }
        }
        m.cpu.set_u32(to, id)?;
        Arc::make_mut(&mut self.proc(m).timers).insert(id, t);
        ok()
    }

    fn timer(&mut self, m: &Machine, id: u64) -> Result<Timer, Out> {
        self.proc(m).timers.get(&(id as u32)).cloned().ok_or(Out::Err(EINVAL))
    }

    pub(super) fn timer_settime(&mut self, m: &mut Machine, c: &Call) -> R {
        let [id, flags, new, old, ..] = c.a;
        if new == 0 {
            return no(EINVAL);
        }
        let mut t = self.timer(m, id)?;
        let (every, value) = pair_of(m, c, new, 1)?;
        let now = self.now_for(m, t.clock);
        let was = t.alarm;
        t.alarm = Alarm { at: 0, every, sent: false };
        if value != 0 {
            t.alarm.at = match (flags & 1 != 0, t.clock) {
                (true, Clock::Real) => moment(m, value, true).max(1),
                (true, _) => value,
                _ => now.saturating_add(value),
            }
        }
        t.missed = 0;
        let p = self.proc(m);
        Arc::make_mut(&mut p.timers).insert(id as u32, t);
        Arc::make_mut(&mut p.pending).retain(|i| i.code != SI_TIMER || i.pid != id as u32);
        m.yield_now();
        write_pair(m, c, old, 1, was.every, was.left(now))?;
        ok()
    }

    pub(super) fn timer_gettime(&mut self, m: &mut Machine, c: &Call) -> R {
        let t = self.timer(m, c.a[0])?;
        let now = self.now_for(m, t.clock);
        if c.a[1] == 0 {
            return no(EFAULT);
        }
        write_pair(m, c, c.a[1], 1, t.alarm.every, t.alarm.left(now))?;
        ok()
    }

    pub(super) fn timer_overrun(&mut self, m: &mut Machine, c: &Call) -> R {
        ret(self.timer(m, c.a[0])?.missed as u64)
    }

    pub(super) fn timer_delete(&mut self, m: &mut Machine, c: &Call) -> R {
        self.timer(m, c.a[0])?;
        Arc::make_mut(&mut self.proc(m).timers).remove(&(c.a[0] as u32));
        ok()
    }

    fn now_for(&self, m: &Machine, c: Clock) -> u64 {
        match c {
            Clock::Real | Clock::Up => m.now(),
            c => self.read_clock(m, c),
        }
    }

    fn alarm_at(&self, m: &Machine, a: &Alarm, c: Clock) -> Option<u64> {
        if a.at == 0 {
            return None;
        }
        let used = match c {
            Clock::Real | Clock::Up => return Some(a.at),
            c => self.read_clock(m, c),
        };
        if used >= a.at {
            return Some(m.now());
        }
        let t = m.thread();
        let runs = !t.dead
            && t.wait.is_none()
            && match c {
                Clock::Process(p) => t.pid == p,
                Clock::Thread(i) => t.id == i,
                _ => false,
            };
        runs.then(|| m.now().saturating_add(a.at - used))
    }

    fn is_heard(&self, pid: u32, sig: u32) -> bool {
        let Some(p) = self.procs.get(&pid) else { return false };
        let act = p.acts[sig as usize].handler;
        act != 1 && (act != 0 || !matches!(sig, 17 | 18 | 23 | 28))
            || self.tasks.values().any(|t| t.pid == pid && t.mask & super::signal::bit(sig) != 0)
    }

    pub fn next_timer(&self, m: &Machine) -> Option<u64> {
        let mut next = None;
        for p in self.procs.values().filter(|p| p.gone.is_none()) {
            for (i, a) in p.alarms.iter().enumerate().filter(|(_, a)| a.at != 0 && !a.sent) {
                let c = if i == 0 { Clock::Up } else { Clock::Process(p.pid) };
                if self.is_heard(p.pid, ALARM_SIGNALS[i]) {
                    next = next.into_iter().chain(self.alarm_at(m, a, c)).min()
                }
            }
            for t in p.timers.values().filter(|t| t.alarm.at != 0 && !t.silent && !t.alarm.sent) {
                if self.is_heard(p.pid, t.sig) {
                    next = next.into_iter().chain(self.alarm_at(m, &t.alarm, t.clock)).min()
                }
            }
        }
        next
    }

    pub fn timers(&mut self, m: &mut Machine) {
        let now = m.now();
        let list: Vec<u32> = self.procs.values().filter(|p| p.gone.is_none()).map(|p| p.pid).collect();
        for pid in list {
            for (i, sig) in ALARM_SIGNALS.into_iter().enumerate() {
                let a = self.procs[&pid].alarms[i];
                let c = if i == 0 { Clock::Up } else { Clock::Process(pid) };
                if a.sent || !self.is_heard(pid, sig) || self.alarm_at(m, &a, c).is_none_or(|t| t > now) {
                    continue;
                }
                let used = self.now_for(m, c);
                let a = &mut self.procs.get_mut(&pid).unwrap().alarms[i];
                if i == 0 && a.every > 0 {
                    a.sent = true
                } else {
                    a.forward(used);
                }
                self.send(m, pid, None, Info { sig, code: KERNEL, ..Default::default() })
            }
            let due: Vec<u32> = self.procs[&pid]
                .timers
                .iter()
                .filter(|(_, t)| !t.silent && !t.alarm.sent && self.is_heard(pid, t.sig))
                .filter(|(_, t)| self.alarm_at(m, &t.alarm, t.clock).is_some_and(|t| t <= now))
                .map(|(k, _)| *k)
                .collect();
            for id in due {
                let t = Arc::make_mut(&mut self.procs.get_mut(&pid).unwrap().timers).get_mut(&id).unwrap();
                t.alarm.sent = true;
                let t = t.clone();
                self.send(
                    m,
                    pid,
                    t.tid,
                    Info { sig: t.sig, code: SI_TIMER, pid: id, uid: 0, value: t.value, more: [0; 2] },
                )
            }
        }
    }

    pub(super) fn timer_heard(&mut self, m: &Machine, pid: u32, id: u32) -> u32 {
        let Some(t) = self.procs.get(&pid).and_then(|p| p.timers.get(&id)).filter(|t| t.alarm.sent).cloned() else {
            return 0;
        };
        let now = self.now_for(m, t.clock);
        let t = Arc::make_mut(&mut self.procs.get_mut(&pid).unwrap().timers).get_mut(&id).unwrap();
        t.missed = t.alarm.forward(now).saturating_sub(1).min(i32::MAX as u64) as u32;
        t.alarm.sent = false;
        t.missed
    }

    pub(super) fn alarm_heard(&mut self, m: &Machine, pid: u32) {
        let a = &mut self.procs.get_mut(&pid).unwrap().alarms[0];
        if std::mem::take(&mut a.sent) {
            a.forward(m.now());
        }
    }

    pub(super) fn timers_catch_up(&mut self, m: &mut Machine, pid: u32, sig: u32, thrown: bool) {
        let p = &self.procs[&pid];
        if p.timers.is_empty() && p.alarms.iter().all(|a| a.at == 0) {
            return;
        }
        let up = m.now();
        for (i, s) in ALARM_SIGNALS.into_iter().enumerate() {
            let now = if i == 0 { up } else { self.process_time(m, pid) };
            let a = &mut self.procs.get_mut(&pid).unwrap().alarms[i];
            if s == sig && (thrown || !a.sent) {
                a.sent = false;
                a.forward(now);
            }
        }
        let hit: Vec<(u32, u64)> = self.procs[&pid]
            .timers
            .iter()
            .filter(|(_, t)| t.sig == sig)
            .map(|(k, t)| (*k, self.now_for(m, t.clock)))
            .collect();
        for (id, now) in hit {
            let t = Arc::make_mut(&mut self.procs.get_mut(&pid).unwrap().timers).get_mut(&id).unwrap();
            if thrown || !t.alarm.sent {
                t.alarm.sent = false;
                t.alarm.forward(now);
            }
        }
        m.yield_now()
    }

    pub(super) fn timerfd_create(&mut self, m: &mut Machine, c: &Call) -> R {
        let (clock, flags) = (c.a[0], c.a[1] as u32);
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 || !matches!(clock, 0 | 1 | 7 | 8 | 9) {
            return no(EINVAL);
        }
        if clock >= 8 {
            return no(EPERM);
        }
        let src = Src::Timer(TimerFd { realtime: clock == 0, ..Default::default() });
        ret(self.fd_for(m, src, O_RDWR | flags & O_NONBLOCK, flags & O_CLOEXEC != 0, "anon_inode:[timerfd]")? as u64)
    }

    pub(super) fn timerfd_settime(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, flags, new, old, ..] = c.a;
        if flags & !3 != 0 {
            return no(EINVAL);
        }
        let (every, value) = pair_of(m, c, new, 1)?;
        let (id, o) = self.open_of(m, fd)?;
        let Src::Timer(was) = o.src else { return no(EINVAL) };
        let now = m.now();
        let at = match value {
            0 => 0,
            v if flags & 1 != 0 => moment(m, v, was.realtime).max(1),
            v => now.saturating_add(v),
        };
        let o = self.opens.get_mut(id).unwrap();
        o.src = Src::Timer(TimerFd { realtime: was.realtime, at, every, read: 0 });
        o.acts += 1;
        self.look_again(m);
        write_pair(m, c, old, 1, was.every, was.next(now).map_or(0, |t| t - now))?;
        ok()
    }

    pub(super) fn timerfd_gettime(&mut self, m: &mut Machine, c: &Call) -> R {
        let Src::Timer(t) = self.open_of(m, c.a[0])?.1.src else { return no(EINVAL) };
        let now = m.now();
        if c.a[1] == 0 {
            return no(EFAULT);
        }
        write_pair(m, c, c.a[1], 1, t.every, t.next(now).map_or(0, |t| t - now))?;
        ok()
    }

    pub(super) fn adjtime(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let at = if c.name == "clock_adjtime" {
            if self.clock(m, c.a[0])? != Clock::Real {
                return no(EOPNOTSUPP);
            }
            c.a[1]
        } else {
            c.a[0]
        };
        if m.cpu.get_u32(at)? != 0 {
            return no(EPERM);
        }
        let w = c.word() as usize;
        let now = m.unix();
        let mut b: Vec<u8> = vec![];
        // offset, freq, maxerror, esterror, status, constant, precision, tolerance, time, tick
        let long =
            [0, 1_142_784, 268_500, 412, Abi::here(m).as_first(0x2001), 7, 1, 32_768_000, now / SEC, now % SEC, 10_000];
        b.extend(o.cut(0u64, w));
        for v in long {
            b.extend(o.cut(v, w))
        }
        b.resize(if w == 8 { 208 } else { 128 }, 0);
        if w == 8 {
            b[160..164].copy_from_slice(&o.of(37u32))
        }
        m.cpu.write(at, &b)?;
        ok()
    }
}

const ALARM_SIGNALS: [u32; 3] = [SIGALRM, 26, 27];
