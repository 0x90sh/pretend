//! Waits. Waiters on objects are served in order at the moment of the signal, and [`Waiting::done`]
//! holds the result until the thread runs; every other wait ([`Kind::Again`]) repeats its call once
//! its condition holds.

use super::*;
use crate::machine::Need;
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("CreateEvent", create_event),
    ("OpenEvent", |w, m, a| w.open(m, a, "Event")),
    ("SetEvent", |w, m, a| set_event(w, m, a, true, false)),
    ("SetEventEx", |w, m, a| set_event(w, m, &just(a[0]), true, false)),
    ("SetEventBoostPriority", |w, m, a| set_event(w, m, &just(a[0]), true, false)),
    ("ResetEvent", |w, m, a| set_event(w, m, a, false, false)),
    ("ClearEvent", |w, m, a| set_event(w, m, &just(a[0]), false, false)),
    ("PulseEvent", |w, m, a| set_event(w, m, a, true, true)),
    ("QueryEvent", query_event),
    ("CreateMutant", create_mutant),
    ("OpenMutant", |w, m, a| w.open(m, a, "Mutant")),
    ("ReleaseMutant", release_mutant),
    ("QueryMutant", query_mutant),
    ("CreateSemaphore", create_semaphore),
    ("OpenSemaphore", |w, m, a| w.open(m, a, "Semaphore")),
    ("ReleaseSemaphore", release_semaphore),
    ("QuerySemaphore", query_semaphore),
    ("CreateTimer", create_timer),
    ("CreateTimer2", create_timer2),
    ("OpenTimer", |w, m, a| w.open(m, a, "Timer")),
    ("SetTimer", set_timer),
    ("SetTimer2", set_timer2),
    ("SetTimerEx", set_timer_ex),
    ("CancelTimer", cancel_timer),
    ("CancelTimer2", |w, m, a| cancel_timer(w, m, &just(a[0]))),
    ("QueryTimer", query_timer),
    ("CreateKeyedEvent", |w, m, a| w.create(m, a, |_| Ob::Keyed)),
    ("OpenKeyedEvent", |w, m, a| w.open(m, a, "KeyedEvent")),
    ("WaitForKeyedEvent", |w, m, a| keyed(w, m, a, false)),
    ("ReleaseKeyedEvent", |w, m, a| keyed(w, m, a, true)),
    ("WaitForSingleObject", wait_one),
    ("WaitForMultipleObjects", |w, m, a| wait_many(w, m, a, 8)),
    ("WaitForMultipleObjects32", |w, m, a| wait_many(w, m, a, 4)),
    ("SignalAndWaitForSingleObject", signal_and_wait),
    ("DelayExecution", delay),
    ("YieldExecution", yield_execution),
    ("WaitForAlertByThreadId", wait_by_id),
    ("AlertThreadByThreadId", alert_by_id),
    ("AlertThreadByThreadIdEx", alert_by_id),
    ("AlertMultipleThreadByThreadId", alert_many),
];

#[derive(Clone, Default, Keep)]
pub struct Timer {
    pub auto: bool,
    pub set: bool,
    /// In nanoseconds, 0 for a one-shot timer.
    pub period: u64,
    pub apc: Option<(u32, u64, u64)>,
}

#[derive(Clone, Keep)]
pub struct Waiting {
    pub kind: Kind,
    pub alertable: bool,
    pub until: Option<u64>,
    pub order: u64,
    pub done: Option<u32>,
    /// The timeout expired while the thread was suspended.
    pub late: bool,
}

#[derive(Clone, Debug, Keep)]
pub enum Kind {
    Objects { ids: Arc<[u32]>, all: bool },
    Keyed { obj: u32, key: u64, release: bool },
    ById,
    Delay,
    Suspended,
    Again(Cond),
}

#[derive(Clone, Debug, Keep)]
pub enum Cond {
    Driver(Arc<str>),
    Port(u32),
    Factory(u32),
    PipeData(u32, u32, u64),
    Written(u32, u32, u64),
    Client(u32),
    Instance(Arc<str>),
    Mail(u32),
    Lock(u32, locks::Lock),
    News(u32),
    /// A message at this ALPC port, for the thread that waits for it, or 0 for any listener.
    Letter(u32, u32),
    Talk(u32),
    Line(u32, u32),
    Idle(u32),
    Socks(u64),
    Queue(u32, u64),
    Either(Arc<[u32]>, bool, u32, u64),
    Set(Arc<[u32]>, u32),
    Key(u32),
    Changed(u32),
    Note(u32),
    Settled(u32),
    Debug(u32),
    Card(u32, card::Goal),
    Never,
}

impl Windows {
    fn stopped(&self, t: &Task) -> bool {
        t.suspended > 0 || self.procs.get(&t.pid).is_some_and(|p| p.frozen > 0)
    }

    pub fn ready(&mut self, m: &mut Machine, i: usize) -> bool {
        if let Some(yes) = self.ke.is_some().then(|| self.kernel_ready(m, i)).flatten() {
            return yes;
        }
        let Some(t) = self.tasks.get(&m.sys.threads[i].id) else { return false };
        if self.stopped(t) {
            return false;
        }
        let Some(x) = &t.wait else { return true };
        x.done.is_some()
            || x.late
            || match &x.kind {
                Kind::Suspended => true,
                Kind::Again(c) => self.holds(m, c),
                _ => false,
            }
    }

    pub fn is_idle(&self, pid: u32) -> bool {
        self.procs.get(&pid).is_none_or(|p| p.idle) || self.tasks.values().all(|t| t.pid != pid || t.ended)
    }

    fn holds(&self, m: &Machine, c: &Cond) -> bool {
        match c {
            Cond::Port(p) => matches!(self.ob(*p), Some(Ob::Iocp(p)) if !p.queue.is_empty()),
            Cond::Factory(f) => match self.ob(*f) {
                Some(Ob::Factory(f)) => f.over || f.wanted > 0 || self.holds(m, &Cond::Port(f.port)),
                _ => true,
            },
            Cond::PipeData(p, q, _) => {
                self.pipe_open(*p) != Some(true) || m.sys.world.pipes.get(*q).is_none_or(|q| !q.is_empty())
            }
            Cond::Written(p, q, key) => self.pipe_open(*p) != Some(true) || self.written(m, *p, *q, *key),
            Cond::Client(p) => self.pipe_open(*p) != Some(false),
            Cond::Instance(name) => !matches!(self.free_instance(name), Err(Out::St(st::PIPE_NOT_AVAILABLE))),
            Cond::Mail(s) => self.slots.get(*s).is_none_or(|s| !s.mail.is_empty()),
            Cond::Lock(f, l) => self.lock_free(*f, l),
            Cond::News(f) => self.has_news(*f),
            Cond::Letter(p, tid) => !matches!(self.ob(*p), Some(Ob::Port(p)) if !p.mail(*tid) && !p.refused()),
            Cond::Talk(n) => self.talk_over(*n),
            Cond::Line(p, tid) => self.lpc_ready(*p, *tid),
            Cond::Idle(p) => self.is_idle(*p),
            Cond::Socks(n) => *n != self.socks_changed,
            Cond::Queue(tid, n) => self.win.queues.get(tid).is_none_or(|q| q.count != *n),
            Cond::Either(ids, all, tid, n) => {
                let set = |i: &u32| self.is_set(*i, *tid);
                !ids.is_empty() && if *all { ids.iter().all(set) } else { ids.iter().any(set) }
                    || self.holds(m, &Cond::Queue(*tid, *n))
            }
            Cond::Set(ids, tid) => ids.iter().any(|i| self.is_set(*i, *tid)),
            Cond::Key(c) => {
                let i = &m.sys.world.input;
                *c == 1 && i.pos < i.data.len() as u64 || self.cons.get(c).is_some_and(|c| !c.typed.is_empty())
            }
            Cond::Changed(k) => self.key_news(*k),
            Cond::Note(rm) => self.has_notes(*rm),
            Cond::Settled(t) => self.txn.settled(*t),
            Cond::Debug(id) => self.debug_ready(*id),
            Cond::Card(pid, g) => self.cards.reached(*pid, g),
            Cond::Driver(name) => self.driver_end(name).is_some(),
            Cond::Never => false,
        }
    }

    pub fn resume(&mut self, m: &mut Machine, late: bool) -> Reply {
        if let Some(r) = self.ke.is_some().then(|| self.kernel_resume(m, late)).flatten() {
            return r;
        }
        let Some(old) = m.thread().wait.clone() else { return Reply::Done };
        let stopped = self.tasks.get(&m.tid()).is_some_and(|t| self.stopped(t));
        let t = self.task(m);
        let Some(x) = t.wait.clone() else { return Reply::Done };
        if stopped {
            Arc::make_mut(t.wait.as_mut().unwrap()).late |= late;
            return Reply::Wait(Wait { until: None, ..old });
        }
        t.wait = None;
        let (Some(nr), Some(args)) = (old.what.first(), old.what.get(1..)) else { return Reply::Done };
        let mut a: A = [0; MAX_ARGS];
        a.copy_from_slice(args);
        let late = late || x.late;
        let status = match (x.done, &x.kind) {
            (Some(s), _) => s,
            (None, Kind::Suspended) => return Reply::Done,
            (None, Kind::Again(_)) => return self.do_call(m, *nr as u32, a, Some(Again { late, until: x.until })),
            (None, Kind::Delay) => st::SUCCESS,
            (None, _) if late => st::TIMEOUT,
            _ => return Reply::Wait(old),
        };
        self.over(m, *nr as u32, a, status)
    }

    pub fn sleep(&mut self, m: &mut Machine, kind: Kind, alertable: bool, until: Option<u64>, on: String) -> Out {
        self.order += 1;
        let order = self.order;
        self.task(m).wait = Some(Arc::new(Waiting { kind, alertable, until, order, done: None, late: false }));
        Out::Wait(Wait { until, on: on.into(), what: Arc::new([]) })
    }

    pub fn sleep_until(&mut self, m: &mut Machine, c: Cond, alertable: bool, limit: Option<u64>, on: String) -> Out {
        let until = match self.again {
            Some(Again { late: true, .. }) => return Out::St(st::TIMEOUT),
            Some(x) => x.until,
            None => limit,
        };
        if let Some(s) = self.alert_status(m, alertable) {
            return Out::St(s);
        }
        if until.is_some_and(|u| u <= m.now()) {
            return Out::St(st::TIMEOUT);
        }
        self.sleep(m, Kind::Again(c), alertable, until, on)
    }

    fn alert_status(&mut self, m: &Machine, alertable: bool) -> Option<u32> {
        if !alertable {
            return None;
        }
        let t = self.task(m);
        if std::mem::take(&mut t.alerted) {
            return Some(st::ALERTED);
        }
        (!t.apcs.is_empty()).then_some(st::USER_APC)
    }

    pub fn wake(&mut self, m: &mut Machine, tid: u32, status: u32) {
        if let Some(x) = self.tasks.get_mut(&tid).and_then(|t| t.wait.as_mut()) {
            Arc::make_mut(x).done = Some(status);
            m.yield_now()
        }
    }

    pub fn give_up(&mut self, m: &mut Machine, tid: u32) {
        self.stops_asking(m, tid);
        if let Some(Kind::Again(Cond::Written(p, _, key))) =
            self.tasks.get(&tid).and_then(|t| t.wait.as_ref()).map(|w| &w.kind)
        {
            let (p, key) = (*p, *key);
            self.unwrite(m, p, key);
            self.poll_io(m)
        }
    }

    pub fn cancel_wait(&mut self, m: &mut Machine, tid: u32) -> bool {
        let w = self.tasks.get(&tid).and_then(|t| t.wait.as_ref());
        let yes = w.is_some_and(|w| w.done.is_none() && matches!(w.kind, Kind::Again(_)));
        if yes {
            self.give_up(m, tid);
            self.wake(m, tid, st::CANCELLED)
        }
        yes
    }

    pub fn wake_alertable(&mut self, m: &mut Machine, tid: u32, status: u32) -> bool {
        let w = self.tasks.get(&tid).and_then(|t| t.wait.as_ref());
        let yes = w.is_some_and(|w| w.alertable && w.done.is_none());
        if yes {
            self.wake(m, tid, status)
        }
        yes
    }

    /// Whether a wait for this object would end now. Kinds without a signal state never block.
    pub fn is_set(&self, id: u32, tid: u32) -> bool {
        match self.ob(id) {
            Some(Ob::Event { set, .. }) => *set,
            Some(Ob::Mutant { owner, .. }) => *owner == 0 || *owner == tid,
            Some(Ob::Semaphore { count, .. }) => *count > 0,
            Some(Ob::Timer(t)) => t.set,
            Some(Ob::Process(p)) => self.procs.get(p).is_none_or(|p| p.exit.is_some()),
            Some(Ob::Thread(t)) => self.tasks.get(t).is_none_or(|t| t.ended),
            Some(Ob::File(f)) => f.signaled,
            Some(Ob::Iocp(p)) => !p.queue.is_empty(),
            Some(Ob::Debug(_)) => self.debug_ready(id),
            Some(Ob::Port(p)) if p.waitable() => p.signs > 0,
            // a job is signaled when its time limit expires, not when its last process ends
            Some(Ob::Job(j)) => j.over,
            Some(Ob::Plain(txn::HEAVY)) => self.txn.settled(id),
            Some(Ob::Plain(txn::RM)) => self.has_notes(id),
            _ => true,
        }
    }

    /// Consumes the signal of an object. Returns true if a mutant was abandoned by its last owner.
    pub fn take(&mut self, id: u32, tid: u32) -> bool {
        match self.objs.get_mut(id).map(|o| &mut o.kind) {
            Some(Ob::Event { auto: true, set }) => *set = false,
            Some(Ob::Timer(t)) if t.auto => t.set = false,
            Some(Ob::Semaphore { count, .. }) => *count -= 1,
            Some(Ob::Port(p)) if p.waitable() => Arc::make_mut(p).signs -= 1,
            Some(Ob::Mutant { owner, count, abandoned }) => {
                *owner = tid;
                *count -= 1;
                return std::mem::take(abandoned);
            }
            _ => {}
        }
        false
    }

    pub fn needs(&self, tid: u32, w: &Wait) -> Option<Need> {
        let x = self.tasks.get(&tid)?.wait.as_ref()?;
        match &x.kind {
            Kind::ById => w.what.get(1).map(|at| Need::Word(*at)),
            Kind::Objects { ids, all } if *all || ids.len() == 1 => {
                let i = ids.iter().find(|i| !self.is_set(**i, tid))?;
                match self.ob(*i)? {
                    Ob::Mutant { .. } => Some(Need::Object(*i)),
                    Ob::Thread(t) => Some(Need::End(*t)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub fn owned(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.objs.iter().filter_map(|(id, o)| match o.kind {
            Ob::Mutant { owner, .. } if owner != 0 => Some((id, owner)),
            _ => None,
        })
    }

    pub fn joined(&self, m: &mut Machine, name: &str, raw: &[u64; 6]) -> Vec<u32> {
        let word = if name.ends_with("32") { 4 } else { 8 };
        let list = match name.strip_prefix("NtWaitFor") {
            Some("SingleObject") => vec![raw[0]],
            Some(n) if n.starts_with("MultipleObjects") => {
                (0..raw[0].min(64)).filter_map(|i| m.cpu.read_n(raw[1] + i * word, word as usize).ok()).collect()
            }
            _ => vec![],
        };
        let thread = |h: u64| match self.ob(self.handle(m, h).ok()?.obj)? {
            Ob::Thread(t) => Some(*t),
            _ => None,
        };
        list.into_iter().filter_map(thread).collect()
    }

    pub fn object(&self, id: u32) -> String {
        self.objs.get(id).map_or("a deleted object".into(), |o| self.describe(o))
    }

    pub fn try_objects(&mut self, ids: &[u32], all: bool, tid: u32) -> Option<u32> {
        if all {
            if !ids.iter().all(|i| self.is_set(*i, tid)) {
                return None;
            }
            let left = ids.iter().fold(false, |l, i| self.take(*i, tid) | l);
            return Some(if left { st::ABANDONED } else { st::SUCCESS });
        }
        let i = ids.iter().position(|i| self.is_set(*i, tid))?;
        let left = self.take(ids[i], tid);
        Some(i as u32 + if left { st::ABANDONED } else { 0 })
    }

    pub fn signal(&mut self, m: &mut Machine, id: u32) {
        if self.ke.is_some() {
            self.show_state(m, id);
            m.yield_now()
        }
        if self.cards.watched(id) {
            card::go_on(self, m)
        }
        loop {
            let mut next: Option<(u64, bool, u32)> = None;
            let mut offer = |order, thread, who| {
                if next.is_none_or(|n| order < n.0) {
                    next = Some((order, thread, who))
                }
            };
            for t in self.tasks.values() {
                let Some(w) = t.wait.as_ref().filter(|w| w.done.is_none()) else { continue };
                let Kind::Objects { ids, all } = &w.kind else { continue };
                let enough = if *all { ids.iter().all(|i| self.is_set(*i, t.tid)) } else { self.is_set(id, t.tid) };
                if ids.contains(&id) && enough {
                    offer(w.order, true, t.tid)
                }
            }
            for p in self.armed.iter() {
                if let Some(Ob::Packet(Some(x))) = self.ob(*p) {
                    if x.target == id && self.is_set(id, 0) {
                        offer(x.order, false, *p)
                    }
                }
            }
            match next {
                None => return,
                Some((_, true, tid)) => {
                    let w = self.tasks[&tid].wait.clone().unwrap();
                    let Kind::Objects { ids, all } = &w.kind else { return };
                    let Some(s) = self.try_objects(ids, *all, tid) else { return };
                    self.wake(m, tid, s)
                }
                Some((_, false, p)) => {
                    self.take(id, 0);
                    self.packet_done(m, p)
                }
            }
        }
    }

    pub fn give_back(&mut self, m: &mut Machine, id: u32) {
        if let Ok((count, max)) = kind_mut!(self, id, Ob::Semaphore { count, max } => (count, *max)) {
            if *count < max {
                *count += 1;
                self.signal(m, id)
            }
        }
    }

    pub fn free(&mut self, tid: u32) {
        if let Some(t) = self.tasks.get_mut(&tid) {
            t.wait = None
        }
    }

    pub fn event_set(&self, id: u32) -> bool {
        !matches!(self.ob(id), Some(Ob::Event { set: false, .. }))
    }

    pub fn set_event(&mut self, m: &mut Machine, id: u32) {
        if let Ok(set) = kind_mut!(self, id, Ob::Event { set, .. } => set) {
            *set = true;
            self.signal(m, id)
        }
    }

    fn wait_objects(&mut self, m: &mut Machine, ids: Vec<u32>, all: bool, alertable: bool, until: Option<u64>) -> R {
        if let Some(s) = self.try_objects(&ids, all, m.tid()) {
            return Ok(s);
        }
        if let Some(s) = self.alert_status(m, alertable) {
            return Ok(s);
        }
        if until.is_some_and(|u| u <= m.now()) {
            return Ok(st::TIMEOUT);
        }
        let names: Vec<String> = ids.iter().take(4).filter_map(|i| Some(self.describe(self.objs.get(*i)?))).collect();
        let on = names.join(if all { " and " } else { " or " });
        Err(self.sleep(m, Kind::Objects { ids: ids.into(), all }, alertable, until, on))
    }

    pub fn timer_due(&self) -> Option<u64> {
        self.timers.values().copied().chain(self.window_timer_due()).min()
    }

    pub fn fire_timers(&mut self, m: &mut Machine) {
        self.fire_window_timers(m);
        let now = m.now();
        let due: Vec<(u32, u64)> = self.timers.iter().filter(|(_, d)| **d <= now).map(|(k, v)| (*k, *v)).collect();
        for (id, at) in due {
            self.timers.remove(&id);
            if self.undecided(id) {
                self.end_txn(m, id, false, "its timeout expired")
            }
            let Ok(t) = kind_mut!(self, id, Ob::Timer(t) => t) else { continue };
            t.set = true;
            let (period, apc) = (t.period, t.apc);
            if period > 0 {
                self.timers.insert(id, at + ((now - at) / period + 1) * period);
            }
            if let Some((tid, routine, context)) = apc {
                let ft = filetime(m.unix());
                self.queue_apc(m, tid, Apc { routine, args: [context, ft as u32 as u64, ft >> 32], special: false });
            }
            self.signal(m, id)
        }
    }

    fn arm_timer(
        &mut self,
        m: &mut Machine,
        id: u32,
        due: Option<u64>,
        period: u64,
        apc: Option<(u32, u64, u64)>,
    ) -> Result<bool, Out> {
        let t = kind_mut!(self, id, Ob::Timer(t) => t)?;
        let was = std::mem::take(&mut t.set);
        (t.period, t.apc) = (period, apc);
        match due {
            Some(d) => self.timers.insert(id, d),
            None => self.timers.remove(&id),
        };
        if due.is_some_and(|d| d <= m.now()) {
            self.fire_timers(m)
        } else {
            m.yield_now()
        }
        Ok(was)
    }
}

fn just(h: u64) -> A {
    let mut a = [0; MAX_ARGS];
    a[0] = h;
    a
}

fn create_event(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    if a[3] as u32 > 1 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let (auto, set) = (a[3] as u32 == 1, a[4] as u8 != 0);
    w.create(m, a, |_| Ob::Event { auto, set })
}

fn set_event(w: &mut Windows, m: &mut Machine, a: &A, to: bool, pulse: bool) -> R {
    let id = w.need(m, a[0], "Event", 2)?;
    if a[1] != 0 {
        m.cpu.probe_write(a[1], 4)?;
    }
    let set = kind_mut!(w, id, Ob::Event { set, .. } => set)?;
    let was = std::mem::replace(set, to);
    if to && !was {
        w.signal(m, id)
    }
    if pulse {
        *kind_mut!(w, id, Ob::Event { set, .. } => set)? = false
    }
    if a[1] != 0 {
        m.cpu.write_u32(a[1], was as u32)?;
    }
    Ok(st::SUCCESS)
}

pub fn simple(a: &A, questions: u32, len: u32) -> Result<(), Out> {
    match () {
        _ if a[1] as u32 >= questions => Err(Out::St(st::INVALID_INFO_CLASS)),
        _ if a[3] as u32 != len => Err(Out::St(st::INFO_LENGTH_MISMATCH)),
        _ => Ok(()),
    }
}

fn query_event(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    simple(a, 1, 8)?;
    let id = w.need(m, a[0], "Event", 1)?;
    let (auto, set) = kind_of!(w, id, Ob::Event { auto, set } => (*auto, *set))?;
    give(m, a[2], a[3], a[4], &Bytes::new().u32(auto as u32).u32(set as u32).0)
}

fn create_mutant(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let owner = if a[3] as u8 != 0 { m.tid() } else { 0 };
    w.create(m, a, |_| Ob::Mutant { owner, count: (owner == 0) as i32, abandoned: false })
}

fn release_mutant(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.handle(m, a[0])?.obj;
    let tid = m.tid();
    if a[1] != 0 {
        m.cpu.probe_write(a[1], 4)?;
    }
    let (owner, count) = kind_mut!(w, id, Ob::Mutant { owner, count, .. } => (owner, count))?;
    if *owner != tid {
        return Err(Out::St(st::MUTANT_NOT_OWNED));
    }
    let was = *count;
    *count += 1;
    if *count == 1 {
        *owner = 0;
        w.signal(m, id)
    }
    if a[1] != 0 {
        m.cpu.write_u32(a[1], was as u32)?;
    }
    Ok(st::SUCCESS)
}

fn query_mutant(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    simple(a, 2, [8, 16][a[1] as usize & 1])?;
    let id = w.need(m, a[0], "Mutant", 1)?;
    let (owner, count, left) = kind_of!(w, id, Ob::Mutant { owner, count, abandoned } => (*owner, *count, *abandoned))?;
    match a[1] as u32 {
        0 => {
            let b = Bytes::new().u32(count as u32).u8((owner == m.tid()) as u8).u8(left as u8).u16(0);
            give(m, a[2], a[3], a[4], &b.0)
        }
        _ => {
            let pid = w.tasks.get(&owner).map_or(0, |t| t.pid);
            give(m, a[2], a[3], a[4], &Bytes::new().u64(pid as u64).u64(owner as u64).0)
        }
    }
}

impl Windows {
    pub fn abandon(&mut self, m: &mut Machine, tid: u32) {
        let own: Vec<u32> = self
            .objs
            .iter()
            .filter(|(_, o)| matches!(o.kind, Ob::Mutant { owner, .. } if owner == tid))
            .map(|x| x.0)
            .collect();
        for id in own {
            if let Ok(x) = kind_mut!(self, id, Ob::Mutant { owner, count, abandoned } => (owner, count, abandoned)) {
                (*x.0, *x.1, *x.2) = (0, 1, true)
            }
            self.signal(m, id)
        }
    }
}

fn create_semaphore(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (count, max) = (a[3] as i32, a[4] as i32);
    if max <= 0 || count < 0 || count > max {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    w.create(m, a, |_| Ob::Semaphore { count, max })
}

fn release_semaphore(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.need(m, a[0], "Semaphore", 2)?;
    let n = a[1] as i32;
    if n <= 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if a[2] != 0 {
        m.cpu.probe_write(a[2], 4)?;
    }
    let (count, max) = kind_mut!(w, id, Ob::Semaphore { count, max } => (count, *max))?;
    let was = *count;
    match was.checked_add(n).filter(|c| *c <= max) {
        Some(c) => *count = c,
        None => return Err(Out::St(st::SEMAPHORE_LIMIT_EXCEEDED)),
    }
    w.signal(m, id);
    if a[2] != 0 {
        m.cpu.write_u32(a[2], was as u32)?;
    }
    Ok(st::SUCCESS)
}

fn query_semaphore(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    simple(a, 1, 8)?;
    let id = w.need(m, a[0], "Semaphore", 1)?;
    let (count, max) = kind_of!(w, id, Ob::Semaphore { count, max } => (*count, *max))?;
    give(m, a[2], a[3], a[4], &Bytes::new().u32(count as u32).u32(max as u32).0)
}

fn create_timer(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    if a[3] as u32 > 1 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let auto = a[3] as u32 == 1;
    w.create(m, a, |_| Ob::Timer(Timer { auto, ..Default::default() }))
}

fn create_timer2(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let mut b = [0; MAX_ARGS];
    b[..3].copy_from_slice(&[a[0], a[4], a[2]]);
    let auto = a[3] as u32 >> 31 == 0;
    w.create(m, &b, |_| Ob::Timer(Timer { auto, ..Default::default() }))
}

fn set_timer(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, due_at, routine, context, _, period, was, ..] = *a;
    let id = w.need(m, h, "Timer", 2)?;
    if (period as i32) < 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if was != 0 {
        m.cpu.probe_write(was, 1)?;
    }
    let t = m.cpu.read_u64(due_at)? as i64;
    let when = Some(due(m, t).unwrap_or(u64::MAX));
    let apc = (routine != 0).then(|| (m.tid(), routine, context));
    let old = w.arm_timer(m, id, when, period as u32 as u64 * 1_000_000, apc)?;
    if was != 0 {
        m.cpu.write(was, &[old as u8])?;
    }
    Ok(st::SUCCESS)
}

fn set_timer2(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.need(m, a[0], "Timer", 2)?;
    let t = m.cpu.read_u64(a[1])? as i64;
    let period = if a[2] == 0 { 0 } else { m.cpu.read_u64(a[2])? };
    let when = Some(due(m, t).unwrap_or(u64::MAX));
    w.arm_timer(m, id, when, period.saturating_mul(100), None)?;
    Ok(st::SUCCESS)
}

fn set_timer_ex(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    if a[1] as u32 != 0 {
        return Err(Out::St(st::INVALID_INFO_CLASS));
    }
    if a[3] as u32 != 0x30 {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let p = a[2];
    let mut b = just(a[0]);
    b[1] = p;
    b[2] = m.cpu.read_u64(p + 8)?;
    b[3] = m.cpu.read_u64(p + 16)?;
    b[5] = m.cpu.read_u32(p + 32)? as u64;
    b[6] = m.cpu.read_u64(p + 40)?;
    set_timer(w, m, &b)
}

fn cancel_timer(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.need(m, a[0], "Timer", 2)?;
    if a[1] != 0 {
        m.cpu.probe_write(a[1], 1)?;
    }
    let set = kind_of!(w, id, Ob::Timer(t) => t.set)?;
    w.timers.remove(&id);
    if a[1] != 0 {
        m.cpu.write(a[1], &[set as u8])?;
    }
    Ok(st::SUCCESS)
}

fn query_timer(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    simple(a, 1, 16)?;
    let id = w.need(m, a[0], "Timer", 1)?;
    let set = kind_of!(w, id, Ob::Timer(t) => t.set)?;
    let left = w.timers.get(&id).map_or(0, |d| d.saturating_sub(m.now()) / 100);
    give(m, a[2], a[3], a[4], &Bytes::new().u64(left).u8(set as u8).to(16).0)
}

fn wait_one(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let until = timeout(m, a[2])?;
    let id = w.need_any(m, a[0], 0x100000)?;
    w.wait_objects(m, vec![id], false, a[1] as u8 != 0, until)
}

fn wait_many(w: &mut Windows, m: &mut Machine, a: &A, word: u64) -> R {
    let [n, at, kind, alertable, limit, ..] = *a;
    let n = n as u32 as u64;
    if n == 0 || n > 64 {
        return Err(Out::St(st::INVALID_PARAMETER_1));
    }
    if kind as u32 > 1 {
        return Err(Out::St(st::INVALID_PARAMETER_3));
    }
    let until = timeout(m, limit)?;
    let mut ids = vec![];
    for i in 0..n {
        let h = m.cpu.read_n(at + i * word, word as usize)?;
        ids.push(w.need_any(m, h, 0x100000)?)
    }
    let all = kind as u32 == 0;
    if all && ids.iter().enumerate().any(|(i, x)| ids[..i].contains(x)) {
        return Err(Out::St(st::INVALID_PARAMETER_MIX));
    }
    w.wait_objects(m, ids, all, alertable as u8 != 0, until)
}

fn signal_and_wait(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let until = timeout(m, a[3])?;
    let id = w.need_any(m, a[1], 0x100000)?;
    let s = w.handle(m, a[0])?.obj;
    match w.ob(s) {
        Some(Ob::Event { .. }) => set_event(w, m, &just(a[0]), true, false)?,
        Some(Ob::Mutant { .. }) => release_mutant(w, m, &just(a[0]))?,
        Some(Ob::Semaphore { .. }) => {
            let mut b = just(a[0]);
            b[1] = 1;
            release_semaphore(w, m, &b)?
        }
        _ => return Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
    };
    w.wait_objects(m, vec![id], false, a[2] as u8 != 0, until)
}

fn delay(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let t = m.cpu.read_u64(a[1])? as i64;
    let until = due(m, t);
    if let Some(s) = w.alert_status(m, a[0] as u8 != 0) {
        return Ok(s);
    }
    if until.is_some_and(|u| u <= m.now()) {
        m.yield_now();
        return Ok(st::SUCCESS);
    }
    let on = until.map_or("the end of an infinite sleep".into(), |u| {
        format!("the end of a {} ms sleep", (u - m.now()) / 1_000_000)
    });
    Err(w.sleep(m, Kind::Delay, a[0] as u8 != 0, until, on))
}

fn yield_execution(_: &mut Windows, m: &mut Machine, _: &A) -> R {
    let me = m.tid();
    let others = m.sys.threads.iter().any(|t| !t.dead && t.id != me && t.wait.is_none());
    m.yield_now();
    Ok(if others { st::SUCCESS } else { st::NO_YIELD_PERFORMED })
}

/// Keyed events: a waiter and a releaser of the same key each block until the other arrives.
fn keyed(w: &mut Windows, m: &mut Machine, a: &A, release: bool) -> R {
    let [h, key, alertable, limit, ..] = *a;
    if key & 1 != 0 {
        return Err(Out::St(st::INVALID_PARAMETER_1));
    }
    let until = timeout(m, limit)?;
    let obj = if h == 0 { 0 } else { w.handle(m, h)?.obj };
    if h != 0 {
        kind_of!(w, obj, Ob::Keyed => ())?
    }
    let pid = m.pid();
    let other = w.tasks.values().filter(|t| t.pid == pid).filter_map(|t| {
        let x = t.wait.as_ref().filter(|x| x.done.is_none())?;
        matches!(x.kind, Kind::Keyed { obj: o, key: k, release: r } if o == obj && k == key && r != release)
            .then_some((x.order, t.tid))
    });
    if let Some((_, tid)) = other.min() {
        w.wake(m, tid, st::SUCCESS);
        return Ok(st::SUCCESS);
    }
    if let Some(s) = w.alert_status(m, alertable as u8 != 0) {
        return Ok(s);
    }
    if until.is_some_and(|u| u <= m.now()) {
        return Ok(st::TIMEOUT);
    }
    let on = format!("key {key:#x}");
    Err(w.sleep(m, Kind::Keyed { obj, key, release }, alertable as u8 != 0, until, on))
}

fn wait_by_id(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let until = timeout(m, a[1])?;
    if std::mem::take(&mut w.task(m).alerted_by_id) {
        return Ok(st::ALERTED);
    }
    if until.is_some_and(|u| u <= m.now()) {
        return Ok(st::TIMEOUT);
    }
    Err(w.sleep(m, Kind::ById, false, until, format!("a change at {:#x}", a[0])))
}

impl Windows {
    fn alert_id(&mut self, m: &mut Machine, tid: u32) -> R {
        let pid = m.pid();
        let t = self.tasks.get_mut(&tid).filter(|t| !t.ended).ok_or(Out::St(st::INVALID_CID))?;
        if t.pid != pid {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        if t.wait.as_ref().is_some_and(|x| x.done.is_none() && matches!(x.kind, Kind::ById)) {
            self.wake(m, tid, st::ALERTED)
        } else {
            t.alerted_by_id = true
        }
        Ok(st::SUCCESS)
    }
}

fn alert_by_id(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.alert_id(m, a[0] as u32)
}

fn alert_many(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    if a[1] as u32 > 4096 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let list = m.cpu.read_vec(a[0], a[1] as usize * 8)?;
    for t in list.chunks_exact(8) {
        let _ = w.alert_id(m, u32::from_le_bytes(t[..4].try_into().unwrap()));
    }
    Ok(st::SUCCESS)
}
