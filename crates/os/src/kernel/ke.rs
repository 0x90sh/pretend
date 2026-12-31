//! Dispatcher objects, waits, timers, DPCs, APCs and processors. The state of an object is in guest
//! memory, as on Windows; only its waiters are kept here.

use super::ob::Thing;
use super::*;

pub type Kept = (Arc<Later>, Option<u64>, Box<str>);

#[derive(Clone, Default, Keep)]
pub struct State {
    pub timers: BTreeMap<u64, (u64, u64, u64)>,
    pub waits: BTreeMap<u64, Kept>,
    pub next_wait: u64,
    pub barriers: BTreeMap<u64, (u32, u32, u32)>,
}

const ET: &str = "_ETHREAD";
/// Types of a DISPATCHER_HEADER.
mod kind {
    pub const AUTO: u8 = 1;
    pub const MUTANT: u8 = 2;
    pub const PROCESS: u8 = 3;
    pub const QUEUE: u8 = 4;
    pub const SEMAPHORE: u8 = 5;
    pub const THREAD: u8 = 6;
    pub const TIMER: u8 = 8;
    pub const AUTO_TIMER: u8 = 9;
}

/// Waits and timers end with a tick of the system clock, so a timeout is rounded up to the next one.
fn with_tick(t: Option<u64>) -> Option<u64> {
    t.map(|t| if t >= u64::MAX / 8 { t } else { t.div_ceil(TICK) * TICK })
}

fn state(m: &Machine, at: u64) -> i32 {
    peek_n(m, at + 4, 4) as u32 as i32
}

fn set_state(m: &mut Machine, at: u64, v: i32) {
    m.cpu.poke(at + 4, &v.to_le_bytes());
}

fn sort(m: &Machine, at: u64) -> u8 {
    peek_n(m, at, 1) as u8 & 0x7f
}

impl Windows {
    fn seen_by_programs(&self, at: u64) -> Option<u32> {
        match self.kobj(at) {
            Some(Thing::Ob(id)) => Some(*id),
            Some(Thing::Process(p)) => self.procs.get(p).map(|p| p.obj),
            Some(Thing::Thread(t)) => self.tasks.get(t).map(|t| t.obj),
            _ => None,
        }
    }

    pub fn is_free(&self, m: &Machine, at: u64, tid: u32) -> bool {
        if let Some(id) = self.seen_by_programs(at) {
            return self.is_set(id, tid);
        }
        if let Some(Thing::Process(_)) = self.kobj(at) {
            return false;
        }
        let v = state(m, at);
        match sort(m, at) {
            kind::MUTANT => v > 0 || peek_n(m, at + 0x28, 8) == self.ke().sides.get(&tid).map_or(0, |s| s.ethread),
            _ => v > 0,
        }
    }

    fn take_free(&mut self, m: &mut Machine, at: u64, tid: u32) -> u32 {
        if let Some(id) = self.seen_by_programs(at) {
            let left = self.take(id, tid);
            self.show_state(m, id);
            return if left { st::ABANDONED } else { 0 };
        }
        match sort(m, at) {
            kind::AUTO | kind::AUTO_TIMER => set_state(m, at, 0),
            kind::SEMAPHORE => set_state(m, at, state(m, at) - 1),
            kind::MUTANT => {
                let v = state(m, at) - 1;
                set_state(m, at, v);
                if v == 0 {
                    let e = self.ke().sides.get(&tid).map_or(0, |s| s.ethread);
                    m.cpu.poke(at + 0x28, &e.to_le_bytes());
                    let off = peek_n(m, at + 0x31, 1) as i64;
                    self.apc_region(m, tid, -off)
                }
                if peek_n(m, at + 0x30, 1) & 1 != 0 {
                    m.cpu.poke(at + 0x30, &[0]);
                    return st::ABANDONED;
                }
            }
            _ => {}
        }
        0
    }

    /// Kernel APCs are disabled while this count is negative.
    pub fn apc_region(&mut self, m: &mut Machine, tid: u32, by: i64) {
        let e = self.ke().sides.get(&tid).map_or(0, |s| s.ethread);
        if e != 0 && by != 0 {
            let v = self.kget(m, e, ET, "Tcb.KernelApcDisable").unwrap_or(0) as u16;
            self.set(m, e, ET, "Tcb.KernelApcDisable", v.wrapping_add(by as i16 as u16) as u64)
        }
    }

    fn wait_name(&self, m: &Machine, at: u64) -> String {
        if let Some(t) = self.thing_text(at) {
            return t;
        }
        let what = match sort(m, at) {
            0 | kind::AUTO => "event",
            kind::MUTANT => "mutex",
            kind::PROCESS => "process",
            kind::QUEUE => "queue",
            kind::SEMAPHORE => "semaphore",
            kind::THREAD => "thread",
            kind::TIMER | kind::AUTO_TIMER => "timer",
            _ => "object",
        };
        match self.piece_of(at) {
            _ if self.image_at(at).is_some() => format!("the {what} {}", self.place_name(at)),
            _ => format!("the {what} at {at:#x}"),
        }
    }

    pub fn wait_for(&mut self, m: &mut Machine, list: &[u64], all: bool, alertable: bool, timeout: u64) -> Ans {
        let tid = m.tid();
        let known = |s: u8| s <= kind::THREAD || s == kind::TIMER || s == kind::AUTO_TIMER;
        for at in list {
            let mut b = [0; 8];
            if m.cpu.peek(*at, &mut b) < 8 {
                return Err(Out::Fault(pretend_core::cpu::Fault::Page {
                    at: *at,
                    access: pretend_core::cpu::Access::Read,
                    why: Why::Unmapped,
                }));
            }
            if self.kobj(*at).is_none() && !known(b[0] & 0x7f) {
                return unknown(format!("a wait for an object at {at:#x} that is not an event, mutex, semaphore, timer, process or thread (its type is {})", b[0]));
            }
            // a kernel object that was never initialized, so nothing would ever signal it
            if b == [0; 8]
                && peek_n(m, *at + 8, 8) == 0
                && self.image_at(*at).is_some_and(|i| i.base == self.ke().layout.nt)
            {
                return unknown(format!(
                    "a wait for {}, which kernel initialization would set up",
                    self.place_name(*at)
                ));
            }
        }
        if let Some(v) = self.end_wait(m, list, all, tid) {
            return Ok(v as u64);
        }
        let until = match timeout {
            0 => None,
            at => {
                let mut b = [0; 8];
                if m.cpu.peek(at, &mut b) < 8 {
                    return Err(Out::Fault(pretend_core::cpu::Fault::Page {
                        at,
                        access: pretend_core::cpu::Access::Read,
                        why: Why::Unmapped,
                    }));
                }
                let t = i64::from_le_bytes(b);
                if t == 0 {
                    return Ok(st::TIMEOUT as u64);
                }
                with_tick(due(m, t))
            }
        };
        if Self::irql(m) >= DISPATCH {
            let core = self.core_of(tid);
            let code = if self.ke().cores[core].in_dpc { 0xb8 } else { 0xa };
            let e = self.side(m).ethread;
            return self.break_down(
                m,
                code,
                [e, Self::irql(m), 0, m.cpu.regs.pc],
                "it waits at DISPATCH_LEVEL or above, where no other thread can run to end the wait",
            );
        }
        let names: Vec<String> = list.iter().take(4).map(|a| self.wait_name(m, *a)).collect();
        let on = names.join(if all { " and " } else { " or " });
        let data: Vec<u64> =
            [tid as u64, all as u64, alertable as u64].into_iter().chain(list.iter().copied()).collect();
        self.thread_state(m, 5);
        Err(self.sleep_until_ready(m, until, kernel_step!(wait_ready), kernel_step!(wait_over), &data, on))
    }

    fn end_wait(&mut self, m: &mut Machine, list: &[u64], all: bool, tid: u32) -> Option<u32> {
        if all {
            if !list.iter().all(|a| self.is_free(m, *a, tid)) {
                return None;
            }
            let left = list.iter().fold(0, |s, a| self.take_free(m, *a, tid) | s);
            return Some(left);
        }
        let i = list.iter().position(|a| self.is_free(m, *a, tid))?;
        Some(self.take_free(m, list[i], tid) + i as u32)
    }

    pub fn thread_state(&mut self, m: &mut Machine, v: u64) {
        let e = self.side(m).ethread;
        if e != 0 {
            self.set(m, e, ET, "Tcb.State", v)
        }
    }

    pub fn arm(&mut self, m: &mut Machine, at: u64, due_in: i64, period: u64, dpc: u64) -> bool {
        let was = self.k().ke.timers.remove(&at).is_some();
        set_state(m, at, 0);
        let when = with_tick(due(m, due_in)).unwrap_or(u64::MAX / 8);
        m.cpu.poke(at + 0x18, &(when / 100).to_le_bytes());
        m.cpu.poke(at + 0x30, &dpc.to_le_bytes());
        m.cpu.poke(at + 0x3c, &((period / 1_000_000) as u32).to_le_bytes());
        let flags = peek_n(m, at + 3, 1) as u8 | 0x80;
        m.cpu.poke(at + 3, &[flags]);
        self.k().ke.timers.insert(at, (when, period, dpc));
        m.yield_now();
        was
    }

    pub fn disarm(&mut self, m: &mut Machine, at: u64) -> bool {
        let was = self.k().ke.timers.remove(&at).is_some();
        if was {
            let flags = peek_n(m, at + 3, 1) as u8 & !0x80;
            m.cpu.poke(at + 3, &[flags]);
        }
        was
    }

    pub fn kernel_timer(&self) -> Option<u64> {
        let k = self.ke.as_ref()?;
        k.ke.timers.values().map(|t| t.0).chain(k.ex.timers.values().filter_map(|t| t.due)).min()
    }

    pub fn fire_kernel_timers(&mut self, m: &mut Machine) {
        if self.ke.is_none() {
            return;
        }
        let now = m.now();
        let mut over: Vec<(u64, u64)> =
            self.ke().ke.timers.iter().filter(|(_, t)| t.0 <= now).map(|(a, t)| (t.0, *a)).collect();
        over.sort();
        for (_, at) in over {
            let Some((when, period, dpc)) = self.k().ke.timers.remove(&at) else { continue };
            set_state(m, at, 1);
            if period > 0 {
                let next = (when + period).max(now - now % period.max(1) + 1);
                self.k().ke.timers.insert(at, (next, period, dpc));
            } else {
                let flags = peek_n(m, at + 3, 1) as u8 & !0x80;
                m.cpu.poke(at + 3, &[flags]);
            }
            if dpc != 0 {
                // the last two arguments of the DPC hold the time
                let t = now / 100;
                self.queue_dpc(m, dpc, t & 0xffff_ffff, t >> 32);
            }
        }
        self.fire_ex_timers(m)
    }

    pub fn queue_dpc(&mut self, m: &mut Machine, at: u64, a1: u64, a2: u64) -> bool {
        if peek_n(m, at + 0x38, 8) != 0 {
            return false;
        }
        let n = self.ke().cores.len();
        let nr = peek_n(m, at + 2, 2) as usize;
        let core = if nr >= 0x40 { (nr & 0x3f) % n } else { self.core_of(m.tid()) };
        let prcb = self.ke().cores[core].prcb;
        m.cpu.poke(at + 0x28, &[a1.to_le_bytes(), a2.to_le_bytes(), prcb.to_le_bytes()].concat());
        // HighImportance goes first
        let first = peek_n(m, at + 1, 1) == 2;
        let q = &mut self.k().cores[core].dpcs;
        if first {
            q.push_front(at)
        } else {
            q.push_back(at)
        }
        m.yield_now();
        true
    }
}

fn wait_ready(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (tid, all, list) = (a[0] as u32, a[1] != 0, &a[3..]);
    let free = |x: &u64| w.is_free(m, *x, tid);
    Ok(if all { list.iter().all(free) } else { list.iter().any(free) } as u64)
}

fn wait_over(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (list, late) = (&a[3..a.len() - 1], a[a.len() - 1] != 0);
    w.thread_state(m, 2);
    match w.end_wait(m, list, a[1] != 0, a[0] as u32) {
        Some(v) => Ok(v as u64),
        None if late => Ok(st::TIMEOUT as u64),
        None => {
            let until = m.thread().wait.as_ref().and_then(|w| w.until);
            Err(w.sleep_until_ready(
                m,
                until,
                kernel_step!(wait_ready),
                kernel_step!(wait_over),
                &a[..a.len() - 1],
                "the same objects".into(),
            ))
        }
    }
}

fn never(_: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(0)
}

fn slept(w: &mut Windows, m: &mut Machine, _: &[u64]) -> Ans {
    w.thread_state(m, 2);
    Ok(0)
}

fn all_quiet(w: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(w.ke().cores.iter().all(|c| c.dpcs.is_empty() && !c.in_dpc) as u64)
}

pub fn nothing(_: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(0)
}

pub fn same(_: &mut Windows, _: &mut Machine, a: &[u64]) -> Ans {
    Ok(a[a.len() - 1])
}

fn set_event(w: &mut Windows, m: &mut Machine, at: u64, v: bool) -> Ans {
    let was = state(m, at);
    match w.kobj(at).cloned() {
        Some(Thing::Ob(id)) => {
            if let Some(crate::windows::obj::Ob::Event { set, .. }) = w.objs.get_mut(id).map(|o| &mut o.kind) {
                *set = v;
            }
            if v {
                w.signal(m, id)
            }
            w.show_state(m, id)
        }
        _ => set_state(m, at, v as i32),
    }
    if v {
        m.yield_now()
    }
    Ok(was as u32 as u64)
}

fn release_mutex(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let at = a[0];
    let e = w.side(m).ethread;
    let v = state(m, at);
    if peek_n(m, at + 0x28, 8) != e || v > 0 {
        return w.raise_status(m, st::MUTANT_NOT_OWNED);
    }
    set_state(m, at, v + 1);
    if v + 1 == 1 {
        m.cpu.poke(at + 0x28, &[0; 8]);
        let off = peek_n(m, at + 0x31, 1) as i64;
        let tid = m.tid();
        w.apc_region(m, tid, off);
        m.yield_now()
    }
    Ok(v as u32 as u64)
}

fn processors(w: &Windows) -> u64 {
    w.ke().cores.len() as u64
}

fn move_to(w: &mut Windows, m: &mut Machine, set: u64) -> u64 {
    let n = w.ke().cores.len();
    let tid = m.tid();
    let Some(t) = w.tasks.get_mut(&tid) else { return 0 };
    let old = std::mem::replace(&mut t.affinity, set);
    if set >> t.cpu & 1 == 0 {
        t.cpu = (set.trailing_zeros() as usize % n) as u32;
        m.yield_now()
    }
    let e = w.side(m).ethread;
    let core = w.core_of(tid);
    w.set(m, e, ET, "Tcb.NextProcessor", core as u64);
    old
}

fn all_of(w: &Windows) -> u64 {
    let n = processors(w);
    if n >= 64 {
        u64::MAX
    } else {
        (1 << n) - 1
    }
}

const ENTRIES: u64 = 0x18;
fn put_in_queue(w: &mut Windows, m: &mut Machine, a: &[u64], first: bool) -> Ans {
    let (q, e) = (a[0], a[1]);
    let head = q + ENTRIES;
    let had = peek_n(m, q + 4, 4) as u32;
    let (before, after) = if first { (head, peek_n(m, head, 8)) } else { (peek_n(m, head + 8, 8), head) };
    m.cpu.poke(e, &[after.to_le_bytes(), before.to_le_bytes()].concat());
    m.cpu.poke(before, &e.to_le_bytes());
    m.cpu.poke(after + 8, &e.to_le_bytes());
    m.cpu.poke(q + 4, &had.wrapping_add(1).to_le_bytes());
    let _ = w;
    m.yield_now();
    Ok(had as u64)
}

fn first_in_queue(m: &mut Machine, q: u64) -> u64 {
    let head = q + ENTRIES;
    let e = peek_n(m, head, 8);
    if e == head || e == 0 {
        return 0;
    }
    let next = peek_n(m, e, 8);
    m.cpu.poke(head, &next.to_le_bytes());
    m.cpu.poke(next + 8, &head.to_le_bytes());
    let n = (peek_n(m, q + 4, 4) as u32).saturating_sub(1);
    m.cpu.poke(q + 4, &n.to_le_bytes());
    e
}

fn from_queue(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let e = first_in_queue(m, a[0]);
    if e != 0 {
        return Ok(e);
    }
    let until = if a[2] == 0 { None } else { with_tick(due(m, peek_n(m, a[2], 8) as i64)) };
    if until.is_some_and(|t| t <= m.now()) {
        return Ok(st::TIMEOUT as u64);
    }
    let filled: Act = kernel_step!(|_, m, a| {
        let head = a[0] + ENTRIES;
        Ok((peek_n(m, head, 8) != head) as u64)
    });
    let taken: Act = kernel_step!(|_, m, a| match first_in_queue(m, a[0]) {
        0 => Ok(st::TIMEOUT as u64),
        e => Ok(e),
    });
    Err(w.sleep_until_ready(m, until, filled, taken, &[a[0]], format!("a queue at {:#x}", a[0])))
}

fn of_one(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    const FULL: Out = Out::St(st::INSUFFICIENT_RESOURCES);
    const ROOM: u64 = 0x4000;
    let (group, number) = (peek_n(m, a[0], 2), peek_n(m, a[0] + 2, 1));
    let all = w.pool(m, ROOM + 16, tag(b"KeTm"), false, true).ok_or(FULL)?;
    m.cpu.poke(all, &(ROOM as u32).to_le_bytes());
    let r = relations(w, m, &[0, a[1], all + 16, all]);
    let mut out = vec![];
    let mut at = all + 16;
    let end = at + peek_n(m, all, 4).min(ROOM);
    while r.is_ok() && at + 8 <= end {
        let (kind, size) = (peek_n(m, at, 4), peek_n(m, at + 4, 4));
        if size < 8 {
            break;
        }
        let (count, masks) = if kind == 2 { (at + 38, at + 40) } else { (at + 30, at + 32) };
        let n = peek_n(m, count, 2).clamp(1, 32);
        if kind == 4
            || (0..n).any(|i| {
                peek_n(m, masks + i * 16 + 8, 2) == group && peek_n(m, masks + i * 16, 8) >> (number & 63) & 1 != 0
            })
        {
            let mut b = vec![0; size.min(0x1000) as usize];
            m.cpu.peek(at, &mut b);
            out.extend(b)
        }
        at += size
    }
    w.free_pool(m, all);
    r?;
    let room = peek_n(m, a[3], 4) as usize;
    m.cpu.poke(a[3], &(out.len() as u32).to_le_bytes());
    if room < out.len() {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    m.cpu.poke(a[2], &out);
    Ok(0)
}

fn relations(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    if a[0] != 0 {
        return of_one(w, m, a);
    }
    let which = w.pool(m, 16, tag(b"KeTm"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(which, &(a[1] as u32).to_le_bytes());
    let len = peek_n(m, a[3], 4);
    let r =
        w.system_call(m, "ZwQuerySystemInformationEx", &[107, which, 4, a[2], len, a[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    w.free_pool(m, which);
    r
}

/// Lock owners get no priority boost: it only affects the scheduling order, and here all threads
/// take turns.
fn no_boost(_: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(0)
}

pub const ROWS: Rows = &[
    ("KeAbPreAcquire", no_boost),
    ("KeAbPostAcquire", no_boost),
    ("KeAbPostRelease", no_boost),
    ("KeAbPostReleaseEx", no_boost),
    ("KeAbPreWait", no_boost),
    ("KeAbPreWakeupThread", no_boost),
    ("KeAbCrossThreadRelease", no_boost),
    ("KeAbCrossThreadDelete", no_boost),
    ("KeAbMarkCrossThreadReleasable", no_boost),
    ("KeQueryLogicalProcessorRelationship", relations),
    ("KeInsertQueue", |w, m, a| put_in_queue(w, m, a, false)),
    ("KeInsertHeadQueue", |w, m, a| put_in_queue(w, m, a, true)),
    ("KeRemoveQueue", from_queue),
    // returns the remaining entries as a circular list without a head
    ("KeRundownQueue", |_, m, a| {
        let head = a[0] + ENTRIES;
        let (e, last) = (peek_n(m, head, 8), peek_n(m, head + 8, 8));
        if e == head || e == 0 {
            return Ok(0);
        }
        m.cpu.poke(last, &e.to_le_bytes());
        m.cpu.poke(e + 8, &last.to_le_bytes());
        m.cpu.poke(head, &[head.to_le_bytes(), head.to_le_bytes()].concat());
        m.cpu.poke(a[0] + 4, &[0; 4]);
        Ok(e)
    }),
    ("KeSetEvent", |w, m, a| set_event(w, m, a[0], true)),
    ("KeSetEventBoostPriority", |w, m, a| set_event(w, m, a[0], true)),
    ("KeResetEvent", |w, m, a| set_event(w, m, a[0], false)),
    ("KeClearEvent", |w, m, a| set_event(w, m, a[0], false)),
    ("KePulseEvent", |_, _, _| unknown("pulsing an event is not supported")),
    ("KeWaitForSingleObject", |w, m, a| w.wait_for(m, &[a[0]], false, a[3] as u8 != 0, a[4])),
    ("KeWaitForMultipleObjects", |w, m, a| {
        let n = a[0] as u32;
        if n == 0 || n > 64 {
            return w.break_down(m, 0xc, [0; 4], "it waits for more objects than allowed");
        }
        let list: Vec<u64> = (0..n as u64).map(|i| peek_n(m, a[1] + i * 8, 8)).collect();
        w.wait_for(m, &list, a[2] as u32 == 0, a[5] as u8 != 0, a[6])
    }),
    ("KeDelayExecutionThread", |w, m, a| {
        let t = peek_n(m, a[2], 8) as i64;
        if Windows::irql(m) >= DISPATCH {
            return w.break_down(
                m,
                0xa,
                [a[2], Windows::irql(m), 0, m.cpu.regs.pc],
                "it sleeps at DISPATCH_LEVEL or above",
            );
        }
        let until = with_tick(due(m, t));
        w.thread_state(m, 5);
        Err(w.sleep_until_ready(m, until, kernel_step!(never), kernel_step!(slept), &[], "sleep".into()))
    }),
    ("KeReleaseMutex", release_mutex),
    ("KeReleaseMutant", release_mutex),
    ("KeReleaseMutantEx", |w, m, a| {
        let old = release_mutex(w, m, a)?;
        if a[3] != 0 {
            m.cpu.poke(a[3], &(old as u32).to_le_bytes());
        }
        Ok(0)
    }),
    ("KeReleaseSemaphore", |w, m, a| {
        let (at, by) = (a[0], a[2] as u32 as i32);
        let was = state(m, at);
        if let Some(Thing::Ob(id)) = w.kobj(at).cloned() {
            for _ in 0..by.clamp(0, 10_000) {
                w.give_back(m, id)
            }
            w.show_state(m, id);
            return Ok(was as u32 as u64);
        }
        let most = peek_n(m, at + 0x18, 4) as u32 as i32;
        match was.checked_add(by) {
            Some(v) if v <= most && v >= was => set_state(m, at, v),
            _ => return w.raise_status(m, st::SEMAPHORE_LIMIT_EXCEEDED),
        }
        m.yield_now();
        Ok(was as u32 as u64)
    }),
    ("KeReadStateSemaphore", |_, m, a| Ok(state(m, a[0]) as u32 as u64)),
    ("KeSetTimer", |w, m, a| Ok(w.arm(m, a[0], a[1] as i64, 0, a[2]) as u64)),
    ("KeSetTimerEx", |w, m, a| Ok(w.arm(m, a[0], a[1] as i64, a[2] as u32 as u64 * 1_000_000, a[3]) as u64)),
    ("KeSetCoalescableTimer", |w, m, a| Ok(w.arm(m, a[0], a[1] as i64, a[2] as u32 as u64 * 1_000_000, a[4]) as u64)),
    ("KeCancelTimer", |w, m, a| Ok(w.disarm(m, a[0]) as u64)),
    ("KeFlushQueuedDpcs", |w, m, a| {
        if all_quiet(w, m, a)? != 0 {
            return Ok(0);
        }
        Err(w.sleep_until_ready(m, None, kernel_step!(all_quiet), kernel_step!(nothing), &[], "the queued DPCs".into()))
    }),
    ("KeInsertQueueDpc", |w, m, a| Ok(w.queue_dpc(m, a[0], a[1], a[2]) as u64)),
    ("KeRemoveQueueDpc", remove_dpc),
    ("KeRemoveQueueDpcEx", remove_dpc),
    ("KeIsExecutingDpc", |w, m, _| {
        let c = w.core_of(m.tid());
        Ok(w.ke().cores[c].in_dpc as u64)
    }),
    ("KeGenericCallDpc", |w, m, a| everywhere(w, m, a[0], a[1])),
    ("KeSignalCallDpcDone", |w, _, a| {
        if let Some(b) = w.k().ke.barriers.get_mut(&a[0]) {
            b.2 += 1
        }
        Ok(0)
    }),
    ("KeSignalCallDpcSynchronize", |w, m, a| {
        let _ = m;
        Ok(w.ke().ke.barriers.get(&a[0]).is_none_or(|b| b.1 == 0) as u64)
    }),
    ("KeIpiGenericCall", |w, m, a| ipi(w, m, &[a[0], a[1], 0, 0, 0])),
    ("KeInsertQueueApc", |w, m, a| {
        let at = a[0];
        if peek_n(m, at.wrapping_add(0x52), 1) != 0 {
            return Ok(0);
        }
        let t = peek_n(m, at.wrapping_add(8), 8);
        let tid = w.tid_at(t)?;
        m.cpu.poke(at.wrapping_add(0x40), &[a[1].to_le_bytes(), a[2].to_le_bytes()].concat());
        if w.tasks.get(&tid).is_none_or(|t| t.ended) {
            return Ok(0);
        }
        let user = run::is_user_apc(m, at);
        let [first, routine, ctx] = [0x20, 0x30, 0x38].map(|o| peek_n(m, at.wrapping_add(o), 8));
        if user && first == 0 {
            w.queue_apc(m, tid, Apc { routine, args: [ctx, a[1], a[2]], special: false });
            return Ok(1);
        }
        m.cpu.poke(at.wrapping_add(0x52), &[1]);
        // the call itself is queued behind the kernel routine, which can change it
        let woken = user && w.wake_alertable(m, tid, st::USER_APC);
        let s = w.k().sides.entry(tid).or_default();
        s.apcs.push_back(at);
        s.woken |= woken;
        m.yield_now();
        Ok(1)
    }),
    ("KeRemoveQueueApc", |w, m, a| {
        let mut hit = false;
        for s in w.k().sides.values_mut() {
            if let Some(i) = s.apcs.iter().position(|x| *x == a[0]) {
                s.apcs.remove(i);
                s.woken &= s.apcs.iter().any(|x| run::is_user_apc(m, *x));
                hit = true
            }
        }
        m.cpu.poke(a[0].wrapping_add(0x52), &[0]);
        Ok(hit as u64)
    }),
    ("KeEnterCriticalRegion", |w, m, _| {
        let t = m.tid();
        w.apc_region(m, t, -1);
        Ok(0)
    }),
    ("KeLeaveCriticalRegion", |w, m, _| {
        let t = m.tid();
        w.apc_region(m, t, 1);
        m.yield_now();
        Ok(0)
    }),
    ("KeEnterGuardedRegion", |w, m, _| {
        guarded(w, m, -1);
        Ok(0)
    }),
    ("KeLeaveGuardedRegion", |w, m, _| {
        guarded(w, m, 1);
        m.yield_now();
        Ok(0)
    }),
    ("KeStackAttachProcess", |w, m, a| {
        let pid = w.pid_at(a[0])?;
        m.cpu.poke(a[1], &[0; 0x30]);
        m.cpu.poke(a[1] + 0x20, &a[0].to_le_bytes());
        w.enter_space(m, pid, a[1]).map(|_| 0)
    }),
    ("KeUnstackDetachProcess", |w, m, a| Ok(w.detach(m, a[0]) as u64)),
    ("KeAttachProcess", |w, m, a| {
        let pid = w.pid_at(a[0])?;
        w.enter_space(m, pid, 0).map(|_| 0)
    }),
    ("KeDetachProcess", |w, m, _| Ok(w.detach(m, 0) as u64)),
    ("KeQueryPerformanceCounter", |_, m, a| {
        if a[0] != 0 {
            m.cpu.poke(a[0], &10_000_000u64.to_le_bytes());
        }
        Ok(crate::windows::misc::counter(m))
    }),
    ("KeQuerySystemTimePrecise", |_, m, a| {
        let t = filetime(m.unix());
        m.cpu.poke(a[0], &t.to_le_bytes());
        Ok(t)
    }),
    ("KeQueryInterruptTimePrecise", |_, m, a| {
        let t = m.now() / 100;
        if a[0] != 0 {
            m.cpu.poke(a[0], &crate::windows::misc::counter(m).to_le_bytes());
        }
        Ok(t)
    }),
    ("KeQueryUnbiasedInterruptTime", |_, m, _| Ok(m.now() / 100)),
    ("KeQueryUnbiasedInterruptTimePrecise", |_, m, a| {
        if a[0] != 0 {
            m.cpu.poke(a[0], &crate::windows::misc::counter(m).to_le_bytes());
        }
        Ok(m.now() / 100)
    }),
    ("KeQueryTimeIncrement", |_, _, _| Ok(156_250)),
    ("KeStallExecutionProcessor", |_, m, a| {
        m.cpu.spend((a[0] as u32 as u64).min(10_000_000) * 3000, 63);
        Ok(0)
    }),
    ("KeQueryActiveProcessorCount", |w, m, a| {
        if a[0] != 0 {
            m.cpu.poke(a[0], &all_of(w).to_le_bytes());
        }
        Ok(processors(w))
    }),
    ("KeQueryActiveProcessorCountEx", |w, _, a| Ok(if matches!(a[0] as u16, 0 | 0xffff) { processors(w) } else { 0 })),
    ("KeQueryMaximumProcessorCount", |_, _, _| Ok(64)),
    ("KeQueryMaximumProcessorCountEx", |_, _, a| Ok(if matches!(a[0] as u16, 0 | 0xffff) { 64 } else { 0 })),
    ("KeQueryActiveProcessors", |w, _, _| Ok(all_of(w))),
    ("KeQueryGroupAffinity", |w, _, a| Ok(if a[0] as u16 == 0 { all_of(w) } else { 0 })),
    ("KeQueryActiveGroupCount", |_, _, _| Ok(1)),
    ("KeQueryMaximumGroupCount", |_, _, _| Ok(1)),
    ("KeQueryHighestNodeNumber", |_, _, _| Ok(0)),
    ("KeGetCurrentNodeNumber", |_, _, _| Ok(0)),
    ("KeGetProcessorNumberFromIndex", |w, m, a| {
        if a[0] as u32 as u64 >= processors(w) {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        m.cpu.poke(a[1], &[0, 0, a[0] as u8, 0]);
        Ok(0)
    }),
    ("KeGetProcessorIndexFromNumber", |w, m, a| {
        let v = peek_n(m, a[0], 4);
        let n = v >> 16 & 0xff;
        Ok(if v as u16 != 0 || n >= processors(w) { u32::MAX as u64 } else { n })
    }),
    ("KeSetSystemAffinityThread", |w, m, a| {
        move_to(w, m, a[0] & all_of(w));
        Ok(0)
    }),
    ("KeSetSystemAffinityThreadEx", |w, m, a| Ok(move_to(w, m, a[0] & all_of(w)))),
    ("KeRevertToUserAffinityThread", |w, m, _| {
        let all = all_of(w);
        move_to(w, m, all);
        Ok(0)
    }),
    ("KeRevertToUserAffinityThreadEx", |w, m, a| {
        let set = if a[0] == 0 { all_of(w) } else { a[0] };
        move_to(w, m, set);
        Ok(0)
    }),
    ("KeSetSystemGroupAffinityThread", |w, m, a| {
        let set = peek_n(m, a[0], 8) & all_of(w);
        let old = if set == 0 { all_of(w) } else { move_to(w, m, set) };
        if a[1] != 0 {
            m.cpu.poke(a[1], &[old.to_le_bytes(), [0; 8]].concat());
        }
        Ok(0)
    }),
    ("KeRevertToUserGroupAffinityThread", |w, m, a| {
        let set = match peek_n(m, a[0], 8) & all_of(w) {
            0 => all_of(w),
            s => s,
        };
        move_to(w, m, set);
        Ok(0)
    }),
    ("KeSetPriorityThread", |w, m, a| {
        w.tid_at(a[0])?;
        let old = w.kget(m, a[0], ET, "Tcb.Priority").unwrap_or(8);
        w.set(m, a[0], ET, "Tcb.Priority", a[1] & 0x1f);
        Ok(old)
    }),
    ("KeSetBasePriorityThread", |w, m, a| {
        w.tid_at(a[0])?;
        let p = w.kget(m, a[0], ET, "Tcb.Process").unwrap_or(0);
        let of = w.kget(m, p, "_EPROCESS", "Pcb.BasePriority").unwrap_or(8) as i8 as i32;
        let old = w.kget(m, a[0], ET, "Tcb.BasePriority").map_or(of, |b| b as i8 as i32);
        let new = of.saturating_add(a[1] as i32);
        let new = if of < 16 { new.clamp(1, 15) } else { new.clamp(16, 31) };
        for f in ["Tcb.BasePriority", "Tcb.Priority"] {
            w.set(m, a[0], ET, f, new as u64)
        }
        Ok((old - of) as u32 as u64)
    }),
    ("KeSetActualBasePriorityThread", |w, m, a| {
        w.tid_at(a[0])?;
        let old = w.kget(m, a[0], ET, "Tcb.BasePriority").unwrap_or(8);
        for f in ["Tcb.BasePriority", "Tcb.Priority"] {
            w.set(m, a[0], ET, f, a[1] & 0x1f)
        }
        Ok(old)
    }),
    ("KeQueryPriorityThread", |w, m, a| {
        w.tid_at(a[0])?;
        Ok(w.kget(m, a[0], ET, "Tcb.Priority").unwrap_or(8))
    }),
    ("KeSetIdealProcessorThread", |w, _, a| w.tid_at(a[0]).map(|_| 0)),
    ("KeSetIdealProcessorThreadEx", |_, _, _| Ok(0)),
    ("KeSetKernelStackSwapEnable", |_, _, _| Ok(1)),
    ("KeSetHardwareCounterConfiguration", |_, _, _| Err(Out::St(st::NOT_IMPLEMENTED))),
    ("KeAreAllApcsDisabled", |w, m, _| {
        let e = w.side(m).ethread;
        Ok((Windows::irql(m) >= APC || w.kget(m, e, ET, "Tcb.SpecialApcDisable").unwrap_or(0) != 0) as u64)
    }),
    ("KeAreApcsDisabled", |w, m, _| {
        let e = w.side(m).ethread;
        let off = |f| w.kget(m, e, ET, f).unwrap_or(0) != 0;
        Ok((off("Tcb.KernelApcDisable") || off("Tcb.SpecialApcDisable")) as u64)
    }),
    ("KeAlertThread", |w, _, a| w.tid_at(a[0]).map(|_| 0)),
    ("KeTestAlertThread", |_, _, _| Ok(0)),
    ("KeSaveExtendedProcessorState", |_, _, _| Ok(0)),
    ("KeRestoreExtendedProcessorState", |_, _, _| Ok(0)),
    ("KeSaveFloatingPointState", |_, _, _| Ok(0)),
    ("KeRestoreFloatingPointState", |_, _, _| Ok(0)),
    ("KeInvalidateAllCaches", |_, _, _| Ok(1)),
    ("KeInvalidateRangeAllCaches", |_, _, _| Ok(0)),
    ("KeFlushEntireTb", |_, _, _| Ok(0)),
    ("KeFlushIoBuffers", |_, _, _| Ok(0)),
    ("KeFlushWriteBuffer", |_, _, _| Ok(0)),
    ("KeSweepLocalCaches", |_, _, _| Ok(0)),
    ("KeRegisterNmiCallback", |w, m, a| w.keep_callback(m, "NMI", a[0], a[1])),
    ("KeDeregisterNmiCallback", |w, _, a| Ok(if w.drop_callback("NMI", a[0]) { 0 } else { st::INVALID_HANDLE as u64 })),
    ("KeRegisterProcessorChangeCallback", |w, m, a| {
        let h = w.keep_callback(m, "processor change", a[0], a[1])?;
        if a[2] as u32 & 1 == 0 {
            return Ok(h);
        }
        let room = w.pool(m, 0x20, tag(b"KePc"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        tell_processors(w, m, &[a[0], a[1], h, room, 0])
    }),
    ("KeDeregisterProcessorChangeCallback", |w, _, a| {
        w.drop_callback("processor change", a[0]);
        Ok(0)
    }),
    ("KeRegisterBoundCallback", |w, m, a| {
        if w.ke().misc.callbacks.iter().any(|c| &*c.kind == "bound") {
            Ok(0)
        } else {
            w.keep_callback(m, "bound", a[0], 0)
        }
    }),
    ("KeDeregisterBoundCallback", |w, _, a| {
        w.drop_callback("bound", a[0]);
        Ok(0)
    }),
    ("KeQueryDpcWatchdogInformation", |_, m, a| {
        m.cpu.poke(a[0], &[0; 20]);
        Ok(0)
    }),
    ("KeShouldYieldProcessor", |_, _, _| Ok(0)),
    ("KeQueryHardwareCounterConfiguration", |_, _, _| Err(Out::St(st::NOT_IMPLEMENTED))),
    ("KeQueryRuntimeThread", |_, m, a| {
        m.cpu.poke(a[1], &1u32.to_le_bytes());
        Ok(3)
    }),
    ("KeQueryTotalCycleTimeThread", |_, m, _| Ok(m.cpu.profile.cycles(m.cpu.tsc()))),
    ("KeSynchronizeExecution", |w, m, a| {
        let irql = match peek_n(m, a[0] + 0x5d, 1) {
            0 => DISPATCH,
            n => n,
        };
        Err(w.cut_in(
            m,
            "KeSynchronizeExecution",
            "interrupt-synchronized routine",
            a[1],
            &[a[2]],
            kernel_step!(same),
            &[],
            irql,
            None,
        ))
    }),
    ("KeAcquireInterruptSpinLock", |_, m, _| {
        let old = Windows::irql(m);
        m.cpu.regs.sys[sys::CR8] = 5.max(old);
        Ok(old)
    }),
    ("KeReleaseInterruptSpinLock", |_, m, a| {
        m.cpu.regs.sys[sys::CR8] = a[1] & 15;
        m.yield_now();
        Ok(0)
    }),
    ("KeConvertAuxiliaryCounterToPerformanceCounter", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("KeConvertPerformanceCounterToAuxiliaryCounter", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("KeQueryAuxiliaryCounterFrequency", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
];

fn guarded(w: &mut Windows, m: &mut Machine, by: i16) {
    let e = w.side(m).ethread;
    let v = w.kget(m, e, ET, "Tcb.SpecialApcDisable").unwrap_or(0) as u16;
    w.set(m, e, ET, "Tcb.SpecialApcDisable", v.wrapping_add(by as u16) as u64)
}

fn remove_dpc(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let mut hit = false;
    for c in &mut w.k().cores {
        if let Some(i) = c.dpcs.iter().position(|d| *d == a[0]) {
            c.dpcs.remove(i);
            hit = true
        }
    }
    if hit {
        m.cpu.poke(a[0] + 0x38, &[0; 8]);
    }
    Ok(hit as u64)
}

fn tell_processors(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (func, ctx, h, room, i) = (a[0], a[1], a[2], a[3], a[4]);
    let n = w.ke().cores.len() as u64;
    if (1..=n).contains(&i) && peek_n(m, room + 0x10, 4) as u32 >> 31 != 0 {
        return refused_processors(w, m, &[func, ctx, h, room, 0, i]);
    }
    if i >= 2 * n {
        w.free_pool(m, room);
        return Ok(h);
    }
    // KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT: state, number, status, group and number within it, then
    // the status the routine can set
    let (state, core) = ((i / n) as u32, (i % n) as u32);
    m.cpu.poke(room, &Bytes::new().u32(state).u32(core).u32(0).u16(0).u8(core as u8).u8(0).u32(0).0);
    let what = format!("processor callback {}", w.place_name(func));
    Err(w.call(
        m,
        "ExNotifyCallback",
        &what,
        func,
        &[ctx, room, room + 0x10],
        kernel_step!(tell_processors),
        &[func, ctx, h, room, i + 1],
    ))
}

fn refused_processors(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (func, ctx, h, room, i, n) = (a[0], a[1], a[2], a[3], a[4], a[5]);
    if i >= n {
        w.free_pool(m, room);
        w.drop_callback("processor change", h);
        return Ok(0);
    }
    m.cpu.poke(room, &Bytes::new().u32(2).u32(i as u32).u32(0).u16(0).u8(i as u8).u8(0).u32(0).0);
    let what = format!("processor callback {}", w.place_name(func));
    Err(w.call(
        m,
        "ExNotifyCallback",
        &what,
        func,
        &[ctx, room, room + 0x10],
        kernel_step!(refused_processors),
        &[func, ctx, h, room, i + 1, n],
    ))
}

fn everywhere(w: &mut Windows, m: &mut Machine, func: u64, ctx: u64) -> Ans {
    let n = w.ke().cores.len() as u32;
    let at = w.pool(m, 0x20, tag(b"Dpc "), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(at, &Bytes::new().u32(n).u32(0).u32(n).u32(0).0);
    w.k().ke.barriers.insert(at, (n, 0, 0));
    w.k().ke.barriers.insert(at + 16, (n, 0, 0));
    w.say_once(
        m,
        "a routine for all processors runs on them one after another, not simultaneously".into(),
        Sure::Partial,
    );
    each_core(w, m, &[func, ctx, at, 0, DISPATCH, 1])
}

fn ipi(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    each_core(w, m, &[a[0], a[1], 0, 0, 14, 0])
}

fn each_core(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (func, ctx, bar, n, irql, dpc) = (a[0], a[1], a[2], a[3] as usize, a[4], a[5] != 0);
    let own = w.core_of(m.tid());
    if n > 0 && dpc {
        w.k().cores[n - 1].in_dpc = false
    }
    if n == w.ke().cores.len() {
        if bar != 0 {
            w.free_pool(m, bar);
            w.k().ke.barriers.remove(&bar);
            w.k().ke.barriers.remove(&(bar + 16));
        }
        m.cpu.regs.r[GSB as usize] = w.ke().cores[own].pcr;
        m.cpu.profile.tsc_aux = own as u32;
        return Ok(if dpc { 0 } else { a.last().copied().unwrap_or(0) });
    }
    let args = if dpc { vec![0, ctx, bar, bar + 16] } else { vec![ctx] };
    let what = format!("{} on processor {n}", w.place_name(func));
    for b in [bar, bar + 16] {
        if let Some(b) = w.k().ke.barriers.get_mut(&b) {
            b.1 = n as u32
        }
    }
    let c = &w.ke().cores[n];
    let stack = (!c.in_dpc).then_some(c.stack);
    let out = w.cut_in(
        m,
        "KiExecuteAllDpcs",
        &what,
        func,
        &args,
        kernel_step!(each_core),
        &[func, ctx, bar, n as u64 + 1, irql, dpc as u64],
        irql,
        stack,
    );
    if dpc {
        w.k().cores[n].in_dpc = true
    }
    m.cpu.regs.r[GSB as usize] = w.ke().cores[n].pcr;
    m.cpu.profile.tsc_aux = n as u32;
    Err(out)
}
