//! Signals: sending, waiting and delivery. The frames are in `frame`.

use super::err::*;
use super::facts::Fact;
use super::order::Words;
use super::{no, ok, on, ret, show, unknown, Abi, Call, Linux, Out, R};
use crate::event::What;
use crate::machine::{Crash, Machine, Wait};
use pretend_keep::Keep;
use std::sync::Arc;

pub const SIGHUP: u32 = 1;
pub const SIGINT: u32 = 2;
pub const SIGQUIT: u32 = 3;
pub const SIGTRAP: u32 = 5;
pub const SIGKILL: u32 = 9;
pub const SIGPIPE: u32 = 13;
pub const SIGALRM: u32 = 14;
pub const SIGCHLD: u32 = 17;
pub const SIGCONT: u32 = 18;
pub const SIGSTOP: u32 = 19;
pub const SIGTSTP: u32 = 20;
pub const SIGTTIN: u32 = 21;
pub const SIGTTOU: u32 = 22;
pub const SIGWINCH: u32 = 28;

pub const SA_NOCLDSTOP: u64 = 1;
pub const SA_NOCLDWAIT: u64 = 2;
pub const SA_SIGINFO: u64 = 4;
pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;
const SA_KNOWN: u64 = 0xdc00_0807;

pub(super) const FIRM: u64 = 1 << (SIGKILL - 1) | 1 << (SIGSTOP - 1);
const STOPS: u64 = 0xf << 18;
/// Faults are delivered before everything else: SEGV, BUS, ILL, TRAP, FPE, SYS.
const FAULTS: u64 = 1 << 10 | 1 << 6 | 1 << 3 | 1 << 4 | 1 << 7 | 1 << 30;

pub const MOST: u32 = 128;

pub fn bit(sig: u32) -> u64 {
    1u64.checked_shl(sig - 1).unwrap_or(0)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Keep)]
pub struct Info {
    pub sig: u32,
    pub code: i32,
    pub pid: u32,
    pub uid: u32,
    pub value: u64,
    pub more: [u64; 2],
}

pub const SI_TIMER: i32 = -2;
const SI_TKILL: i32 = -6;

impl Info {
    fn is_fault(&self) -> bool {
        self.code > 0 && FAULTS & !(1 << 30) & bit(self.sig) != 0
    }

    pub fn bytes(&self, abi: &Abi) -> [u8; 128] {
        let o = abi.order();
        let mut b = [0u8; 128];
        let [no, code] = Self::head(abi);
        b[..4].copy_from_slice(&o.of(abi.sig_out(self.sig)));
        b[code..code + 4].copy_from_slice(&o.of(abi.facts().to(Fact::Code, self.code as u32)));
        let wide = abi.bits == 64;
        let (u, w) = if wide { (16, 8) } else { (12, 4) };
        let mut put = |at: usize, v: u64, n: usize| b[u + at..u + at + n].copy_from_slice(&o.cut(v, n));
        if self.is_fault() {
            put(0, self.value, w)
        } else if self.sig == SIGCHLD && self.code > 0 {
            put(0, self.pid as u64, 4);
            put(4, self.uid as u64, 4);
            put(8, if self.code == 1 { self.value } else { abi.sig_out(self.value as u32) as u64 }, 4);
            put(8 + w, self.more[0], w);
            put(8 + 2 * w, self.more[1], w);
        } else if self.sig == 31 && self.code == 1 {
            put(0, self.value, w);
            // the filter data is stored in place of `si_errno`
            put(w, self.more[0], 4);
            put(w + 4, self.more[1], 4);
            b[no..no + 4].copy_from_slice(&o.of(self.uid));
        } else {
            put(0, self.pid as u64, 4);
            put(4, self.uid as u64, 4);
            put(8, self.value, w);
        }
        b
    }

    pub fn parse(b: &[u8; 128], abi: &Abi) -> Info {
        let o = abi.order();
        let (u, w) = if abi.bits == 64 { (16, 8) } else { (12, 4) };
        let n = |at: usize| o.u32(&b[at..]);
        let value = o.num(&b[u + 8..u + 8 + w]) as u64;
        let code = abi.facts().from(Fact::Code, n(Self::head(abi)[1])) as i32;
        Info { sig: abi.sig_in(n(0)), code, pid: n(u), uid: n(u + 4), value, more: [0; 2] }
    }

    fn head(abi: &Abi) -> [usize; 2] {
        if abi.mask_len() == 16 {
            [8, 4]
        } else {
            [4, 8]
        }
    }
}

enum Plan {
    Ignore,
    Die,
    Stop,
    Trace,
    Handler,
}

impl Linux {
    pub(super) fn send(&mut self, m: &mut Machine, pid: u32, tid: Option<u32>, info: Info) {
        let sig = info.sig;
        let Some(p) = self.procs.get_mut(&pid).filter(|p| p.gone.is_none()) else { return };
        let act = p.acts[sig as usize];
        if sig == SIGCONT || STOPS & bit(sig) != 0 {
            let gone = if sig == SIGCONT { STOPS } else { bit(SIGCONT) };
            Arc::make_mut(&mut p.pending).retain(|i| bit(i.sig) & gone == 0);
            for t in self.tasks.values_mut().filter(|t| t.pid == pid) {
                Arc::make_mut(&mut t.pending).retain(|i| bit(i.sig) & gone == 0)
            }
        }
        if sig == SIGCONT || sig == SIGKILL {
            self.go_on(m, pid)
        }
        if sig == SIGCONT && !self.traces.is_empty() {
            self.trace_cont(m, pid)
        }
        let Some(t) = self.tasks.get(&tid.unwrap_or(pid)).or_else(|| self.tasks.values().find(|t| t.pid == pid)) else {
            return;
        };
        let ignored = act.handler == 1 || act.handler == 0 && by_default(sig) == Usual::Ignored;
        if ignored && t.mask & bit(sig) == 0 && !self.traces.contains_key(&tid.unwrap_or(pid)) {
            return;
        }
        let queue = match tid {
            Some(tid) => match self.tasks.get_mut(&tid) {
                Some(t) => &mut t.pending,
                None => return,
            },
            None => &mut self.procs.get_mut(&pid).unwrap().pending,
        };
        if sig < 32 && queue.iter().any(|i| i.sig == sig) {
            return;
        }
        Arc::make_mut(queue).push(info);
        if tid != Some(m.tid()) {
            m.yield_now()
        }
    }

    pub(super) fn force(&mut self, m: &mut Machine, info: Info, why: &str) {
        let b = bit(info.sig);
        let p = self.proc(m);
        let blocked = p.acts[info.sig as usize].handler == 1;
        let t = self.task(m);
        if t.mask & b != 0 || blocked {
            t.mask &= !b;
            Arc::make_mut(&mut self.proc(m).acts)[info.sig as usize].handler = 0;
        }
        let t = self.task(m);
        t.why = why.into();
        Arc::make_mut(&mut t.pending).insert(0, info);
    }

    fn taker(&self, m: &Machine, pid: u32, sig: u32) -> Option<u32> {
        let open = |t: u32| self.tasks.get(&t).is_some_and(|t| t.mask & bit(sig) == 0);
        let live = || m.sys.threads.iter().filter(|t| t.pid == pid && !t.dead).map(|t| t.id);
        live().find(|t| *t == pid && open(*t)).or_else(|| live().find(|t| open(*t)))
    }

    fn next(&self, m: &Machine, tid: u32) -> Option<(Info, bool)> {
        let t = self.tasks.get(&tid)?;
        let p = self.procs.get(&t.pid)?;
        if t.pending.is_empty() && p.pending.is_empty() {
            return None;
        }
        let best = |v: &[Info], all: bool| {
            v.iter()
                .filter(|i| t.mask & bit(i.sig) == 0 && (!t.stopped || i.sig == SIGKILL))
                .filter(|i| !all || self.taker(m, t.pid, i.sig) == Some(tid))
                .min_by_key(|i| (i.sig != SIGKILL, FAULTS & bit(i.sig) == 0, i.sig))
                .copied()
        };
        match (best(&t.pending, false), best(&p.pending, true)) {
            (Some(a), Some(b)) if b.sig == SIGKILL => Some((if a.sig == SIGKILL { a } else { b }, a.sig != SIGKILL)),
            (Some(a), _) => Some((a, false)),
            (None, b) => b.map(|b| (b, true)),
        }
    }

    pub(super) fn wants_signal(&self, m: &Machine, tid: u32) -> bool {
        self.injected(tid).is_some() || self.next(m, tid).is_some()
    }

    fn take(&mut self, m: &mut Machine, tid: u32, mut info: Info, shared: bool) -> Info {
        let pid = self.tasks[&tid].pid;
        let q = if shared {
            &mut self.procs.get_mut(&pid).unwrap().pending
        } else {
            &mut self.tasks.get_mut(&tid).unwrap().pending
        };
        if let Some(i) = q.iter().position(|i| *i == info) {
            Arc::make_mut(q).remove(i);
        }
        if info.code == SI_TIMER {
            info.uid = self.timer_heard(m, pid, info.pid)
        } else if info.sig == SIGALRM && info.code == super::KERNEL {
            self.alarm_heard(m, pid)
        }
        info
    }

    fn plan(&self, m: &Machine, info: &Info, injected: bool) -> Plan {
        let t = &self.tasks[&m.tid()];
        if info.sig == SIGKILL {
            return Plan::Die;
        }
        if !injected && self.traces.contains_key(&m.tid()) {
            return Plan::Trace;
        }
        match self.procs[&t.pid].acts[info.sig as usize].handler {
            0 => match by_default(info.sig) {
                Usual::Ignored => Plan::Ignore,
                Usual::Stops if info.sig != SIGSTOP && self.is_orphan(t.pid) => Plan::Ignore,
                Usual::Stops => Plan::Stop,
                _ => Plan::Die,
            },
            1 => Plan::Ignore,
            _ => Plan::Handler,
        }
    }

    pub(super) fn is_orphan(&self, pid: u32) -> bool {
        let me = &self.procs[&pid];
        !self.procs.values().filter(|p| p.pgid == me.pgid && p.gone.is_none()).any(|p| match self.procs.get(&p.ppid) {
            Some(up) => up.sid == p.sid && up.pgid != p.pgid,
            None => p.ppid == self.pfs.shell() && p.sid == self.pfs.shell(),
        })
    }

    pub(super) fn signals(&mut self, m: &mut Machine) -> Option<Wait> {
        while !m.thread().dead && m.sys.ended.is_none() {
            if let Some(w) = self.trace_late(m) {
                return Some(w);
            }
            let tid = m.tid();
            let (mut info, shared, injected) = match self.injected(tid) {
                Some(i) => (i, false, true),
                None => {
                    let (i, s) = self.next(m, tid)?;
                    (i, s, false)
                }
            };
            let plan = self.plan(m, &info, injected);
            if injected {
                self.eject(tid)
            } else {
                info = self.take(m, tid, info, shared)
            }
            match plan {
                Plan::Ignore => {}
                Plan::Trace => {
                    if let Some(w) = self.trace_signal(m, info, None) {
                        return Some(w);
                    }
                }
                Plan::Stop => return Some(self.stop(m, info.sig, None)),
                Plan::Die => self.die_of(m, &info),
                Plan::Handler => self.handle(m, &info),
            }
        }
        None
    }

    pub(super) fn interrupt(&mut self, m: &mut Machine, c: &mut Call, w: Wait) -> Result<Wait, Out> {
        let tid = m.tid();
        loop {
            let (info, shared, injected) = match (self.injected(tid), self.next(m, tid)) {
                (Some(i), _) => (i, false, true),
                (None, Some((i, s))) => (i, s, false),
                (None, None) => return Ok(w),
            };
            if w.what[8] == on::VFORK && info.sig != SIGKILL {
                return Ok(w);
            }
            match self.plan(m, &info, injected) {
                Plan::Ignore if injected => self.eject(tid),
                Plan::Ignore => {
                    self.take(m, tid, info, shared);
                }
                Plan::Trace => {
                    let info = self.take(m, tid, info, shared);
                    if let Some(w) = self.trace_signal(m, info, Some(w.clone())) {
                        return Ok(w);
                    }
                }
                Plan::Stop => {
                    if injected {
                        self.eject(tid)
                    } else {
                        self.take(m, tid, info, shared);
                    }
                    return Ok(self.stop(m, info.sig, Some(w)));
                }
                Plan::Die => {
                    self.sleep_cut(m, c, &w);
                    return Err(Out::Set);
                }
                Plan::Handler => {
                    c.cut = true;
                    let done = if w.what[8] == on::POLL { w.what[10] } else { 0 };
                    let again = self.proc(m).acts[info.sig as usize].flags & SA_RESTART != 0;
                    self.sleep_cut(m, c, &w);
                    return Err(if done > 0 {
                        Out::Ret(done)
                    } else if again && starts_again(c, &w) {
                        Out::Again
                    } else {
                        Out::Err(EINTR)
                    });
                }
            }
        }
    }

    fn die_of(&mut self, m: &mut Machine, info: &Info) {
        let name = show::sig_name(info.sig);
        let (why, crash) = if info.is_fault() || info.code == super::KERNEL {
            let t = self.task(m).clone();
            let at = Some(t.trap[2]).filter(|a| *a != 0);
            m.event(What::Fault { name: name.clone().into(), at: at.unwrap_or(m.cpu.regs.at()), handled: false });
            (t.why.to_string(), Some(Crash { what: name, pc: m.cpu.regs.at(), at, text: t.why.to_string() }))
        } else if info.code == SI_TIMER {
            ("by its own timer".into(), None)
        } else if info.pid == m.pid() {
            ("sent by itself".into(), None)
        } else {
            (format!("sent by process {}", info.pid), None)
        };
        self.die(m, info.sig, why, crash)
    }

    fn handle(&mut self, m: &mut Machine, info: &Info) {
        let act = self.proc(m).acts[info.sig as usize];
        if act.flags & SA_RESETHAND != 0 {
            Arc::make_mut(&mut self.proc(m).acts)[info.sig as usize].handler = 0
        }
        let at = if info.is_fault() { info.value } else { 0 };
        m.event(What::Fault { name: show::sig_name(info.sig).into(), at, handled: true });
        self.leave_sequence(m);
        if let Err(at) = self.frame(m, info, &act) {
            let own = info.sig == 11;
            if own {
                Arc::make_mut(&mut self.proc(m).acts)[11].handler = 0
            }
            self.task(m).trap = [14, 6, at];
            self.force(
                m,
                Info { sig: 11, code: super::KERNEL, ..Default::default() },
                "no room for a signal frame on the stack",
            );
        }
    }

    pub(super) fn stop_wait(on: &str) -> Wait {
        let mut what = [0; 9];
        what[8] = on::STOP;
        Wait { until: None, on: on.into(), what: Arc::new(what) }
    }

    fn stop(&mut self, m: &mut Machine, sig: u32, w: Option<Wait>) -> Wait {
        let (pid, tid) = (m.pid(), m.tid());
        let stop = Self::stop_wait("a signal that resumes it (SIGCONT)");
        for t in m.sys.threads.iter_mut().filter(|t| t.pid == pid && !t.dead) {
            let k = self.tasks.get_mut(&t.id).unwrap();
            if !k.stopped {
                k.stopped = true;
                k.held = if t.id == tid { w.clone() } else { t.wait.replace(stop.clone()) }
            }
        }
        let p = self.proc(m);
        p.stopped = Some((sig, false));
        p.resumed = false;
        m.event(What::Process { text: format!("{pid} stopped by {}", show::sig_name(sig)).into() });
        self.tell_parent(m, pid, 5, sig);
        self.trace_group(m, pid, sig);
        stop
    }

    fn go_on(&mut self, m: &mut Machine, pid: u32) {
        let p = self.procs.get_mut(&pid).unwrap();
        if p.stopped.take().is_none() {
            return;
        }
        p.resumed = true;
        for t in m.sys.threads.iter_mut().filter(|t| t.pid == pid && !t.dead) {
            let traced = self.trace_held(t.id);
            let k = self.tasks.get_mut(&t.id).unwrap();
            if k.stopped && !traced {
                k.stopped = false;
                t.wait = k.held.take()
            }
        }
        m.event(What::Process { text: format!("{pid} continues").into() });
        self.tell_parent(m, pid, 6, SIGCONT);
        m.yield_now()
    }

    pub(super) fn sigaction(&mut self, m: &mut Machine, c: &Call) -> R {
        let (abi, n) = (c.abi(m), c.word() as usize);
        let o = abi.order();
        let [sig, new, old, size, ..] = c.a;
        let many = abi.mask_len() == 16;
        // `sigaction` has a short mask in second place, except on MIPS
        let short = c.name == "sigaction";
        let most = if many { MOST as u64 } else { 64 };
        if sig == 0 || sig > most || !short && size != 8 || new != 0 && FIRM & bit(sig as u32) != 0 {
            return no(EINVAL);
        }
        let short = short && !many;
        let at = match short {
            _ if many => [n, 0, 0, 2 * n],
            true => [0, 2 * n, 3 * n, n],
            _ => [0, n, 2 * n, (2 + abi.restorer as usize) * n],
        };
        let wide = [n, if many { 4 } else { n }, if abi.restorer { n } else { 0 }];
        let len = if short { 4 * n } else { at[3] + abi.mask_len() };
        let was = self.proc(m).acts[sig as usize];
        let act = if new == 0 {
            None
        } else {
            let b = m.cpu.read_vec(new, len)?;
            let v: [u64; 3] = std::array::from_fn(|i| o.num(&b[at[i]..at[i] + wide[i]]) as u64);
            let mask = if short {
                abi.facts().signals_from(o.num(&b[at[3]..at[3] + n]) as u64)
            } else {
                abi.mask_from(&b[at[3]..])
            };
            let flags = abi.facts().flags_from(Fact::Act, v[1] as u32) as u64;
            Some(super::Act {
                handler: v[0],
                flags: flags & SA_KNOWN,
                restorer: v[2],
                mask: mask & !FIRM,
                bits: c.bits,
            })
        };
        if old != 0 {
            let mut b = vec![0; len];
            let flags = abi.facts().flags_to(Fact::Act, was.flags as u32) as u64;
            for (i, v) in [was.handler, flags, was.restorer].into_iter().enumerate() {
                b[at[i]..at[i] + wide[i]].copy_from_slice(&o.cut(v, wide[i]))
            }
            if short {
                b[at[3]..at[3] + n].copy_from_slice(&o.cut(abi.facts().signals_to(was.mask), n))
            } else {
                b[at[3]..].copy_from_slice(&abi.mask_bytes(was.mask))
            }
            m.cpu.write(old, &b)?;
        }
        if let Some(act) = act {
            self.set_act(m, sig as u32, act)
        }
        ok()
    }

    fn set_act(&mut self, m: &mut Machine, sig: u32, act: super::Act) {
        let pid = m.pid();
        let ignored = act.handler == 1 || act.handler == 0 && by_default(sig) == Usual::Ignored;
        self.timers_catch_up(m, pid, sig, ignored);
        let p = self.proc(m);
        Arc::make_mut(&mut p.acts)[sig as usize] = act;
        if ignored {
            Arc::make_mut(&mut p.pending).retain(|i| i.sig != sig);
            for t in self.tasks.values_mut().filter(|t| t.pid == pid) {
                Arc::make_mut(&mut t.pending).retain(|i| i.sig != sig)
            }
        }
    }

    pub(super) fn signal(&mut self, m: &mut Machine, sig: u64, handler: u64) -> R {
        if sig == 0 || sig > 64 || FIRM & bit(sig as u32) != 0 {
            return no(EINVAL);
        }
        let was = self.proc(m).acts[sig as usize].handler;
        self.set_act(
            m,
            sig as u32,
            super::Act { handler, flags: SA_RESETHAND | SA_NODEFER, bits: 32, ..Default::default() },
        );
        ret(was)
    }

    pub(super) fn sigprocmask(&mut self, m: &mut Machine, c: &Call) -> R {
        let [how, new, old, size, ..] = c.a;
        let abi = c.abi(m);
        let short = c.name == "sigprocmask";
        if !short && size != 8 {
            return no(EINVAL);
        }
        let was = self.task(m).mask;
        let set = match new {
            0 => None,
            _ if short => Some(abi.facts().signals_from(m.cpu.get_n(new, c.word() as usize)?)),
            _ => Some(abi.get_mask(m, new)?),
        };
        let v = match (set, how) {
            (None, _) => was,
            (Some(s), 0) => was | s,
            (Some(s), 1) => was & !s,
            (Some(s), 2) => s | if short && c.bits == 32 { was & !0xffff_ffff } else { 0 },
            _ => return no(EINVAL),
        };
        if old != 0 && short {
            m.cpu.set_n(old, abi.facts().signals_to(was), c.word() as usize)?
        } else if old != 0 {
            m.cpu.write(old, &abi.mask_bytes(was))?
        }
        self.task(m).mask = v & !FIRM;
        ok()
    }

    pub(super) fn sigpending(&mut self, m: &mut Machine, c: &Call) -> R {
        let abi = c.abi(m);
        let size = if c.name == "sigpending" { c.word() } else { c.a[1] };
        if size > abi.mask_len() as u64 {
            return no(EINVAL);
        }
        let t = self.task(m).clone();
        let p = self.proc(m).pending.clone();
        let set = t.pending.iter().chain(p.iter()).fold(0, |a, i| a | bit(i.sig)) & t.mask;
        m.cpu.write(c.a[0], &abi.mask_bytes(set)[..size as usize])?;
        ok()
    }

    pub(super) fn sigaltstack(&mut self, m: &mut Machine, new: u64, old: u64, bits: u32) -> R {
        let (abi, w) = (Abi::of(&m.cpu.regs, bits), bits as usize / 8);
        let (o, at) = (abi.order(), abi.alt_at(w));
        let sp = m.cpu.regs.sp();
        let least = abi.least_stack();
        let (base, flags, size) = self.task(m).alt;
        let on = sp > base && sp - base <= size && flags & 1 << 31 == 0;
        let set = if new != 0 {
            let [a, b, c] = at.map(|x| new.wrapping_add(x as u64));
            let v = (m.cpu.get_n(a, w)?, m.cpu.get_u32(b)?, m.cpu.get_n(c, w)?);
            if on {
                return no(EPERM);
            }
            Some(match v.1 & !(1 << 31) {
                2 => (0, 0, 0),
                0 | 1 if v.2 < least => return no(ENOMEM),
                0 | 1 => (v.0, v.1 & 1 << 31, v.2),
                _ => return no(EINVAL),
            })
        } else {
            None
        };
        if old != 0 {
            let mut b = vec![0; 3 * w];
            let state = if size == 0 { 2 } else { on as u32 } | flags;
            for (at, n, v) in [(at[0], w, base), (at[1], 4, state as u64), (at[2], w, size)] {
                b[at..at + n].copy_from_slice(&o.cut(v, n))
            }
            m.cpu.write(old, &b)?;
        }
        if let Some(s) = set {
            self.task(m).alt = s
        }
        ok()
    }

    pub(super) fn mask_for(&mut self, m: &mut Machine, c: &Call, at: u64, size: u64) -> Result<(), Out> {
        if at == 0 || c.old.is_some() {
            return Ok(());
        }
        if size != 8 {
            return Err(Out::Err(EINVAL));
        }
        let new = c.abi(m).get_mask(m, at)?;
        self.mask_while(m, new);
        Ok(())
    }

    fn mask_while(&mut self, m: &mut Machine, new: u64) {
        let t = self.task(m);
        t.old_mask = Some(t.mask);
        t.mask = new & !FIRM;
    }

    pub(super) fn sigsuspend(&mut self, m: &mut Machine, c: &Call) -> R {
        if c.old.is_none() {
            let abi = c.abi(m);
            let new = match c.name {
                "sigsuspend" if abi.mask_len() == 8 => abi.facts().signals_from(c.a[abi.suspend_at()]),
                "rt_sigsuspend" if c.a[1] != 8 => return no(EINVAL),
                _ => abi.get_mask(m, c.a[0])?,
            };
            self.mask_while(m, new)
        }
        c.wait(None, "a signal", &[on::NOTHING])
    }

    pub(super) fn sigtimedwait(&mut self, m: &mut Machine, c: &Call) -> R {
        let [set, info, time, size, ..] = c.a;
        if size != 8 {
            return no(EINVAL);
        }
        let abi = c.abi(m);
        let set = abi.get_mask(m, set)? & !FIRM;
        if let Some(i) = self.pick_signal(m, set) {
            if info != 0 {
                m.cpu.write(info, &i.bytes(abi))?;
            }
            return ret(abi.sig_out(i.sig) as u64);
        }
        let until = c.deadline(m, time)?;
        if until.is_some_and(|u| u <= m.now()) {
            return no(EAGAIN);
        }
        c.wait(until, "a signal", &[on::SIGNAL, set])
    }

    pub(super) fn pick_signal(&mut self, m: &mut Machine, set: u64) -> Option<Info> {
        let tid = m.tid();
        let t = self.tasks.get(&tid)?;
        let first = |v: &[Info]| {
            v.iter().filter(|i| set & bit(i.sig) != 0).min_by_key(|i| (FAULTS & bit(i.sig) == 0, i.sig)).copied()
        };
        let (i, shared) = match first(&t.pending) {
            Some(i) => (i, false),
            None => (first(&self.procs[&t.pid].pending)?, true),
        };
        Some(self.take(m, tid, i, shared))
    }

    pub(super) fn has_signal(&self, tid: u32, set: u64) -> bool {
        let Some(t) = self.tasks.get(&tid) else { return false };
        let p = self.procs.get(&t.pid).map(|p| &p.pending[..]).unwrap_or(&[]);
        t.pending.iter().chain(p).any(|i| set & bit(i.sig) != 0)
    }

    fn may_signal(&mut self, m: &Machine, pid: u32, sig: u32) -> Option<bool> {
        let (me, sid) = (self.proc(m).uid, self.proc(m).sid);
        let (uid, their) = match self.procs.get(&pid) {
            Some(p) => ([p.uid[0], p.uid[2]], p.sid),
            None => ([self.pfs.ghost(pid)?.uid; 2], 0),
        };
        Some(me[1] == 0 || uid.contains(&me[0]) || uid.contains(&me[1]) || sig == SIGCONT && their == sid)
    }

    fn too_high(m: &Machine, sig: u64) -> R {
        if Abi::here(m).mask_len() == 16 && sig as u32 <= MOST {
            unknown("signals above 64 are not supported")
        } else {
            no(EINVAL)
        }
    }

    pub(super) fn kill(&mut self, m: &mut Machine, pid: i32, sig: u64) -> R {
        let own = m.pid();
        let info = Info { sig: sig as u32, pid: own, uid: self.proc(m).uid[0], ..Default::default() };
        self.kill_with(m, pid, sig, info)
    }

    fn kill_with(&mut self, m: &mut Machine, pid: i32, sig: u64, info: Info) -> R {
        if sig as u32 > 64 {
            return Self::too_high(m, sig);
        }
        let own = m.pid();
        let group = match pid {
            0 => self.proc(m).pgid,
            i32::MIN => return no(ESRCH),
            p => p.unsigned_abs(),
        };
        let to: Vec<u32> = match pid {
            1.. => vec![pid as u32],
            -1 => self.procs.keys().copied().filter(|p| *p != own).collect(),
            _ => self.procs.values().filter(|p| p.pgid == group).map(|p| p.pid).collect(),
        };
        let mut r = Err(ESRCH);
        for p in to {
            match self.may_signal(m, p, info.sig) {
                Some(true) => {
                    if info.sig != 0 {
                        self.send(m, p, None, info)
                    }
                    r = Ok(())
                }
                Some(false) if r.is_err() => r = Err(EPERM),
                _ => {}
            }
        }
        r.map_or_else(no, |_| ok())
    }

    pub(super) fn thread_kill(
        &mut self,
        m: &mut Machine,
        pid: Option<u32>,
        tid: u32,
        sig: u64,
        info: Option<Info>,
    ) -> R {
        if sig as u32 > 64 {
            return Self::too_high(m, sig);
        }
        if tid as i32 <= 0 || pid.is_some_and(|p| p as i32 <= 0) {
            return no(EINVAL);
        }
        let Some(t) = self.tasks.get(&tid) else { return no(ESRCH) };
        let to = t.pid;
        if pid.is_some_and(|p| p != to) {
            return no(ESRCH);
        }
        if self.may_signal(m, to, sig as u32) != Some(true) {
            return no(EPERM);
        }
        let own = Info { code: SI_TKILL, pid: m.pid(), uid: self.proc(m).uid[0], ..Default::default() };
        if sig as u32 != 0 {
            self.send(m, to, Some(tid), Info { sig: sig as u32, ..info.unwrap_or(own) })
        }
        ok()
    }

    pub(super) fn sigqueue(&mut self, m: &mut Machine, c: &Call) -> R {
        let thread = c.name == "rt_tgsigqueueinfo";
        let [pid, tid, ..] = c.a;
        let (sig, at) = if thread { (c.a[2], c.a[3]) } else { (c.a[1], c.a[2]) };
        let mut b = [0; 128];
        m.cpu.read(at, &mut b)?;
        let info = Info { sig: sig as u32, ..Info::parse(&b, c.abi(m)) };
        // a program must not pretend that a signal comes from the kernel or `kill`
        if (info.code >= 0 || info.code == SI_TKILL) && pid as u32 != m.pid() {
            return no(EPERM);
        }
        if thread {
            self.thread_kill(m, Some(pid as u32), tid as u32, sig, Some(info))
        } else if pid as i32 <= 0 {
            no(ESRCH)
        } else {
            self.kill_with(m, pid as i32, sig, info)
        }
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Usual {
    Ends,
    Ignored,
    Stops,
}

fn by_default(sig: u32) -> Usual {
    match sig {
        SIGCHLD | SIGCONT | 23 | 28 => Usual::Ignored,
        19..=22 => Usual::Stops,
        _ => Usual::Ends,
    }
}

fn starts_again(c: &Call, w: &Wait) -> bool {
    match c.name {
        "read"
        | "readv"
        | "write"
        | "writev"
        | "open"
        | "openat"
        | "wait4"
        | "waitid"
        | "waitpid"
        | "flock"
        | "fcntl"
        | "fcntl32"
        | "getrandom"
        | "splice"
        | "sendfile"
        | "ioctl"
        | "mq_timedsend"
        | "mq_timedsend_time64"
        | "mq_timedreceive"
        | "mq_timedreceive_time64" => true,
        // not when the socket has a timeout
        "accept" | "accept4" | "recvfrom" | "recvmsg" | "sendto" | "sendmsg" | "connect" | "socketcall" => {
            w.until.is_none()
        }
        "futex" | "futex_time64" => w.until.is_none(),
        _ => false,
    }
}
