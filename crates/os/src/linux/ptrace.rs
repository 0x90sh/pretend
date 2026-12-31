//! The `ptrace` call. A traced thread stops by waiting (`on::STOP`), and `Task::held` keeps what it
//! was doing before.

use super::err::*;
use super::frame::{load_fp, save_fp};
use super::memory::Desc;
use super::order::{Order, Words};
use super::signal::{Info, SA_NOCLDSTOP, SIGCHLD, SIGKILL, SIGSTOP, SIGTRAP};
use super::{no, ok, on, ret, unknown, Abi, Call, Linux, Out, R};
use crate::event::{Sure, What};
use crate::machine::{Machine, Wait};
use pretend_core::arch::{Arch, Slot};
use pretend_core::cpu::reg::{FSB, GSB};
use pretend_core::cpu::{Regs, TF};
use pretend_core::x86sys::at::DR;
use pretend_keep::Keep;
use std::sync::Arc;

const SYSGOOD: u32 = 1;
const ON_EXEC: u32 = 0x10;
const ON_EXIT: u32 = 0x40;
const ON_SECCOMP: u32 = 0x80;
const EXIT_KILL: u32 = 0x10_0000;
const OPTIONS: u32 = 0x30_00ff;
/// DR6 without any event. The register is stored without these bits.
const DR6: u64 = 0xffff_0ff0;

pub const FORK: u32 = 1;
pub const VFORK: u32 = 2;
pub const CLONE: u32 = 3;
const EXEC: u32 = 4;
pub const VFORK_DONE: u32 = 5;
const EXIT: u32 = 6;
const SECCOMP: u32 = 7;
const STOP: u32 = 128;

const SYSCALL: u32 = 24;
const STEP: u32 = 9;
const SYSEMU: u32 = 31;
const SYSEMU_STEP: u32 = 32;

const FLAGS: u64 = 0x5_4dd5;
const NO_CALL: u64 = u64::MAX;

#[derive(Clone, Copy, PartialEq, Debug, Keep)]
enum Why {
    Signal,
    Enter,
    Leave,
    Event,
    Group,
}

#[derive(Clone, Copy, Keep)]
struct Stopped {
    why: Why,
    status: u32,
    info: Info,
    told: bool,
}

#[derive(Clone, Keep)]
pub struct Trace {
    pub by: u32,
    seized: bool,
    options: u32,
    mode: u32,
    stop: Option<Stopped>,
    inject: Option<Info>,
    msg: u64,
    orig: u64,
    stepping: bool,
    passed: bool,
    exiting: bool,
    again: bool,
    listens: bool,
    pub ended: Option<u32>,
}

impl Trace {
    fn new(by: u32, seized: bool, options: u32) -> Trace {
        Trace {
            by,
            seized,
            options,
            mode: 0,
            stop: None,
            inject: None,
            msg: 0,
            orig: NO_CALL,
            stepping: false,
            passed: false,
            exiting: false,
            again: false,
            listens: false,
            ended: None,
        }
    }
}

impl Linux {
    pub(super) fn tracer_of(&self, id: u32) -> Option<u32> {
        self.traces.get(&id).map(|t| t.by).filter(|p| self.procs.contains_key(p))
    }

    pub(super) fn is_traced(&self, id: u32) -> bool {
        self.tracer_of(id).is_some()
    }

    pub(super) fn injected(&self, tid: u32) -> Option<Info> {
        if self.traces.is_empty() {
            return None;
        }
        self.traces.get(&tid).filter(|t| t.stop.is_none())?.inject
    }

    pub(super) fn eject(&mut self, tid: u32) {
        if let Some(t) = self.traces.get_mut(&tid) {
            t.inject = None
        }
    }

    pub(super) fn trace_held(&self, tid: u32) -> bool {
        !self.traces.is_empty() && self.traces.get(&tid).is_some_and(|t| t.stop.is_some())
    }

    pub(super) fn trace_news(&self, me: u32) -> Vec<(u32, Result<u32, u32>)> {
        let own = self.traces.iter().filter(|(_, t)| t.by == me);
        own.filter_map(|(id, t)| match (&t.stop, t.ended) {
            (_, Some(e)) if !self.procs.contains_key(id) => Some((*id, Err(e))),
            (Some(s), None) if !s.told => Some((*id, Ok(s.status))),
            _ => None,
        })
        .collect()
    }

    pub(super) fn traces_any(&self, me: u32, which: (u32, u32)) -> bool {
        self.traces.iter().any(|(id, t)| {
            t.by == me
                && match which.0 {
                    0 => true,
                    1 => *id == which.1,
                    _ => self.tasks.get(id).and_then(|t| self.procs.get(&t.pid)).is_some_and(|p| p.pgid == which.1),
                }
        })
    }

    pub(super) fn trace_heard(&mut self, me: u32, id: u32) -> bool {
        let whole = self.procs.contains_key(&id);
        match self.traces.get_mut(&id).filter(|t| t.by == me) {
            Some(t) if t.ended.is_some() => {
                if !whole {
                    self.traces.remove(&id);
                }
                !whole
            }
            Some(Trace { stop: Some(s), .. }) if !s.told => {
                s.told = true;
                true
            }
            _ => false,
        }
    }

    pub(super) fn trace_drop(&mut self, m: &mut Machine, pid: u32) {
        self.traces.remove(&pid);
        self.tell_end(m, pid)
    }

    pub(super) fn may_trace(&mut self, m: &Machine, pid: u32) -> bool {
        let me = m.pid();
        if pid == me {
            return true;
        }
        let own = self.proc(m).clone();
        let Some(p) = self.procs.get(&pid) else { return false };
        if own.caps[0] >> 19 & 1 != 0 {
            return true;
        }
        let same = p.uid[..3].iter().all(|u| *u == own.uid[0]) && p.gid[..3].iter().all(|g| *g == own.gid[0]);
        if !same || p.dumpable != 1 || own.caps[1] & p.caps[1] != p.caps[1] {
            return false;
        }
        // ptrace_scope 1: only its own descendants, unless the target has allowed it
        if p.tracer_ok == u32::MAX || self.tracer_of(pid) == Some(me) {
            return true;
        }
        let above = |mut from: u32, to: u32| {
            while from != to {
                match self.procs.get(&from) {
                    Some(p) => from = p.ppid,
                    None => return false,
                }
            }
            true
        };
        above(pid, me) || p.tracer_ok != 0 && above(me, p.tracer_ok)
    }

    fn trace_stop(&mut self, m: &mut Machine, why: Why, status: u32, info: Info, held: Option<Wait>) {
        let tid = m.tid();
        if let Some(t) = self.traces.get_mut(&tid).filter(|t| t.stepping) {
            t.stepping = false;
            let f = m.cpu.regs.eflags();
            m.cpu.regs.set_eflags(f & !TF)
        }
        self.stop_thread(m, tid, why, status, info, held)
    }

    fn stop_thread(&mut self, m: &mut Machine, tid: u32, why: Why, status: u32, info: Info, held: Option<Wait>) {
        let k = self.tasks.get_mut(&tid).unwrap();
        k.stopped = true;
        k.held = held;
        let pid = k.pid;
        let t = self.traces.get_mut(&tid).unwrap();
        t.stop = Some(Stopped { why, status, info, told: false });
        (t.again, t.listens) = (false, false);
        let by = t.by;
        let uid = self.procs[&pid].uid[0];
        let quiet = self.procs.get(&by).is_none_or(|p| p.acts[SIGCHLD as usize].flags & SA_NOCLDSTOP != 0);
        if !quiet {
            self.send(
                m,
                by,
                None,
                Info { sig: SIGCHLD, code: 4, pid: tid, uid, value: (status & 127) as u64, more: [0; 2] },
            )
        }
        m.yield_now()
    }

    fn trap_info(&self, m: &Machine, code: i32) -> Info {
        let uid = self.procs[&m.pid()].uid[0];
        Info { sig: SIGTRAP, code, pid: m.tid(), uid, ..Default::default() }
    }

    fn trace_wait() -> Wait {
        Self::stop_wait("its tracer")
    }

    fn real_trace(&mut self, tid: u32) -> Option<&mut Trace> {
        if self.traces.is_empty() || !self.is_traced(tid) {
            return None;
        }
        self.traces.get_mut(&tid)
    }

    pub(super) fn trace_signal(&mut self, m: &mut Machine, info: Info, held: Option<Wait>) -> Option<Wait> {
        let tid = m.tid();
        if self.real_trace(tid).is_none() {
            m.note("the shell that traces the program would have to resume it after every signal, which always happens here", Sure::Partial);
            self.traces.get_mut(&tid).unwrap().inject = Some(info);
            return None;
        }
        let call = held.as_ref().map_or(NO_CALL, |w| w.what[0]);
        self.traces.get_mut(&tid).unwrap().orig = call;
        self.trace_stop(m, Why::Signal, info.sig, info, held);
        Some(Self::trace_wait())
    }

    pub(super) fn trace_group(&mut self, m: &mut Machine, pid: u32, sig: u32) {
        let own: Vec<u32> = self
            .traces
            .keys()
            .copied()
            .filter(|t| self.is_traced(*t) && self.tasks.get(t).is_some_and(|t| t.pid == pid))
            .collect();
        for t in own {
            let held = self.tasks[&t].held.clone();
            let seized = self.traces[&t].seized;
            let status = if seized { sig | STOP << 8 } else { sig };
            self.stop_thread(m, t, Why::Group, status, Info { sig, code: status as i32, ..Default::default() }, held)
        }
    }

    pub(super) fn trace_cont(&mut self, m: &mut Machine, pid: u32) {
        let of =
            |t: &u32| self.traces[t].seized && self.is_traced(*t) && self.tasks.get(t).is_some_and(|k| k.pid == pid);
        let own: Vec<u32> = self.traces.keys().copied().filter(of).collect();
        for t in own {
            let k = &self.traces[&t];
            if t == m.tid() || k.stop.is_some() && !k.listens {
                self.traces.get_mut(&t).unwrap().again = true
            } else {
                self.trace_trap(m, t)
            }
        }
    }

    pub(super) fn trace_late(&mut self, m: &mut Machine) -> Option<Wait> {
        if self.traces.is_empty() || !self.traces.get(&m.tid()).is_some_and(|t| t.again && t.stop.is_none()) {
            return None;
        }
        self.trace_trap(m, m.tid());
        m.sys.threads[m.sys.cur].wait.take()
    }

    fn trace_trap(&mut self, m: &mut Machine, tid: u32) {
        let Some(th) = m.sys.threads.iter_mut().find(|t| t.id == tid && !t.dead) else { return };
        let held = match self.trace_held(tid) {
            true => self.tasks[&tid].held.clone(),
            false => th.wait.replace(Self::trace_wait()),
        };
        let whole = self.procs[&self.tasks[&tid].pid].stopped;
        let (why, sig) = whole.map_or((Why::Event, SIGTRAP), |s| (Why::Group, s.0));
        let info = Info { sig, code: (sig | STOP << 8) as i32, ..Default::default() };
        self.stop_thread(m, tid, why, sig | STOP << 8, info, held)
    }

    fn trace_event(&mut self, m: &mut Machine, event: u32, msg: u64, held: Option<Wait>) {
        self.traces.get_mut(&m.tid()).unwrap().msg = msg;
        let info = self.trap_info(m, (SIGTRAP | event << 8) as i32);
        self.trace_stop(m, Why::Event, SIGTRAP | event << 8, info, held)
    }

    fn back_to(nr: u32, bits: u32, a: &[u64; 6], how: u64) -> Option<Wait> {
        let mut what = vec![nr as u64, bits as u64];
        what.extend(a);
        what.extend([on::CALL, how]);
        Some(Wait { until: None, on: "its tracer".into(), what: what.into() })
    }

    pub(super) fn trace_enter(&mut self, m: &mut Machine, nr: u32, bits: u32, a: &[u64; 6]) -> Option<Wait> {
        let t = self.real_trace(m.tid())?;
        t.passed = false;
        if !matches!(t.mode, SYSCALL | SYSEMU | SYSEMU_STEP) {
            return None;
        }
        t.orig = nr as u64;
        let code = if t.options & SYSGOOD != 0 { SIGTRAP | 0x80 } else { SIGTRAP };
        if m.cpu.regs.arch == Arch::X86 {
            m.cpu.regs.r[0] = -(ENOSYS as i64) as u64
        }
        let info = self.trap_info(m, code as i32);
        self.trace_stop(m, Why::Enter, code, info, Self::back_to(nr, bits, a, 0));
        Some(Self::trace_wait())
    }

    pub(super) fn trace_changed(&mut self, m: &Machine) -> Option<u32> {
        let t = self.traces.get(&m.tid())?;
        if t.mode == SYSEMU || t.mode == SYSEMU_STEP || t.orig as u32 == u32::MAX {
            return None;
        }
        Some(t.orig as u32)
    }

    pub(super) fn trace_leave(&mut self, m: &mut Machine) -> Option<Wait> {
        let t = self.real_trace(m.tid())?;
        match t.mode {
            SYSCALL => {
                let code = if t.options & SYSGOOD != 0 { SIGTRAP | 0x80 } else { SIGTRAP };
                let info = self.trap_info(m, code as i32);
                self.trace_stop(m, Why::Leave, code, info, None)
            }
            STEP => {
                let info = Info { sig: SIGTRAP, code: 1, value: m.cpu.regs.at(), ..Default::default() };
                self.trace_stop(m, Why::Signal, SIGTRAP, info, None)
            }
            _ => return None,
        }
        Some(Self::trace_wait())
    }

    pub(super) fn trace_filter(&mut self, m: &mut Machine, c: &Call, data: u32) -> Option<()> {
        let t = self.real_trace(m.tid()).filter(|t| t.options & ON_SECCOMP != 0)?;
        t.passed = true;
        t.orig = c.nr as u64;
        self.trace_event(m, SECCOMP, data as u64, Self::back_to(c.nr, c.bits, &c.a, 0));
        Some(())
    }

    pub(super) fn trace_passed(&mut self, m: &Machine) -> bool {
        !self.traces.is_empty() && self.traces.get_mut(&m.tid()).is_some_and(|t| std::mem::take(&mut t.passed))
    }

    pub(super) fn trace_exit(&mut self, m: &mut Machine, c: &Call, status: u32) -> bool {
        let Some(t) = self.real_trace(m.tid()).filter(|t| t.options & ON_EXIT != 0) else { return false };
        if std::mem::replace(&mut t.exiting, true) {
            return false;
        }
        t.orig = c.nr as u64;
        self.trace_event(m, EXIT, status as u64, Self::back_to(c.nr, c.bits, &c.a, 0));
        true
    }

    pub(super) fn trace_new(&mut self, m: &mut Machine, id: u32, may: bool, event: u32, always: bool) {
        let tid = m.tid();
        let Some(t) = self.real_trace(tid).map(|t| t.clone()) else { return };
        let tell = may && t.options & 1 << event != 0;
        if !tell && !always {
            return;
        }
        self.traces.insert(id, Trace::new(t.by, t.seized, t.options));
        if t.seized {
            let info = Info { sig: SIGTRAP, code: (SIGTRAP | STOP << 8) as i32, ..Default::default() };
            self.stop_thread(m, id, Why::Event, SIGTRAP | STOP << 8, info, None);
            m.sys.threads.iter_mut().filter(|t| t.id == id).for_each(|t| t.wait = Some(Self::trace_wait()))
        } else {
            let k = self.tasks.get_mut(&id).unwrap();
            Arc::make_mut(&mut k.pending).push(Info { sig: SIGSTOP, ..Default::default() })
        }
        if tell {
            self.trace_event(m, event, id as u64, Self::back_to(0, 64, &[0; 6], 1))
        }
    }

    pub(super) fn trace_vfork_done(&mut self, m: &mut Machine, child: u32) {
        if self.real_trace(m.tid()).is_some_and(|t| t.options & 1 << VFORK_DONE != 0) {
            self.trace_event(m, VFORK_DONE, child as u64, Self::back_to(0, 64, &[0; 6], 1))
        }
    }

    pub(super) fn trace_exec(&mut self, m: &mut Machine, old: u32) {
        let tid = m.tid();
        let Some(t) = self.real_trace(tid) else { return };
        if t.options & ON_EXEC != 0 {
            self.trace_event(m, EXEC, old as u64, Self::back_to(0, 64, &[0; 6], 1))
        } else if !t.seized {
            let info = Info { sig: SIGTRAP, pid: tid, uid: self.proc(m).uid[0], ..Default::default() };
            self.send(m, tid, Some(tid), info)
        }
    }

    pub(super) fn trace_renamed(&mut self, old: u32, new: u32) {
        if let Some(t) = self.traces.remove(&old) {
            self.traces.insert(new, t);
        }
    }

    pub(super) fn trace_end(&mut self, m: &mut Machine, tid: u32, pid: u32, status: u32) {
        if self.traces.is_empty() {
            return;
        }
        if !self.is_traced(tid) {
            self.traces.remove(&tid);
            return;
        }
        let t = self.traces.get_mut(&tid).unwrap();
        (t.stop, t.ended) = (None, Some(status));
        let by = t.by;
        if tid != pid || self.procs[&pid].ppid != by {
            let (code, value) = if status & 127 == 0 { (1, status >> 8 & 255) } else { (2, status & 127) };
            let uid = self.procs[&pid].uid[0];
            self.send(m, by, None, Info { sig: SIGCHLD, code, pid: tid, uid, value: value as u64, more: [0; 2] })
        }
        m.yield_now()
    }

    pub(super) fn tracer_gone(&mut self, m: &mut Machine, by: u32) {
        let own: Vec<u32> = self.traces.iter().filter(|(_, t)| t.by == by).map(|(k, _)| *k).collect();
        for id in own {
            let t = &self.traces[&id];
            let (kill, ended) = (t.options & EXIT_KILL != 0, t.ended.is_some());
            if ended {
                self.traces.remove(&id);
                if self.procs.contains_key(&id) {
                    self.tell_end(m, id)
                }
                continue;
            }
            self.let_go(m, id, 0, None);
            self.traces.remove(&id);
            if kill {
                let pid = self.tasks[&id].pid;
                self.send(m, pid, None, Info { sig: SIGKILL, code: super::KERNEL, ..Default::default() })
            }
        }
    }

    fn let_go(&mut self, m: &mut Machine, tid: u32, mode: u32, sig: Option<Info>) {
        let t = self.traces.get_mut(&tid).unwrap();
        let was = t.stop.take();
        (t.mode, t.inject) = (mode, sig);
        let step = mode == STEP || mode == SYSEMU_STEP;
        let Some(th) = m.sys.threads.iter_mut().find(|t| t.id == tid && !t.dead) else { return };
        if was.is_none() {
            return;
        }
        let k = self.tasks.get_mut(&tid).unwrap();
        k.stopped = false;
        th.wait = k.held.take();
        let r = Arc::make_mut(&mut th.regs);
        let f = r.eflags();
        if step && f & TF == 0 {
            t.stepping = true;
            r.set_eflags(f | TF)
        }
        let (again, pid) = (t.again, k.pid);
        if was.is_some_and(|w| w.why == Why::Group) {
            if let Some(p) = self.procs.get_mut(&pid) {
                p.stopped = None
            }
        }
        if again {
            self.trace_trap(m, tid)
        }
        m.yield_now()
    }

    fn user_regs(&self, tid: u32, r: &Regs, bits: u32) -> Vec<u8> {
        if let Some(l) = Abi::of(r, bits).set(r, 1) {
            return Self::packed(r, &l);
        }
        let (g, o) = (&r.r, Order::by(r));
        let mut orig = self.traces.get(&tid).map_or(NO_CALL, |t| t.orig);
        let mut ax = g[0];
        if let Some(w) = self
            .tasks
            .get(&tid)
            .and_then(|t| t.held.as_ref())
            .filter(|w| w.what.get(8).is_some_and(|k| *k != on::CALL && *k != on::STOP))
        {
            (orig, ax) = (w.what[0], -512i64 as u64)
        }
        let s = |i: usize| r.seg[i] as u64;
        if bits == 64 {
            let v = [
                g[15],
                g[14],
                g[13],
                g[12],
                g[5],
                g[3],
                g[11],
                g[10],
                g[9],
                g[8],
                ax,
                g[1],
                g[2],
                g[6],
                g[7],
                orig,
                r.pc,
                s(1),
                r.eflags(),
                g[4],
                s(2),
                g[FSB as usize],
                g[GSB as usize],
                s(3),
                s(0),
                s(4),
                s(5),
            ];
            return v.iter().flat_map(|v| o.of(*v)).collect();
        }
        let v =
            [g[3], g[1], g[2], g[6], g[7], g[5], ax, s(3), s(0), s(4), s(5), orig, r.pc, s(1), r.eflags(), g[4], s(2)];
        v.iter().flat_map(|v| o.of(*v as u32)).collect()
    }

    fn packed(r: &Regs, l: &[(usize, usize, Slot)]) -> Vec<u8> {
        let o = Order::by(r);
        l.iter().flat_map(|(_, n, s)| o.cut(r.read_slot(*s), *n)).collect()
    }

    fn unpack(r: &mut Regs, l: &[(usize, usize, Slot)], b: &[u8]) {
        let o = Order::by(r);
        for (at, n, s) in l {
            r.write_slot(*s, o.num(&b[*at..at + n]))
        }
    }

    fn set_user_regs(&mut self, tid: u32, r: &mut Regs, bits: u32, b: &[u8]) -> bool {
        let abi = Abi::of(r, bits);
        if let Some(l) = abi.set(r, 1) {
            let old = r.pc;
            Self::unpack(r, &l, b);
            if r.pc != old {
                let k = self.tasks.get_mut(&tid).unwrap();
                if k.held.as_ref().is_some_and(|w| w.what[8] != on::CALL) {
                    k.held = None
                }
            }
            return true;
        }
        let w = bits as usize / 8;
        let n = |i: usize| b[i * w..][..w].iter().rev().fold(0u64, |a, b| a << 8 | *b as u64);
        let old = (r.pc, r.eflags());
        let (orig, seg, flags): (u64, [u64; 6], u64);
        if bits == 64 {
            for (i, k) in [15, 14, 13, 12, 5, 3, 11, 10, 9, 8, 0, 1, 2, 6, 7].into_iter().enumerate() {
                r.r[k] = n(i)
            }
            let top = 0x7fff_ffff_f000;
            if n(21) >= top || n(22) >= top {
                return false;
            }
            (orig, r.pc, r.r[4]) = (n(15), n(16), n(19));
            (r.r[FSB as usize], r.r[GSB as usize]) = (n(21), n(22));
            seg = [n(24), n(17), n(20), n(23), n(25), n(26)];
            flags = n(18)
        } else {
            for (i, k) in [3, 1, 2, 6, 7, 5, 0].into_iter().enumerate() {
                r.r[k] = n(i)
            }
            (orig, r.pc, r.r[4]) = (n(11) as u32 as i32 as i64 as u64, n(12), n(15));
            seg = [n(8), n(13), n(16), n(7), n(9), n(10)];
            flags = n(14)
        }
        if ![0x33, 0x23].contains(&(seg[1] as u16)) || seg[2] as u16 & 3 != 3 {
            return false;
        }
        for (i, s) in seg.into_iter().enumerate() {
            r.seg[i] = s as u16
        }
        r.bits = if seg[1] as u16 == 0x33 { 64 } else { 32 };
        r.set_eflags(old.1 & !FLAGS | flags & FLAGS);
        if let Some(t) = self.traces.get_mut(&tid) {
            t.orig = orig;
            if flags & TF == 0 {
                t.stepping = false
            }
        }
        if r.pc != old.0 {
            let k = self.tasks.get_mut(&tid).unwrap();
            if k.held.as_ref().is_some_and(|w| w.what[8] != on::CALL) {
                k.held = None
            }
        }
        true
    }

    fn set_debug(r: &mut Regs, i: usize, v: u64) -> R {
        let mut new: [u64; 8] = std::array::from_fn(|i| r.sys[DR + i]);
        match i {
            0..=3 if v >= 0x7fff_ffff_f000 => return no(EINVAL),
            4 | 5 => return no(EIO),
            6 => new[6] = v ^ DR6,
            _ => new[i] = v,
        }
        for n in (0..4).filter(|n| i != 6 && new[7] >> (2 * n) & 3 != 0) {
            let (kind, len) = (new[7] >> (16 + 4 * n) & 3, [1, 2, 8, 4][(new[7] >> (18 + 4 * n) & 3) as usize]);
            if kind == 2 || kind == 0 && len != 1 || new[n] & (len - 1) != 0 {
                return no(EINVAL);
            }
        }
        r.sys.all_mut()[DR..DR + 8].copy_from_slice(&new);
        ok()
    }

    fn user_area(&self, tid: u32, r: &Regs, bits: u32) -> Vec<u8> {
        let (mut b, o) = (self.user_regs(tid, r, bits), Order::by(r));
        let p = &self.procs[&self.tasks[&tid].pid];
        let (size, start, name, w) = if bits == 64 { (912, 760, 816, 8) } else { (284, 192, 220, 4) };
        b.resize(size, 0);
        b[start..][..w].copy_from_slice(&o.cut(p.modules.first().map_or(0, |m| m.base), w));
        b[start + w..][..w].copy_from_slice(&o.cut(p.stack, w));
        let n = &self.tasks[&tid].name.as_bytes();
        b[name..][..n.len().min(15)].copy_from_slice(&n[..n.len().min(15)]);
        for i in 0..8 {
            let v = r.sys[DR + i] ^ if i == 6 { DR6 } else { 0 };
            b[size - (8 - i) * w..][..w].copy_from_slice(&o.cut(v, w))
        }
        b
    }

    pub(super) fn ptrace(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let [req, pid, addr, data, ..] = c.a;
        let (req, tid) = (req as u32, pid as u32);
        let (me, w) = (m.pid(), c.word());
        if req == 0 {
            let up = self.proc(m).ppid;
            if self.traces.contains_key(&m.tid()) {
                return no(EPERM);
            }
            let name = if self.procs.contains_key(&up) { "its parent" } else { "the shell that started it" };
            self.traces.insert(m.tid(), Trace::new(up, false, 0));
            m.event(What::Process { text: format!("{me} lets {name} trace it").into() });
            return ok();
        }
        let Some(to) = self.tasks.get(&tid).map(|t| t.pid) else {
            return no(if self.pfs.ghost(tid).is_some() { EPERM } else { ESRCH });
        };
        if req == 16 || req == 0x4206 {
            if to == me || self.traces.contains_key(&tid) || !self.may_trace(m, to) {
                return no(EPERM);
            }
            let seize = req != 16;
            if seize && (addr != 0 || data as u32 & !OPTIONS != 0) {
                return no(EIO);
            }
            self.traces.insert(tid, Trace::new(me, seize, if seize { data as u32 } else { 0 }));
            m.event(What::Process { text: format!("{me} traces {tid} now").into() });
            if self.tasks[&tid].stopped {
                let sig = self.procs[&to].stopped.map_or(SIGSTOP, |s| s.0);
                self.trace_group(m, to, sig)
            } else if !seize {
                self.send(m, to, Some(tid), Info { sig: SIGSTOP, code: super::KERNEL, ..Default::default() })
            }
            return ok();
        }
        let Some(t) = self.traces.get(&tid).filter(|t| t.by == me && t.ended.is_none()).cloned() else {
            return no(ESRCH);
        };
        if req == 8 {
            self.send(m, to, None, Info { sig: SIGKILL, pid: me, ..Default::default() });
            return ok();
        }
        if req == 0x4207 {
            if !t.seized {
                return no(EIO);
            }
            if t.stop.is_some() && !t.listens {
                self.traces.get_mut(&tid).unwrap().again = true
            } else {
                self.trace_trap(m, tid)
            }
            return ok();
        }
        let Some(stop) = t.stop else { return no(ESRCH) };
        let at = m.sys.threads.iter().position(|t| t.id == tid && !t.dead).ok_or(Out::Err(ESRCH))?;
        let (regs, space) = (m.sys.threads[at].regs.clone(), m.sys.threads[at].space);
        // a 64 bit debugger sees every program with 64 bit registers
        let (bits, abi) = (c.bits, c.abi(m));
        let x86 = regs.arch == Arch::X86;
        if !x86 {
            match req {
                STEP | SYSEMU | SYSEMU_STEP | 33 => {
                    return unknown("single-stepping by a tracer is not supported on this processor")
                }
                3 | 6 | 12..=19 | 25 | 26 | 30 if regs.arch != Arch::Arm => return no(EIO),
                6 | 14 | 15 | 18 | 19 | 25 | 26 | 30 => {
                    return unknown("this old ptrace request is not supported on ARM")
                }
                // `PTRACE_SET_SYSCALL`
                23 => {
                    self.traces.get_mut(&tid).unwrap().orig = data as u32 as u64;
                    return ok();
                }
                _ => {}
            }
        }
        let set = |m: &mut Machine, r: Regs| m.sys.threads[at].regs = Arc::new(r);
        match req {
            // `PTRACE_PEEKTEXT`, `PTRACE_PEEKDATA`
            1 | 2 => {
                let mut b = [0u8; 8];
                if m.in_space(space, |m| m.cpu.peek(addr, &mut b[..w as usize])) < w as usize {
                    return no(EIO);
                }
                m.cpu.write(data, &b[..w as usize])?;
            }
            4 | 5 => {
                let b = o.cut(data, w as usize);
                let done = m.in_space(space, |m| {
                    let there = (0..w).all(|i| m.cpu.mem.prot(addr.wrapping_add(i)).is_some());
                    there && m.cpu.poke(addr, &b) == w as usize
                });
                if !done {
                    return no(EIO);
                }
            }
            3 => {
                let b = self.user_area(tid, &regs, bits);
                let n = w as usize;
                if addr % w != 0 || addr as usize > b.len() - n {
                    return no(EIO);
                }
                m.cpu.write(data, &b[addr as usize..][..n])?
            }
            6 => {
                let n = w as usize;
                let (size, dr) = if bits == 64 { (216, 848) } else { (68, 252) };
                let b = o.cut(data, n);
                if addr % w != 0 {
                    return no(EIO);
                }
                if (addr as usize) < size {
                    let mut all = self.user_regs(tid, &regs, bits);
                    all[addr as usize..][..n].copy_from_slice(&b);
                    let mut r = (*regs).clone();
                    let ax = r.r[0];
                    if !self.set_user_regs(tid, &mut r, bits, &all) {
                        return no(EIO);
                    }
                    if addr as usize != if bits == 64 { 80 } else { 24 } {
                        r.r[0] = ax
                    }
                    set(m, r)
                } else if (dr..dr + 8 * n).contains(&(addr as usize)) {
                    let mut r = (*regs).clone();
                    Self::set_debug(&mut r, (addr as usize - dr) / n, data)?;
                    set(m, r)
                } else {
                    return no(EIO);
                }
            }
            7 | STEP | SYSCALL | SYSEMU | SYSEMU_STEP | 33 | 17 => {
                if data as u32 > 64 {
                    return no(EIO);
                }
                if req == 33 {
                    return unknown("stepping from branch to branch is not supported");
                }
                let sig = data as u32;
                let uid = self.proc(m).uid[0];
                let info = match stop.why {
                    _ if sig == 0 => None,
                    Why::Signal if sig == stop.info.sig => Some(stop.info),
                    Why::Event | Why::Group => None,
                    _ => Some(Info { sig, pid: me, uid, ..Default::default() }),
                };
                self.let_go(m, tid, if req == 7 || req == 17 { 0 } else { req }, info);
                if req == 17 {
                    self.traces.remove(&tid);
                    if let Some(i) = info {
                        self.send(m, to, Some(tid), i)
                    }
                    m.event(What::Process { text: format!("{me} no longer traces {tid}").into() })
                }
            }
            0x4208 => {
                if !t.seized {
                    return no(EIO);
                }
                if stop.status >> 8 != STOP {
                    return no(EIO);
                }
                let k = self.traces.get_mut(&tid).unwrap();
                k.listens = true;
                k.stop.as_mut().unwrap().told = true;
                if k.again {
                    self.trace_trap(m, tid)
                }
            }
            // `PTRACE_GETREGS`
            12 => m.cpu.write(data, &self.user_regs(tid, &regs, bits))?,
            13 => {
                let b = m.cpu.read_vec(data, if bits == 64 { 216 } else { 68 })?;
                let mut r = (*regs).clone();
                if !self.set_user_regs(tid, &mut r, bits, &b) {
                    return no(EIO);
                }
                set(m, r)
            }
            14 | 18 if bits == 64 || req == 18 => m.cpu.write(data, &save_fp(&regs, 3)[..512])?,
            15 | 19 if bits == 64 || req == 19 => {
                let b = m.cpu.read_vec(data, 512)?;
                let mut r = (*regs).clone();
                if !load_fp(&mut r, &b) {
                    return no(EINVAL);
                }
                set(m, r)
            }
            14 | 15 => return unknown("the old format of the floating-point registers is not supported in ptrace"),
            0x4204 | 0x4205 => return self.register_set(m, c, tid, at, addr as u32, data, req == 0x4205),
            25 | 26 => {
                let nr = (addr as u32).wrapping_sub(12) as usize;
                if nr > 2 {
                    return no(EINVAL);
                }
                if req == 25 {
                    let d = self.tasks[&tid].tls[nr].unwrap_or(Desc { base: 0, limit: 0, flags: 0x28 });
                    let b: Vec<u8> = [addr as u32, d.base, d.limit, d.flags].iter().flat_map(|v| o.of(*v)).collect();
                    m.cpu.write(data, &b)?
                } else {
                    let (_, d) = Self::read_desc(m, data)?;
                    self.tasks.get_mut(&tid).unwrap().tls[nr] = Some(d)
                }
            }
            30 => {
                let mut r = (*regs).clone();
                match data {
                    0x1001 => r.r[GSB as usize] = addr,
                    0x1002 => r.r[FSB as usize] = addr,
                    0x1003 | 0x1004 => {
                        m.cpu.set_u64(addr, r.r[if data == 0x1003 { FSB } else { GSB } as usize])?;
                        return ok();
                    }
                    _ => return no(EINVAL),
                }
                set(m, r)
            }
            // `PTRACE_SETOPTIONS`
            0x4200 => {
                if data as u32 & !OPTIONS != 0 {
                    return no(EINVAL);
                }
                self.traces.get_mut(&tid).unwrap().options = data as u32
            }
            0x4201 => m.cpu.set_n(data, t.msg, w as usize)?,
            0x4202 if stop.why == Why::Group && !t.seized => return no(EINVAL),
            0x4202 => m.cpu.write(data, &stop.info.bytes(abi))?,
            0x4203 => {
                let mut b = [0; 128];
                m.cpu.read(data, &mut b)?;
                self.traces.get_mut(&tid).unwrap().stop.as_mut().unwrap().info = Info::parse(&b, abi)
            }
            0x4209 => {
                let (off, flags, n) =
                    (m.cpu.get_u64(addr)?, m.cpu.get_u32(addr + 8)?, m.cpu.get_u32(addr + 12)? as i32);
                if flags & !1 != 0 || n < 0 {
                    return no(EINVAL);
                }
                let list =
                    if flags & 1 != 0 { self.procs[&to].pending.clone() } else { self.tasks[&tid].pending.clone() };
                let list: Vec<Info> = list.iter().skip(off.min(1 << 20) as usize).take(n as usize).copied().collect();
                for (i, s) in list.iter().enumerate() {
                    m.cpu.write(data + 128 * i as u64, &s.bytes(abi))?
                }
                return ret(list.len() as u64);
            }
            0x420a | 0x420b => {
                if addr != 8 {
                    return no(EINVAL);
                }
                if req == 0x420a {
                    m.cpu.set_u64(data, self.tasks[&tid].mask)?
                } else {
                    let v = m.cpu.get_u64(data)?;
                    self.tasks.get_mut(&tid).unwrap().mask = v & !(1 << (SIGKILL - 1) | 1 << (SIGSTOP - 1))
                }
            }
            0x420c | 0x420d => return no(EACCES),
            0x420e => {
                let b = self.call_info(&t, &stop, &regs, to, tid);
                let n = b.len().min(addr as usize);
                m.cpu.write(data, &b[..n])?;
                return ret(b.len() as u64);
            }
            0x420f => {
                let (at, sig) = self.tasks[&tid].rseq.unwrap_or((0, 0));
                let mut b = o.of(at).to_vec();
                b.extend(o.of(if at != 0 { 32u32 } else { 0 }));
                b.extend(o.of(sig));
                b.extend([0; 8]);
                let n = b.len().min(addr as usize);
                m.cpu.write(data, &b[..n])?;
                return ret(b.len() as u64);
            }
            _ => return no(EIO),
        }
        ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn register_set(&mut self, m: &mut Machine, c: &Call, tid: u32, at: usize, kind: u32, vec: u64, write: bool) -> R {
        let o = Order::here(m);
        let w = c.word();
        let (buf, len) = (m.cpu.get_n(vec, w as usize)?, m.cpu.get_n(vec + w, w as usize)?);
        let regs = m.sys.threads[at].regs.clone();
        let own = regs.bits;
        let abi = Abi::of(&regs, own);
        let list = abi.set(&regs, kind);
        let have = match kind {
            _ if list.is_some() => Self::packed(&regs, list.as_ref().unwrap()),
            // `NT_ARM_SYSTEM_CALL`
            0x404 if regs.arch == Arch::Arm64 => o.of(self.traces[&tid].orig as u32).to_vec(),
            _ if !abi.is_x86() => return no(EINVAL),
            1 => self.user_regs(tid, &regs, own),
            2 | 0x202 => save_fp(&regs, pretend_core::help::supported(&m.cpu.profile)),
            0x200 if own == 32 => {
                let t = &self.tasks[&tid].tls;
                let list = (0..3).flat_map(|i| {
                    let d = t[i].unwrap_or(Desc { base: 0, limit: 0, flags: 0x28 });
                    [12 + i as u32, d.base, d.limit, d.flags]
                });
                list.flat_map(|v| o.of(v)).collect()
            }
            _ => return no(EINVAL),
        };
        let have = if kind == 2 && abi.is_x86() { &have[..512] } else { &have[..] };
        let n = have.len().min(len as usize);
        if n % if kind == 0x404 { 4 } else { own as usize / 8 } != 0 {
            return no(EINVAL);
        }
        if !write {
            m.cpu.write(buf, &have[..n])?
        } else {
            let mut b = have.to_vec();
            m.cpu.read(buf, &mut b[..n])?;
            let mut r = (*regs).clone();
            let ax = r.r[0];
            let fine = match kind {
                1 if list.is_some() => self.set_user_regs(tid, &mut r, own, &b),
                _ if let Some(l) = &list => {
                    Self::unpack(&mut r, l, &b);
                    true
                }
                0x404 => {
                    self.traces.get_mut(&tid).unwrap().orig = o.u32(&b[..4]) as u64;
                    true
                }
                1 => {
                    let fine = self.set_user_regs(tid, &mut r, own, &b);
                    if n < have.len() && b == have {
                        r.r[0] = ax
                    }
                    fine
                }
                2 => load_fp(&mut r, &b),
                0x202 if n < have.len() => return no(EFAULT),
                0x202 => load_fp(&mut r, &b),
                _ => return unknown("thread segments set by a tracer are not supported"),
            };
            if !fine {
                return no(EINVAL);
            }
            m.sys.threads[at].regs = Arc::new(r)
        }
        m.cpu.set_n(vec + w, n as u64, w as usize)?;
        ok()
    }

    fn call_info(&self, t: &Trace, stop: &Stopped, r: &Regs, pid: u32, tid: u32) -> Vec<u8> {
        let wide = self.procs[&pid].bits == 64;
        let op = match (stop.why, stop.status >> 8) {
            (Why::Enter, _) => 1u8,
            (Why::Leave, _) => 2,
            (Why::Event, SECCOMP) => 3,
            _ => 0,
        };
        let o = Order::by(r);
        let mut b = vec![op, 0, 0, 0];
        b.extend(o.of(if wide { 0xc000_003eu32 } else { 0x4000_0003 }));
        b.extend(o.of(r.pc));
        b.extend(o.of(r.r[4]));
        match op {
            1 | 3 => {
                let held = self.tasks[&tid].held.clone();
                b.extend(o.of(t.orig));
                for i in 0..6 {
                    b.extend(o.of(held.as_ref().map_or(0, |w| w.what[2 + i])))
                }
                if op == 3 {
                    b.extend(o.of(t.msg as u32))
                }
            }
            2 => {
                let v = if wide { r.r[0] as i64 } else { r.r[0] as i32 as i64 };
                b.extend(o.of(v));
                b.push((-4095..0).contains(&v) as u8)
            }
            _ => {}
        }
        b
    }
}
