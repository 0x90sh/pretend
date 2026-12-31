//! Processes and threads: how they start, end and wait for each other.

use super::err::*;
use super::io::{O_NONBLOCK, O_RDWR};
use super::order::{Order, Words};
use super::signal::{Info, SA_NOCLDSTOP, SA_NOCLDWAIT, SIGCHLD};
use super::{memory, no, ok, on, ptrace, ret, show, unknown, Abi, Call, Linux, Out, Src, Task, R};
use crate::event::{Sure, What};
use crate::machine::{Crash, End, Machine};
use pretend_core::cpu::reg::{FSB, GSB};
use pretend_core::cpu::TF;
use pretend_core::x86sys::at::DR;
use std::sync::Arc;

pub const ALL_CAPS: u64 = (1 << 41) - 1;
const MOST_TASKS: usize = 2048;

const VM: u64 = 0x100;
const FS: u64 = 0x200;
const FILES: u64 = 0x400;
const SIGHAND: u64 = 0x800;
const PIDFD: u64 = 0x1000;
const PTRACE: u64 = 0x2000;
const VFORK: u64 = 0x4000;
const PARENT: u64 = 0x8000;
const THREAD: u64 = 0x10000;
const SETTLS: u64 = 0x80000;
const PARENT_SETTID: u64 = 0x100000;
const CHILD_CLEARTID: u64 = 0x200000;
const UNTRACED: u64 = 0x800000;
const CHILD_SETTID: u64 = 0x1000000;
const NAMESPACES: u64 = 0x7e02_0000;
const CLEAR_SIGHAND: u64 = 1 << 32;

#[derive(Default)]
struct New {
    flags: u64,
    signal: u32,
    stack: u64,
    parent_tid: u64,
    child_tid: u64,
    tls: u64,
    pidfd: u64,
}

#[derive(Clone, Copy)]
enum News {
    Ended(u32),
    Stopped(u32),
    GoesOn,
}

enum Children {
    None,
    Quiet,
    One(u32, News),
}

impl Linux {
    pub(super) fn clone_call(&mut self, m: &mut Machine, c: &Call) -> R {
        let [flags, stack, ptid, a3, a4, _] = c.a;
        let (ctid, tls) = if c.bits == 64 { (a3, a4) } else { (a4, a3) };
        let flags = flags as u32 as u64;
        let n = New {
            flags: flags & !0xff,
            signal: flags as u32 & 0xff,
            stack,
            parent_tid: ptid,
            child_tid: ctid,
            tls,
            pidfd: ptid,
        };
        if flags & PIDFD != 0 && flags & PARENT_SETTID != 0 {
            return no(EINVAL);
        }
        self.start(m, c, n)
    }

    pub(super) fn fork(&mut self, m: &mut Machine, c: &Call, flags: u64) -> R {
        self.start(m, c, New { flags: flags & !0xff, signal: flags as u32 & 0xff, ..Default::default() })
    }

    pub(super) fn clone3(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let [at, size, ..] = c.a;
        if size < 64 {
            return no(EINVAL);
        }
        if size > 4096 {
            return no(E2BIG);
        }
        let b = m.cpu.read_vec(at, size as usize)?;
        let w = |i: usize| b.get(i * 8..i * 8 + 8).map_or(0, |b| o.u64(b));
        if b.get(88..).is_some_and(|b| b.iter().any(|b| *b != 0)) {
            return no(E2BIG);
        }
        let flags = w(0);
        if flags & 0xff != 0
            || flags & 0x40_0000 != 0
            || flags >> 34 != 0
            || w(4) > 64
            || flags & (THREAD | PARENT) != 0 && w(4) != 0
        {
            return no(EINVAL);
        }
        if (w(5) == 0) != (w(6) == 0) || flags & CLEAR_SIGHAND != 0 && flags & SIGHAND != 0 {
            return no(EINVAL);
        }
        if w(9) != 0 {
            return no(EPERM);
        }
        if flags & 1 << 33 != 0 {
            return unknown("starting a process in another cgroup is not supported");
        }
        let n = New {
            flags,
            signal: c.abi(m).sig_in(w(4) as u32),
            stack: w(5).wrapping_add(w(6)),
            parent_tid: w(3),
            child_tid: w(2),
            tls: w(7),
            pidfd: w(1),
        };
        self.start(m, c, n)
    }

    fn free_pid(&mut self) -> u32 {
        loop {
            let p = self.next_pid;
            self.next_pid = if p >= 4_194_303 { 300 } else { p + 1 };
            let used = self.procs.contains_key(&p)
                || self.tasks.contains_key(&p)
                || self.procs.values().any(|x| x.pgid == p || x.sid == p);
            if !used && self.pfs.ghost(p).is_none() {
                return p;
            }
        }
    }

    fn start(&mut self, m: &mut Machine, c: &Call, n: New) -> R {
        if let [on::VFORK, child] = *c.waited() {
            self.trace_vfork_done(m, child as u32);
            return ret(child);
        }
        let f = n.flags;
        if f & SIGHAND != 0 && f & VM == 0 || f & THREAD != 0 && f & SIGHAND == 0 || f & FS != 0 && f & 0x20000 != 0 {
            return no(EINVAL);
        }
        if f & NAMESPACES != 0 {
            return no(EPERM);
        }
        let limit = self.proc(m).limits[6].0.min(MOST_TASKS as u64) as usize;
        if self.tasks.len() >= limit {
            return no(EAGAIN);
        }
        let thread = f & THREAD != 0;
        let id = self.free_pid();
        let pid = if thread { m.pid() } else { id };
        let mut fd = None;
        if f & PIDFD != 0 {
            m.cpu.probe_write(n.pidfd, 4)?;
            fd = Some(self.fd_for(m, Src::Process(pid), O_RDWR, true, "anon_inode:[pidfd]")?);
        }

        let mut regs = m.cpu.regs.clone();
        let abi = c.abi(m);
        abi.answer(&mut regs, 0);
        if n.stack != 0 {
            let sp = regs.sp_reg();
            regs.r[sp] = n.stack
        }
        if abi.is_x86() {
            regs.set_eflags(regs.eflags() & !TF);
            if regs.sys.used() {
                regs.sys.all_mut()[DR..DR + 8].fill(0)
            }
        }
        let now = m.now();
        let old = self.task(m).clone();
        let mut t = Task {
            pid,
            mask: old.mask,
            name: old.name.clone(),
            alt: if f & VM != 0 && f & VFORK == 0 { (0, 0, 0) } else { old.alt },
            started: now,
            tls: old.tls,
            rseq: if f & VM != 0 { None } else { old.rseq },
            affinity: old.affinity,
            nice: old.nice,
            policy: old.policy,
            slack: old.slack,
            filters: old.filters.clone(),
            strict: old.strict,
            ..Default::default()
        };
        if f & CHILD_CLEARTID != 0 {
            t.clear_tid = n.child_tid
        }
        if f & SETTLS != 0 {
            if !abi.is_x86() {
                abi.set_tls(&mut regs, n.tls)
            } else if c.bits == 64 {
                regs.r[FSB as usize] = n.tls;
                regs.seg[4] = 0
            } else {
                let (nr, d) = Self::read_desc(m, n.tls)?;
                if !(12..=14).contains(&nr) {
                    return no(EINVAL);
                }
                t.tls[nr as usize - 12] = Some(d);
                let r = if regs.seg[4] == nr as u16 * 8 + 3 { FSB } else { GSB };
                regs.r[r as usize] = d.base as u64
            }
        }
        if f & PARENT_SETTID != 0 {
            let _ = m.cpu.set_u32(n.parent_tid, id);
        }
        if let Some(fd) = fd {
            let _ = m.cpu.set_u32(n.pidfd, fd);
        }
        self.tasks.insert(id, t);
        if thread {
            m.add_thread(id, pid, regs);
            if f & CHILD_SETTID != 0 {
                let _ = m.cpu.set_u32(n.child_tid, id);
            }
            self.trace_new(m, id, f & UNTRACED == 0, ptrace::CLONE, f & PTRACE != 0);
            return ret(id as u64);
        }

        let parent = m.pid();
        let mut p = self.proc(m).clone();
        p.pid = pid;
        if f & PARENT == 0 {
            p.ppid = parent
        }
        p.pending = Default::default();
        (p.used, p.used_children, p.started) = (0, 0, now);
        (p.alarms, p.timers) = (Default::default(), Default::default());
        p.end_signal = n.signal;
        p.borrowed = f & VM != 0;
        (p.execed, p.leader_code) = (false, None);
        if f & CLEAR_SIGHAND != 0 {
            Arc::make_mut(&mut p.acts).iter_mut().filter(|a| a.handler > 1).for_each(|a| *a = Default::default())
        }
        for fd in p.fds.values() {
            self.opens.get_mut(fd.open).unwrap().refs += 1
        }
        if let Some(d) = m.sys.world.files.get_mut(p.cwd) {
            d.opens += 1
        }
        if f & (FILES | FS) != 0 && f & VFORK == 0 {
            m.note(
                "a process that shares its descriptors or working directory with another gets copies of them",
                Sure::Partial,
            )
        }
        for s in p.shm.values().copied().collect::<Vec<_>>() {
            self.shm_count(s, 1)
        }
        let forks = p.at_fork.clone();
        if f & VM == 0 {
            p.at_fork = Arc::new(memory::marks_of_child(&forks))
        }
        self.procs.insert(pid, p);
        m.add_thread(id, pid, regs);
        if f & VM == 0 {
            let mut mem = m.cpu.mem.fork();
            m.cpu.flush_writes();
            for (from, to, wipe) in forks.iter() {
                if *wipe {
                    mem.drop_pages(*from, *to)
                } else {
                    mem.unmap(*from, *to - *from)
                }
            }
            m.add_memory(pid, mem);
            m.sys.threads.last_mut().unwrap().space = pid;
        }
        if f & CHILD_SETTID != 0 {
            let space = m.sys.threads.last().unwrap().space;
            m.in_space(space, |m| m.cpu.set_u32(n.child_tid, id).ok());
        }
        let how = if f & VFORK != 0 { "vfork" } else { "fork" };
        m.event(What::Process { text: format!("{pid} started by {parent} ({how})").into() });
        let event = if f & VFORK != 0 {
            ptrace::VFORK
        } else if n.signal == SIGCHLD {
            ptrace::FORK
        } else {
            ptrace::CLONE
        };
        self.trace_new(m, id, f & UNTRACED == 0, event, f & PTRACE != 0);
        if f & VFORK != 0 {
            return c.wait(None, format!("process {pid}, which borrows its memory"), &[on::VFORK, pid as u64]);
        }
        ret(pid as u64)
    }

    pub(super) fn exit_thread(&mut self, m: &mut Machine, code: i32) -> R {
        let (pid, tid) = (m.pid(), m.tid());
        if !m.sys.threads.iter().any(|t| t.pid == pid && !t.dead && t.id != tid) {
            let code = self.proc(m).leader_code.unwrap_or(code);
            return self.exit_group(m, code);
        }
        if tid == pid {
            self.proc(m).leader_code = Some(code)
        }
        m.event(What::ThreadEnd { id: tid, code: code as i64 });
        self.end_thread(m, tid, (code as u32 & 255) << 8);
        m.yield_now();
        Ok(Out::Set)
    }

    pub(super) fn exit_group(&mut self, m: &mut Machine, code: i32) -> R {
        self.end_process(m, (code as u32 & 255) << 8, format!("exit code {}", code & 255), None);
        Ok(Out::Set)
    }

    pub(super) fn die(&mut self, m: &mut Machine, sig: u32, why: String, crash: Option<Crash>) {
        let why = if why.is_empty() { String::new() } else { format!(", {why}") };
        self.end_process(m, sig, format!("killed by {}{why}", show::sig_name(sig)), crash)
    }

    pub(super) fn thread_time(&self, m: &Machine, tid: u32) -> u64 {
        let runs = if self.turn.0 == tid { m.busy().saturating_sub(self.turn.1) } else { 0 };
        self.tasks.get(&tid).map_or(0, |t| t.used) + runs
    }

    pub(super) fn process_time(&self, m: &Machine, pid: u32) -> u64 {
        let sum: u64 = self.tasks.iter().filter(|(_, t)| t.pid == pid).map(|(id, _)| self.thread_time(m, *id)).sum();
        sum + self.procs.get(&pid).map_or(0, |p| p.used)
    }

    fn thread_gone(&mut self, m: &mut Machine, tid: u32) {
        let used = self.thread_time(m, tid);
        self.robust(m, tid);
        let clear = self.tasks.get(&tid).map_or(0, |t| t.clear_tid);
        let space = m.thread().space;
        let alone = !m.sys.threads.iter().any(|t| t.space == space && !t.dead && t.id != tid);
        if clear != 0 && !alone && m.cpu.set_u32(clear, 0).is_ok() {
            self.wake_shared(m, clear)
        }
        let wait = m.sys.threads.iter().find(|t| t.id == tid).and_then(|t| t.wait.clone());
        let held = self.tasks.get(&tid).and_then(|t| t.held.clone());
        if let Some([on::PARTNER, pipe, who, _]) = held.or(wait).as_ref().and_then(|w| w.what.get(8..)) {
            super::half_closed(m, *pipe as u32, *who == 2, *who == 1)
        }
        if self.turn.0 == tid {
            self.turn = (0, 0)
        }
        let pid = self.tasks.remove(&tid).map_or(0, |t| t.pid);
        if let Some(p) = self.procs.get_mut(&pid) {
            p.used += used
        }
    }

    pub(super) fn end_thread(&mut self, m: &mut Machine, tid: u32, status: u32) {
        let pid = m.pid();
        self.thread_gone(m, tid);
        m.end_threads(|t| t.id == tid);
        if tid != pid {
            self.trace_end(m, tid, pid, status)
        }
    }

    fn end_process(&mut self, m: &mut Machine, status: u32, text: String, crash: Option<Crash>) {
        let pid = m.pid();
        let own: Vec<u32> = self.tasks.iter().filter(|(_, t)| t.pid == pid).map(|(k, _)| *k).collect();
        let tid = m.tid();
        for t in own.into_iter().filter(|t| *t != tid).chain([tid]) {
            self.end_thread(m, t, status)
        }
        for fd in self.proc(m).fds.keys().copied().collect::<Vec<_>>() {
            self.close_fd(m, fd);
        }
        for at in self.proc(m).shm.keys().copied().collect::<Vec<_>>() {
            self.shm_gone(m, at)
        }
        self.sem_undo(m, pid);
        let cwd = self.proc(m).cwd;
        self.leave_dir(m, cwd);
        self.tracer_gone(m, pid);
        self.leave_tty(m, pid, true);
        let groups = self.groups_near(pid);
        self.orphans(m, pid);

        let p = self.proc(m);
        p.gone = Some(status);
        p.stopped = None;
        let modules = std::mem::take(&mut p.modules);
        (p.pending, p.timers, p.alarms) = Default::default();
        let parent = p.ppid;
        if !modules.is_empty() {
            self.last_modules = modules
        }
        m.event(What::Process { text: format!("{pid} ended: {text}").into() });
        if pid == self.first {
            let code = if status & 127 == 0 { (status >> 8) as i64 } else { 128 + (status & 127) as i64 };
            self.first_end = Some(Arc::new(End { code, text, crash }));
        }
        for g in groups {
            let of = |p: &&super::Proc| p.pgid == g && p.gone.is_none();
            if self.procs.values().filter(of).any(|p| p.stopped.is_some())
                && self.procs.values().find(of).is_some_and(|p| self.is_orphan(p.pid))
            {
                self.tty_lost(m, g, true, true)
            }
        }
        self.trace_end(m, pid, pid, status);
        if self.tracer_of(pid).is_none_or(|t| t == parent) {
            self.tell_end(m, pid)
        }
        if self.procs.values().all(|p| p.gone.is_some()) {
            let e = self.first_end.clone().expect("the first process has ended");
            m.event(What::End { text: e.text.clone().into() });
            m.sys.ended = Some(e)
        }
        m.yield_now()
    }

    pub(super) fn tell_end(&mut self, m: &mut Machine, pid: u32) {
        let Some(p) = self.procs.get(&pid) else { return };
        let (parent, signal, uid, Some(status)) = (p.ppid, p.end_signal, p.uid[0], p.gone) else { return };
        let act = self.procs.get(&parent).filter(|p| p.gone.is_none()).map(|p| p.acts[SIGCHLD as usize]);
        let keep = match act {
            Some(a) => signal != SIGCHLD || a.handler != 1 && a.flags & SA_NOCLDWAIT == 0,
            None => false,
        };
        if act.is_some() && (1..=64).contains(&signal) {
            let i = self.child_info(m, pid, signal, News::Ended(status), uid);
            self.send(m, parent, None, i)
        }
        if !keep {
            self.bury(pid)
        }
    }

    fn groups_near(&self, pid: u32) -> Vec<u32> {
        let near = self.procs.values().filter(|p| (p.ppid == pid || p.pid == pid) && !self.is_orphan(p.pid));
        let mut v: Vec<u32> = near.map(|p| p.pgid).collect();
        v.dedup();
        v
    }

    fn orphans(&mut self, m: &mut Machine, pid: u32) {
        let children: Vec<u32> = self.procs.values().filter(|p| p.ppid == pid).map(|p| p.pid).collect();
        if children.is_empty() {
            return;
        }
        let mut to = self.procs[&pid].ppid;
        while let Some(p) = self.procs.get(&to) {
            if p.subreaper && p.gone.is_none() {
                break;
            }
            to = p.ppid
        }
        if !self.procs.contains_key(&to) {
            to = 1
        }
        for c in children {
            let p = self.procs.get_mut(&c).unwrap();
            p.ppid = to;
            if p.gone.is_some() && to == 1 {
                self.bury(c);
                continue;
            }
            let sig = self.tasks.get(&c).map_or(0, |t| t.parent_signal);
            if sig != 0 {
                self.send(m, c, None, Info { sig, pid, ..Default::default() })
            }
        }
    }

    fn bury(&mut self, pid: u32) {
        self.procs.remove(&pid);
        self.traces.remove(&pid);
    }

    fn child_info(&self, m: &Machine, pid: u32, sig: u32, news: News, uid: u32) -> Info {
        let (code, value) = match news {
            News::Ended(s) if s & 127 == 0 => (1, s >> 8 & 255),
            News::Ended(s) => (2 + (s >> 7 & 1) as i32, s & 127),
            News::Stopped(s) => (5, s),
            News::GoesOn => (6, 18),
        };
        let used = self.process_time(m, pid) / 10_000_000;
        Info { sig, code, pid, uid, value: value as u64, more: [used, 0] }
    }

    pub(super) fn tell_parent(&mut self, m: &mut Machine, pid: u32, code: i32, sig: u32) {
        let (parent, uid) = (self.procs[&pid].ppid, self.procs[&pid].uid[0]);
        let Some(p) = self.procs.get(&parent).filter(|p| p.gone.is_none()) else { return };
        if p.acts[SIGCHLD as usize].flags & SA_NOCLDSTOP == 0 {
            let news = if code == 5 { News::Stopped(sig) } else { News::GoesOn };
            let i = self.child_info(m, pid, SIGCHLD, news, uid);
            self.send(m, parent, None, i)
        }
        m.yield_now()
    }

    /// Looks for state changes of children to report. `want` as in `waitid`: 2 stopped, 4 exited, 8
    /// continued.
    fn children(&self, me: u32, which: (u32, u32), want: u32, options: u32) -> Children {
        let mut any = false;
        let group = self.procs.get(&me).map_or(0, |p| p.pgid);
        for p in self.procs.values() {
            let fits = match which.0 {
                0 => true,
                1 => p.pid == which.1,
                _ => p.pgid == if which.1 == 0 { group } else { which.1 },
            };
            let mine = p.ppid == me;
            let traced = self.tracer_of(p.pid) == Some(me);
            if !fits || !mine && !traced {
                continue;
            }
            let clone = p.end_signal != SIGCHLD;
            if !traced && options & 0x4000_0000 == 0 && clone != (options & 0x8000_0000 != 0) {
                continue;
            }
            any = true;
            if let Some(s) = p.gone {
                if want & 4 != 0 && (traced || self.tracer_of(p.pid).is_none()) {
                    return Children::One(p.pid, News::Ended(s));
                }
                continue;
            }
            if let (Some((sig, false)), true) = (p.stopped, want & 2 != 0 && !traced) {
                return Children::One(p.pid, News::Stopped(sig));
            }
            if p.resumed && want & 8 != 0 {
                return Children::One(p.pid, News::GoesOn);
            }
        }
        for (tid, status) in self.trace_news(me) {
            let pid = self.tasks.get(&tid).map_or(tid, |t| t.pid);
            let fits = match which.0 {
                0 => true,
                1 => tid == which.1,
                _ => self.procs.get(&pid).is_some_and(|p| p.pgid == if which.1 == 0 { group } else { which.1 }),
            };
            if fits {
                return match status {
                    Ok(stop) => Children::One(tid, News::Stopped(stop)),
                    Err(end) => Children::One(tid, News::Ended(end)),
                };
            }
        }
        if any || self.traces_any(me, which) {
            Children::Quiet
        } else {
            Children::None
        }
    }

    pub(super) fn child_ready(&self, m: &Machine, tid: u32, what: &[u64]) -> bool {
        let me = self.tasks.get(&tid).map_or(0, |t| t.pid);
        let regs = m.sys.threads.iter().find(|t| t.id == tid && tid != m.tid()).map_or(&m.cpu.regs, |t| &t.regs);
        let Some(name) = show::row(Abi::of(regs, what[1] as u32), what[0] as u32).map(|r| r.name) else { return true };
        let (which, want, options) = if name == "waitid" {
            let which = self.wait_which(me, what[2], what[3]);
            (which, what[5] as u32 & 14, what[5] as u32 | 0x4000_0000)
        } else {
            (wait_pid(what[2] as i32), wants(what[4] as u32), what[4] as u32)
        };
        !matches!(self.children(me, which, want, options), Children::Quiet)
    }

    fn wait_which(&self, me: u32, kind: u64, id: u64) -> (u32, u32) {
        match kind {
            0 => (0, 0),
            2 => (2, id as u32),
            3 => {
                let open =
                    self.procs.get(&me).and_then(|p| p.fds.get(&(id as u32))).and_then(|f| self.opens.get(f.open));
                (1, open.map_or(0, |o| if let Src::Process(p) = o.src { p } else { 0 }))
            }
            _ => (1, id as u32),
        }
    }

    fn heard(&mut self, m: &mut Machine, me: u32, pid: u32, news: News, keep: bool) {
        if keep {
            return;
        }
        if self.trace_heard(me, pid) {
            return;
        }
        match news {
            News::Ended(_) => {
                if let Some(c) = self.procs.get(&pid) {
                    if c.ppid != me && self.procs.contains_key(&c.ppid) {
                        self.trace_drop(m, pid);
                        return;
                    }
                    let used = c.used + c.used_children;
                    if let Some(p) = self.procs.get_mut(&me) {
                        p.used_children += used
                    }
                }
                self.bury(pid)
            }
            News::Stopped(_) => {
                if let Some((_, told)) = self.procs.get_mut(&pid).and_then(|p| p.stopped.as_mut()) {
                    *told = true
                }
            }
            News::GoesOn => {
                if let Some(p) = self.procs.get_mut(&pid) {
                    p.resumed = false
                }
            }
        }
    }

    pub(super) fn wait4(&mut self, m: &mut Machine, c: &Call) -> R {
        let [pid, status, options, usage, ..] = c.a;
        let options = options as u32;
        if options & !0xe000_000b != 0 {
            return no(EINVAL);
        }
        if pid as i32 == i32::MIN {
            return no(ESRCH);
        }
        let me = m.pid();
        match self.children(me, wait_pid(pid as i32), wants(options), options) {
            Children::None => no(ECHILD),
            Children::Quiet if options & 1 != 0 => ok(),
            Children::Quiet => c.wait(None, "a child process", &[on::CHILD]),
            Children::One(child, news) => {
                let s = match news {
                    News::Ended(s) => s,
                    News::Stopped(s) => s << 8 | 0x7f,
                    News::GoesOn => 0xffff,
                };
                if status != 0 {
                    m.cpu.set_u32(status, c.abi(m).status_out(s))?;
                }
                if usage != 0 && c.name == "wait4" {
                    let used = self.process_time(m, child);
                    let b = self.usage(m, used, c.bits);
                    m.cpu.write(usage, &b)?;
                }
                self.heard(m, me, child, news, false);
                ret(child as u64)
            }
        }
    }

    pub(super) fn waitid(&mut self, m: &mut Machine, c: &Call) -> R {
        let [kind, id, info, options, usage, _] = c.a;
        let o = options as u32;
        if o & !0xe100_000f != 0
            || o & 14 == 0
            || kind > 3
            || kind == 1 && id as i32 <= 0
            || kind >= 2 && (id as i32) < 0
        {
            return no(EINVAL);
        }
        let me = m.pid();
        let mut nohang = o & 1 != 0;
        if kind == 3 {
            let (_, f) = self.open_of(m, id)?;
            if !matches!(f.src, Src::Process(_)) {
                return no(EBADF);
            }
            nohang |= f.flags & O_NONBLOCK != 0
        }
        let which = self.wait_which(me, kind, id);
        let mut b = [0; 128];
        match self.children(me, which, o & 14, o | 0x4000_0000) {
            Children::None => return no(ECHILD),
            Children::Quiet if nohang && o & 1 == 0 => return no(EAGAIN),
            Children::Quiet if nohang => {
                if info != 0 {
                    m.cpu.write(info, &b)?;
                }
            }
            Children::Quiet => return c.wait(None, "a child process", &[on::CHILD]),
            Children::One(child, news) => {
                let uid = self.procs.get(&child).map_or(1000, |p| p.uid[0]);
                let mut i = self.child_info(m, child, SIGCHLD, news, uid);
                if let (News::Stopped(s), true) = (news, self.tracer_of(child) == Some(me)) {
                    (i.code, i.value) = (4, s as u64)
                }
                i.more = [0; 2];
                b = i.bytes(c.abi(m));
                if info != 0 {
                    m.cpu.write(info, &b)?;
                }
                if usage != 0 {
                    let used = self.process_time(m, child);
                    let b = self.usage(m, used, c.bits);
                    m.cpu.write(usage, &b)?;
                }
                self.heard(m, me, child, news, o & 0x100_0000 != 0);
            }
        }
        ok()
    }

    pub(super) fn group_of(&mut self, m: &Machine, pid: u32, session: bool) -> R {
        let pid = if pid == 0 { m.pid() } else { pid };
        let (g, s) = match self.procs.get(&pid) {
            Some(p) => (p.pgid, p.sid),
            None => match self.pfs.ghost(pid) {
                Some(g) => (g.group, g.group),
                None => return no(ESRCH),
            },
        };
        ret(if session { s } else { g } as u64)
    }

    pub(super) fn setpgid(&mut self, m: &Machine, pid: u32, group: u32) -> R {
        let me = m.pid();
        let pid = if pid == 0 { me } else { pid };
        let group = if group == 0 { pid } else { group };
        if (group as i32) < 0 {
            return no(EINVAL);
        }
        let sid = self.proc(m).sid;
        let Some(p) = self.procs.get(&pid).filter(|p| p.gone.is_none() && (pid == me || p.ppid == me)) else {
            return no(ESRCH);
        };
        if pid != me && p.execed {
            return no(EACCES);
        }
        if p.sid == pid
            || p.sid != sid
            || group != pid
                && !self.procs.values().any(|p| p.pgid == group && p.sid == sid)
                && (group != self.pfs.shell() || sid != self.pfs.shell())
        {
            return no(EPERM);
        }
        self.procs.get_mut(&pid).unwrap().pgid = group;
        ok()
    }

    pub(super) fn setsid(&mut self, m: &Machine) -> R {
        let pid = m.pid();
        if self.procs.values().any(|p| p.pgid == pid) {
            return no(EPERM);
        }
        let p = self.proc(m);
        (p.sid, p.pgid, p.left_tty, p.old_group) = (pid, pid, false, 0);
        ret(pid as u64)
    }

    pub(super) fn pidfd_open(&mut self, m: &mut Machine, c: &Call) -> R {
        let (pid, flags) = (c.a[0] as u32, c.a[1] as u32);
        if flags & !O_NONBLOCK != 0 || pid as i32 <= 0 {
            return no(EINVAL);
        }
        if !self.procs.contains_key(&pid) {
            return if self.tasks.contains_key(&pid) { no(EINVAL) } else { no(ESRCH) };
        }
        ret(self.fd_for(m, Src::Process(pid), O_RDWR | flags, true, "anon_inode:[pidfd]")? as u64)
    }

    pub(super) fn pidfd_signal(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, sig, info, flags, ..] = c.a;
        let Src::Process(pid) = self.open_of(m, fd)?.1.src else { return no(EBADF) };
        if flags != 0 {
            return no(EINVAL);
        }
        if !self.procs.contains_key(&pid) {
            return no(ESRCH);
        }
        if info == 0 {
            return self.kill(m, pid as i32, sig);
        }
        let again = Call { name: "rt_sigqueueinfo", a: [pid as u64, sig, info, 0, 0, 0], old: None, ..*c };
        self.sigqueue(m, &again)
    }

    pub(super) fn pidfd_getfd(&mut self, m: &mut Machine, c: &Call) -> R {
        let Src::Process(pid) = self.open_of(m, c.a[0])?.1.src else { return no(EBADF) };
        if c.a[2] != 0 {
            return no(EINVAL);
        }
        let Some(p) = self.procs.get(&pid).filter(|p| p.gone.is_none()) else { return no(ESRCH) };
        let f = p.fds.get(&(c.a[1] as u32)).copied();
        if !self.may_trace(m, pid) {
            return no(EPERM);
        }
        let f = f.ok_or(Out::Err(EBADF))?;
        ret(self.fd_new(m, f.open, true, 0)? as u64)
    }

    pub(super) fn kcmp(&mut self, m: &mut Machine, c: &Call) -> R {
        let [a, b, kind, x, y, _] = c.a;
        let (Some(p), Some(q)) = (self.tasks.get(&(a as u32)), self.tasks.get(&(b as u32))) else { return no(ESRCH) };
        let (p, q) = (p.pid, q.pid);
        if !self.may_trace(m, p) || !self.may_trace(m, q) {
            return no(EPERM);
        }
        let order = |a: u64, b: u64| {
            ret(if a == b {
                0
            } else if a < b {
                1
            } else {
                2
            })
        };
        match kind {
            0 => {
                let f = |k: &Linux, p: u32, fd: u64| {
                    k.procs[&p].fds.get(&(fd as u32)).map(|f| f.open as u64).ok_or(Out::Err(EBADF))
                };
                order(f(self, p, x)?, f(self, q, y)?)
            }
            1 => order(self.space_of(m, p).unwrap_or(0) as u64, self.space_of(m, q).unwrap_or(0) as u64),
            2..=6 => order(p as u64, q as u64),
            _ => no(EINVAL),
        }
    }
}

fn wait_pid(pid: i32) -> (u32, u32) {
    match pid {
        -1 => (0, 0),
        0 => (2, 0),
        1.. => (1, pid as u32),
        g => (2, g.unsigned_abs()),
    }
}

fn wants(options: u32) -> u32 {
    4 | options & 10
}
