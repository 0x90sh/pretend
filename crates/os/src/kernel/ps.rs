//! Processes and threads as drivers see them. The list is the same one programs get: processes that
//! run in the machine and those that are only listed.

use super::ob::{Thing, HEAD};
use super::*;
use crate::windows::info;
use crate::windows::sync::{Kind, Waiting};
use pretend_core::help::{places, supported};
use pretend_core::mem::Mem;
use std::collections::VecDeque;

#[derive(Clone, Default, Keep)]
pub struct State {
    pub processes: Vec<(u64, u32)>,
    pub threads: Vec<(u64, u32)>,
    pub images: Vec<(u64, u32)>,
    next: u32,
    pub listed: BTreeMap<u32, u64>,
    tokens: BTreeMap<u32, u64>,
}

const EP: &str = "_EPROCESS";
const ET: &str = "_ETHREAD";

pub fn pointers(x: &ob::Thing) -> i64 {
    match x {
        ob::Thing::Process(pid) => 0x8000 * (1 + *pid as i64 % 7) + 3,
        _ => 0x8001,
    }
}

impl Windows {
    pub fn process_name(&self, pid: u32) -> String {
        match self.procs.get(&pid) {
            Some(p) => p.name.to_string(),
            None => {
                let idle = if pid == 0 { "Idle" } else { "" };
                self.around.get(pid).map_or(idle, |o| o.name).into()
            }
        }
    }

    pub fn show_processes(&mut self, m: &mut Machine) {
        let mut all: Vec<u32> = self
            .around
            .list()
            .iter()
            .map(|o| o.pid)
            .chain(self.procs.values().filter(|p| p.exit.is_none()).map(|p| p.pid))
            .collect();
        all.sort_by_key(|p| (*p != 0, *p != SYSTEM, *p));
        all.dedup();
        for pid in all {
            if !self.ke().procs.contains_key(&pid) {
                self.show_process(m, pid);
            }
        }
        self.link_processes(m);
        for (v, pid) in [("PsInitialSystemProcess", SYSTEM), ("PsIdleProcess", 0)] {
            if let Some(at) = self.ke().procs.get(&pid).copied() {
                self.var64(m, v, at);
            }
        }
    }

    fn link_processes(&mut self, m: &mut Machine) {
        let Some(head) = self.symbol("PsActiveProcessHead") else { return };
        let off = self.off(EP, "ActiveProcessLinks").map_or(0, |f| f.at as u64);
        let all: Vec<u64> = {
            let mut l: Vec<(u32, u64)> = self.ke().procs.iter().filter(|p| *p.0 != 0).map(|(p, e)| (*p, *e)).collect();
            l.sort_by_key(|(p, _)| (self.procs.get(p).filter(|p| p.pid != SYSTEM).map_or(0, |p| p.started), *p));
            l.into_iter().map(|p| p.1 + off).collect()
        };
        self.put_list(m, head, &all)
    }

    pub fn show_process(&mut self, m: &mut Machine, pid: u32) -> u64 {
        let name = self.process_name(pid);
        let own = self.procs.get(&pid).cloned();
        let other = self.around.list().iter().find(|o| o.pid == pid).copied();
        let at = self.new_struct(
            m,
            EP,
            &format!("of {} ({pid})", if name.is_empty() { "the idle process" } else { &name }),
            HEAD as u32,
        );
        let nr = self.ke().types.names.get("Process").copied().unwrap_or(7);
        self.object_head(m, at, nr, pointers(&ob::Thing::Process(pid)) as u64);
        Arc::make_mut(&mut self.k().things).insert(at, Thing::Process(pid));
        Arc::make_mut(&mut self.k().procs).insert(pid, at);
        let parent = own.as_ref().map_or(other.map_or(0, |o| o.parent), |p| p.parent);
        let born = match (&own, other) {
            (Some(p), _) if pid != SYSTEM => filetime(p.started),
            (_, Some(o)) => o.born(m),
            _ => filetime(m.unix() - m.now()),
        };
        let session = own
            .as_ref()
            .filter(|p| p.pid != SYSTEM)
            .map(|_| self.session(pid))
            .or(other.map(|o| o.session()))
            .unwrap_or(0);
        let threads = own
            .as_ref()
            .map(|_| self.tasks.values().filter(|t| t.pid == pid && !t.ended).count() as u32)
            .filter(|n| *n > 0)
            .or(other.map(|o| o.threads))
            .unwrap_or(1);
        let table = 0x2_0000 + (pid as u64 * 2_654_435 + (self.ke().layout.nt >> 24)) % (info::PAGES - 0x4_0000);
        let table = if pid == SYSTEM || pid == 0 {
            self.ke().cores[0].regs.as_ref().map_or(0, |r| r.sys[sys::CR3])
        } else {
            table << 12
        };
        if pid != 0 {
            self.k().misc.tops.insert((table & 0xf_ffff_ffff_f000) >> 12, pid);
        }
        let priority = own.as_ref().map_or(8, |p| match p.priority {
            1 => 4,
            3 => 13,
            4 => 24,
            5 => 6,
            6 => 10,
            _ => 8,
        });
        let guarded = matches!(
            name.as_str(),
            "smss.exe"
                | "csrss.exe"
                | "wininit.exe"
                | "services.exe"
                | "System"
                | "Registry"
                | "MsMpEng.exe"
                | "SecurityHealthService.exe"
        );
        // `PS_PROTECTION`: type in the lowest three bits, signer in the upper four
        let protection = match name.as_str() {
            "System" | "Registry" => 0x72,
            "smss.exe" | "csrss.exe" | "wininit.exe" | "services.exe" => 0x61,
            "MsMpEng.exe" => 0x31,
            "SecurityHealthService.exe" => 0x51,
            _ => 0,
        };
        let peb = own.as_ref().map_or_else(
            || if other.is_some_and(|o| o.name.ends_with(".exe")) { 0x20_0000_0000 + pid as u64 * 0x1000 } else { 0 },
            |p| p.peb,
        );
        let base = own
            .as_ref()
            .map_or_else(|| if peb != 0 { 0x7ff6_0000_0000 + (pid as u64 % 0x3ff) * 0x1_0000 } else { 0 }, |p| p.base);
        for (f, v) in [
            ("Pcb.Header.Type", 3),
            ("Pcb.Header.Size", 0x2e),
            ("Pcb.Header.SignalState", 0),
            ("Pcb.DirectoryTableBase", table),
            ("Pcb.UserDirectoryTableBase", 1),
            ("Pcb.BasePriority", priority),
            ("Pcb.QuantumReset", 6),
            ("Pcb.ProcessLock", 0),
            ("Pcb.StackCount", threads as u64 * 8),
            (
                "Pcb.CycleTime",
                m.cpu.profile.cycles(m.cpu.tsc()) / if pid == SYSTEM { 60 } else { 4000 } + pid as u64 * 977,
            ),
            ("UniqueProcessId", pid as u64),
            ("InheritedFromUniqueProcessId", parent as u64),
            ("OwnerProcessId", parent as u64 | if parent == 0 { 0 } else { 2 }),
            ("CreateTime", born),
            ("Peb", peb),
            ("SectionBaseAddress", base),
            ("DebugPort", 0),
            ("WoW64Process", 0),
            ("ExitStatus", st::PENDING as u64),
            ("ActiveThreads", threads as u64),
            ("ActiveThreadsHighWatermark", threads as u64 + 2),
            ("PriorityClass", own.as_ref().map_or(2, |p| p.priority) as u64),
            ("Protection", protection),
            ("SignatureLevel", if guarded { 0x1e } else { 0 }),
            ("SectionSignatureLevel", if guarded { 0x1c } else { 0 }),
            ("Cookie", own.as_ref().map_or(pid as u64 * 0x9e37 & 0xffff_ffff, |p| p.cookie as u64)),
            ("Job", 0),
            ("HighestUserAddress", 0x7fff_ffff_0000),
            ("ImageFilePointer", 0),
            ("SecurityPort", 0),
            ("Win32Process", 0),
            ("SystemProcess", (pid == SYSTEM) as u64),
            ("ProcessInSession", (pid != SYSTEM && pid != 0) as u64),
            ("CreateReported", 1),
            ("HasAddressSpace", 1),
            ("ProcessInserted", 1),
            ("RundownProtect", 0),
            ("ProcessLock", 0),
            ("Machine", 0x8664),
            ("SequenceNumber", pid as u64 / 4 + 11),
            ("VirtualSize", 0x200_0000_0000),
            ("LastThreadExitStatus", 0),
            ("MitigationFlags", 0x31),
            ("MitigationFlags2", 0x4000_0000),
        ] {
            self.set(m, at, EP, f, v)
        }
        if let Some(f) = self.off(EP, "ImageFileName") {
            let mut b = name.bytes().take(14).collect::<Vec<_>>();
            b.resize(f.size as usize, 0);
            self.put(m, at + f.at as u64, &b)
        }
        for l in [
            "Pcb.Header.WaitListHead",
            "Pcb.ProfileListHead",
            "Pcb.ThreadListHead",
            "Pcb.ReadyListHead",
            "ThreadListHead",
            "SessionProcessLinks",
            "JobLinks",
            "VirtualTimerListHead",
        ] {
            let a = self.at(at, EP, l);
            if a != 0 {
                self.put_list(m, a, &[])
            }
        }
        if let Some(a) = self.off(EP, "Session") {
            let s = self.session_block(m, session);
            self.put64(m, at + a.at as u64, if pid == SYSTEM || pid == 0 { 0 } else { s })
        }
        if let Some(p) = &own {
            let tokens = p.token;
            if let Some(t) = self.show_object(m, tokens) {
                self.set(m, at, EP, "Token.Value", t | 0xf);
                self.add_ref(m, t, 0x10);
            }
            if p.bits == 32 {
                let peb32 = p.peb32;
                if let Some(x) = self.pool(m, 16, tag(b"Wow6"), false, true) {
                    m.cpu.poke(x, &Bytes::new().u64(peb32).u16(0x14c).0);
                    self.set(m, at, EP, "WoW64Process", x)
                }
            }
        }
        at
    }

    pub fn object_head(&mut self, m: &mut Machine, body: u64, nr: u32, refs: u64) {
        let at = body - HEAD;
        let index = nr as u8 ^ self.ke().misc.cookie ^ (at >> 8) as u8;
        self.put(m, at, &Bytes::new().u64(refs).u64(1).u64(0).u8(index).u8(0).u8(0).u8(0).u32(0).u64(0).u64(0).0)
    }

    fn session_block(&mut self, m: &mut Machine, session: u32) -> u64 {
        if let Some(at) = self.ke().misc.sessions.get(&session) {
            return *at;
        }
        let at = self.new_struct(m, "_MM_SESSION_SPACE", &format!("of session {session}"), 0);
        self.set(m, at, "_MM_SESSION_SPACE", "SessionId", session as u64);
        self.put32(m, at, session);
        self.put32(m, at + 8, session);
        self.k().misc.sessions.insert(session, at);
        at
    }

    pub fn pid_at(&self, at: u64) -> Result<u32, Out> {
        match self.kobj(at) {
            Some(Thing::Process(p)) => Ok(*p),
            _ => unknown(format!("{at:#x} is not a process of the emulated machine")),
        }
    }

    pub fn tid_at(&self, at: u64) -> Result<u32, Out> {
        match self.kobj(at) {
            Some(Thing::Thread(t)) => Ok(*t),
            _ => unknown(format!("{at:#x} is not a thread of the emulated machine")),
        }
    }

    pub fn show_thread(&mut self, m: &mut Machine, tid: u32) -> u64 {
        if let Some(e) = self.ke().sides.get(&tid).map(|s| s.ethread).filter(|e| *e != 0) {
            return e;
        }
        let Some(t) = self.tasks.get(&tid).cloned() else { return 0 };
        let idle = self.ke().sides.get(&tid).is_some_and(|s| s.idle);
        let owner = if idle { 0 } else { t.pid };
        let process = self.ke().procs.get(&owner).copied().unwrap_or(0);
        let at = self.new_struct(m, ET, &format!("of thread {tid}"), HEAD as u32);
        let nr = self.ke().types.names.get("Thread").copied().unwrap_or(8);
        self.object_head(m, at, nr, pointers(&ob::Thing::Thread(tid)) as u64);
        Arc::make_mut(&mut self.k().things).insert(at, Thing::Thread(tid));
        let system = t.pid == SYSTEM;
        for (f, v) in [
            ("Tcb.Header.Type", 6),
            ("Tcb.Header.SignalState", 0),
            ("Tcb.State", if idle { 2 } else { 5 }),
            ("Tcb.Priority", if idle { 0 } else { 8 }),
            ("Tcb.BasePriority", 8),
            ("Tcb.PreviousMode", !system as u64),
            ("Tcb.WaitIrql", 0),
            ("Tcb.KernelApcDisable", 0),
            ("Tcb.SpecialApcDisable", 0),
            ("Tcb.Process", process),
            ("Tcb.ApcState.Process", process),
            ("Tcb.ApcStateIndex", 0),
            ("Tcb.SavedApcState.Process", 0),
            ("Tcb.Teb", t.teb),
            ("Tcb.SystemThread", system as u64),
            ("Tcb.ApcQueueable", 1),
            ("Tcb.AutoBoostEntriesExhausted", 1),
            ("Tcb.NextProcessor", t.cpu as u64),
            ("Tcb.IdealProcessor", t.ideal as u64),
            ("Tcb.UserIdealProcessor", t.ideal as u64),
            ("Tcb.TrapFrame", 0),
            ("Tcb.Win32Thread", 0),
            ("Tcb.SystemCallNumber", 0),
            ("Tcb.RealtimePriorityFloor", 32),
            ("Tcb.SuspendCount", t.suspended as u64),
            ("Cid.UniqueProcess", owner as u64),
            ("Cid.UniqueThread", if idle { 0 } else { tid as u64 }),
            ("CreateTime", filetime(t.started)),
            ("StartAddress", t.start),
            ("Win32StartAddress", t.start),
            ("CrossThreadFlags", 2),
            ("ExitStatus", 0),
            ("ClientSecurity.ImpersonationData", 0),
        ] {
            self.set(m, at, ET, f, v)
        }
        for l in [
            "Tcb.Header.WaitListHead",
            "Tcb.ApcState.ApcListHead[0]",
            "Tcb.ApcState.ApcListHead[1]",
            "Tcb.SavedApcState.ApcListHead[0]",
            "Tcb.SavedApcState.ApcListHead[1]",
            "Tcb.MutantListHead",
            "IrpList",
            "ActiveTimerListHead",
            "PostBlockList",
            "BoostList",
            "CmCallbackListHead",
            "KeyedWaitChain",
            "OwnerEntryListHead",
            "DisownedOwnerEntryListHead",
        ] {
            let a = self.at(at, ET, l);
            if a != 0 {
                self.put_list(m, a, &[])
            }
        }
        // lock entries for priority boosts. None are free, and the rule for `KeAbPreAcquire` never
        // hands one out
        if let Some(e) = self.pool(m, 0x70, tag(b"KeAb"), false, true) {
            m.cpu.poke(e, &at.to_le_bytes());
            self.set(m, at, ET, "Tcb.KernelAbEntries", e);
            self.set(m, at, ET, "Tcb.UserAbEntries", e)
        }
        self.k().sides.entry(tid).or_default().ethread = at;
        let s = self.ke().sides[&tid].stack;
        if s.1 != 0 {
            self.thread_stack(m, at, s)
        }
        self.link_threads(m, owner);
        if let Some(core) = self.ke().cores.iter().position(|c| c.on == tid) {
            self.names_thread(m, core)
        }
        at
    }

    pub fn thread_stack(&mut self, m: &mut Machine, ethread: u64, (low, top): (u64, u64)) {
        let first = Self::initial_stack(m, top);
        for (f, v) in [
            ("Tcb.InitialStack", first),
            ("Tcb.StackLimit", low),
            ("Tcb.StackBase", top),
            ("Tcb.KernelStack", first - 0x250),
            ("Tcb.StateSaveArea", first + 0x50),
            ("Tcb.TrapFrame", 0),
        ] {
            self.set(m, ethread, ET, f, v)
        }
        self.stack_control(m, low, top, first);
        let k = self.ke();
        if let Some(core) = k.cores.iter().position(|c| k.sides.get(&c.on).is_some_and(|s| s.ethread == ethread)) {
            self.stack_base(m, core, ethread)
        }
    }

    pub fn initial_stack(m: &Machine, top: u64) -> u64 {
        let room = places(supported(&m.cpu.profile), true).1 as u64;
        ((top - room) & !63) - 0x50
    }

    pub fn stack_control(&mut self, m: &mut Machine, low: u64, top: u64, at: u64) {
        m.cpu.poke(at, &Bytes::new().u64(top).u64(low | 1).to(0x50).0);
    }

    pub fn link_threads(&mut self, m: &mut Machine, pid: u32) {
        let Some(p) = self.ke().procs.get(&pid).copied() else { return };
        let mut all: Vec<(u32, u64)> = self
            .ke()
            .sides
            .iter()
            .filter(|(t, s)| {
                s.ethread != 0
                    && if pid == 0 {
                        s.idle
                    } else {
                        !s.idle && self.tasks.get(t).is_some_and(|t| t.pid == pid && !t.ended)
                    }
            })
            .map(|(t, s)| (*t, s.ethread))
            .collect();
        all.extend(self.ke().ps.listed.iter().filter(|(t, _)| *t >> 12 == pid && pid > SYSTEM).map(|(t, e)| (*t, *e)));
        for (head, entry) in [("Pcb.ThreadListHead", "Tcb.ThreadListEntry"), ("ThreadListHead", "ThreadListEntry")] {
            let (h, o) = (self.at(p, EP, head), self.off(ET, entry).map_or(0, |f| f.at as u64));
            if h != 0 {
                let l: Vec<u64> = all.iter().map(|t| t.1 + o).collect();
                self.put_list(m, h, &l)
            }
        }
    }

    pub fn system_thread(&mut self, m: &mut Machine, start: &str, core: u32) -> Result<u32, Out> {
        let at = self.symbol(start).unwrap_or(0);
        let tid = self.new_kernel_thread(m, SYSTEM, at, core)?;
        // starts inside `PspSystemThreadStartup`, whose handler raises the bugcheck for unhandled
        // exceptions
        if let (Some(s), Some(t)) =
            (self.ke().sites.get("PspSystemThreadStartup").cloned(), m.sys.threads.iter_mut().find(|t| t.id == tid))
        {
            let mut r = (*t.regs).clone();
            let base = (r.r[RSP as usize] - 8 - s.room) & !15;
            let from = r.pc;
            for (i, o) in s.saves.iter() {
                m.cpu.poke(base + *o as u64, &r.r[*i as usize & 15].to_le_bytes());
            }
            if let Some((i, up)) = s.frame {
                r.r[i as usize & 15] = base + up as u64
            }
            (r.r[RSP as usize], r.pc) = (base, s.back);
            m.cpu.poke(base + s.room, &from.to_le_bytes());
            t.regs = Arc::new(r)
        }
        Ok(tid)
    }

    pub fn new_kernel_thread(&mut self, m: &mut Machine, pid: u32, start: u64, core: u32) -> Result<u32, Out> {
        if self.tasks.values().filter(|t| t.pid == pid && !t.ended).count() > 2000 {
            return Err(Out::St(st::NO_MEMORY));
        }
        let tid = loop {
            let k = &mut self.k().ps;
            k.next = k.next.max(0x14) + 4;
            let n = k.next;
            if !self.tasks.contains_key(&n)
                && !self.procs.contains_key(&n)
                && self.around.list().iter().all(|o| o.pid != n)
            {
                break n;
            }
        };
        let obj = self.new_obj(crate::windows::obj::Ob::Thread(tid));
        self.hold(obj);
        let n = self.ke().cores.len() as u32;
        let t = Task {
            start,
            cpu: core % n,
            ideal: core % n,
            started: m.unix(),
            affinity: if n >= 64 { u64::MAX } else { (1 << n) - 1 },
            ..Task::empty(tid, pid, obj)
        };
        self.tasks.insert(tid, t);
        self.k().sides.insert(tid, Side::default());
        let stack = self.new_stack(m, STACK).ok_or(Out::St(st::NO_MEMORY))?;
        self.process_begins(m, pid);
        self.k().sides.get_mut(&tid).unwrap().stack = stack;
        let mut r = self.kernel_regs((core % n) as usize);
        // `KSTART_FRAME`
        r.r[RSP as usize] = Self::initial_stack(m, stack.1) - 0x30;
        r.pc = self.ke().sites.get("KiStartSystemThread").map_or(0, |s| s.back);
        r.sys[sys::CR3] = self.ke().cores[0].regs.as_ref().map_or(0, |r| r.sys[sys::CR3]);
        m.add_thread(tid, pid, r);
        let t = m.sys.threads.last_mut().unwrap();
        t.space = pid;
        self.show_thread(m, tid);
        Ok(tid)
    }

    pub fn end_kernel_thread(&mut self, m: &mut Machine, code: u32) -> Ans {
        let tid = m.tid();
        let e = self.side(m).ethread;
        self.set(m, e, ET, "Tcb.State", 4);
        self.set(m, e, ET, "ExitStatus", code as u64);
        self.set(m, e, ET, "Tcb.Header.SignalState", 1);
        tm::thread_ends(self, m, tid);
        self.side(m).frames.clear();
        self.side(m).later = None;
        self.k().misc.inside.retain(|i| i.0 != tid);
        self.end_thread(m, tid, code);
        Err(Out::Set)
    }

    /// Switches the running thread to the memory of another process, like `KeStackAttachProcess`.
    /// `note` is where the caller keeps the way back (`KAPC_STATE`), 0 if there is none.
    pub fn enter_space(&mut self, m: &mut Machine, pid: u32, note: u64) -> Result<(), Out> {
        let here = m.thread().space;
        if self.side(m).attached.len() >= 10_000 {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        self.side(m).attached.push((here, note));
        if pid == here {
            return Ok(());
        }
        let there = m.sys.parked.contains_key(&pid);
        if !there {
            // listed and exited processes have an empty address space. `KeStackAttachProcess`
            // returns nothing, so only later reads fault
            let mut mem = Mem::new();
            (mem.wide, mem.guarded) = (true, true);
            m.add_memory(pid, mem);
            if self.around.get(pid).is_none() {
                self.go_space(m, pid);
                return Ok(());
            }
            // the shared user data page is mapped everywhere except in processes without a program
            // (`MmInitializeProcessAddressSpace`)
            if !matches!(
                self.process_name(pid).as_str(),
                "" | "Idle" | "Registry" | "Secure System" | "Memory Compression" | "MemCompression"
            ) {
                self.as_space(m, pid, |w, m| {
                    for (at, page) in
                        [(crate::windows::load::SHARED, w.shared_page), (crate::windows::load::HYPER, w.hyper_page)]
                    {
                        crate::windows::mm::system_page(m, at, page)
                    }
                });
            }
            self.say_once(
                m,
                format!(
                    "the memory of {} ({pid}) is empty, this process exists only in the process lists",
                    self.process_name(pid)
                ),
                Sure::Partial,
            )
        }
        self.go_space(m, pid);
        Ok(())
    }

    /// Returns to where this note was made. Later attaches that were left by an exception end with
    /// it.
    pub fn detach(&mut self, m: &mut Machine, note: u64) -> bool {
        let l = &mut self.side(m).attached;
        let i = l.iter().rposition(|a| a.1 == note).unwrap_or(l.len().wrapping_sub(1));
        let Some((back, _)) = l.get(i).copied() else { return false };
        l.truncate(i);
        self.go_space(m, back);
        true
    }

    pub fn show_attached(&mut self, m: &mut Machine) {
        let (now, home) = (m.thread().space, m.pid());
        let s = self.side(m);
        let (e, away) =
            (s.ethread, s.attached.iter().any(|a| a.0 != now) || s.attached.windows(2).any(|a| a[0].0 != a[1].0));
        let home = self.ke().procs.get(&home).copied().filter(|_| away).unwrap_or(0);
        self.set(m, e, ET, "Tcb.ApcStateIndex", away as u64);
        self.set(m, e, ET, "Tcb.SavedApcState.Process", home)
    }

    fn go_space(&mut self, m: &mut Machine, to: u32) {
        let here = m.thread().space;
        if here == to {
            return self.show_attached(m);
        }
        let c = m.sys.cur;
        m.swap_memory(here, to);
        m.sys.threads[c].space = to;
        let e = self.side(m).ethread;
        if let Some(p) = self.ke().procs.get(&to).copied() {
            self.set(m, e, ET, "Tcb.ApcState.Process", p);
            let table = self.kget(m, p, EP, "Pcb.DirectoryTableBase").unwrap_or(0);
            m.cpu.regs.sys[sys::CR3] = table
        }
        self.show_attached(m)
    }

    pub fn where_now(&self, m: &Machine) -> u32 {
        let idle = self.ke().sides.get(&m.tid()).is_some_and(|s| s.idle);
        if idle {
            0
        } else {
            m.thread().space
        }
    }
}

impl Task {
    pub fn empty(tid: u32, pid: u32, obj: u32) -> Task {
        Task {
            tid,
            pid,
            obj,
            teb: 0,
            start: 0,
            suspended: 0,
            apcs: VecDeque::new(),
            alerted: false,
            alerted_by_id: false,
            wait: None,
            hidden: false,
            affinity: 1,
            ideal: 0,
            cpu: 0,
            kept: BTreeMap::new(),
            told: vec![],
            priority: 0,
            awake: 0,
            token: None,
            exit: 0,
            started: 0,
            used: 0,
            ended: false,
            name: "".into(),
            hard_errors: 0,
            fresh: false,
            gui: false,
            desktop: 0,
            frames: vec![],
            announced: false,
            asked: None,
        }
    }
}

pub const ROWS: Rows = &[
    ("PsLookupProcessByProcessId", |w, m, a| {
        let pid = a[0] as u32;
        m.cpu.poke(a[1], &[0; 8]);
        let at = if a[0] >> 32 != 0 || pid & 3 != 0 || pid == 0 { None } else { w.ke().procs.get(&pid).copied() };
        let at = at.ok_or(Out::St(st::INVALID_CID))?;
        w.add_ref(m, at, 1);
        m.cpu.poke(a[1], &at.to_le_bytes());
        Ok(0)
    }),
    ("PsLookupThreadByThreadId", |w, m, a| {
        let tid = a[0] as u32;
        m.cpu.poke(a[1], &[0; 8]);
        if a[0] >> 32 != 0
            || !w.tasks.get(&tid).is_some_and(|t| !t.ended)
            || w.ke().sides.get(&tid).is_some_and(|s| s.idle)
        {
            return Err(Out::St(st::INVALID_CID));
        }
        let at = w.show_thread(m, tid);
        w.add_ref(m, at, 1);
        m.cpu.poke(a[1], &at.to_le_bytes());
        Ok(0)
    }),
    ("PsLookupProcessThreadByCid", |w, m, a| {
        let (pid, tid) = (peek_n(m, a[0], 8) as u32, peek_n(m, a[0].wrapping_add(8), 8) as u32);
        if !w.tasks.get(&tid).is_some_and(|t| t.pid == pid && !t.ended) {
            return Err(Out::St(st::INVALID_CID));
        }
        let (t, p) = (w.show_thread(m, tid), w.ke().procs.get(&pid).copied().unwrap_or(0));
        w.add_ref(m, t, 1);
        m.cpu.poke(a[2], &t.to_le_bytes());
        if a[1] != 0 {
            w.add_ref(m, p, 1);
            m.cpu.poke(a[1], &p.to_le_bytes());
        }
        Ok(0)
    }),
    ("PsCreateSystemThread", create_thread),
    ("PsCreateSystemThreadEx", create_thread),
    ("PsTerminateSystemThread", |w, m, a| {
        if w.tasks.get(&m.tid()).is_some_and(|t| t.teb != 0) {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        w.end_kernel_thread(m, a[0] as u32)
    }),
    ("PsGetCurrentProcessId", |w, m, _| {
        let idle = w.ke().sides.get(&m.tid()).is_some_and(|s| s.idle);
        Ok(if idle { 0 } else { m.pid() as u64 })
    }),
    ("PsGetCurrentThreadId", |w, m, _| {
        let idle = w.ke().sides.get(&m.tid()).is_some_and(|s| s.idle);
        Ok(if idle { 0 } else { m.tid() as u64 })
    }),
    ("PsSetCreateProcessNotifyRoutine", |w, m, a| {
        w.notify(
            m,
            a[0],
            a[1] as u8 != 0,
            0,
            |s| &mut s.processes,
            "PspCreateProcessNotifyRoutine",
            "PspCreateProcessNotifyRoutineCount",
        )
    }),
    ("PsSetCreateProcessNotifyRoutineEx", |w, m, a| {
        if !w.may_register(m, a[0]) {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        w.notify(
            m,
            a[0],
            a[1] as u8 != 0,
            2,
            |s| &mut s.processes,
            "PspCreateProcessNotifyRoutine",
            "PspCreateProcessNotifyRoutineExCount",
        )
    }),
    ("PsSetCreateProcessNotifyRoutineEx2", |w, m, a| {
        if a[0] as u32 != 0 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        if !w.may_register(m, a[1]) {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        w.notify(
            m,
            a[1],
            a[2] as u8 != 0,
            6,
            |s| &mut s.processes,
            "PspCreateProcessNotifyRoutine",
            "PspCreateProcessNotifyRoutineExCount",
        )
    }),
    ("PsSetCreateThreadNotifyRoutine", |w, m, a| {
        w.notify(
            m,
            a[0],
            false,
            0,
            |s| &mut s.threads,
            "PspCreateThreadNotifyRoutine",
            "PspCreateThreadNotifyRoutineCount",
        )
    }),
    ("PsSetCreateThreadNotifyRoutineEx", |w, m, a| {
        w.notify(
            m,
            a[1],
            false,
            1,
            |s| &mut s.threads,
            "PspCreateThreadNotifyRoutine",
            "PspCreateThreadNotifyRoutineNonSystemCount",
        )
    }),
    ("PsRemoveCreateThreadNotifyRoutine", |w, m, a| {
        w.notify(
            m,
            a[0],
            true,
            0,
            |s| &mut s.threads,
            "PspCreateThreadNotifyRoutine",
            "PspCreateThreadNotifyRoutineCount",
        )
    }),
    ("PsSetLoadImageNotifyRoutine", |w, m, a| {
        w.notify(m, a[0], false, 0, |s| &mut s.images, "PspLoadImageNotifyRoutine", "PspLoadImageNotifyRoutineCount")
    }),
    ("PsSetLoadImageNotifyRoutineEx", |w, m, a| {
        w.notify(
            m,
            a[0],
            false,
            a[1] as u32,
            |s| &mut s.images,
            "PspLoadImageNotifyRoutine",
            "PspLoadImageNotifyRoutineCount",
        )
    }),
    ("PsRemoveLoadImageNotifyRoutine", |w, m, a| {
        w.notify(m, a[0], true, 0, |s| &mut s.images, "PspLoadImageNotifyRoutine", "PspLoadImageNotifyRoutineCount")
    }),
    ("PsReferencePrimaryToken", |w, m, a| {
        let pid = w.pid_at(a[0])?;
        let t = w.procs.get(&pid).map(|p| p.token);
        let at = match t {
            Some(t) => w.show_object(m, t).unwrap_or(0),
            None => w.other_token(m, pid),
        };
        if at == 0 {
            return unknown(format!("the token of process {pid} is not available"));
        }
        w.add_ref(m, at, 1);
        Ok(at)
    }),
    ("PsDereferencePrimaryToken", |w, m, a| {
        if w.kobj(a[0]).is_none() {
            return unknown(format!("{:#x} is not a token of the emulated machine", a[0]));
        }
        Ok(w.deref(m, a[0]) as u64)
    }),
    ("PsReferenceImpersonationToken", |w, m, a| {
        let tid = w.tid_at(a[0])?;
        let Some((t, _)) = w.tasks.get(&tid).and_then(|t| t.token) else { return Ok(0) };
        let at = w.show_object(m, t).unwrap_or(0);
        w.add_ref(m, at, 1);
        for p in [a[1], a[2]].iter().filter(|p| **p != 0) {
            m.cpu.poke(*p, &[0]);
        }
        if a[3] != 0 {
            m.cpu.poke(a[3], &2u32.to_le_bytes());
        }
        Ok(at)
    }),
    ("PsDereferenceImpersonationToken", |w, m, a| Ok(if a[0] == 0 { 0 } else { w.deref(m, a[0]) as u64 })),
    ("PsImpersonateClient", |w, m, a| {
        let tid = w.tid_at(a[0])?;
        let new = if a[1] == 0 {
            None
        } else {
            Some(w.number_of(a[1]).ok_or(Out::Unknown("an unknown token object".into()))?)
        };
        if let Some(id) = new {
            w.hold(id)
        }
        let old = w.tasks.get_mut(&tid).and_then(|t| std::mem::replace(&mut t.token, new.map(|id| (id, a[4] as u32))));
        if let Some((id, _)) = old {
            w.unref(m, id)
        }
        Ok(0)
    }),
    ("PsRevertToSelf", |w, m, _| {
        let tid = m.tid();
        if let Some((id, _)) = w.tasks.get_mut(&tid).and_then(|t| t.token.take()) {
            w.unref(m, id)
        }
        Ok(0)
    }),
    ("PsGetProcessImageFileName", |w, _, a| w.pid_at(a[0]).map(|_| w.at(a[0], EP, "ImageFileName"))),
    ("PsSuspendProcess", |w, m, a| {
        let pid = w.pid_at(a[0])?;
        let all: Vec<u32> = w.tasks.values().filter(|t| t.pid == pid && !t.ended).map(|t| t.tid).collect();
        for t in all {
            w.pause(m, t)?;
        }
        Ok(0)
    }),
    ("PsResumeProcess", |w, m, a| {
        let pid = w.pid_at(a[0])?;
        let all: Vec<u32> = w.tasks.values().filter(|t| t.pid == pid && !t.ended).map(|t| t.tid).collect();
        for t in all {
            w.unpause(m, t)?;
        }
        Ok(0)
    }),
    ("PsGetProcessExitStatus", |w, m, a| {
        let pid = w.pid_at(a[0])?;
        Ok(match w.procs.get(&pid) {
            Some(p) => p.exit.unwrap_or(st::PENDING) as u64,
            None => w.kget(m, a[0], "_EPROCESS", "ExitStatus").unwrap_or(st::PENDING as u64) as u32 as u64,
        })
    }),
    ("PsAcquireProcessExitSynchronization", |w, _, a| {
        let pid = w.pid_at(a[0])?;
        if w.procs.get(&pid).is_some_and(|p| p.exit.is_some()) {
            Err(Out::St(st::PROCESS_IS_TERMINATING))
        } else {
            Ok(0)
        }
    }),
    ("PsReleaseProcessExitSynchronization", handles::give_back),
    ("PsIsThreadTerminating", |w, _, a| {
        let t = w.tid_at(a[0])?;
        Ok(w.tasks.get(&t).is_none_or(|t| t.ended) as u64)
    }),
    ("PsGetVersion", |w, m, a| {
        let build = w.sys.build.0 as u32;
        for (at, v) in [(a[0], 10), (a[1], 0), (a[2], build)] {
            if at != 0 {
                m.cpu.poke(at, &(v as u32).to_le_bytes());
            }
        }
        if a[3] != 0 {
            m.cpu.poke(a[3], &[0; 16]);
        }
        Ok(0)
    }),
    ("PsWrapApcWow64Thread", |w, m, a| {
        w.wrap_apc(m, a[1]);
        Ok(0)
    }),
    ("PsGetCurrentProcessWin32Process", |_, _, _| Ok(0)),
    ("PsGetNextProcess", |w, m, a| {
        let list: Vec<u32> = w.ke().procs.keys().copied().filter(|p| *p != 0).collect();
        let from = if a[0] == 0 { 0 } else { w.pid_at(a[0])? };
        if a[0] != 0 {
            w.deref(m, a[0]);
        }
        let Some(next) = list.into_iter().find(|p| *p > from) else { return Ok(0) };
        let at = w.ke().procs[&next];
        w.add_ref(m, at, 1);
        Ok(at)
    }),
    ("PsEstablishWin32Callouts", |_, _, _| unknown("only the window system uses this function")),
];

fn create_thread(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let [to, _, attributes, process, cid, routine, context] = a[..7] else { unreachable!() };
    let pid = if process == 0 {
        SYSTEM
    } else {
        let e = w.driver_handle(m, process)?;
        match w.ob(e.obj) {
            Some(crate::windows::obj::Ob::Process(p)) => *p,
            _ => return Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
        }
    };
    if w.procs.get(&pid).is_none_or(|p| p.exit.is_some()) {
        return Err(Out::St(st::PROCESS_IS_TERMINATING));
    }
    let n = w.ke().cores.len() as u32;
    let nth = w.tasks.values().filter(|t| t.pid == SYSTEM).count() as u32;
    let tid = w.new_kernel_thread(m, pid, routine, nth % n)?;
    let what: Arc<str> = format!("thread {}", w.place_name(routine)).into();
    let name = w.keep_text(&what);
    let l = Later {
        ready: Work(kernel_step!(started)),
        then: Work(kernel_step!(first_step)),
        data: [routine, context, name].into(),
        asked: None,
    };
    w.k().sides.get_mut(&tid).unwrap().later = Some(Arc::new(l));
    let t = m.sys.threads.iter_mut().find(|t| t.id == tid).unwrap();
    t.wait = Some(Wait { until: None, on: "its first turn".into(), what: Arc::new([]) });
    let obj = w.tasks[&tid].obj;
    let flags = if attributes == 0 { 0 } else { peek_n(m, attributes.wrapping_add(24), 4) };
    let h = w.give_handle(m, obj, 0x1f_ffff, flags & 0x200 != 0 && m.pid() != SYSTEM);
    m.cpu.poke(to, &h.to_le_bytes());
    if cid != 0 {
        m.cpu.poke(cid, &[(pid as u64).to_le_bytes(), (tid as u64).to_le_bytes()].concat());
    }
    w.tell_drivers(m, news::Fact::Thread { pid, tid, begins: true });
    Ok(0)
}

fn started(_: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(1)
}

fn first_step(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let what = w.kept_text(a[2]);
    Err(w.call(m, "PspSystemThreadStartup", &what, a[0], &[a[1]], kernel_step!(thread_over), &[]))
}

fn thread_over(w: &mut Windows, m: &mut Machine, _: &[u64]) -> Ans {
    w.end_kernel_thread(m, 0)
}

impl Windows {
    /// Only images with `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` may register an extended process
    /// callback.
    pub fn may_register(&self, m: &Machine, func: u64) -> bool {
        let Some(i) = self.image_at(func) else { return false };
        let nt = peek_n(m, i.base + 0x3c, 4);
        peek_n(m, i.base + nt + 24 + 70, 2) & 0x80 != 0
    }

    #[allow(clippy::too_many_arguments)]
    fn notify(
        &mut self,
        m: &mut Machine,
        func: u64,
        remove: bool,
        kind: u32,
        list: fn(&mut State) -> &mut Vec<(u64, u32)>,
        var: &str,
        count: &str,
    ) -> Ans {
        let l = list(&mut self.k().ps);
        if remove {
            let Some(i) = l.iter().position(|x| x.0 == func) else { return Err(Out::St(st::PROCEDURE_NOT_FOUND)) };
            l.remove(i);
        } else {
            if l.iter().any(|x| x.0 == func) && var.contains("Process") {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            if l.len() >= 64 {
                return Err(Out::St(if var.contains("Process") {
                    st::INVALID_PARAMETER
                } else {
                    st::INSUFFICIENT_RESOURCES
                }));
            }
            l.push((func, kind))
        }
        let l = l.clone();
        if let Some(at) = self.symbol(var) {
            for i in 0..64 {
                let v = match l.get(i) {
                    Some((f, k)) => {
                        let b = self.pool(m, 0x18, tag(b"Cbrb"), true, true).unwrap_or(0);
                        m.cpu.poke(b, &Bytes::new().u64(0).u64(*f).u64(*k as u64).0);
                        b | 0xf
                    }
                    None => 0,
                };
                self.put64(m, at + i as u64 * 8, v)
            }
        }
        self.var(m, count, &(l.len() as u32).to_le_bytes());
        Ok(0)
    }

    fn other_token(&mut self, m: &mut Machine, pid: u32) -> u64 {
        if let Some(t) = self.ke().ps.tokens.get(&pid) {
            return *t;
        }
        let system = self.around.get(pid).is_none_or(|o| o.system);
        let t = if system { token::Token::of_system(18, "") } else { token::Token::user(&m.sys.world.me, 0x3_e7a1) };
        let id = self.add_token(t);
        let at = self.show_object(m, id).unwrap_or(0);
        if at != 0 {
            self.k().ps.tokens.insert(pid, at);
        }
        at
    }

    pub fn other_object(&mut self, m: &mut Machine, what: &str, to: u64) -> Ans {
        let at = self.new_veil(m, what, "", 0x40, 0);
        Arc::make_mut(&mut self.k().things).insert(at, Thing::Other(what.into()));
        m.cpu.poke(to, &at.to_le_bytes());
        Ok(0)
    }

    pub fn plain_wait(kind: Kind) -> Arc<Waiting> {
        Arc::new(Waiting { kind, alertable: false, until: None, order: 0, done: None, late: false })
    }
}
