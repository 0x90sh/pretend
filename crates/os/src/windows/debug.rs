//! Debugging of other processes. An event suspends the process until the debugger continues it, and
//! the program itself only gets exceptions that its debugger does not handle.

use super::except::Record;
use super::sync::{Cond, Kind, Waiting};
use super::*;
use crate::machine::Wait;
use crate::vfs::Id;
use pretend_keep::Keep;

const CONTINUE: u32 = 0x1_0002;
const HANDLED: u32 = 0x1_0001;
const NOT_HANDLED: u32 = 0x8001_0001;
const END_THREAD: u32 = 0x4001_0003;
const END_PROCESS: u32 = 0x4001_0004;
const READ: u32 = 1;
const ASSIGN: u32 = 2;
const CHANGE: u32 = 4;

#[derive(Clone, Keep)]
enum Told {
    Process,
    Thread,
    Exception { code: u32, flags: u32, addr: u64, info: Vec<u64>, first: bool },
    Load { base: u64, node: Option<Id>, path: Arc<str>, name: u64 },
    Unload { base: u64 },
    EndThread(u32),
    EndProcess(u32),
}

#[derive(Clone, Keep)]
struct News {
    pid: u32,
    tid: u32,
    what: Told,
    told: bool,
}

#[derive(Clone, Default, Keep)]
pub struct Debugger {
    news: VecDeque<News>,
    ends: bool,
}

impl Debugger {
    fn next(&self) -> Option<usize> {
        self.news.iter().position(|n| !n.told && !self.news.iter().any(|o| o.told && o.pid == n.pid))
    }
}

#[derive(Clone, Keep)]
pub struct Asked {
    code: u32,
    flags: u32,
    addr: u64,
    info: Vec<u64>,
    first: bool,
    told: bool,
    fault: bool,
    seen: u64,
    pc: u64,
    answer: Option<bool>,
}

fn paused() -> Wait {
    Wait { until: None, on: "its debugger".into(), what: Arc::new([]) }
}

impl Windows {
    fn debugger(&mut self, id: u32) -> Option<&mut Debugger> {
        match self.objs.get_mut(id).map(|o| &mut o.kind) {
            Some(Ob::Debug(d)) => Some(Arc::make_mut(d)),
            _ => None,
        }
    }

    pub fn debug_ready(&self, id: u32) -> bool {
        !matches!(self.ob(id), Some(Ob::Debug(d)) if d.next().is_none())
    }

    fn tell_debugger(&mut self, m: &mut Machine, pid: u32, tid: u32, what: Told) -> bool {
        let Some(p) = self.procs.get(&pid).filter(|p| p.debug != 0) else { return false };
        let of_thread = !matches!(what, Told::Process | Told::EndProcess(_));
        if of_thread && self.tasks.get(&tid).is_some_and(|t| t.hidden) {
            return false;
        }
        let id = p.debug;
        let Some(d) = self.debugger(id) else { return false };
        if d.news.len() >= 1 << 16 {
            return false;
        }
        d.news.push_back(News { pid, tid, what, told: false });
        self.procs.get_mut(&pid).unwrap().frozen += 1;
        let list: Vec<u32> = self.tasks.values().filter(|t| t.pid == pid && !t.ended).map(|t| t.tid).collect();
        list.into_iter().for_each(|t| self.stop(m, t));
        m.yield_now();
        self.signal(m, id);
        true
    }

    pub fn halt(&mut self, m: &Machine, r: Reply) -> Reply {
        let Some(t) = self.tasks.get_mut(&m.tid()).filter(|t| !t.ended && t.wait.is_none()) else { return r };
        if !matches!(r, Reply::Done) || self.procs.get(&t.pid).is_none_or(|p| p.debug == 0 || p.frozen == 0) {
            return r;
        }
        t.wait = Some(Arc::new(Waiting {
            kind: Kind::Suspended,
            alertable: false,
            until: None,
            order: 0,
            done: None,
            late: false,
        }));
        Reply::Wait(paused())
    }

    pub fn debugged(&mut self, m: &mut Machine) -> bool {
        let (pid, tid) = (m.pid(), m.tid());
        let Some((debug, first)) = self.procs.get(&pid).map(|p| (p.debug, !p.announced)) else { return false };
        if let Some(a) = self.tasks.get_mut(&tid).and_then(|t| t.asked.take_if(|a| a.answer.is_some())) {
            let rec = Record { code: a.code, flags: a.flags, addr: a.addr, info: a.info.clone() };
            match (a.answer, a.first) {
                (Some(false), true) => {
                    if m.cpu.regs.pc == a.seen {
                        m.cpu.regs.pc = a.pc
                    }
                    self.dispatch(m, rec, a.fault)
                }
                (Some(false), false) => self.die_now(m, &rec, a.told),
                _ => {}
            }
        }
        if debug == 0 {
            return false;
        }
        if self.tasks.get(&tid).is_some_and(|t| t.fresh && !t.announced) {
            self.task(m).announced = true;
            self.proc(m).announced = true;
            if first {
                self.tell_debugger(m, pid, tid, Told::Process);
                let base = self.procs[&pid].base;
                let ready: Vec<Module> = self.modules(pid).into_iter().filter(|x| x.base != base).collect();
                for x in ready {
                    self.told_of_module(m, pid, tid, x)
                }
            } else {
                self.tell_debugger(m, pid, tid, Told::Thread);
            }
        }
        let Reply::Wait(w) = self.halt(m, Reply::Done) else { return false };
        let c = m.sys.cur;
        m.sys.threads[c].wait = Some(w);
        true
    }

    fn told_of_module(&mut self, m: &mut Machine, pid: u32, tid: u32, x: Module) {
        let name = self.tasks.get(&tid).map_or(0, |t| t.teb + 0x28);
        self.tell_debugger(m, pid, tid, Told::Load { base: x.base, node: Some(x.node), path: x.path, name });
    }

    pub fn debug_image(&mut self, m: &mut Machine, base: u64, there: bool) {
        let (pid, tid) = (m.pid(), m.tid());
        if self.procs.get(&pid).is_none_or(|p| p.debug == 0) {
            return;
        }
        if !there {
            self.tell_debugger(m, pid, tid, Told::Unload { base });
        } else if let Some(x) = self.modules(pid).into_iter().find(|x| x.base == base) {
            self.told_of_module(m, pid, tid, x)
        }
    }

    pub fn debug_end(&mut self, m: &mut Machine, pid: u32, tid: u32, code: u32, last: bool) {
        let what = if last { Told::EndProcess(code) } else { Told::EndThread(code) };
        self.tell_debugger(m, pid, tid, what);
    }

    pub fn ask_debugger(
        &mut self,
        m: &mut Machine,
        rec: &Record,
        [first, told]: [bool; 2],
        fault: bool,
        seen: u64,
    ) -> bool {
        let (pid, tid, pc) = (m.pid(), m.tid(), m.cpu.regs.pc);
        let Record { code, flags, addr, ref info } = *rec;
        let what = Told::Exception { code, flags, addr, info: info.clone(), first };
        if !self.tell_debugger(m, pid, tid, what) {
            return false;
        }
        m.cpu.regs.pc = seen;
        self.task(m).asked =
            Some(Arc::new(Asked { code, flags, addr, info: info.clone(), first, told, fault, seen, pc, answer: None }));
        true
    }

    fn answered_news(&mut self, m: &mut Machine, n: &News, good: bool) {
        if let Some(p) = self.procs.get_mut(&n.pid) {
            p.frozen = p.frozen.saturating_sub(1)
        }
        if let (Told::Exception { .. }, Some(a)) = (&n.what, self.tasks.get_mut(&n.tid).and_then(|t| t.asked.as_mut()))
        {
            Arc::make_mut(a).answer = Some(good)
        }
        m.yield_now();
        if let Told::EndProcess(_) = n.what {
            self.undebug(m, n.pid)
        }
    }

    fn undebug(&mut self, m: &mut Machine, pid: u32) {
        let Some(p) = self.procs.get_mut(&pid).filter(|p| p.debug != 0) else { return };
        let (id, peb, peb32) = (std::mem::take(&mut p.debug), p.peb, p.peb32);
        let left: Vec<News> = match self.debugger(id) {
            Some(d) => {
                let (gone, stay) = std::mem::take(&mut d.news).into_iter().partition(|n| n.pid == pid);
                d.news = stay;
                Vec::from(gone)
            }
            None => vec![],
        };
        for n in left {
            self.answered_news(m, &n, false)
        }
        if self.procs[&pid].exit.is_none() {
            mark(self, m, pid, [peb, peb32], 0);
        }
        self.unref(m, id)
    }

    pub fn debug_closed(&mut self, m: &mut Machine, id: u32) {
        let ends = self.debugger(id).is_some_and(|d| d.ends);
        for pid in self.procs.values().filter(|p| p.debug == id).map(|p| p.pid).collect::<Vec<_>>() {
            self.undebug(m, pid);
            if ends && self.procs.get(&pid).is_some_and(|p| p.exit.is_none()) {
                m.event(What::Process { text: format!("process {pid} ends with its debugger").into() });
                self.end_process(m, pid, st::DEBUGGER_INACTIVE)
            }
        }
    }

    pub fn debug_with(&mut self, m: &mut Machine, pid: u32, id: u32) {
        self.hold(id);
        let p = self.procs.get_mut(&pid).unwrap();
        p.debug = id;
        let pebs = [p.peb, p.peb32];
        mark(self, m, pid, pebs, 1);
        m.event(What::Process { text: format!("process {} debugs process {pid}", m.pid()).into() })
    }
}

/// Sets the PEB flag that `IsDebuggerPresent` reads.
fn mark(w: &mut Windows, m: &mut Machine, pid: u32, pebs: [u64; 2], v: u8) {
    w.inside(m, pid, |_, m| {
        for at in pebs.into_iter().filter(|p| *p != 0) {
            m.cpu.poke(at + 2, &[v]);
        }
    })
}

pub const CALLS: &[(&str, Call)] = &[
    ("CreateDebugObject", |w, m, a| {
        if a[3] as u32 & !1 != 0 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        w.create(m, a, |_| Ob::Debug(Arc::new(Debugger { ends: a[3] as u32 & 1 != 0, ..Default::default() })))
    }),
    ("DebugActiveProcess", |w, m, a| {
        let pid = w.process(m, a[0], 0x800)?;
        let id = w.need(m, a[1], "DebugObject", ASSIGN)?;
        if pid == m.pid() {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        if w.procs[&pid].debug != 0 {
            return Err(Out::St(st::PORT_ALREADY_SET));
        }
        w.debug_with(m, pid, id);
        let mut threads: Vec<u32> =
            w.tasks.values().filter(|t| t.pid == pid && !t.ended && !t.fresh).map(|t| t.tid).collect();
        threads.sort_by_key(|t| w.tasks[t].started);
        w.procs.get_mut(&pid).unwrap().announced = !threads.is_empty();
        for (i, tid) in threads.iter().enumerate() {
            w.tasks.get_mut(tid).unwrap().announced = true;
            w.tell_debugger(m, pid, *tid, if i == 0 { Told::Process } else { Told::Thread });
        }
        let base = w.procs[&pid].base;
        if let Some(tid) = threads.first() {
            for x in w.modules(pid).into_iter().filter(|x| x.base != base) {
                w.told_of_module(m, pid, *tid, x)
            }
        }
        Ok(st::SUCCESS)
    }),
    ("RemoveProcessDebug", |w, m, a| {
        let pid = w.process(m, a[0], 0x800)?;
        let id = w.need(m, a[1], "DebugObject", ASSIGN)?;
        if w.procs[&pid].debug != id {
            return Err(Out::St(st::PORT_NOT_SET));
        }
        m.event(What::Process { text: format!("process {} no longer debugs process {pid}", m.pid()).into() });
        w.undebug(m, pid);
        Ok(st::SUCCESS)
    }),
    ("SetInformationDebugObject", |w, m, a| {
        let id = w.need(m, a[0], "DebugObject", CHANGE)?;
        if a[1] as u32 != 1 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        if a[3] as u32 != 4 {
            if a[4] != 0 {
                m.cpu.write_u32(a[4], 4)?
            }
            return Err(Out::St(st::INFO_LENGTH_MISMATCH));
        }
        let v = m.cpu.read_u32(a[2])?;
        if v & !1 != 0 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        if let Some(d) = w.debugger(id) {
            d.ends = v != 0
        }
        Ok(st::SUCCESS)
    }),
    ("DebugContinue", |w, m, a| {
        let status = a[2] as u32;
        if !matches!(status, CONTINUE | HANDLED | NOT_HANDLED | END_THREAD | END_PROCESS) {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let id = w.need(m, a[0], "DebugObject", READ)?;
        let (pid, tid) = (m.cpu.read_u64(a[1])? as u32, m.cpu.read_u64(a[1] + 8)? as u32);
        let d = w.debugger(id).ok_or(Out::St(st::INVALID_HANDLE))?;
        let Some(i) = d.news.iter().position(|n| n.told && (n.pid, n.tid) == (pid, tid)) else {
            return Err(Out::St(st::INVALID_PARAMETER));
        };
        let n = d.news.remove(i).unwrap();
        w.answered_news(m, &n, status != NOT_HANDLED);
        match status {
            END_THREAD => w.end_thread(m, tid, st::DEBUGGER_INACTIVE),
            END_PROCESS => w.end_process(m, pid, st::DEBUGGER_INACTIVE),
            _ => {}
        }
        Ok(st::SUCCESS)
    }),
    ("WaitForDebugEvent", |w, m, a| {
        let limit = timeout(m, a[2])?;
        m.cpu.probe_write(a[3], 0xb8)?;
        let id = w.need(m, a[0], "DebugObject", READ)?;
        let Some(i) = w.debugger(id).and_then(|d| d.next()) else {
            return Err(w.sleep_until(
                m,
                Cond::Debug(id),
                a[1] as u8 != 0,
                limit,
                "an event in a debugged process".into(),
            ));
        };
        let d = w.debugger(id).unwrap();
        d.news[i].told = true;
        let n = d.news[i].clone();
        let b = state_change(w, m, &n);
        m.cpu.write(a[3], &b)?;
        Ok(st::SUCCESS)
    }),
];

fn state_change(w: &mut Windows, m: &mut Machine, n: &News) -> Vec<u8> {
    let open = |w: &mut Windows, m: &mut Machine, obj: Option<u32>| obj.map_or(0, |o| w.new_handle(m, o, 0x1f_ffff, 0));
    let file = |w: &mut Windows, m: &mut Machine, node: Option<Id>, path: &str| {
        let Some(node) = node else { return 0 };
        let f = file::File::disk(m, node, &w.dos_path(path), path, 0x12_0089, 0x20);
        let f = w.new_obj(Ob::File(Box::new(f)));
        w.new_handle(m, f, 0x12_0089, 0)
    };
    let head = |kind: u32| Bytes::new().u32(kind).u32(0).u64(n.pid as u64).u64(n.tid as u64);
    let thread = w.tasks.get(&n.tid).map(|t| (t.obj, t.start));
    let start = thread.map_or(0, |t| t.1);
    match &n.what {
        Told::Process => {
            let Some(p) = w.procs.get(&n.pid) else { return head(3).to(0xb8).0 };
            let (obj, base) = (p.obj, p.base);
            let image = p.image.as_ref().and_then(|s| Some((s.file()?, s.path.clone()?)));
            let (hp, ht) = (open(w, m, Some(obj)), open(w, m, thread.map(|t| t.0)));
            let hf = image.map_or(0, |(node, path)| file(w, m, Some(node), &path));
            head(3).u64(hp).u64(ht).u32(0).u32(0).u64(hf).u64(base).u64(0).u32(0).u32(0).u64(start)
        }
        Told::Thread => {
            let h = open(w, m, thread.map(|t| t.0));
            head(2).u64(h).u32(0).u32(0).u64(start)
        }
        Told::Exception { code, flags, addr, info, first } => {
            let kind = match *code {
                st::BREAKPOINT => 7,
                st::SINGLE_STEP => 8,
                _ => 6,
            };
            let r = Record { code: *code, flags: *flags, addr: *addr, info: info.clone() };
            head(kind).raw(&r.bytes()).u32(*first as u32)
        }
        Told::Load { base, node, path, name } => {
            let h = file(w, m, *node, path);
            head(9).u64(h).u64(*base).u64(0).u64(*name)
        }
        Told::Unload { base } => head(10).u64(*base),
        Told::EndThread(code) => head(4).u32(*code),
        Told::EndProcess(code) => head(5).u32(*code),
    }
    .to(0xb8)
    .0
}
