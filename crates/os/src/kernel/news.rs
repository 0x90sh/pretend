//! Notifies drivers of processes, threads, images, handles and registry accesses. Past events wait
//! in a list ([`News`]) and are reported in their thread before it returns to its program; calls
//! that a driver may change or refuse are held until all routines have run
//! ([`Windows::kernel_before`]).

use super::ob::Thing;
use super::*;
use crate::windows::obj::Ob;

#[derive(Clone, Debug, Keep)]
pub struct News {
    pub by: u32,
    pub what: Fact,
    pub depth: usize,
}

#[derive(Clone, Debug, Keep)]
pub enum Fact {
    Thread { pid: u32, tid: u32, begins: bool },
    Process { pid: u32, parent: u32, begins: bool },
    Image { pid: u32, path: Arc<str>, base: u64, size: u64 },
    Dies { at: u64, func: u64 },
    Closes { id: u32, fo: u64 },
}

mod class {
    pub const DELETE_KEY: (u32, u32) = (0, 15);
    pub const SET_VALUE: (u32, u32) = (1, 16);
    pub const DELETE_VALUE: (u32, u32) = (2, 17);
    pub const RENAME: (u32, u32) = (4, 19);
    pub const ENUM_KEY: (u32, u32) = (5, 20);
    pub const ENUM_VALUE: (u32, u32) = (6, 21);
    pub const QUERY_KEY: (u32, u32) = (7, 22);
    pub const QUERY_VALUE: (u32, u32) = (8, 23);
    pub const CREATE: (u32, u32) = (26, 27);
    pub const OPEN: (u32, u32) = (28, 29);
}

const BYPASS: u32 = 0xc000_0503;

const INFO: u64 = 0;
const MORE: u64 = 0x80;
const AFTER: u64 = 0x100;
const TEXT: u64 = 0x180;
const WORDS: u64 = 0x200;
const ROOM: u64 = 0x400;
fn word_of(class: u64) -> u64 {
    match class {
        0 => 8,
        2 | 4 => 0x10,
        8 => 0x30,
        26 | 28 => 0x50,
        _ => 0x28,
    }
}

impl Windows {
    pub fn tell_drivers(&mut self, m: &mut Machine, what: Fact) {
        if self.ke.is_none() {
            return;
        }
        let by = match &what {
            // the program and its first library are reported by its first thread, which does not
            // exist yet
            Fact::Image { pid, .. } if *pid != m.pid() => 0,
            _ if self.ke().misc.by_hand => 0,
            Fact::Dies { .. } | Fact::Closes { .. } if !self.ends_here(m) => 0,
            _ => m.tid(),
        };
        match &what {
            Fact::Process { pid, begins: true, .. } => {
                let pid = *pid;
                if !self.ke().procs.contains_key(&pid) {
                    self.show_process(m, pid);
                    self.show_processes(m)
                }
            }
            Fact::Process { pid, begins: false, .. } => self.process_over(m, *pid),
            Fact::Thread { tid, begins: true, pid } => {
                let (tid, pid) = (*tid, *pid);
                self.show_thread(m, tid);
                for n in self.k().misc.news.iter_mut() {
                    if n.by == 0 && matches!(&n.what, Fact::Image { pid: p, .. } if *p == pid) {
                        n.by = tid
                    }
                }
            }
            Fact::Thread { tid, begins: false, pid } => {
                let (tid, pid) = (*tid, *pid);
                if let Some(e) = self.ke().sides.get(&tid).map(|s| s.ethread).filter(|e| *e != 0) {
                    let code = self.tasks.get(&tid).map_or(0, |t| t.exit);
                    for (f, v) in [
                        ("Tcb.State", 4),
                        ("Tcb.Header.SignalState", 1),
                        ("Terminated", 1),
                        ("ExitStatus", code as u64),
                    ] {
                        self.set(m, e, "_ETHREAD", f, v)
                    }
                    self.link_threads(m, pid)
                }
            }
            Fact::Image { .. } | Fact::Dies { .. } | Fact::Closes { .. } => {}
        }
        let k = self.ke();
        let heard = match &what {
            Fact::Thread { .. } => !k.ps.threads.is_empty(),
            Fact::Process { .. } => !k.ps.processes.is_empty(),
            Fact::Image { .. } => !k.ps.images.is_empty(),
            Fact::Dies { .. } | Fact::Closes { .. } => true,
        };
        if heard {
            match &what {
                Fact::Process { pid, begins: true, .. } => drop(self.k().misc.held.insert(*pid as u64 * 2)),
                Fact::Thread { tid, begins: true, .. } => drop(self.k().misc.held.insert(*tid as u64 * 2 + 1)),
                _ => {}
            }
            self.k().misc.news.push_back(News { by, what, depth: usize::MAX });
            m.yield_now()
        }
    }

    fn ends_here(&mut self, m: &mut Machine) -> bool {
        let e = self.side(m).ethread;
        let open = !Self::in_kernel(m) || m.cpu.regs.fx & run::IF != 0;
        open && Self::irql(m) == PASSIVE && self.kget(m, e, "_ETHREAD", "Tcb.SpecialApcDisable").unwrap_or(0) == 0
    }

    fn process_over(&mut self, m: &mut Machine, pid: u32) {
        let Some(e) = self.ke().procs.get(&pid).copied() else { return };
        let (code, t) = self.procs.get(&pid).map_or((0, 0), |p| (p.exit.unwrap_or(0), p.ended));
        for (f, v) in [
            ("ExitStatus", code as u64),
            ("ExitTime", filetime(t)),
            ("Pcb.Header.SignalState", 1),
            ("ProcessExiting", 1),
            ("ProcessDelete", 1),
            ("ActiveThreads", 0),
        ] {
            self.set(m, e, "_EPROCESS", f, v)
        }
        if self.ke().misc.tables.contains_key(&pid) {
            self.set(m, e, "_EPROCESS", "ObjectTable", 0)
        }
        Arc::make_mut(&mut self.k().procs).remove(&pid);
        self.show_processes(m)
    }

    pub fn is_to_tell(&self, m: &Machine, tid: u32) -> bool {
        self.first_to_tell(m, tid).is_some()
    }

    fn first_to_tell(&self, m: &Machine, tid: u32) -> Option<usize> {
        let k = self.ke.as_ref()?;
        let away = |by: u32| by == 0 || !m.sys.threads.iter().any(|t| t.id == by && !t.dead && t.wait.is_none());
        let nobody = |n: &News| match &n.what {
            Fact::Image { pid, .. } if n.by == 0 => {
                !self.procs.contains_key(pid) || self.tasks.values().any(|t| t.pid == *pid)
            }
            Fact::Image { .. } => !m.sys.threads.iter().any(|t| t.id == n.by && !t.dead),
            _ => away(n.by),
        };
        k.misc
            .news
            .iter()
            .position(|n| n.by == tid && self.has_its_turn(n))
            .or_else(|| k.misc.news.iter().position(|n| tid == k.worker && nobody(n)))
    }

    fn has_its_turn(&self, n: &News) -> bool {
        n.depth == usize::MAX || self.ke().sides.get(&n.by).is_none_or(|s| s.frames.len() <= n.depth)
    }

    pub fn has_own_news(&self, tid: u32) -> bool {
        self.ke.as_ref().is_some_and(|k| {
            k.misc.news.iter().any(|n| {
                n.by == tid
                    && self.has_its_turn(n)
                    && (tid != k.worker || matches!(n.what, Fact::Dies { .. } | Fact::Closes { .. }))
            })
        })
    }

    /// A process or thread does not run until drivers were notified of its start.
    pub fn is_held_back(&self, m: &Machine, i: usize) -> bool {
        let Some(k) = self.ke.as_ref().filter(|k| !k.misc.held.is_empty()) else { return false };
        let t = &m.sys.threads[i];
        k.misc.held.contains(&(t.pid as u64 * 2)) || k.misc.held.contains(&(t.id as u64 * 2 + 1))
    }

    pub fn tell_news(&mut self, m: &mut Machine) -> Ans {
        let me = m.tid();
        let Some(n) = self.first_to_tell(m, me).and_then(|i| self.k().misc.news.remove(i)) else {
            return self.as_before(m);
        };
        let depth = self.side(m).frames.len();
        self.k().misc.news.iter_mut().filter(|x| x.by == me).for_each(|x| x.depth = x.depth.min(depth));
        match n.what {
            Fact::Image { pid, path, base, size } => {
                self.tell_image(m, pid, &path, base, size, false, kernel_step!(|w, m, _| w.news_over(m)), &[])
            }
            Fact::Closes { id, fo } if self.ke().io.files.get(&fo) != Some(&id) => self.news_over(m),
            Fact::Closes { id, fo } => self.cleanup_step(m, id, fo, 2, io::NEWS),
            Fact::Dies { at, func } => {
                let what = format!("object cleanup {}", self.place_name(func));
                let done: Act = kernel_step!(|w, m, a| {
                    w.free_body(m, a[0]);
                    w.news_over(m)
                });
                Err(self.cut_in(m, "ObpRemoveObjectRoutine", &what, func, &[at], done, &[at], PASSIVE, None))
            }
            Fact::Thread { pid, tid, begins } => next_thread(self, m, &[pid as u64, tid as u64, begins as u64, 0]),
            Fact::Process { pid, parent, begins } => {
                let e = self.ke().things.iter().rev().find(|(_, t)| **t == Thing::Process(pid)).map_or(0, |t| *t.0);
                let (room, file) = match begins {
                    true => match self.create_info(m, pid, parent, n.by) {
                        Ok(x) => x,
                        Err(_) => {
                            self.k().misc.held.remove(&(pid as u64 * 2));
                            m.note(
                                format!("the pool is empty, so drivers are not notified that process {pid} starts"),
                                Sure::Partial,
                            );
                            return self.news_over(m);
                        }
                    },
                    false => (0, 0),
                };
                next_process(self, m, &[e, pid as u64, parent as u64, room, file, n.by as u64, 0])
            }
        }
    }

    /// PS_CREATE_NOTIFY_INFO, followed by its strings and the file.
    fn create_info(&mut self, m: &mut Machine, pid: u32, parent: u32, by: u32) -> Result<(u64, u64), Out> {
        let (path, command) = self
            .procs
            .get(&pid)
            .map_or(Default::default(), |p| (format!(r"\??\{}", self.dos_path(&p.path)), p.command.to_string()));
        let (first, second) = (to_wide(&path), to_wide(&command));
        let at = self
            .pool(m, 0x90 + (first.len() + second.len()) as u64, tag(b"PsNo"), false, true)
            .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        self.text_at(m, at + 0x60, at + 0x80, &first);
        self.text_at(m, at + 0x70, at + 0x82 + first.len() as u64, &second);
        let file = {
            let nt = self.procs.get(&pid).map_or(String::new(), |p| p.path.to_string());
            let f = crate::windows::file::File::new(&path, &nt, crate::windows::file::Body::Std(0));
            self.show_file(m, 0, &f).unwrap_or(0)
        };
        let from = self.tasks.get(&by).map_or(parent, |t| t.pid);
        let first = || self.tasks.values().find(|t| t.pid == parent && !t.ended).map_or(parent + 8, |t| t.tid);
        let by = if self.tasks.contains_key(&by) { by } else { first() };
        m.cpu.poke(
            at,
            &Bytes::new()
                .u64(0x48)
                .u32(1)
                .u32(0)
                .u64(parent as u64)
                .u64(from as u64)
                .u64(by as u64)
                .u64(file)
                .u64(at + 0x60)
                .u64(at + 0x70)
                .u32(0)
                .0,
        );
        Ok((at, file))
    }

    pub fn kernel_before(&mut self, m: &mut Machine, nr: u32, name: &str, a: &A) -> Option<R> {
        self.ke.as_ref()?;
        if std::mem::take(&mut self.k().misc.passed) {
            return None;
        }
        let out = match name {
            "NtOpenProcess" | "NtOpenThread" | "NtDuplicateObject" if !self.ke().misc.watchers.is_empty() => {
                self.before_handle(m, nr, name, a)
            }
            "NtQueryInformationFile"
            | "NtSetInformationFile"
            | "NtQueryVolumeInformationFile"
            | "NtQueryDirectoryFile"
            | "NtQueryDirectoryFileEx" => return self.file_over(m, name, a),
            "NtDeviceIoControlFile" if self.filters_network() => self.before_socket(m, nr, a),
            n if n.contains("Key") && !self.ke().hooks.is_empty() => self.before_key(m, nr, n, a),
            _ => return None,
        };
        match out {
            Ok(None) => None,
            Ok(Some(o)) | Err(o) => Some(Err(o)),
        }
    }

    pub fn call_now(&mut self, m: &mut Machine, nr: u32, a: &[u64]) -> Ans {
        let mut all: A = [0; MAX_ARGS];
        all.copy_from_slice(&a[..MAX_ARGS]);
        if Self::in_kernel(m) {
            return self.call_by_number(m, nr, &all);
        }
        self.k().misc.passed = true;
        match self.do_call(m, nr, all, None) {
            Reply::Done => Err(Out::Set),
            Reply::Wait(x) => Err(Out::Wait(x)),
            Reply::Unknown(u) => unknown(format!("{}: {}", u.name, u.note)),
        }
    }

    fn before_handle(&mut self, m: &mut Machine, nr: u32, name: &str, a: &A) -> Result<Option<Out>, Out> {
        let kernel = Self::in_kernel(m);
        let copy = name == "NtDuplicateObject";
        let (object, want, flags) = if copy {
            let from = match self.handle(m, a[0]).ok().and_then(|e| self.ob(e.obj)) {
                Some(Ob::Process(p)) => *p,
                _ => return Ok(None),
            };
            let Ok(e) = self.handle_in(m, from, a[1]) else { return Ok(None) };
            let object = match self.ob(e.obj) {
                Some(Ob::Process(p)) => self.ke().procs.get(p).copied(),
                Some(Ob::Thread(t)) => {
                    let t = *t;
                    Some(self.show_thread(m, t))
                }
                _ => None,
            };
            (object, if a[6] & 2 != 0 { e.access } else { a[4] as u32 }, a[5] as u32)
        } else {
            let (pid, tid) = (peek_n(m, a[3], 8) as u32 & !3, peek_n(m, a[3] + 8, 8) as u32);
            let flags = peek_n(m, a[2] + 24, 4) as u32;
            let object = match name {
                "NtOpenProcess" => self.ke().procs.get(&pid).copied(),
                _ if self.tasks.get(&tid).is_some_and(|t| !t.ended) => Some(self.show_thread(m, tid)),
                _ => None,
            };
            (object, a[1] as u32, flags)
        };
        let Some(object) = object.filter(|o| *o != 0) else { return Ok(None) };
        let kind = if matches!(self.kobj(object), Some(Thing::Process(_))) { "Process" } else { "Thread" };
        let op = if copy { 2u32 } else { 1 };
        let list = self.routines(kind, op);
        if list.is_empty() {
            return Ok(None);
        }
        let want = crate::windows::kinds::rights(kind, want);
        let room = self.pool(m, 0x200, tag(b"ObCi"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        let t = self.type_at(kind);
        m.cpu.poke(
            room + INFO,
            &Bytes::new()
                .u32(op)
                .u32((kernel && flags & 0x200 != 0) as u32)
                .u64(object)
                .u64(t)
                .u64(0)
                .u64(room + MORE)
                .0,
        );
        let mut more = Bytes::new().u32(want).u32(want);
        if copy {
            let of = |h: u64| {
                self.handle(m, h)
                    .ok()
                    .and_then(|e| match self.ob(e.obj) {
                        Some(Ob::Process(p)) => self.ke().procs.get(p).copied(),
                        _ => None,
                    })
                    .unwrap_or(0)
            };
            more = more.u64(of(a[0])).u64(of(a[2]))
        }
        m.cpu.poke(room + MORE, &more.0);
        let mut data = vec![room, nr as u64, 0, copy as u64];
        data.extend(a);
        match ask_before(self, m, &data) {
            Err(o) => Ok(Some(o)),
            Ok(v) => Ok(Some(Out::Raw(v))),
        }
    }

    fn routines(&self, kind: &str, op: u32) -> Vec<(u64, u64, u64)> {
        let mut l: Vec<(&misc::Watcher, u64, u64)> = self
            .ke()
            .misc
            .watchers
            .iter()
            .flat_map(|x| x.kinds.iter().filter(|k| *k.0 == *kind && k.1 & op != 0).map(move |k| (x, k.2, k.3)))
            .collect();
        l.sort_by(|a, b| {
            b.0.altitude.parse::<f64>().unwrap_or(0.0).total_cmp(&a.0.altitude.parse::<f64>().unwrap_or(0.0))
        });
        l.into_iter().map(|(x, b, a)| (b, a, x.context)).collect()
    }

    fn before_key(&mut self, m: &mut Machine, nr: u32, name: &str, a: &A) -> Result<Option<Out>, Out> {
        let class = match name {
            "NtDeleteKey" => class::DELETE_KEY,
            "NtSetValueKey" => class::SET_VALUE,
            "NtDeleteValueKey" => class::DELETE_VALUE,
            "NtRenameKey" => class::RENAME,
            "NtEnumerateKey" => class::ENUM_KEY,
            "NtEnumerateValueKey" => class::ENUM_VALUE,
            "NtQueryKey" => class::QUERY_KEY,
            "NtQueryValueKey" => class::QUERY_VALUE,
            "NtCreateKey" => class::CREATE,
            "NtOpenKey" | "NtOpenKeyEx" => class::OPEN,
            _ => return Ok(None),
        };
        let opens = matches!(class, class::CREATE | class::OPEN);
        let at = if opens { Some(attr(m, a[2])?) } else { None };
        let name = to_wide(at.as_ref().and_then(|a| a.name.as_deref()).unwrap_or(""));
        let room = self
            .pool(m, ROOM + name.len() as u64 + 2, tag(b"CMci"), true, true)
            .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        let key_type = self.type_at("Key");
        let object = |w: &mut Self, m: &mut Machine, h: u64| match w.handle(m, h) {
            Ok(e) => w.show_object(m, e.obj).unwrap_or(0),
            Err(_) => 0,
        };
        let info = if let Some(at) = at {
            let root = if at.root != 0 { object(self, m, at.root as u64) } else { 0 };
            self.text_at(m, room + TEXT, room + ROOM, &name);
            let (options, how) = if class == class::CREATE { (a[5] as u32, a[6]) } else { (a[3] as u32, 0) };
            Bytes::new()
                .u64(room + TEXT)
                .u64(root)
                .u64(key_type)
                .u32(options)
                .u32(0)
                .u64(0)
                .u64(at.sd)
                .u64(0)
                .u32(a[1] as u32)
                .u32(0)
                .u64(how)
                .u64(room + TEXT + 0x20)
                .to(0x70)
        } else {
            let o = object(self, m, a[0]);
            if o == 0 {
                self.free_pool(m, room);
                return Ok(None);
            }
            match class {
                class::DELETE_KEY => Bytes::new().u64(o).to(0x20),
                class::SET_VALUE => {
                    Bytes::new().u64(o).u64(a[1]).u32(a[2] as u32).u32(a[3] as u32).u64(a[4]).u32(a[5] as u32).to(0x40)
                }
                class::DELETE_VALUE | class::RENAME => Bytes::new().u64(o).u64(a[1]).to(0x28),
                class::ENUM_KEY | class::ENUM_VALUE => Bytes::new()
                    .u64(o)
                    .u32(a[1] as u32)
                    .u32(a[2] as u32)
                    .u64(a[3])
                    .u32(a[4] as u32)
                    .u32(0)
                    .u64(a[5])
                    .to(0x40),
                class::QUERY_KEY => {
                    Bytes::new().u64(o).u32(a[1] as u32).u32(0).u64(a[2]).u32(a[3] as u32).u32(0).u64(a[4]).to(0x40)
                }
                _ => Bytes::new()
                    .u64(o)
                    .u64(a[1])
                    .u32(a[2] as u32)
                    .u32(0)
                    .u64(a[3])
                    .u32(a[4] as u32)
                    .u32(0)
                    .u64(a[5])
                    .to(0x48),
            }
        };
        m.cpu.poke(room + INFO, &info.0);
        let mut data = vec![room, nr as u64, 0, class.0 as u64, class.1 as u64];
        data.extend(a);
        match key_before(self, m, &data) {
            Err(o) => Ok(Some(o)),
            Ok(v) => Ok(Some(Out::Raw(v))),
        }
    }
}

fn next_thread(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let Some((f, _)) = w.ke().ps.threads.get(a[3] as usize).copied() else {
        w.k().misc.held.remove(&(a[1] * 2 + 1));
        return w.news_over(m);
    };
    let what = format!("thread callback {}", w.place_name(f));
    let out = w.cut_in(
        m,
        "PspCallThreadNotifyRoutines",
        &what,
        f,
        &a[..3],
        kernel_step!(next_thread),
        &[a[0], a[1], a[2], a[3] + 1],
        PASSIVE,
        None,
    );
    if !matches!(out, Out::Open) {
        w.k().misc.held.remove(&(a[1] * 2 + 1));
    }
    Err(out)
}

fn next_process(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let Some((f, kind)) = w.ke().ps.processes.get(a[6] as usize).copied() else {
        w.k().misc.held.remove(&(a[1] * 2));
        let refused = if a[3] != 0 { peek_n(m, a[3] + 0x40, 4) as u32 } else { 0 };
        if a[3] != 0 {
            w.free_pool(m, a[3]);
        }
        if a[4] != 0 {
            w.deref(m, a[4]);
        }
        if refused >> 31 != 0 {
            let pid = a[1] as u32;
            m.event(What::Process {
                text: format!(
                    "a driver blocks the start of process {pid}: {}",
                    crate::windows::show::status(refused as u64)
                )
                .into(),
            });
            w.end_process(m, pid, refused);
            if m.tid() == a[5] as u32 {
                m.cpu.regs.r[RAX as usize] = refused as u64
            }
        }
        return w.news_over(m);
    };
    let what = format!("process callback {}", w.place_name(f));
    let args = if kind & 2 != 0 { [a[0], a[1], a[3]] } else { [a[2], a[1], (a[3] != 0) as u64] };
    let mut d = a[..7].to_vec();
    d[6] += 1;
    let out =
        w.cut_in(m, "PspCallProcessNotifyRoutines", &what, f, &args, kernel_step!(next_process), &d, PASSIVE, None);
    if !matches!(out, Out::Open) {
        w.k().misc.held.remove(&(a[1] * 2));
    }
    Err(out)
}

impl Windows {
    pub fn news_over(&mut self, m: &mut Machine) -> Ans {
        m.yield_now();
        if m.tid() == self.ke().worker && self.side(m).frames.is_empty() {
            return self.job_done(m);
        }
        self.as_before(m)
    }
}

fn ask_before(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (room, nr, i, copy) = (a[0], a[1] as u32, a[2] as usize, a[3] != 0);
    let args = &a[4..4 + MAX_ARGS];
    if i > 0 {
        let own = peek_n(m, room + INFO + 0x18, 8);
        m.cpu.poke(room + AFTER + 0x40 + (i as u64 - 1) * 8, &own.to_le_bytes());
        m.cpu.poke(room + INFO + 0x18, &[0; 8]);
    }
    let kind = w.kind_name(m, peek_n(m, room + INFO + 8, 8));
    let list = w.routines(kind, if copy { 2 } else { 1 });
    let next = |i: usize| {
        let mut d = a[..4 + MAX_ARGS].to_vec();
        d[2] = i as u64;
        d
    };
    if let Some((k, (f, _, ctx))) = list.iter().enumerate().skip(i).take(16).find(|x| x.1 .0 != 0) {
        let what = format!("handle callback {}", w.place_name(*f));
        return Err(w.call(
            m,
            "ObpCallPreOperationCallbacks",
            &what,
            *f,
            &[*ctx, room + INFO],
            kernel_step!(ask_before),
            &next(k + 1),
        ));
    }
    let (left, want) = (peek_n(m, room + MORE, 4) as u32, peek_n(m, room + MORE + 4, 4) as u32);
    let mut args = args.to_vec();
    if left & want != want {
        let place = if copy { 4 } else { 1 };
        args[place] = (left & want) as u64;
        if copy {
            args[6] &= !2
        }
        m.note(
            format!(
                "a driver removes access rights {:#x} from a handle to {}",
                want & !left,
                w.thing_text(peek_n(m, room + INFO + 8, 8)).unwrap_or_default()
            ),
            Sure::Exact,
        )
    }
    let out = w.call_now(m, nr, &args);
    let status = match &out {
        Ok(v) => *v as u32,
        Err(Out::St(s)) => *s,
        Err(Out::Set) => m.cpu.regs.r[RAX as usize] as u32,
        Err(_) => return out,
    };
    if list.iter().all(|x| x.1 == 0) {
        w.free_pool(m, room);
        return out;
    }
    m.cpu.poke(
        room + AFTER,
        &Bytes::new().raw(&peek_v(m, room + INFO, 0x18)).u64(0).u32(status).u32(0).u64(room + AFTER + 0x38).0,
    );
    m.cpu.poke(room + AFTER + 0x38, &if status == 0 { left & want } else { 0 }.to_le_bytes());
    let set = matches!(out, Err(Out::Set));
    told_after(w, m, &[room, status as u64, 0, copy as u64, set as u64])
}

fn told_after(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (room, i) = (a[0], a[2] as usize);
    let kind = w.kind_name(m, peek_n(m, room + INFO + 8, 8));
    let list = w.routines(kind, if a[3] != 0 { 2 } else { 1 });
    // in reverse order
    let n = list.len().min(16);
    if let Some(k) = (i..n).find(|k| list[n - 1 - k].1 != 0) {
        let (_, f, ctx) = list[n - 1 - k];
        let own = peek_n(m, room + AFTER + 0x40 + (n - 1 - k) as u64 * 8, 8);
        m.cpu.poke(room + AFTER + 0x18, &own.to_le_bytes());
        let what = format!("handle callback {}", w.place_name(f));
        return Err(w.call(
            m,
            "ObpCallPostOperationCallbacks",
            &what,
            f,
            &[ctx, room + AFTER],
            kernel_step!(told_after),
            &[room, a[1], k as u64 + 1, a[3], a[4]],
        ));
    }
    w.free_pool(m, room);
    if a[4] != 0 {
        Err(Out::Set)
    } else {
        Ok(a[1])
    }
}

fn peek_v(m: &Machine, at: u64, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    m.cpu.peek(at, &mut b);
    b
}

impl Windows {
    fn kind_name(&self, m: &Machine, at: u64) -> &'static str {
        let nr = self.kind_at(m, at).unwrap_or(0) as usize;
        crate::windows::kinds::all().get(nr.wrapping_sub(2)).map_or("", |k| k.name)
    }
}

fn key_before(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (room, nr, i) = (a[0], a[1] as u32, a[2] as usize);
    let args = &a[5..5 + MAX_ARGS];
    if (1..=(ROOM - WORDS) as usize / 8).contains(&i) {
        let at = room + INFO + word_of(a[3]);
        let own = peek_n(m, at, 8);
        m.cpu.poke(room + WORDS + (i as u64 - 1) * 8, &own.to_le_bytes());
        m.cpu.poke(at, &[0; 16]);
    }
    if let Some(s) = a.get(5 + MAX_ARGS).map(|s| *s as u32).filter(|s| *s != 0) {
        // this routine decides the result, the call is not made
        w.free_pool(m, room);
        let s = if s == BYPASS { 0 } else { s };
        if Windows::in_kernel(m) {
            return Ok(s as u64);
        }
        let mut all: A = [0; MAX_ARGS];
        all.copy_from_slice(args);
        w.close_call(m, nr, all, Ok(s));
        return Err(Out::Set);
    }
    if let Some(h) = w.ke().hooks.get(i).cloned() {
        let what = format!("registry callback {}", w.place_name(h.func));
        // for a key that is created or opened, the context is that of the root object
        let object = peek_n(m, room + INFO + if matches!(a[3], 26 | 28) { 8 } else { 0 }, 8);
        let own = w.key_context(&h, object);
        m.cpu.poke(room + INFO + word_of(a[3]) + 8, &own.to_le_bytes());
        let mut d = a[..5 + MAX_ARGS].to_vec();
        d[2] += 1;
        return Err(w.call(
            m,
            "CmpCallCallBacksEx",
            &what,
            h.func,
            &[h.context, a[3], room + INFO],
            kernel_step!(key_before),
            &d,
        ));
    }
    let out = w.call_now(m, nr, args);
    let status = match &out {
        Ok(v) => *v as u32,
        Err(Out::St(s)) => *s,
        Err(Out::Set) => m.cpu.regs.r[RAX as usize] as u32,
        Err(_) => return out,
    };
    let object = match a[3] {
        26 | 28 if status >> 31 == 0 => {
            let h = peek_n(m, args[0], if m.cpu.regs.bits == 32 { 4 } else { 8 });
            w.handle(m, h).ok().and_then(|e| w.show_object(m, e.obj)).unwrap_or(0)
        }
        26 | 28 => 0,
        _ => peek_n(m, room + INFO, 8),
    };
    m.cpu.poke(room + AFTER, &Bytes::new().u64(object).u32(status).u32(0).u64(room + INFO).u32(status).to(0x38).0);
    key_after(w, m, &[room, status as u64, 0, a[4], matches!(out, Err(Out::Set)) as u64])
}

fn key_after(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    if let Some(h) = w.ke().hooks.get(a[2] as usize).cloned() {
        let own = if a[2] < (ROOM - WORDS) / 8 { peek_n(m, a[0] + WORDS + a[2] * 8, 8) } else { 0 };
        m.cpu.poke(a[0] + AFTER + 0x20, &own.to_le_bytes());
        let own = w.key_context(&h, peek_n(m, a[0] + AFTER, 8));
        m.cpu.poke(a[0] + AFTER + 0x28, &own.to_le_bytes());
        let what = format!("registry callback {}", w.place_name(h.func));
        return Err(w.call(
            m,
            "CmpCallCallBacksEx",
            &what,
            h.func,
            &[h.context, a[3], a[0] + AFTER],
            kernel_step!(key_after),
            &[a[0], a[1], a[2] + 1, a[3], a[4]],
        ));
    }
    w.free_pool(m, a[0]);
    if a[4] != 0 {
        Err(Out::Set)
    } else {
        Ok(a[1])
    }
}
