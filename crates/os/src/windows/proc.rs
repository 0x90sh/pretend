//! Creating, opening and ending processes.

mod bare;

use super::load::Origin;
use super::*;
use crate::kernel::news::Fact;
use crate::pe::Name;
use crate::vfs::Id;
use pretend_core::mem::Mem;

pub const CALLS: &[(&str, Call)] = &[
    ("CreateUserProcess", create),
    ("CreateProcess", bare::create),
    ("CreateProcessEx", bare::create_ex),
    ("OpenProcess", open),
    ("GetNextProcess", next),
    ("TerminateProcess", terminate),
    ("SuspendProcess", |w, m, a| {
        let most = |t: &Task| t.suspended >= thread::MOST_SUSPENDED;
        each_thread(w, m, a[0], most, |w, m, t| w.pause(m, t))
    }),
    ("ResumeProcess", |w, m, a| each_thread(w, m, a[0], |_| false, |w, m, t| w.unpause(m, t))),
];

/// Length of `SECTION_IMAGE_INFORMATION`.
const IMAGE_INFO: usize = 64;

impl Windows {
    /// Removes a process that could not be completed because of `why`. None of its code ran, so
    /// drivers and debuggers never hear of it.
    pub fn undo_process(&mut self, m: &mut Machine, pid: u32, why: &Out) {
        let code = if let Out::St(s) = why { *s } else { st::UNSUCCESSFUL };
        let obj = self.procs.get(&pid).map(|p| p.obj);
        self.empty_process(m, pid, code);
        if let Some(o) = obj {
            self.unref(m, o)
        }
    }

    /// Ends a process without threads and gives back everything that it holds.
    fn empty_process(&mut self, m: &mut Machine, pid: u32, code: u32) {
        let now = m.unix();
        if let Some(p) = self.procs.get_mut(&pid) {
            (p.exit, p.ended) = (Some(code), now);
            let (token, job, parent, debugger) = (p.token, p.job, p.parent, std::mem::take(&mut p.debug));
            let handles = std::mem::take(&mut p.handles);
            p.views = Default::default();
            self.tell_of_program(m, pid, Some(code));
            self.tell_drivers(m, Fact::Process { pid, parent, begins: false });
            if self.ke.is_some() {
                let of = |f: &Fact| match f {
                    Fact::Process { pid, .. } | Fact::Image { pid, .. } => *pid,
                    _ => 0,
                };
                let k = &mut self.k().misc;
                k.held.remove(&(pid as u64 * 2));
                k.news.retain(|n| of(&n.what) != pid)
            }
            for h in handles.values() {
                self.dropped(m, h.obj)
            }
            if debugger != 0 {
                self.unref(m, debugger)
            }
            self.unref(m, token);
            self.leave_job(m, job, pid)
        }
        m.drop_memory(pid)
    }

    pub fn end_process(&mut self, m: &mut Machine, pid: u32, code: u32) {
        if self.procs.get(&pid).is_some_and(|p| p.is_bare() && p.exit.is_none()) {
            return self.end_bare(m, pid, code);
        }
        self.count_turn(m);
        let now = m.unix();
        let modules = self.modules(pid);
        let Some(p) = self.procs.get_mut(&pid).filter(|p| p.exit.is_none()) else { return };
        if !modules.is_empty() {
            self.ended = Some(Arc::new(Ended {
                pid,
                name: p.name.to_string(),
                command: p.command.to_string(),
                base: p.base,
                modules,
            }))
        }
        (p.exit, p.ended) = (Some(code), now);
        let parent = p.parent;
        self.tell_drivers(m, Fact::Process { pid, parent, begins: false });
        self.tell_of_program(m, pid, Some(code));
        let p = self.procs.get_mut(&pid).unwrap();
        let (obj, token, job) = (p.obj, p.token, p.job);
        let never = p
            .no_runtime
            .as_ref()
            .map_or(String::new(), |v| format!(", its own code never ran because .NET runtime {v} is missing"));
        let handles = std::mem::take(&mut p.handles);
        let views = std::mem::take(&mut p.views);
        let crash = self.crash_of(pid, code);
        self.tls.end(pid);
        if !self.ntlm.creds.is_empty() || !self.ntlm.contexts.is_empty() {
            Arc::make_mut(&mut self.ntlm).end(pid)
        }
        card::end(self, m, pid);
        self.no_more_channels(m, pid);
        m.end_threads(|t| t.pid == pid);
        m.yield_now();
        let gone: Vec<(u32, u32, Option<u32>)> = self
            .tasks
            .values()
            .filter(|t| t.pid == pid && !t.ended)
            .map(|t| (t.tid, t.obj, t.token.map(|t| t.0)))
            .collect();
        self.cancel_io(m, |io| io.pid == pid);
        let own = m.tid();
        let any = || self.tasks.values().filter(|t| t.pid == pid).map(|t| t.tid).max();
        let last =
            gone.iter().map(|g| g.0).find(|t| *t == own).or(gone.last().map(|g| g.0)).or_else(any).unwrap_or(own);
        for (tid, ..) in gone.iter().filter(|g| g.0 != last) {
            self.debug_end(m, pid, *tid, code, false)
        }
        for (tid, obj, imp) in gone {
            self.give_up(m, tid);
            self.thread_leaves_txns(m, tid);
            let t = self.tasks.get_mut(&tid).unwrap();
            (t.ended, t.exit, t.wait, t.token) = (true, code, None, None);
            if let Some(t) = imp {
                self.unref(m, t)
            }
            self.abandon(m, tid);
            self.no_more_windows(m, tid);
            self.signal(m, obj);
            self.unref(m, obj)
        }
        self.debug_end(m, pid, last, code, true);
        self.no_more_classes(m, pid);
        self.no_more_pictures(m, pid);
        self.no_more_fonts(pid);
        self.com_ends(m, pid);
        self.sound_ends(m, pid);
        self.dcom_ends(pid);
        self.services_end(m, pid);
        self.task_ends(m, pid, code);
        Arc::make_mut(&mut self.keys).ends(pid);
        drop(views);
        for h in handles.values() {
            self.dropped(m, h.obj)
        }
        if pid != m.pid() {
            m.drop_memory(pid);
        }
        self.unref(m, token);
        self.leave_job(m, job, pid);
        let text = match &crash {
            Some(c) => format!("process {pid} ended by {}", c.text),
            None => format!("process {pid} ended with code {}{never}", code_text(code)),
        };
        m.event(What::Process { text: text.into() });
        if pid == self.first {
            self.result = Some(Arc::new((code, crash, never)))
        }
        self.signal(m, obj);
        self.unref(m, obj);
        if self.procs.values().all(|p| p.exit.is_some() || p.is_bare()) {
            self.run_ends(m, code, "")
        }
    }

    fn run_ends(&self, m: &mut Machine, code: u32, more: &str) {
        let (code, crash, never) = self.result.as_deref().cloned().unwrap_or((code, None, String::new()));
        let text = crash
            .as_ref()
            .map_or(format!("exit code {}{never}{more}", code_text(code)), |c| format!("ended by {}{more}", c.text));
        m.end(code as i64, text, crash)
    }

    /// Handles the case that every thread waits forever. This is a normal end when only services are
    /// left.
    pub fn nobody(&self, m: &mut Machine) -> bool {
        let mut left = self
            .procs
            .values()
            .filter(|p| p.exit.is_none() && !p.is_bare() && p.pid != crate::kernel::SYSTEM)
            .map(|p| p.pid)
            .peekable();
        if self.result.is_none()
            || left.peek().is_none() && self.ke.is_none()
            || left.clone().any(|p| self.session(p) != 0)
        {
            return false;
        }
        let n = left.count();
        self.run_ends(m, 0, &if n > 0 { format!(", {n} service processes wait forever") } else { String::new() });
        true
    }
}

pub fn code_text(code: u32) -> String {
    if code < 0x1_0000 || code > 0xffff_0000 {
        (code as i32).to_string()
    } else {
        format!("{code:#x}")
    }
}

fn each_thread(
    w: &mut Windows,
    m: &mut Machine,
    h: u64,
    most: impl Fn(&Task) -> bool,
    f: impl Fn(&mut Windows, &mut Machine, u32) -> Result<u32, Out>,
) -> R {
    let pid = w.process(m, h, 0x800)?;
    let list: Vec<u32> = w.tasks.values().filter(|t| t.pid == pid && !t.ended).map(|t| t.tid).collect();
    let own = m.tid();
    if pid == m.pid() {
        return unknown("a process that suspends itself is not supported");
    }
    if list.iter().any(|t| most(&w.tasks[t])) {
        return Err(Out::St(st::SUSPEND_COUNT_EXCEEDED));
    }
    for t in list.into_iter().filter(|t| *t != own) {
        f(w, m, t)?;
    }
    Ok(st::SUCCESS)
}

fn open(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let at = attr(m, a[2])?;
    if a[3] == 0 {
        return Err(Out::St(st::INVALID_PARAMETER_MIX));
    }
    let pid = m.cpu.read_u64(a[3])? as u32 & !3;
    let tid = m.cpu.read_u64(a[3] + 8)? as u32;
    let mut access = a[1] as u32;
    let obj = match w.procs.get(&pid) {
        Some(p) if tid == 0 || w.tasks.get(&tid).is_some_and(|t| t.pid == pid) => {
            let obj = p.obj;
            if !w.acting(m).may(token::DEBUG) || access == 0 {
                access = w.grant(m, obj, access)?
            }
            obj
        }
        _ => match w.around.get(pid).copied() {
            Some(o) if o.system || access & !0x10_1400 != 0 || access == 0 => return Err(Out::St(st::ACCESS_DENIED)),
            Some(_) => w.stranger(pid),
            None => return Err(Out::St(st::INVALID_CID)),
        },
    };
    let h = w.new_handle(m, obj, access, at.flags);
    m.cpu.write_u64(a[0], h)?;
    Ok(st::SUCCESS)
}

impl Windows {
    fn stranger(&mut self, pid: u32) -> u32 {
        let have = self.objs.iter().find(|(_, o)| matches!(o.kind, Ob::Process(p) if p == pid)).map(|x| x.0);
        have.unwrap_or_else(|| self.new_obj(Ob::Process(pid)))
    }
}

fn next(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[4], 8)?;
    let after = match a[0] {
        0 => 0,
        h => {
            let o = w.need(m, h, "Process", 0)?;
            kind_of!(w, o, Ob::Process(p) => *p)?
        }
    };
    let next = w
        .procs
        .values()
        .filter(|p| p.pid > after && p.exit.is_none())
        .find_map(|p| Some((p.obj, w.grant(m, p.obj, a[1] as u32).ok()?)));
    let (obj, access) = next.ok_or(Out::St(st::NO_MORE_ENTRIES))?;
    let h = w.new_handle(m, obj, access, a[2] as u32);
    m.cpu.write_u64(a[4], h)?;
    Ok(st::SUCCESS)
}

fn terminate(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let code = a[1] as u32;
    let me = m.tid();
    if a[0] == 0 {
        let pid = m.pid();
        let others: Vec<u32> =
            w.tasks.values().filter(|t| t.pid == pid && t.tid != me && !t.ended).map(|t| t.tid).collect();
        for t in others {
            w.end_thread(m, t, code)
        }
        return Ok(st::SUCCESS);
    }
    let o = w.need(m, a[0], "Process", 1)?;
    let pid = kind_of!(w, o, Ob::Process(p) => *p)?;
    if w.procs.get(&pid).is_none_or(|p| p.exit.is_some()) {
        return Err(Out::St(st::PROCESS_IS_TERMINATING));
    }
    if pid != m.pid() {
        m.event(What::Process { text: format!("ends process {pid}").into() })
    }
    w.end_process(m, pid, code);
    if pid == m.pid() {
        return Err(Out::Set);
    }
    Ok(st::SUCCESS)
}

fn failed(m: &mut Machine, info: u64, state: u32, extra: u64, status: u32) -> Out {
    let _ = m.cpu.write_u32(info + 8, state);
    let _ = m.cpu.write_u64(info + 16, extra);
    Out::St(status)
}

fn create(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [out_p, out_t, access_p, access_t, at_p, at_t, flags, tflags, params, info, list] = a[..11].try_into().unwrap();
    m.cpu.probe_write(out_p, 8)?;
    m.cpu.probe_write(out_t, 8)?;
    m.cpu.probe_write(info, 0x58)?;
    if m.cpu.read_u64(info)? != 0x58 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let init = m.cpu.read_u32(info + 16)?;
    let at_p = attr(m, at_p)?;
    let at_t = attr(m, at_t)?;
    let (sd_p, sd_t) = (w.brought_sd(m, &at_p, "Process")?, w.brought_sd(m, &at_t, "Thread")?);
    let list = thread::attributes(m, list)?;
    let find = |k: u16| list.iter().find(|x| x[0] as u16 == k).copied();
    thread::probe_attributes(m, &list)?;
    if let Some([_, size, at, _]) = find(6) {
        m.cpu.probe_write(at, IMAGE_INFO.min(size as usize))?
    }
    let [_, len, at, _] = find(5).ok_or(Out::St(st::INVALID_PARAMETER))?;
    let name = wide(m, at, len as usize)?;

    let own = m.pid();
    if w.guard(own, guard::CHILDREN) & 1 != 0 {
        return Err(Out::St(st::CHILD_PROCESS_BLOCKED));
    }
    // WerFault.exe is not started: its report adds nothing, and its work would hide the crash
    if name.to_ascii_lowercase().ends_with(r"\werfault.exe") {
        let n = m.cpu.read_u32(params.wrapping_add(0x70))? as usize & 0xffff;
        let at = m.cpu.read_u64(params.wrapping_add(0x78))?;
        let line = wide(m, at, n)?;
        if line.split_whitespace().skip_while(|w| *w != "-p").nth(1).and_then(|w| w.parse().ok()) == Some(own) {
            m.note(
                "the program crashed. The error report that Windows would now write with WerFault.exe is left out",
                Sure::Exact,
            );
            return Err(failed(m, info, 1, 0, st::OBJECT_NAME_NOT_FOUND));
        }
    }

    let parent = match find(0) {
        Some([_, _, h, _]) => w.process(m, h, 0x80)?,
        None => own,
    };
    let from = w.procs[&parent].clone();
    let token = match find(2) {
        Some([_, _, h, _]) => w.primary_token(m, h)?,
        None => from.token,
    };
    let debugger = w.debugger_of_child(m, find(1).map_or(0, |x| x[2]))?;

    let attr = Attr { name: Some(name), flags: OBJ_CASE_INSENSITIVE, ..Default::default() };
    let node = match w.file_node(m, &attr) {
        Ok(n) => n,
        Err(Out::St(s)) => return Err(failed(m, info, 1, 0, s)),
        Err(o) => return Err(o),
    };
    let nt = w.device_path_of(m, node);
    let open = |w: &mut Windows, m: &mut Machine| {
        let file = file::File::disk(m, node, &w.dos_path(&nt), &nt, 0x12_0089 | 0x20, 0x20);
        let file = w.new_obj(Ob::File(Box::new(file)));
        w.new_handle(m, file, 0x12_00a9, 0)
    };
    let image = match w.image_section(m, node, &nt) {
        Ok(i) => i,
        Err(Out::St(s)) => {
            let h = open(w, m);
            return Err(failed(m, info, 2, h, s));
        }
        Err(o) => return Err(o),
    };
    let pe = image.image.as_ref().unwrap().pe.clone();
    if !pe.starts() {
        return Err(failed(m, info, 3, pe.dll_flags as u64, st::INVALID_IMAGE_FORMAT));
    }

    let mut handles = BTreeMap::new();
    if flags & 4 != 0 {
        let only: Option<Vec<u32>> = match find(11) {
            Some([_, len, at, _]) if len <= 1 << 16 => Some(
                m.cpu
                    .read_vec(at, len as usize & !7)?
                    .chunks_exact(8)
                    .map(|c| u32::from_le_bytes(c[..4].try_into().unwrap()))
                    .collect(),
            ),
            _ => None,
        };
        for (n, h) in from.handles.iter().filter(|(n, h)| h.inherit && only.as_ref().is_none_or(|o| o.contains(n))) {
            handles.insert(*n, *h);
        }
    }
    let (max, len) = (m.cpu.read_u32(params)?, m.cpu.read_u32(params + 4)?);
    if (len as usize) < 0x440 || len > max || max > 0x10_0000 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let mut block = m.cpu.read_vec(params, len as usize)?;
    let env_len = u64::from_le_bytes(block[0x3f0..0x3f8].try_into().unwrap()).min(1 << 20);
    let env_at = u64::from_le_bytes(block[0x80..0x88].try_into().unwrap());
    let env = if env_at == 0 { vec![0; 4] } else { m.cpu.read_vec(env_at, env_len as usize)? };
    let text_of = |b: &[u8], at: usize| -> String {
        let n = u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize;
        let p = u64::from_le_bytes(b[at + 8..at + 16].try_into().unwrap()).wrapping_sub(params) as usize;
        b.get(p..p.saturating_add(n)).map(from_wide).unwrap_or_default()
    };
    let command = text_of(&block, 0x70);
    let console = u64::from_le_bytes(block[0x10..0x18].try_into().unwrap());
    if let Some(e) = from.handles.get(&(console as u32 & !3)).filter(|_| parent == own && (console as i64) > 0) {
        let n = console as u32 & !3;
        if handles.get(&n).is_none_or(|x: &Handle| x.obj != e.obj) {
            let n = if handles.contains_key(&n) {
                (1..).map(|i| i * 4).find(|n| !handles.contains_key(n)).unwrap()
            } else {
                n
            };
            handles.insert(n, *e);
            block[0x10..0x18].copy_from_slice(&(n as u64).to_le_bytes())
        }
    }
    w.std_handles(m, &from, find(10), pe.subsystem, &mut handles, &mut block)?;

    let priority = match find(8) {
        Some([_, 1, at, _]) => match m.cpu.read_u8(at)? {
            4 => 3,
            v => v as u32,
        },
        _ => from.priority_of_child(),
    };
    let closed = match find(29) {
        Some([_, 4, at, _]) => m.cpu.read_u32(at)?,
        Some(_) => return Err(Out::St(st::INVALID_PARAMETER)),
        None => 0,
    };
    if closed & !txn::KTM != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let hard_errors = match find(9) {
        Some([_, 4, at, _]) => m.cpu.read_u32(at)?,
        _ => from.hard_errors,
    };
    let mut options = [0; 2];
    if let Some([_, size, at, _]) = find(16) {
        for (i, v) in options.iter_mut().enumerate().take(size as usize / 8) {
            *v = m.cpu.read_u64(at.wrapping_add(i as u64 * 8))?
        }
    }
    let children = find(20).map_or(Ok(0), |[_, _, at, _]| m.cpu.read_u32(at))?;
    for [kind, ..] in &list {
        let what = match *kind as u16 {
            0..=11 | 13 | 16 | 19 | 20 | 23 | 26 | 27 | 29 => continue,
            n => format!("unsupported attribute {n} of a new process is ignored"),
        };
        w.partial(m, what)
    }
    let mut jobs = vec![w.job_of_child(from.job, flags & 1 != 0)?];
    if let Some([_, len, at, _]) = find(19) {
        for i in 0..(len / 8).min(64) {
            let h = m.cpu.read_u64(at.wrapping_add(i * 8))?;
            let id = w.need(m, h, "Job", 1)?;
            kind_of!(w, id, Ob::Job(_) => ())?;
            jobs.push(id)
        }
    }

    // all arguments are read and checked, a failure from here on is undone
    let pid = w.new_id();
    block[0x408..0x40c].copy_from_slice(&(if flags & 0x200 != 0 { pid } else { w.group_of(m, parent) }).to_le_bytes());
    let mut job = 0;
    for j in jobs.into_iter().filter(|j| *j != 0) {
        job = match w.join_job(m, j, job, pid) {
            Ok(j) => j,
            Err(o) => {
                w.leave_job(m, job, pid);
                return Err(o);
            }
        }
    }
    let mut mem = Mem::new();
    mem.max_pages = m.cpu.mem.max_pages;
    m.add_memory(pid, mem);
    let origin = Origin {
        parent,
        token,
        handles,
        path: nt.as_str().into(),
        command: command.as_str().into(),
        job,
        hard_errors,
        priority,
    };
    let old = params;
    let r = w.new_process(m, pid, &image, origin, &mut |at| {
        let mut b = block.clone();
        for p in [0x38, 0x50, 0x60, 0x70, 0xb0, 0xc0, 0xd0, 0xe0, 0x410, 0x420] {
            let v = u64::from_le_bytes(b[p + 8..p + 16].try_into().unwrap());
            if v >= old && v < old + len as u64 {
                b[p + 8..p + 16].copy_from_slice(&(v - old + at).to_le_bytes())
            }
        }
        (b, env.clone())
    });
    let suspended = tflags & 1 != 0;
    let tid = r.and_then(|_| w.new_thread(m, pid, &thread::Spec { suspended, ..thread::Spec::first(&image) }));
    let tid = match tid {
        Ok(t) => t,
        Err(o) => {
            w.undo_process(m, pid, &o);
            return Err(o);
        }
    };
    w.guard_child(pid, options, children);
    if closed != 0 {
        w.close_part(pid, closed)
    }
    w.obey_job(m, pid);
    m.event(What::Process { text: format!("started process {pid}: {command}").into() });
    w.debug_child(m, pid, debugger, flags & 2 != 0);

    let (po, to) = (w.procs[&pid].obj, w.tasks[&tid].obj);
    for (o, sd) in [(po, sd_p), (to, sd_t)] {
        w.objs.get_mut(o).unwrap().sd = sd
    }
    let hp = w.new_handle(m, po, access_p as u32, at_p.flags);
    let ht = w.new_handle(m, to, access_t as u32, at_t.flags);
    m.cpu.write_u64(out_p, hp)?;
    m.cpu.write_u64(out_t, ht)?;
    thread::give_attributes(w, m, &list, pid, tid)?;
    if let Some([_, size, at, _]) = find(6) {
        let base = w.procs[&pid].base;
        let len = m.sys.world.files.get(node).map_or(0, |n| n.len());
        let b = section::image_info(&image.image.as_ref().unwrap().pe, base, len);
        m.cpu.write(at, &b[..b.len().min(size as usize)])?;
    }
    let (peb, peb32) = (w.procs[&pid].peb, w.procs[&pid].peb32);
    let mut b = Bytes::new().to(0x48);
    if init & 1 != 0 {
        let s = w.new_obj(Ob::Section(image.clone()));
        let (hf, hs) = (open(w, m), w.new_handle(m, s, 0xf001f, 0));
        b.put64(0x8, hf);
        b.put64(0x10, hs);
    }
    let place = w.inside(m, pid, |_, m| m.cpu.read_u64(peb + 0x20)).unwrap_or(0);
    b.put64(0x18, place);
    b.put32(0x24, 1);
    b.put64(0x28, peb);
    b.put32(0x30, peb32 as u32);
    if init & 2 != 0 {
        if let Some((at, len)) = w.manifest_of(m, node, &pe) {
            b.put32(0, 8);
            b.put64(0x38, w.procs[&pid].base + at as u64);
            b.put32(0x40, len)
        }
    }
    m.cpu.write_u32(info + 8, 6)?;
    m.cpu.write(info + 16, &b.0)?;
    Ok(st::SUCCESS)
}

impl Proc {
    /// A new process starts with normal priority, unless its parent has less.
    fn priority_of_child(&self) -> u32 {
        if matches!(self.priority, 1 | 5) {
            self.priority
        } else {
            2
        }
    }
}

impl Windows {
    fn primary_token(&self, m: &Machine, h: u64) -> Result<u32, Out> {
        let o = self.need(m, h, "Token", 1)?;
        match kind_of!(self, o, Ob::Token(t) => t.primary)? {
            true => Ok(o),
            false => Err(Out::St(st::BAD_TOKEN_TYPE)),
        }
    }

    /// The debugger of a new process: the one that its creator names, or else that of the creator.
    fn debugger_of_child(&self, m: &Machine, h: u64) -> Result<u32, Out> {
        if h != 0 {
            return self.need(m, h, "DebugObject", 2);
        }
        let own = self.procs.get(&m.pid()).filter(|p| p.shares_debugger());
        Ok(own.map_or(0, |p| p.debug))
    }

    /// Gives a new process its debugger. If it is `alone`, the processes that it creates have none.
    fn debug_child(&mut self, m: &mut Machine, pid: u32, debugger: u32, alone: bool) {
        if debugger == 0 {
            return;
        }
        self.debug_with(m, pid, debugger);
        if alone {
            self.procs.get_mut(&pid).unwrap().kept.insert(procinfo::DEBUG_FLAGS, vec![0; 4]);
        }
    }

    pub fn group_of(&self, m: &mut Machine, pid: u32) -> u32 {
        if pid != m.pid() {
            return pid;
        }
        let peb = self.procs[&pid].peb;
        m.cpu.read_u64(peb + 0x20).and_then(|p| m.cpu.read_u32(p + 0x408)).unwrap_or(pid)
    }

    fn manifest_of(&self, m: &mut Machine, node: Id, pe: &crate::pe::Pe) -> Option<(u32, u32)> {
        let d = m.file_whole(node)?;
        let r = pe.resources(&d).into_iter().find(|r| r.kind == Name::Id(24) && r.name == Name::Id(1))?;
        Some((r.rva, r.size))
    }

    /// Console programs get copies of the parent's standard handles, even without inheritance.
    fn std_handles(
        &mut self,
        m: &mut Machine,
        from: &Proc,
        info: Option<[u64; 4]>,
        subsystem: u16,
        to: &mut BTreeMap<u32, Handle>,
        block: &mut [u8],
    ) -> Result<(), Out> {
        let Some([_, _, at, _]) = info else { return Ok(()) };
        // 0 never, 1 for programs of this subsystem, 2 always
        let (when, kind) = (m.cpu.read_u32(at)? & 3, m.cpu.read_u32(at + 4)?);
        if from.pid != m.pid() || when == 0 || when == 1 && kind != subsystem as u32 {
            return Ok(());
        }
        let theirs = m.cpu.read_u64(from.peb + 0x20)?;
        for i in 0..3u64 {
            let place = 0x20 + i as usize * 8;
            let h = m.cpu.read_u64(theirs + place as u64)? as u32;
            let set = u64::from_le_bytes(block[place..place + 8].try_into().unwrap());
            if set != 0 && set as u32 != h {
                continue;
            }
            let Some(e) = from.handles.get(&(h & !3)) else { continue };
            if to.get(&(h & !3)).is_some_and(|x| x.obj == e.obj) {
                block[place..place + 8].copy_from_slice(&(h as u64).to_le_bytes());
                continue;
            }
            let n = (1..).map(|i| i * 4).find(|n| !to.contains_key(n)).unwrap();
            to.insert(n, *e);
            block[place..place + 8].copy_from_slice(&(n as u64).to_le_bytes())
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::Node;
    use crate::windows::thread::tests::{args, counts, put_list, running, FIXED, NOWHERE, ROOM};
    use pretend_core::mem::{PAGE, R};

    const INFO: u64 = ROOM + 0x20;
    const OUT: u64 = ROOM + 0x100;
    const NAME: u64 = ROOM + 0x200;
    const PARAMS: u64 = ROOM + 0x800;
    const LIST: u64 = ROOM + 0x1000;
    const PATH: &str = r"\Device\HarddiskVolume3\a.exe";

    fn program(stack: u64) -> Node {
        let mut d = crate::pe::tests::small(64);
        // the flag of a library
        d[0x97] = 0;
        d[0xe0..0xe8].copy_from_slice(&stack.to_le_bytes());
        Node::file(d, root::ARCHIVE)
    }

    /// A running process next to a program file whose main thread reserves `stack` bytes.
    pub(super) fn beside(stack: u64) -> (Windows, Machine, Id) {
        let (mut w, mut m) = running();
        let mut put = |path: &str, n: Node| m.sys.world.files.put(path, n).ok().unwrap();
        let node = put("/C:/a.exe", program(stack));
        let ntdll = Some(put("/C:/Windows/System32/ntdll.dll", program(0)));
        w.sys = Arc::new(load::System { ntdll, apiset: Arc::new(vec![0; 16]), ..Default::default() });
        w.shared_page = m.cpu.mem.new_object(PAGE, None);
        w.hyper_page = m.cpu.mem.new_object(PAGE, None);
        w.root = w.new_obj(Ob::Dir(Default::default()));
        w.put_obj(root::VOLUME, Ob::Device(file::Dev::Volume));
        m.cpu.write(NAME, &to_wide(PATH)).unwrap();
        m.cpu.write(PARAMS, &Bytes::new().u32(0x440).u32(0x440).0).unwrap();
        (w, m, node)
    }

    /// Creates a suspended process that inherits handles, with more attributes than the name.
    fn start(w: &mut Windows, m: &mut Machine, more: &[[u64; 4]]) -> R {
        let mut list = vec![[5, 2 * PATH.len() as u64, NAME, 0]];
        list.extend(more);
        put_list(m, LIST, &list);
        m.cpu.write(INFO, &Bytes::new().u64(0x58).u64(0).u32(1).0).unwrap();
        create(w, m, &args(&[ROOM, ROOM + 8, 0x1f_ffff, 0x1f_ffff, 0, 0, 4, 1, PARAMS, INFO, LIST]))
    }

    fn opens(m: &Machine, node: Id) -> u32 {
        m.sys.world.files.get(node).unwrap().opens
    }

    #[test]
    fn a_process_starts_only_if_all_arguments_are_good() {
        let (mut w, mut m, node) = beside(0);
        let before = counts(&w, &m);
        for (what, a) in [
            ("client ID", [3, 16, NOWHERE, 0]),
            ("address of the TEB", [4, 8, FIXED, 0]),
            ("information about the image", [6, 64, FIXED, 0]),
            ("priority", [8, 1, NOWHERE, 0]),
            ("error mode", [9, 4, NOWHERE, 0]),
            ("standard handles", [10, 8, NOWHERE, 0]),
            ("inherited handles", [11, 8, NOWHERE, 0]),
            ("mitigation options", [16, 8, NOWHERE, 0]),
            ("jobs", [19, 8, NOWHERE, 0]),
            ("policy for child processes", [20, 4, NOWHERE, 0]),
            ("closed components", [29, 4, NOWHERE, 0]),
        ] {
            assert!(matches!(start(&mut w, &mut m, &[a]), Err(Out::Fault(_))), "{what}");
            assert_eq!((counts(&w, &m), opens(&m, node)), (before, 0), "{what}")
        }

        assert!(matches!(start(&mut w, &mut m, &[[3, 16, OUT, 0], [6, 64, OUT + 0x40, 0]]), Ok(st::SUCCESS)));
        let [h, pid, tid] = [ROOM, OUT, OUT + 8].map(|at| m.cpu.read_u64(at).unwrap());
        assert_eq!(w.process(&m, h, 0).ok(), Some(pid as u32));
        assert_eq!(w.tasks[&(tid as u32)].pid, pid as u32);
        assert_eq!(m.cpu.read_u64(OUT + 0x40).unwrap(), w.procs[&(pid as u32)].base);
        // handles of the process, its thread, the file and the section
        assert_eq!((counts(&w, &m)[3], opens(&m, node)), (before[3] + 4, 1))
    }

    #[test]
    fn a_process_that_cannot_be_completed_leaves_nothing_behind() {
        const ENVIRONMENT: u64 = 0x700_0000;
        for (stack, long, why) in [(0, true, st::INVALID_PARAMETER), (1 << 60, false, st::INVALID_PARAMETER_4)] {
            let (mut w, mut m, node) = beside(stack);
            if long {
                m.cpu.mem.map_zero(ENVIRONMENT, 0x3_0000, R);
                m.cpu.write_u64(PARAMS + 0x80, ENVIRONMENT).unwrap();
                m.cpu.write_u64(PARAMS + 0x3f0, 0x3_0000).unwrap()
            }
            let given = w.new_obj(Ob::Dir(Default::default()));
            w.new_handle(&m, given, 1, OBJ_INHERIT);
            let before = counts(&w, &m);
            assert!(matches!(start(&mut w, &mut m, &[]), Err(Out::St(s)) if s == why), "{why:x}");
            assert_eq!((counts(&w, &m), opens(&m, node)), (before, 0), "{why:x}");
            assert_eq!(w.objs.get(given).unwrap().handles, 1, "{why:x}")
        }
    }

    #[test]
    fn a_process_that_one_job_refuses_joins_none() {
        let (mut w, mut m, _) = beside(0);
        // JOB_OBJECT_LIMIT_ACTIVE_PROCESS, with no process allowed
        let full = job::Job { limits: job::Limits { flags: 8, ..Default::default() }, ..Default::default() };
        let jobs = [job::Job::default(), full].map(|j| w.new_obj(Ob::Job(Arc::new(j))));
        for (i, id) in jobs.iter().enumerate() {
            let h = w.new_handle(&m, *id, 0x1f_003f, 0);
            m.cpu.write_u64(OUT + i as u64 * 8, h).unwrap()
        }
        let before = counts(&w, &m);
        assert!(matches!(start(&mut w, &mut m, &[[19, 16, OUT, 0]]), Err(Out::St(st::QUOTA_EXCEEDED))));
        assert_eq!(counts(&w, &m), before);
        assert!(jobs.iter().all(|j| w.job(*j).unwrap().pids.is_empty()))
    }

    #[test]
    fn a_process_is_suspended_as_a_whole() {
        let (mut w, mut m, _) = beside(0);
        assert!(matches!(start(&mut w, &mut m, &[[3, 16, OUT, 0]]), Ok(st::SUCCESS)));
        let [h, pid, first] = [ROOM, OUT, OUT + 8].map(|at| m.cpu.read_u64(at).unwrap());
        let s = thread::Spec { start: ROOM, ..Default::default() };
        let second = w.new_thread(&mut m, pid as u32, &s).ok().unwrap();
        let suspend = CALLS.iter().find(|c| c.0 == "SuspendProcess").unwrap().1;
        for (count, good, after) in [(127, false, [1, 127]), (126, true, [2, 127])] {
            w.tasks.get_mut(&second).unwrap().suspended = count;
            let r = suspend(&mut w, &mut m, &args(&[h]));
            assert!(if good { r.is_ok() } else { matches!(r, Err(Out::St(st::SUSPEND_COUNT_EXCEEDED))) });
            assert_eq!([first as u32, second].map(|t| w.tasks[&t].suspended), after)
        }
    }
}
