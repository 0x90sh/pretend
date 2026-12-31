//! `NtCreateProcess`: a process made of a section. Its creator adds what `NtCreateUserProcess` does
//! itself: the parameters, and the first thread.

use super::*;

/// Marks a process in `Proc::kept` that has had no thread yet. Only its handles keep it.
const BARE: u32 = 0x1000;

const BREAK_AWAY: u32 = 1;
const ALONE: u32 = 2;
const INHERIT: u32 = 4;
/// Flags that only the kernel itself may use, and those that mean nothing.
const REFUSED: u32 = 0xff33_6848;

/// Shorter ones cannot be converted for a 32-bit program.
const PARAMS: usize = 0x450;
/// The number of threads limits other processes, these have none. Each can hold the last handle of
/// the next one, so this is also how deep their ends nest.
const MOST_BARE: usize = 512;

pub fn create(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [out, access, at, parent, inherit, section, debug, token, ..] = *a;
    // the lowest bits of the handles are flags
    let flags = section as u32 & BREAK_AWAY | (debug as u32 & 1) * ALONE | (inherit as u8 != 0) as u32 * INHERIT;
    of_section(w, m, [out, access, at, parent, section, debug, token], flags)
}

pub fn create_ex(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [out, access, at, parent, flags, section, debug, token, ..] = *a;
    of_section(w, m, [out, access, at, parent, section, debug, token], flags as u32)
}

fn of_section(w: &mut Windows, m: &mut Machine, a: [u64; 7], flags: u32) -> R {
    let given = |h: u64| h as u32 & !3 != 0;
    let [out, access, at, parent, section, debug, token] = a;
    if parent == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    m.cpu.probe_write(out, 8)?;
    if flags & REFUSED != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let at = attr(m, at)?;
    let sd = w.brought_sd(m, &at, "Process")?;
    let section = if given(section) { Some(w.need(m, section, "Section", 8)?) } else { None };
    let parent = w.process(m, parent, 0x80)?;
    let from = w.procs[&parent].clone();
    let token = if given(token) { w.primary_token(m, token)? } else { from.token };
    let debugger = w.debugger_of_child(m, if given(debug) { debug } else { 0 })?;
    if w.guard(m.pid(), guard::CHILDREN) & 1 != 0 {
        return Err(Out::St(st::CHILD_PROCESS_BLOCKED));
    }
    let Some(section) = section else { return unknown("a process that is a copy of another one is not supported") };
    let image = kind_of!(w, section, Ob::Section(s) => s.clone())?;
    if image.image.is_none() {
        return Err(Out::St(st::SECTION_NOT_IMAGE));
    }
    if flags & !(BREAK_AWAY | ALONE | INHERIT) != 0 {
        return unknown(format!("creating a process with the flags {flags:#x} is not supported"));
    }
    if w.procs.values().filter(|p| p.is_bare()).count() >= MOST_BARE {
        w.partial(m, format!("more than {MOST_BARE} processes without a thread at the same time are refused"));
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let job = w.job_of_child(from.job, flags & BREAK_AWAY != 0)?;

    let image = w.section_copied(m, section, &image);
    let pid = w.new_id();
    let job = if job == 0 { 0 } else { w.join_job(m, job, 0, pid)? };
    let mut mem = Mem::new();
    mem.max_pages = m.cpu.mem.max_pages;
    m.add_memory(pid, mem);
    let inherited = from.handles.iter().filter(|(_, h)| flags & INHERIT != 0 && h.inherit);
    let origin = Origin {
        parent,
        token,
        handles: inherited.map(|(n, h)| (*n, *h)).collect(),
        path: image.path.clone().unwrap_or_default(),
        command: "".into(),
        job,
        hard_errors: from.hard_errors,
        priority: from.priority_of_child(),
    };
    if let Err(o) = w.new_process(m, pid, &image, origin, &mut |_| (vec![0; PARAMS], vec![])) {
        w.undo_process(m, pid, &o);
        return Err(o);
    }
    w.strip(m, pid);
    w.obey_job(m, pid);
    let text = format!("created process {pid} without a thread from {}", w.origin_of(m, pid));
    m.event(What::Process { text: text.into() });
    w.debug_child(m, pid, debugger, flags & ALONE != 0);

    let obj = w.procs[&pid].obj;
    w.objs.get_mut(obj).unwrap().sd = sd;
    let h = w.new_handle(m, obj, access as u32, at.flags);
    if let Some(o) = w.objs.get_mut(obj) {
        o.refs -= 1
    }
    m.cpu.write_u64(out, h)?;
    Ok(st::SUCCESS)
}

impl Proc {
    pub fn is_bare(&self) -> bool {
        self.kept.contains_key(&BARE)
    }
}

impl Windows {
    /// Takes back what a process only has if `NtCreateUserProcess` or `csrss.exe` give it:
    /// parameters, activation contexts and data for compatibility. Drivers hear of it later.
    fn strip(&mut self, m: &mut Machine, pid: u32) {
        let p = self.procs.get_mut(&pid).unwrap();
        p.wishes = Default::default();
        p.kept.insert(BARE, vec![]);
        let (peb, peb32) = (p.peb, p.peb32);
        self.inside(m, pid, |_, m| {
            let wide = [0x20, 0x2d8, 0x2f8, 0x308].map(|at| (peb + at, 8));
            let narrow = [0x10, 0x1e8, 0x1f8, 0x200].map(|at| (peb32 + at, 4));
            for (place, len) in wide.into_iter().chain(narrow.into_iter().filter(|_| peb32 != 0)) {
                let at = m.cpu.read_n(place, len).unwrap_or(0);
                m.cpu.poke(place, &[0; 8][..len]);
                if let Some((from, to)) = m.cpu.mem.region(at).map(|r| (r.start, r.end)).filter(|_| at != 0) {
                    m.cpu.unmap(from, to - from)
                }
            }
        });
        if self.ke.is_some() {
            let k = &mut self.k().misc;
            k.held.remove(&(pid as u64 * 2));
            k.news.retain(|n| !matches!(n.what, Fact::Process { pid: p, .. } if p == pid))
        }
    }

    /// The program of a process, and what became of its file since the section was made.
    fn origin_of(&self, m: &Machine, pid: u32) -> String {
        let p = &self.procs[&pid];
        let there = |s: &mm::Sect| s.node.and_then(|n| m.sys.world.files.get(n)).is_some_and(|n| n.links > 0);
        let then = match &p.image {
            Some(s) if !there(s) => ", which no longer exists",
            Some(s) if s.file() != s.node => ", which holds something else by now",
            _ => "",
        };
        format!("{}{then}", self.dos_path(&p.path))
    }

    /// Called for each new thread. With its first one a process begins: the system keeps it from now
    /// on, and drivers hear of it.
    pub fn process_begins(&mut self, m: &mut Machine, pid: u32) {
        let Some(p) = self.procs.get_mut(&pid).filter(|p| p.is_bare()) else { return };
        p.kept.remove(&BARE);
        let (obj, parent, peb, base, image) = (p.obj, p.parent, p.peb, p.base, p.image.clone());
        self.hold(obj);
        let line = self.inside(m, pid, |_, m| command_line(m, peb)).unwrap_or_default();
        // the file may have changed after the process was made
        let new = image.as_ref().map(|s| self.copied(m, s));
        let p = self.procs.get_mut(&pid).unwrap();
        p.command = line.as_str().into();
        if let (Some(old), Some(new)) = (image, new) {
            if let Some(v) = Arc::make_mut(&mut p.views).get_mut(&base).filter(|v| Arc::ptr_eq(&v.sect, &old)) {
                v.sect = new.clone()
            }
            p.image = Some(new)
        }
        let from = self.origin_of(m, pid);
        let text = if line.is_empty() { from } else { format!("{line}, from {from}") };
        m.event(What::Process { text: format!("started process {pid}: {text}").into() });
        self.tell_drivers(m, Fact::Process { pid, parent, begins: true })
    }

    /// Ends a process that has no thread yet. Only its handles keep the object.
    pub fn end_bare(&mut self, m: &mut Machine, pid: u32, code: u32) {
        self.empty_process(m, pid, code);
        m.event(What::Process { text: format!("process {pid} ended with code {}", code_text(code)).into() });
        if let Some(obj) = self.procs.get(&pid).map(|p| p.obj) {
            self.signal(m, obj)
        }
    }

    /// Called when nothing refers to a process any more.
    pub fn process_gone(&mut self, m: &mut Machine, pid: u32) {
        if self.procs.get(&pid).is_some_and(|p| p.exit.is_none()) {
            self.empty_process(m, pid, st::SUCCESS);
            m.event(What::Process { text: format!("process {pid} is gone, it never had a thread").into() })
        }
        self.procs.remove(&pid);
    }
}

/// The command line that the creator of a process has written into it.
fn command_line(m: &mut Machine, peb: u64) -> Result<String, Out> {
    let at = m.cpu.read_u64(peb + 0x20)?;
    let flags = m.cpu.read_u32(at.wrapping_add(8))?;
    let len = m.cpu.read_u16(at.wrapping_add(0x70))? as usize;
    let text = m.cpu.read_u64(at.wrapping_add(0x78))?;
    // without the lowest flag, addresses count from the start of the parameters
    wide(m, if flags & 1 != 0 { text } else { at.wrapping_add(text) }, len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::load::{Driver, Phase};
    use crate::kernel::{outside, space::Layout, Core, Kernel};
    use crate::vfs::{Data, Kind};
    use crate::windows::proc::tests::beside;
    use crate::windows::thread::tests::{args, counts, ROOM};

    const OWN: u64 = u64::MAX;

    fn section_of(w: &mut Windows, m: &mut Machine, node: Id) -> u64 {
        let path = w.device_path_of(m, node);
        let s = w.image_section(m, node, &path).ok().unwrap();
        let obj = w.new_obj(Ob::Section(s));
        w.new_handle(m, obj, 0xf_001f, 0)
    }

    fn make(w: &mut Windows, m: &mut Machine, section: u64) -> Result<u32, Out> {
        create_ex(w, m, &args(&[ROOM, 0x1f_ffff, 0, OWN, 0, section]))?;
        let h = m.cpu.read_u64(ROOM)?;
        w.process(m, h, 0)
    }

    fn pointers(w: &mut Windows, m: &mut Machine, pid: u32) -> [u64; 4] {
        let peb = w.procs[&pid].peb;
        w.inside(m, pid, |_, m| [0x20, 0x2d8, 0x2f8, 0x308].map(|at| m.cpu.read_u64(peb + at).unwrap()))
    }

    #[test]
    fn a_process_of_a_section_begins_with_its_first_thread() {
        let (mut w, mut m, node) = beside(0);
        let s = section_of(&mut w, &mut m, node);
        let pid = make(&mut w, &mut m, s).ok().unwrap();
        let (peb, base) = (w.procs[&pid].peb, w.procs[&pid].base);
        assert!(w.procs[&pid].is_bare() && w.tasks.values().all(|t| t.pid != pid));
        assert_eq!(pointers(&mut w, &mut m, pid), [0; 4]);

        w.inside(&mut m, pid, |w, m| {
            let kind = mm::COMMIT | mm::RESERVE;
            let (at, _) = w.alloc_at(m, pid, 0, 0x2000, kind, mm::READWRITE, u64::MAX).ok().unwrap();
            let p = load::Params { flags: 1, command: "a.exe x".into(), ..Default::default() };
            m.cpu.write(at, &p.block(at)).unwrap();
            m.cpu.write_u64(peb + 0x20, at).unwrap()
        });
        let first = thread::Spec { start: base + 0x1000, ..Default::default() };
        let tid = w.new_thread(&mut m, pid, &first).ok().unwrap();
        assert!(!w.procs[&pid].is_bare() && w.tasks[&tid].pid == pid);
        assert_eq!(&*w.procs[&pid].command, "a.exe x");
        // the thread keeps the process
        let (own, h) = (m.pid(), m.cpu.read_u64(ROOM).unwrap() as u32);
        assert!(w.close_in(&mut m, own, h).is_ok());
        assert!(w.procs.contains_key(&pid) && m.sys.parked.contains_key(&pid))
    }

    #[test]
    fn a_process_begins_with_a_thread_of_a_driver_too() {
        const SHOWN: u64 = 0xffff_8000_1234_5680;
        let (mut w, mut m, node) = beside(0);
        let s = section_of(&mut w, &mut m, node);
        let pid = make(&mut w, &mut m, s).ok().unwrap();
        let (own, h) = (m.pid(), m.cpu.read_u64(ROOM).unwrap() as u32);
        let mut k = Kernel::default();
        (k.layout, k.cores) = (Arc::new(Layout::new(1)), vec![Core::default()]);
        Arc::make_mut(&mut k.procs).insert(pid, SHOWN);
        w.ke = Some(Arc::new(k));
        (m.cpu.mem.wide, m.cpu.mem.guarded) = (true, true);

        let tid = w.new_kernel_thread(&mut m, pid, 0, 0).ok().unwrap();
        assert!(!w.procs[&pid].is_bare() && w.tasks[&tid].pid == pid);
        assert!(w.close_in(&mut m, own, h).is_ok());
        assert!(w.procs.contains_key(&pid) && m.sys.parked.contains_key(&pid))
    }

    #[test]
    fn drivers_are_idle_next_to_a_process_without_a_thread() {
        let (mut w, mut m, node) = beside(0);
        let s = section_of(&mut w, &mut m, node);
        assert!(make(&mut w, &mut m, s).is_ok());
        w.procs.get_mut(&m.pid()).unwrap().exit = Some(0);
        let driver = Driver {
            name: "a.sys".into(),
            path: "".into(),
            object: 0,
            base: 0,
            phase: Phase::Runs,
            leaving: false,
            library: false,
            missing: Default::default(),
        };
        let mut k = Kernel::default();
        k.drivers = Arc::new(vec![driver]);
        w.ke = Some(Arc::new(k));
        m.sys.os = crate::machine::Os::Windows(Arc::new(w));
        assert!(outside::idle(&mut m).is_some_and(|t| t.ends_with("a.sys is loaded")))
    }

    #[test]
    fn a_process_without_a_thread_ends_with_its_last_handle() {
        let (mut w, mut m, node) = beside(0);
        let s = section_of(&mut w, &mut m, node);
        let before = counts(&w, &m);
        let pid = make(&mut w, &mut m, s).ok().unwrap();
        let (own, h) = (m.pid(), m.cpu.read_u64(ROOM).unwrap() as u32);
        assert!(w.close_in(&mut m, own, h).is_ok());
        assert!(!w.procs.contains_key(&pid));
        assert_eq!(counts(&w, &m), before)
    }

    #[test]
    fn a_process_without_a_thread_can_be_ended() {
        let (mut w, mut m, node) = beside(0);
        let s = section_of(&mut w, &mut m, node);
        let debugger = w.new_obj(Ob::Debug(Default::default()));
        let d = w.new_handle(&m, debugger, 0xf, 0);
        let before = counts(&w, &m);
        assert!(create_ex(&mut w, &mut m, &args(&[ROOM, 0x1f_ffff, 0, OWN, ALONE as u64, s, d])).is_ok());
        let h = m.cpu.read_u64(ROOM).unwrap();
        let pid = w.process(&m, h, 0).ok().unwrap();
        assert!(w.procs[&pid].debug == debugger && !w.procs[&pid].shares_debugger());
        w.end_process(&mut m, pid, 7);
        let p = &w.procs[&pid];
        assert_eq!((p.exit, p.debug, p.views.len()), (Some(7), 0, 0));
        assert!(m.sys.ended.is_none() && w.is_set(p.obj, 0));
        // its object lives as long as the handle
        let own = m.pid();
        assert!(w.close_in(&mut m, own, h as u32).is_ok());
        assert_eq!((counts(&w, &m), w.objs.get(debugger).unwrap().refs), (before, 0))
    }

    #[test]
    fn a_closed_debugger_ends_processes_that_hold_each_other() {
        let (mut w, mut m, node) = beside(0);
        let s = section_of(&mut w, &mut m, node);
        let (_, debugger) = debug::CALLS.iter().find(|c| c.0 == "CreateDebugObject").unwrap();
        // it ends its processes when it is closed
        assert!(debugger(&mut w, &mut m, &args(&[ROOM, 0xf, 0, 1])).is_ok());
        let (own, d) = (m.pid(), m.cpu.read_u64(ROOM).unwrap());
        let [first, next] = [0; 2].map(|_| {
            assert!(create_ex(&mut w, &mut m, &args(&[ROOM, 0x1f_ffff, 0, OWN, 0, s, d])).is_ok());
            let h = m.cpu.read_u64(ROOM).unwrap();
            (w.process(&m, h, 0).ok().unwrap(), h as u32)
        });
        let held = Arc::make_mut(&mut w.procs.get_mut(&own).unwrap().handles).remove(&next.1).unwrap();
        Arc::make_mut(&mut w.procs.get_mut(&first.0).unwrap().handles).insert(4, held);
        assert!(w.close_in(&mut m, own, d as u32).is_ok());
        assert_eq!(w.procs[&first.0].exit, Some(st::DEBUGGER_INACTIVE));
        assert!(first.0 < next.0 && !w.procs.contains_key(&next.0))
    }

    #[test]
    fn a_process_runs_what_its_section_holds() {
        let (mut w, mut m, node) = beside(0);
        let old = m.file_whole(node).unwrap();
        let change = |m: &mut Machine, to: &Arc<Vec<u8>>| {
            m.sys.world.files.get_mut(node).unwrap().kind = Kind::File(Data::Whole(to.clone()))
        };
        for first in [true, false] {
            change(&mut m, &old);
            let s = section_of(&mut w, &mut m, node);
            if first {
                change(&mut m, &Arc::new(vec![1; 5000]))
            }
            let pid = make(&mut w, &mut m, s).ok().unwrap();
            change(&mut m, &Arc::new(vec![2; 5000]));
            let base = w.procs[&pid].base;
            assert_eq!(w.inside(&mut m, pid, |_, m| m.cpu.read_u16(base).unwrap()), 0x5a4d);
            let spec = thread::Spec { start: base + 0x1000, ..Default::default() };
            w.new_thread(&mut m, pid, &spec).ok().unwrap();
            let image = w.procs[&pid].image.clone().unwrap();
            assert_eq!(image.node, Some(node));
            let copy = image.file().filter(|c| *c != node).unwrap();
            assert_eq!(m.file_whole(copy).unwrap(), old);
            assert!(Arc::ptr_eq(&image, &w.procs[&pid].views[&base].sect))
        }
    }

    #[test]
    fn wrong_arguments_leave_nothing_behind() {
        let (mut w, mut m, node) = beside(0);
        let s = section_of(&mut w, &mut m, node);
        let data = mm::Sect { size: 0x1000, prot: 4, flags: 0, object: 0, node: None, path: None, image: None };
        let data = w.new_obj(Ob::Section(Arc::new(data)));
        let data = w.new_handle(&m, data, 0xf_001f, 0);
        let before = counts(&w, &m);
        for (what, parent, flags, section, status) in [
            ("no parent", 0, 0, s, st::INVALID_PARAMETER),
            ("a flag of the kernel", OWN, 0x800, s, st::INVALID_PARAMETER),
            ("no program", OWN, 0, data, st::SECTION_NOT_IMAGE),
            ("no section", OWN, 0, ROOM, st::INVALID_HANDLE),
        ] {
            let r = create_ex(&mut w, &mut m, &args(&[ROOM, 0x1f_ffff, 0, parent, flags, section]));
            assert!(matches!(r, Err(Out::St(s)) if s == status), "{what}");
            assert_eq!(counts(&w, &m), before, "{what}")
        }
    }

    #[test]
    fn the_older_call_has_flags_in_its_handles() {
        let (mut w, mut m, node) = beside(0);
        let s = section_of(&mut w, &mut m, node);
        let given = w.new_obj(Ob::Dir(Default::default()));
        let n = w.new_handle(&m, given, 1, OBJ_INHERIT) as u32;
        for (inherit, count) in [(1, 1), (0, 0)] {
            assert!(create(&mut w, &mut m, &args(&[ROOM, 0x1f_ffff, 0, OWN, inherit, s | 1, 1])).is_ok());
            let h = m.cpu.read_u64(ROOM).unwrap();
            let pid = w.process(&m, h, 0).ok().unwrap();
            assert_eq!(w.procs[&pid].handles.len(), count);
            assert_eq!(w.procs[&pid].handles.contains_key(&n), count == 1)
        }
    }
}
