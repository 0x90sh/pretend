//! Kernel objects, the object namespace, and the handle table of a process.

use super::*;
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("Close", close),
    ("DuplicateObject", duplicate),
    ("CompareObjects", compare),
    ("QueryObject", query_object),
    ("SetInformationObject", set_object),
    ("MakeTemporaryObject", make_temporary),
    ("MakePermanentObject", |w, m, a| w.handle(m, a[0]).and(Err(Out::St(st::PRIVILEGE_NOT_HELD)))),
    ("CreateDirectoryObject", create_directory),
    ("CreateDirectoryObjectEx", create_directory),
    ("OpenDirectoryObject", |w, m, a| w.open(m, a, "Directory")),
    ("QueryDirectoryObject", query_directory),
    ("CreateSymbolicLinkObject", create_link),
    ("OpenSymbolicLinkObject", open_link),
    ("QuerySymbolicLinkObject", query_link),
    ("CreatePrivateNamespace", create_namespace),
    ("OpenPrivateNamespace", open_namespace),
    ("DeletePrivateNamespace", |w, m, a| {
        let id = w.need_any(m, a[0], 0)?;
        let name = w
            .objs
            .get(id)
            .filter(|o| o.parent == w.borders)
            .map(|o| o.name.clone())
            .ok_or(Out::St(st::OBJECT_TYPE_MISMATCH))?;
        w.forget_name(w.borders, &name);
        w.objs.get_mut(id).unwrap().name = "".into();
        Ok(st::SUCCESS)
    }),
    ("QuerySecurityObject", secure::query),
    ("SetSecurityObject", secure::set),
    ("AddAtom", add_atom),
    ("AddAtomEx", add_atom),
    ("FindAtom", find_atom),
    ("DeleteAtom", delete_atom),
    ("QueryInformationAtom", query_atom),
    ("AllocateReserveObject", create_reserve),
];

const KERNEL_HANDLE: u32 = 0x200;

/// An entry of the handle trace: 1 opened, 2 closed, 3 invalid handle used.
#[derive(Clone, Copy, Debug, Keep)]
pub struct Traced {
    handle: u32,
    pub tid: u32,
    how: u32,
}

impl super::Proc {
    pub fn traced(&mut self, handle: u32, how: u32) {
        if let Some(t) = &mut self.trace {
            t.truncate(4095);
            t.push_front(Traced { handle, tid: 0, how })
        }
    }

    fn forget(&mut self, handle: u32) {
        Arc::make_mut(&mut self.handles).remove(&handle);
        Arc::make_mut(&mut self.free).push(handle);
        self.traced(handle, 2)
    }
}

pub fn trace_list(p: &super::Proc, pid: u32, only: u64, room: usize) -> Option<(bool, Vec<u8>)> {
    let all: Vec<_> = p.trace.as_ref()?.iter().filter(|t| only == 0 || t.handle as u64 == only).collect();
    let fit = all.len().min((room - 16) / 0xa0);
    let b = super::Bytes::new().u64(only).u64(all.len() as u64);
    let b = all[..fit].iter().fold(b, |b, t| {
        let end = b.0.len() + 0xa0;
        b.u64(t.handle as u64).u64(pid as u64).u64(t.tid as u64).u32(t.how).to(end)
    });
    Some((fit == all.len(), b.0))
}

#[derive(Clone, Copy, Debug, Keep)]
pub struct Handle {
    pub obj: u32,
    pub access: u32,
    pub inherit: bool,
    pub protect: bool,
}

#[derive(Clone, Keep)]
pub struct Obj {
    pub name: Arc<str>,
    pub parent: u32,
    pub handles: u32,
    pub refs: u32,
    pub permanent: bool,
    pub sd: Option<Arc<Vec<u8>>>,
    pub kind: Ob,
}

#[derive(Clone, Keep)]
pub enum Ob {
    Dir(Arc<BTreeMap<Box<str>, u32>>),
    Link(Arc<str>),
    Event {
        auto: bool,
        set: bool,
    },
    /// `count` is 1 when the mutant is free and decreases with each acquisition by its owner.
    Mutant {
        owner: u32,
        count: i32,
        abandoned: bool,
    },
    Semaphore {
        count: i32,
        max: i32,
    },
    Timer(sync::Timer),
    Keyed,
    Iocp(Arc<iocp::Iocp>),
    Factory(Arc<iocp::Factory>),
    Packet(Option<Arc<iocp::Armed>>),
    Section(Arc<mm::Sect>),
    File(Box<file::File>),
    Device(file::Dev),
    Key(u32),
    Process(u32),
    Thread(u32),
    Token(Arc<token::Token>),
    Job(Arc<job::Job>),
    Hold(hold::Hold),
    Debug(Arc<debug::Debugger>),
    Known(crate::vfs::Id),
    Theme(usize),
    Port(Arc<port::Port>),
    Station(Arc<Vec<u32>>),
    Desktop,
    Power([u32; 4]),
    Composition(visuals::Shared),
    Surface(Option<(u32, present::Picture)>),
    Plain(&'static str),
    Made(u64),
}

impl Ob {
    pub fn type_name(&self) -> &'static str {
        match self {
            Ob::Dir(_) => "Directory",
            Ob::Link(_) => "SymbolicLink",
            Ob::Event { .. } => "Event",
            Ob::Mutant { .. } => "Mutant",
            Ob::Semaphore { .. } => "Semaphore",
            Ob::Timer(_) => "Timer",
            Ob::Keyed => "KeyedEvent",
            Ob::Iocp(_) => "IoCompletion",
            Ob::Factory(_) => "TpWorkerFactory",
            Ob::Packet(_) => "WaitCompletionPacket",
            Ob::Section(_) | Ob::Known(_) | Ob::Theme(_) => "Section",
            Ob::File(_) => "File",
            Ob::Device(_) => "Device",
            Ob::Key(_) => "Key",
            Ob::Process(_) => "Process",
            Ob::Thread(_) => "Thread",
            Ob::Token(_) => "Token",
            Ob::Job(_) => "Job",
            Ob::Hold(h) if h.whole => "ProcessStateChange",
            Ob::Hold(_) => "ThreadStateChange",
            Ob::Debug(_) => "DebugObject",
            Ob::Port(_) => "ALPC Port",
            Ob::Station(_) => "WindowStation",
            Ob::Desktop => "Desktop",
            Ob::Power(_) => "PowerRequest",
            Ob::Composition(_) => "Composition",
            Ob::Surface(_) => "DxgkCompositionObject",
            Ob::Plain(n) => n,
            Ob::Made(_) => "Driver object",
        }
    }
}

pub enum Walk {
    Is(u32),
    Free(u32, String),
    Device(u32, String),
}

impl Windows {
    pub fn new_obj(&mut self, kind: Ob) -> u32 {
        let id =
            self.objs.add(Obj { name: "".into(), parent: 0, handles: 0, refs: 0, permanent: false, sd: None, kind });
        if self.txn.inside() {
            self.txn.opened(id, &self.objs.get(id).unwrap().kind)
        }
        id
    }

    pub fn put_obj(&mut self, path: &str, kind: Ob) -> u32 {
        let mut dir = self.root;
        let (up, name) = path.rsplit_once('\\').unwrap();
        for p in up.split('\\').filter(|p| !p.is_empty()) {
            dir = match self.find_in(dir, p, true) {
                Some(d) => d,
                None => self.name_it(dir, p, Ob::Dir(Default::default())),
            }
        }
        self.name_it(dir, name, kind)
    }

    fn name_it(&mut self, dir: u32, name: &str, kind: Ob) -> u32 {
        let id = self.new_obj(kind);
        self.objs.get_mut(id).unwrap().permanent = true;
        self.enter(dir, name, id);
        id
    }

    pub fn enter(&mut self, dir: u32, name: &str, id: u32) {
        if let Some(Obj { kind: Ob::Dir(d), .. }) = self.objs.get_mut(dir) {
            Arc::make_mut(d).insert(name.into(), id);
        }
        if let Some(o) = self.objs.get_mut(id) {
            (o.name, o.parent) = (name.into(), dir)
        }
    }

    fn forget_name(&mut self, dir: u32, name: &str) {
        if let Some(Obj { kind: Ob::Dir(d), .. }) = self.objs.get_mut(dir) {
            Arc::make_mut(d).remove(name);
        }
    }

    pub fn find_in(&self, dir: u32, name: &str, fold: bool) -> Option<u32> {
        let Some(Ob::Dir(d)) = self.ob(dir) else { return None };
        let exact = d.get(name).copied();
        if exact.is_some() || !fold {
            return exact;
        }
        let low = name.to_lowercase();
        d.iter().find(|(k, _)| k.to_lowercase() == low).map(|(_, v)| *v)
    }

    pub fn full_path(&self, id: u32) -> String {
        if id == self.root {
            return "\\".into();
        }
        let mut parts = vec![];
        let mut at = id;
        while let Some(o) = self.objs.get(at).filter(|o| !o.name.is_empty()) {
            parts.push(o.name.to_string());
            at = o.parent;
        }
        parts.iter().rev().map(|p| format!("\\{p}")).collect()
    }

    pub fn walk(&self, root: u32, name: &str, fold: bool) -> Result<Walk, Out> {
        if (root == 0) != name.starts_with('\\') && !(root != 0 && name.is_empty()) {
            return Err(Out::St(st::OBJECT_PATH_SYNTAX_BAD));
        }
        if root != 0 && !matches!(self.ob(root), Some(Ob::Dir(_))) {
            return Err(Out::St(st::OBJECT_TYPE_MISMATCH));
        }
        let mut dir = if root == 0 { self.root } else { root };
        let mut name = name.to_string();
        for _ in 0..32 {
            let mut rest = name.strip_prefix('\\').unwrap_or(&name);
            if rest.is_empty() {
                return Ok(Walk::Is(dir));
            }
            let next = loop {
                let (part, tail) = rest.split_once('\\').map_or((rest, None), |(a, b)| (a, Some(b)));
                let at_root = dir == self.root;
                let part = if part == "??" && at_root { "GLOBAL??" } else { part };
                let Some(id) = self.find_in(dir, part, fold || at_root) else {
                    return match tail {
                        None if !part.is_empty() => Ok(Walk::Free(dir, part.into())),
                        None => Err(Out::St(st::OBJECT_NAME_INVALID)),
                        _ => Err(Out::St(st::OBJECT_PATH_NOT_FOUND)),
                    };
                };
                match (self.ob(id), tail) {
                    (Some(Ob::Dir(_)), Some(t)) if !t.is_empty() => (dir, rest) = (id, t),
                    (Some(Ob::Dir(_)), _) => return Ok(Walk::Is(id)),
                    (Some(Ob::Link(to)), None) => break to.to_string(),
                    (Some(Ob::Link(to)), Some(t)) => break format!("{to}\\{t}"),
                    (Some(Ob::Device(_)), t) => {
                        return Ok(Walk::Device(id, t.map_or(String::new(), |t| format!("\\{t}"))))
                    }
                    (_, None) => return Ok(Walk::Is(id)),
                    _ => return Err(Out::St(st::OBJECT_PATH_NOT_FOUND)),
                }
            };
            (dir, name) = (self.root, next);
        }
        Err(Out::St(st::OBJECT_NAME_INVALID))
    }

    pub fn named(&self, m: &Machine, at: &Attr) -> Result<Walk, Out> {
        let root = if at.root == 0 { 0 } else { self.handle(m, at.root as u64)?.obj };
        self.walk(root, at.name.as_deref().unwrap_or(""), at.flags & OBJ_CASE_INSENSITIVE != 0)
    }

    pub fn release(&mut self, m: &mut Machine, id: u32) {
        if self.objs.get(id).is_none_or(|o| o.handles > 0 || o.refs > 0 || o.permanent) || self.is_held_by_driver(m, id)
        {
            return;
        }
        let o = self.objs.remove(id).unwrap();
        if !o.name.is_empty() {
            self.forget_name(o.parent, &o.name)
        }
        let over = self.txn.over(id);
        let t = self.txn.leaves(id);
        let was = self.view(m, t);
        match o.kind {
            Ob::File(f) => self.file_gone(m, id, *f),
            Ob::Process(p) => self.process_gone(m, p),
            Ob::Thread(t) => {
                if let Some(t) = self.tasks.remove(&t) {
                    if let Some(p) = self.procs.get_mut(&t.pid) {
                        p.used += t.used
                    }
                }
            }
            Ob::Key(k) => {
                self.key_closed(m, id);
                if !over {
                    self.reg.closed(k)
                }
            }
            Ob::Made(at) => self.made_gone(m, at),
            Ob::Plain(txn::HEAVY | txn::LIGHT) => self.txn_gone(id),
            Ob::Plain(k @ (txn::TM | txn::RM | txn::EN)) => self.managed_gone(m, id, k),
            Ob::Factory(f) => self.unref(m, f.port),
            Ob::Packet(Some(p)) => self.unref(m, p.port),
            Ob::Desktop => self.desktop_gone(o.parent, id),
            Ob::Job(j) => {
                self.unref(m, j.outer);
                if let Some((port, _)) = j.port {
                    self.unref(m, port)
                }
            }
            Ob::Station(_) => {
                self.win().clipboards.remove(&id);
            }
            Ob::Port(p) => port::port_gone(self, m, id, &p),
            _ => {}
        }
        self.view(m, was);
    }

    pub fn hold(&mut self, id: u32) {
        if let Some(o) = self.objs.get_mut(id) {
            o.refs += 1
        }
    }

    pub fn unref(&mut self, m: &mut Machine, id: u32) {
        if let Some(o) = self.objs.get_mut(id) {
            o.refs = o.refs.saturating_sub(1);
            self.release(m, id)
        }
    }

    pub fn handle(&self, m: &Machine, h: u64) -> Result<Handle, Out> {
        if matches!(h as u32 as i32, -6..=-1)
            && h as u32 as i32 != -2
            && self.away_in(m).is_some_and(|p| !self.procs.contains_key(&p))
        {
            return Err(Out::Unknown("\"this process\" inside a process that exists only in the process lists".into()));
        }
        self.handle_in(m, self.holder(m), h)
    }

    pub fn own_handle(&mut self, m: &Machine, h: u64) -> Option<&mut Handle> {
        Arc::make_mut(&mut self.proc(m).handles).get_mut(&(h as u32 & !3))
    }

    pub fn handle_in(&self, m: &Machine, pid: u32, h: u64) -> Result<Handle, Out> {
        let bad = Out::St(st::INVALID_HANDLE);
        let all = |obj| Handle { obj, access: 0x1f_ffff, inherit: false, protect: false };
        let Some(p) = self.procs.get(&pid) else { return Err(bad) };
        let task = self.tasks.get(&m.tid());
        // kernel handles have the top bit set and are only valid in kernel mode
        if (h as u32 as i32) < -6 && self.ke.is_some() && Windows::in_kernel(m) {
            return self
                .procs
                .get(&crate::kernel::SYSTEM)
                .and_then(|p| p.handles.get(&(h as u32 & 0x7fff_fffc)))
                .copied()
                .ok_or(bad);
        }
        // the upper half is ignored, since some callers pass 32-bit values
        match h as u32 as i32 {
            -1 => Ok(all(p.obj)),
            -2 => task.map(|t| all(t.obj)).ok_or(bad),
            -4 => Ok(all(p.token)),
            n @ (-5 | -6) => match task.and_then(|t| t.token) {
                Some((t, _)) => Ok(all(t)),
                None if n == -6 => Ok(all(p.token)),
                None => Err(Out::St(st::NO_TOKEN)),
            },
            n => p.handles.get(&(n as u32 & !3)).copied().ok_or(bad),
        }
    }

    pub fn too_little(m: &Machine, have: u32, want: u32) -> bool {
        have & want != want && !Windows::in_kernel(m)
    }

    pub fn need(&self, m: &Machine, h: u64, kind: &str, access: u32) -> Result<u32, Out> {
        let h = self.handle(m, h)?;
        if self.ob(h.obj).is_none_or(|o| o.type_name() != kind) {
            return Err(Out::St(st::OBJECT_TYPE_MISMATCH));
        }
        if Self::too_little(m, h.access, access) {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        Ok(h.obj)
    }

    pub fn need_any(&self, m: &Machine, h: u64, access: u32) -> Result<u32, Out> {
        let h = self.handle(m, h)?;
        if Self::too_little(m, h.access, access) {
            Err(Out::St(st::ACCESS_DENIED))
        } else {
            Ok(h.obj)
        }
    }

    pub fn add_handle(&mut self, pid: u32, h: Handle) -> u64 {
        if let Some(o) = self.objs.get_mut(h.obj) {
            o.handles += 1
        }
        let p = self.procs.get_mut(&pid).unwrap();
        let t = Arc::make_mut(&mut p.handles);
        let n = Arc::make_mut(&mut p.free).pop().unwrap_or_else(|| match t.len() as u32 * 4 + 4 {
            n if t.last_key_value().is_some_and(|(k, _)| *k >= n) => {
                (1..).map(|i| i * 4).find(|n| !t.contains_key(n)).unwrap()
            }
            n => n,
        });
        t.insert(n, h);
        p.traced(n, 1);
        n as u64
    }

    pub fn new_handle(&mut self, m: &Machine, obj: u32, access: u32, flags: u32) -> u64 {
        let kind = self.ob(obj).map_or("", |o| o.type_name());
        let h = Handle { obj, access: kinds::rights(kind, access), inherit: flags & OBJ_INHERIT != 0, protect: false };
        if flags & KERNEL_HANDLE != 0 && m.pid() != crate::kernel::SYSTEM && self.ke.is_some() && Windows::in_kernel(m)
        {
            return self.add_handle(crate::kernel::SYSTEM, h) | 0xffff_ffff_8000_0000;
        }
        self.add_handle(self.holder(m), h)
    }

    pub fn close_in(&mut self, m: &mut Machine, pid: u32, h: u32) -> R {
        let p = self.procs.get_mut(&pid).ok_or(Out::St(st::INVALID_HANDLE))?;
        let Some(e) = p.handles.get(&(h & !3)).copied() else { return Err(Out::St(st::INVALID_HANDLE)) };
        if e.protect {
            return Err(Out::St(st::HANDLE_NOT_CLOSABLE));
        }
        p.forget(h & !3);
        self.dropped(m, e.obj);
        Ok(st::SUCCESS)
    }

    pub fn dropped(&mut self, m: &mut Machine, obj: u32) {
        let Some(o) = self.objs.get_mut(obj) else { return };
        o.handles = o.handles.saturating_sub(1);
        if o.handles == 0 {
            match o.kind {
                Ob::File(_) => {
                    let was = self.view(m, self.txn.of(obj));
                    self.file_closed(m, obj);
                    self.view(m, was);
                }
                Ob::Plain(txn::HEAVY | txn::LIGHT) => self.txn_closed(m, obj),
                Ob::Plain(k @ (txn::TM | txn::RM | txn::EN)) => self.managed_closed(m, obj, k),
                Ob::Job(_) => self.job_closed(m, obj),
                Ob::Hold(_) => self.hold_closed(m, obj),
                Ob::Debug(_) => self.debug_closed(m, obj),
                Ob::Iocp(_) => self.port_closed(m, obj),
                _ => {}
            }
            // closing the last handle removes the name, even while the system still references the
            // object
            if let Some(o) = self.objs.get_mut(obj).filter(|o| !o.permanent && !o.name.is_empty()) {
                let (name, parent) = (std::mem::replace(&mut o.name, "".into()), std::mem::take(&mut o.parent));
                self.forget_name(parent, &name)
            }
            self.handles_gone(m, obj)
        }
        self.release(m, obj)
    }

    pub fn create(&mut self, m: &mut Machine, a: &A, make: impl FnOnce(&mut Self) -> Ob) -> R {
        m.cpu.probe_write(a[0], 8)?;
        let at = attr(m, a[2])?;
        let given = secure::given(m, &at)?;
        let mut place = None;
        if at.name.as_ref().is_some_and(|n| !n.is_empty()) {
            match self.named(m, &at)? {
                Walk::Is(id) => {
                    let new = make(self).type_name();
                    if self.ob(id).is_none_or(|o| o.type_name() != new) {
                        return Err(Out::St(st::OBJECT_TYPE_MISMATCH));
                    }
                    if at.flags & OBJ_OPENIF == 0 {
                        return Err(Out::St(st::OBJECT_NAME_COLLISION));
                    }
                    let access = self.grant(m, id, a[1] as u32)?;
                    let h = self.new_handle(m, id, access, at.flags);
                    m.cpu.write_u64(a[0], h)?;
                    return Ok(st::OBJECT_NAME_EXISTS);
                }
                Walk::Free(dir, name) => place = Some((dir, name)),
                Walk::Device(..) => return Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
            }
        }
        if let Some((_, name)) = &place {
            m.sys.world.files.may_write(name.len() as u64)?
        }
        let kind = make(self);
        let sd = self.new_sd(m, place.as_ref().map(|p| p.0), given.as_ref(), kind.type_name())?;
        let id = self.new_obj(kind);
        self.objs.get_mut(id).unwrap().sd = sd;
        if let Some((dir, name)) = place {
            self.enter(dir, &name, id)
        }
        let h = self.new_handle(m, id, a[1] as u32, at.flags);
        m.cpu.write_u64(a[0], h)?;
        Ok(st::SUCCESS)
    }

    pub fn new_sd(
        &self,
        m: &Machine,
        dir: Option<u32>,
        given: Option<&secure::Sd>,
        kind: &str,
    ) -> Result<Option<Arc<Vec<u8>>>, Out> {
        let t = self.acting(m);
        if let Some(dir) = dir {
            self.grant(m, dir, if kind == "Directory" { 8 } else { 4 })?;
            if matches!(kind, "Section" | "SymbolicLink")
                && self.full_path(dir) == r"\BaseNamedObjects"
                && t.session != 0
                && !t.may(token::CREATE_GLOBAL)
            {
                return Err(Out::St(st::ACCESS_DENIED));
            }
        }
        if dir.is_none() && given.is_none() && !kinds::secured(kind) {
            return Ok(None);
        }
        let above = dir.and_then(|d| self.sd_of(m, d));
        let sd = secure::fresh(&t, given, above.as_ref(), kind, kind == "Directory")?;
        Ok(Some(Arc::new(sd.bytes(0x1f))))
    }

    pub fn brought_sd(&self, m: &mut Machine, at: &Attr, kind: &str) -> Result<Option<Arc<Vec<u8>>>, Out> {
        match secure::given(m, at)? {
            None => Ok(None),
            g => self.new_sd(m, None, g.as_ref(), kind),
        }
    }

    pub fn open(&mut self, m: &mut Machine, a: &A, kind: &str) -> R {
        m.cpu.probe_write(a[0], 8)?;
        let at = attr(m, a[2])?;
        match self.named(m, &at)? {
            Walk::Is(id) if self.ob(id).is_some_and(|o| o.type_name() == kind) => {
                let access = self.grant(m, id, a[1] as u32)?;
                let h = self.new_handle(m, id, access, at.flags);
                m.cpu.write_u64(a[0], h)?;
                Ok(st::SUCCESS)
            }
            Walk::Free(..) => Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
            _ => Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
        }
    }
}

fn close(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    if (-6..0).contains(&(a[0] as u32 as i32)) {
        return Ok(st::SUCCESS);
    }
    let pid = w.holder(m);
    if let Some(r) = w.close_file_own(m, a[0]) {
        return r;
    }
    if (a[0] as u32 as i32) < 0 && w.ke.is_some() && Windows::in_kernel(m) {
        return w.close_in(m, crate::kernel::SYSTEM, a[0] as u32 & 0x7fff_ffff);
    }
    let r = w.close_in(m, pid, a[0] as u32);
    if let Err(Out::St(s @ (st::INVALID_HANDLE | st::HANDLE_NOT_CLOSABLE))) = r {
        // only a debugged process, or one that asked for it, gets an exception here
        let p = w.proc(m);
        if p.debug != 0
            || p.trace.is_some() && a[0] as u32 != 0
            || p.kept.get(&71).is_some_and(|b| b.iter().any(|b| *b != 0))
        {
            return w.raise_after_call(m, s);
        }
    }
    r
}

fn duplicate(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [_, source, target, out, access, flags, options, ..] = *a;
    let from = w.need(m, a[0], "Process", 0x40)?;
    let from = kind_of!(w, from, Ob::Process(p) => *p)?;
    if out != 0 {
        m.cpu.probe_write(out, 8)?;
    }
    let mut h = w.handle_in(m, from, source)?;
    let options = options as u32;
    let to = if target == 0 {
        Ok(0)
    } else {
        w.need(m, target, "Process", 0x40).and_then(|to| kind_of!(w, to, Ob::Process(p) => *p))
    };
    let to = to.and_then(|to| {
        if to != 0 && w.procs.get(&to).is_none_or(|p| p.exit.is_some()) {
            Err(Out::St(st::PROCESS_IS_TERMINATING))
        } else {
            Ok(to)
        }
    });
    // the source is closed first so that the new handle can reuse its value, and also when the call
    // fails
    let gone = options & 1 != 0 && source as u32 as i32 > 0;
    if gone {
        if h.protect {
            return Err(Out::St(st::HANDLE_NOT_CLOSABLE));
        }
        let p = w.procs.get_mut(&from).unwrap();
        p.forget(source as u32 & !3);
    }
    let old = h.obj;
    let new = to.and_then(|to| {
        if options & 2 == 0 {
            let kind = w.ob(h.obj).map_or("", |o| o.type_name());
            let want = kinds::rights(kind, access as u32 & !secure::MOST);
            h.access = match w.ob(h.obj) {
                _ if want & !h.access == 0 => want,
                // file and key access is only checked on open, so a duplicate cannot gain rights
                _ if matches!(kind, "File" | "Key") => return Err(Out::St(st::ACCESS_DENIED)),
                _ => w.grant(m, h.obj, want)?,
            };
        }
        if options & 4 == 0 {
            (h.inherit, h.protect) = (flags & 2 != 0, false)
        }
        Ok(if to == 0 { 0 } else { w.add_handle(to, h) })
    });
    if gone {
        w.dropped(m, old)
    }
    let new = new?;
    if out != 0 {
        m.cpu.write_u64(out, new)?;
    }
    Ok(st::SUCCESS)
}

fn compare(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (x, y) = (w.handle(m, a[0])?.obj, w.handle(m, a[1])?.obj);
    Ok(if x == y { st::SUCCESS } else { st::NOT_SAME_OBJECT })
}

fn query_object(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, needed, ..] = *a;
    if class as u32 == 3 {
        let all = kinds::info(w, None, buf);
        return give(m, buf, size, needed, &all);
    }
    let e = w.handle(m, h)?;
    let o = w.objs.get(e.obj).ok_or(Out::St(st::INVALID_HANDLE))?;
    match class as u32 {
        0 => {
            if size as u32 != 56 {
                return Err(Out::St(st::INFO_LENGTH_MISMATCH));
            }
            let flags = e.inherit as u32 * 2 | e.protect as u32;
            let name = match object_name(w, e.obj).encode_utf16().count() as u32 {
                0 => 0,
                n => 16 + n * 2 + 2,
            };
            let kind = o.kind.type_name().len() as u32 * 2;
            let b = Bytes::new().u32(flags).u32(e.access).u32(o.handles).u32(o.handles * 32767 + o.refs + 1);
            let sd =
                if e.access & 0x2_0000 != 0 { w.sd_of(m, e.obj).map_or(0, |s| s.bytes(7).len() as u32) } else { 0 };
            let b = b.to(0x24).u32(name).u32(0x68 + kind + 2).u32(sd).to(56);
            give(m, buf, size, needed, &b.0)
        }
        1 => {
            let name = to_wide(&object_name(w, e.obj));
            let n = name.len() as u16;
            let b = Bytes::new();
            let room = if matches!(w.ob(e.obj), Some(Ob::Key(_))) { n } else { n + 2 };
            let b = if n == 0 { b.to(16) } else { b.u16(n).u16(room).u32(0).u64(buf + 16).raw(&name).u16(0) };
            let file = matches!(w.ob(e.obj), Some(Ob::File(_)));
            match give(m, buf, size, needed, &b.0) {
                Err(Out::St(st::INFO_LENGTH_MISMATCH)) if file && size as u32 >= 16 => {
                    Err(Out::St(st::BUFFER_OVERFLOW))
                }
                r => r,
            }
        }
        2 => {
            let b = Bytes(kinds::info(w, Some(o.kind.type_name()), buf)).pad(8);
            give(m, buf, size, needed, &b.0)
        }
        4 => give(m, buf, size, needed, &[e.inherit as u8, e.protect as u8]),
        _ => Err(Out::St(st::INVALID_INFO_CLASS)),
    }
}

fn object_name(w: &Windows, id: u32) -> String {
    match w.ob(id) {
        Some(Ob::File(f)) => f.device_path(),
        Some(Ob::Key(k)) => w.reg.told_path(*k),
        _ => w.full_path(id),
    }
}

fn set_object(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    if a[1] as u32 != 4 {
        return unknown(format!("unsupported object information class {}", a[1] as u32));
    }
    if a[3] as u32 != 2 {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let b = m.cpu.read_u16(a[2])?;
    w.handle(m, a[0])?;
    if let Some(h) = w.own_handle(m, a[0]) {
        (h.inherit, h.protect) = (b & 0xff != 0, b >> 8 != 0)
    }
    Ok(st::SUCCESS)
}

fn make_temporary(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.handle(m, a[0])?.obj;
    if let Some(o) = w.objs.get_mut(id) {
        o.permanent = false
    }
    Ok(st::SUCCESS)
}

fn create_reserve(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let kind = match a[2] as u32 {
        0 => "UserApcReserve",
        1 => "IoCompletionReserve",
        _ => return Err(Out::St(st::INVALID_PARAMETER)),
    };
    let mut b = [0; MAX_ARGS];
    b[..3].copy_from_slice(&[a[0], 0xf0003, a[1]]);
    w.create(m, &b, |_| Ob::Plain(kind))
}

fn create_directory(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.create(m, a, |_| Ob::Dir(Default::default()))
}

fn query_directory(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, buf, size, single, restart, context, needed, ..] = *a;
    let id = w.need(m, h, "Directory", 1)?;
    let dir = kind_of!(w, id, Ob::Dir(d) => d.clone())?;
    let list: Vec<_> = dir.iter().filter_map(|(k, v)| Some((k.to_string(), w.ob(*v)?.type_name()))).collect();
    let from = if restart as u8 != 0 { 0 } else { m.cpu.read_u32(context)? as usize };
    let mut take = list.get(from..).unwrap_or(&[]).to_vec();
    if single as u8 != 0 {
        take.truncate(1)
    }
    if take.is_empty() {
        return Err(Out::St(st::NO_MORE_ENTRIES));
    }
    let one = |x: &(String, &str)| 32 + x.0.encode_utf16().count() * 2 + x.1.len() * 2 + 4;
    let want = |n: &[(String, &str)]| 32 + n.iter().map(one).sum::<usize>();
    let (all, first) = (take.len(), want(&take[..1]));
    while !take.is_empty() && want(&take) > size as u32 as usize {
        take.pop();
    }
    if take.is_empty() {
        if needed != 0 {
            m.cpu.write_u32(needed, first as u32)?;
        }
        return Err(Out::St(if single as u8 != 0 { st::BUFFER_TOO_SMALL } else { st::MORE_ENTRIES }));
    }
    let (mut head, mut texts) = (Bytes::new(), Bytes::new());
    let start = 32 * (take.len() + 1);
    for (name, kind) in &take {
        for t in [name.as_str(), kind] {
            let t = to_wide(t);
            let at = buf + (start + texts.0.len()) as u64;
            head = head.u16(t.len() as u16).u16(t.len() as u16 + 2).u32(0).u64(at);
            texts = texts.raw(&t).u16(0);
        }
    }
    let b = head.to(start).raw(&texts.0);
    m.cpu.probe_write(context, 4)?;
    if needed != 0 {
        m.cpu.write_u32(needed, b.0.len() as u32)?;
    }
    m.cpu.write(buf, &b.0)?;
    m.cpu.write_u32(context, (from + take.len()) as u32)?;
    Ok(if take.len() < all { st::MORE_ENTRIES } else { st::SUCCESS })
}

fn create_link(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let to = text(m, a[3])?;
    w.create(m, a, |_| Ob::Link(to.as_str().into()))
}

fn open_link(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let at = attr(m, a[2])?;
    let name = at.name.clone().unwrap_or_default();
    let (up, last) = name.rsplit_once('\\').unwrap_or(("", &name));
    let root = if at.root == 0 { 0 } else { w.handle(m, at.root as u64)?.obj };
    let dir = match (root, up) {
        (0, "") => w.root,
        (r, "") => r,
        (r, up) => match w.walk(r, up, true)? {
            Walk::Is(d) => d,
            _ => return Err(Out::St(st::OBJECT_PATH_NOT_FOUND)),
        },
    };
    let id = w.find_in(dir, last, true).ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
    kind_of!(w, id, Ob::Link(_) => ())?;
    let access = w.grant(m, id, a[1] as u32)?;
    let h = w.new_handle(m, id, access, at.flags);
    m.cpu.write_u64(a[0], h)?;
    Ok(st::SUCCESS)
}

fn query_link(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.need(m, a[0], "SymbolicLink", 1)?;
    let to = to_wide(&kind_of!(w, id, Ob::Link(t) => t.clone())?);
    let (max, buf) = (m.cpu.read_u16(a[1] + 2)? as usize, m.cpu.read_u64(a[1] + 8)?);
    if a[2] != 0 {
        m.cpu.write_u32(a[2], to.len() as u32 + 2)?;
    }
    if max < to.len() {
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    let mut full = to.clone();
    if max >= to.len() + 2 {
        full.extend([0, 0])
    }
    m.cpu.write(buf, &full)?;
    m.cpu.write(a[1], &(to.len() as u16).to_le_bytes())?;
    Ok(st::SUCCESS)
}

fn border(w: &Windows, m: &mut Machine, at: u64) -> Result<(String, bool), Out> {
    let bad = || Out::St(st::INVALID_PARAMETER);
    let (version, n, size) = (m.cpu.read_u32(at)?, m.cpu.read_u32(at + 4)?, m.cpu.read_u32(at + 8)?);
    if version != 1 || !(16..=0x1_0000).contains(&size) || n > 256 {
        return Err(bad());
    }
    let b = m.cpu.read_vec(at, size as usize)?;
    let me = w.acting(m);
    let (mut p, mut parts, mut inside) = (16, vec![], true);
    for _ in 0..n {
        let word = |i: usize| b.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        let (Some(id), Some(len)) = (word(p), word(p + 4)) else { return Err(bad()) };
        let d = p.checked_add(len as usize).filter(|_| len >= 8).and_then(|e| b.get(p + 8..e)).ok_or_else(bad)?;
        match id {
            1 => parts.push(format!("name {}", hex(d))),
            2 | 3 => {
                let s = token::Sid::read(d).ok_or_else(bad)?;
                inside &= if id == 2 { me.has(&s, false) } else { s.1.first().is_some_and(|l| me.integrity >= *l) };
                parts.push(format!("{} {}", if id == 2 { "account" } else { "level" }, s.text()))
            }
            _ => return Err(bad()),
        }
        p += (len as usize).next_multiple_of(8)
    }
    parts.sort();
    Ok((parts.join(", "), inside))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn create_namespace(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let (name, inside) = border(w, m, a[3])?;
    if !inside {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    if w.find_in(w.borders, &name, false).is_some() {
        return Err(Out::St(st::OBJECT_NAME_COLLISION));
    }
    m.sys.world.files.may_write(name.len() as u64)?;
    let at = attr(m, a[2])?;
    let given = secure::given(m, &at)?;
    let sd = w.new_sd(m, None, given.as_ref(), "Directory")?;
    let id = w.new_obj(Ob::Dir(Default::default()));
    w.objs.get_mut(id).unwrap().sd = sd;
    w.enter(w.borders, &name, id);
    let h = w.new_handle(m, id, a[1] as u32, at.flags);
    m.cpu.write_u64(a[0], h)?;
    Ok(st::SUCCESS)
}

fn open_namespace(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    let (name, inside) = border(w, m, a[3])?;
    let id = w.find_in(w.borders, &name, false).ok_or(Out::St(st::OBJECT_PATH_NOT_FOUND))?;
    if !inside {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let flags = attr(m, a[2])?.flags;
    let access = w.grant(m, id, a[1] as u32)?;
    let h = w.new_handle(m, id, access, flags);
    m.cpu.write_u64(a[0], h)?;
    Ok(st::SUCCESS)
}

/// First value of string atoms. Everything below is an integer atom.
const NAMED: u16 = 0xc000;

fn has_atoms(w: &Windows, m: &Machine) -> Result<(), Out> {
    w.procs[&m.pid()].desktop.map(|_| ()).ok_or(Out::St(st::ACCESS_DENIED))
}

fn atom_name(w: &Windows, m: &mut Machine, a: &A) -> Result<String, Out> {
    has_atoms(w, m)?;
    if a[1] as u32 > 512 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let s = wide(m, a[0], a[1] as u32 as usize)?;
    let s = s.trim_end_matches('\0').to_string();
    match s.strip_prefix('#').and_then(|n| n.parse::<u32>().ok()) {
        Some(n) if n == 0 || n >= NAMED as u32 => Err(Out::St(st::INVALID_PARAMETER)),
        _ => Ok(s),
    }
}

impl Windows {
    pub fn atom_of(&self, name: &str) -> Option<u16> {
        if let Some(n) = name.strip_prefix('#').and_then(|n| n.parse::<u16>().ok()) {
            return (n != 0 && n < NAMED).then_some(n);
        }
        let low = name.to_lowercase();
        self.atoms.iter().find(|(_, v)| v.0.to_lowercase() == low).map(|(k, _)| *k)
    }

    pub fn make_atom(&mut self, name: &str) -> Option<u16> {
        if let Some(a) = self.atom_of(name) {
            if let Some(x) = Arc::make_mut(&mut self.atoms).get_mut(&a) {
                x.1 += 1
            }
            return Some(a);
        }
        let new = (NAMED + 1..=u16::MAX).find(|a| !self.atoms.contains_key(a))?;
        Arc::make_mut(&mut self.atoms).insert(new, (name.into(), 1));
        Some(new)
    }

    pub fn hold_atom(&mut self, atom: u16) {
        if let Some(x) = Arc::make_mut(&mut self.atoms).get_mut(&atom) {
            x.1 += 1
        }
    }

    pub fn drop_atom(&mut self, atom: u16) {
        let all = Arc::make_mut(&mut self.atoms);
        if let Some(x) = all.get_mut(&atom) {
            x.1 -= 1;
            if x.1 == 0 {
                all.remove(&atom);
            }
        }
    }
}

fn own_name(w: &Windows, m: &Machine, k: u16) -> Option<(String, u32)> {
    let (n, count) = w.atoms.get(&k)?;
    let (name, job) = n.split_at(n.find('\0').unwrap_or(n.len()));
    (job == w.mark_of_names(m)).then(|| (name.into(), *count))
}

fn add_atom(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let n = atom_name(w, m, a)?;
    if n.is_empty() {
        return Err(Out::St(st::OBJECT_NAME_INVALID));
    }
    let n = n + &w.mark_of_names(m);
    m.cpu.probe_write(a[2], 2)?;
    let x = w.make_atom(&n).ok_or(Out::St(st::NO_MEMORY))?;
    m.cpu.write(a[2], &x.to_le_bytes())?;
    Ok(st::SUCCESS)
}

fn find_atom(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let n = atom_name(w, m, a)?;
    let x = w.atom_of(&(n + &w.mark_of_names(m))).ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
    m.cpu.write(a[2], &x.to_le_bytes())?;
    Ok(st::SUCCESS)
}

fn delete_atom(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    has_atoms(w, m)?;
    let k = a[0] as u16;
    if k < NAMED {
        return Ok(st::SUCCESS);
    }
    if own_name(w, m, k).is_none() {
        return Ok(st::INVALID_HANDLE);
    }
    w.drop_atom(k);
    Ok(st::SUCCESS)
}

fn query_atom(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    has_atoms(w, m)?;
    if a[1] as u32 != 0 {
        return unknown(format!("unsupported atom information class {}", a[1] as u32));
    }
    let k = a[0] as u16;
    let (name, count) = match own_name(w, m, k) {
        Some(n) => n,
        None if k == 0 => return Err(Out::St(st::INVALID_PARAMETER)),
        None if k < NAMED => (format!("#{k}"), 1),
        None => return Err(Out::St(st::INVALID_HANDLE)),
    };
    let size = a[3] as u32;
    let mut say = |n: u32| if a[4] != 0 { misc::put32(m, a[4], n) } else { Ok(st::SUCCESS) };
    let room = size.saturating_sub(6) as usize & !1;
    if room < 4 {
        say(6)?;
        return Err(Out::St(if size < 6 { st::INFO_LENGTH_MISMATCH } else { st::BUFFER_TOO_SMALL }));
    }
    let mut t = to_wide(&name);
    t.truncate(room - 2);
    say(8 + t.len() as u32)?;
    m.cpu.write(a[2], &Bytes::new().u16(count as u16).u16(0).u16(t.len() as u16).raw(&t).u16(0).0)?;
    Ok(st::SUCCESS)
}
