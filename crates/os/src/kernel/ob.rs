//! Objects as drivers see them: an address behind an OBJECT_HEADER. Each address represents a
//! [`Thing`] of the emulator, so handles, lists and structures always agree.

use super::*;
use crate::windows::kinds;
use crate::windows::obj::{Handle, Ob, Walk};

#[derive(Clone, Debug, PartialEq, Keep)]
pub enum Thing {
    Ob(u32),
    Process(u32),
    Thread(u32),
    Driver(u32),
    Device(u64),
    File(u32),
    Type(u32),
    Callback(Arc<str>),
    Other(Arc<str>),
    Made(Arc<str>, u32, u32),
}

#[derive(Clone, Default, Keep)]
pub struct Types {
    pub at: BTreeMap<u32, u64>,
    pub names: BTreeMap<Box<str>, u32>,
    pub made: BTreeSet<String>,
}

/// Size of an OBJECT_HEADER. The block with the name is in front of it.
pub const HEAD: u64 = 0x30;
pub const NAME: u64 = 0x20;

const VARIABLES: &[(&str, &str)] = &[
    ("PsProcessType", "Process"),
    ("PsThreadType", "Thread"),
    ("PsJobType", "Job"),
    ("IoFileObjectType", "File"),
    ("IoDriverObjectType", "Driver"),
    ("IoDeviceObjectType", "Device"),
    ("IoControllerObjectType", "Controller"),
    ("IoAdapterObjectType", "Adapter"),
    ("ExEventObjectType", "Event"),
    ("ExSemaphoreObjectType", "Semaphore"),
    ("ExMutantObjectType", "Mutant"),
    ("ExTimerObjectType", "Timer"),
    ("ExCallbackObjectType", "Callback"),
    ("ExDesktopObjectType", "Desktop"),
    ("ExWindowStationObjectType", "WindowStation"),
    ("MmSectionObjectType", "Section"),
    ("CmKeyObjectType", "Key"),
    ("SeTokenObjectType", "Token"),
    ("ObpDirectoryObjectType", "Directory"),
    ("ObpSymbolicLinkObjectType", "SymbolicLink"),
    ("ObpTypeObjectType", "Type"),
    ("WmipGuidObjectType", "WmiGuid"),
    ("LpcPortObjectType", "ALPC Port"),
    ("AlpcPortObjectType", "ALPC Port"),
    ("IoCompletionObjectType", "IoCompletion"),
    ("TmTransactionObjectType", "TmTx"),
    ("TmTransactionManagerObjectType", "TmTm"),
    ("TmResourceManagerObjectType", "TmRm"),
    ("TmEnlistmentObjectType", "TmEn"),
];

impl Windows {
    pub fn set_types(&mut self, m: &mut Machine) {
        const T: &str = "_OBJECT_TYPE";
        let mut types = Types::default();
        let cookie = m.cpu.random() as u8;
        self.var(m, "ObHeaderCookie", &[cookie]);
        self.k().misc.cookie = cookie;
        for (i, k) in kinds::all().iter().enumerate() {
            let nr = i as u32 + 2;
            let at = self.new_type(m, nr, k.name);
            let map = kinds::map(k.name);
            let calls = matches!(k.name, "Process" | "Thread" | "Desktop");
            for (f, v) in [
                ("TypeInfo.Length", 0x78),
                ("TypeInfo.ObjectTypeFlags", if calls { 0x4c } else { 8 }),
                ("TypeInfo.ObjectTypeCode", 0),
                ("TypeInfo.InvalidAttributes", k.refused() as u64),
                ("TypeInfo.GenericMapping.GenericRead", map[0] as u64),
                ("TypeInfo.GenericMapping.GenericWrite", map[1] as u64),
                ("TypeInfo.GenericMapping.GenericExecute", map[2] as u64),
                ("TypeInfo.GenericMapping.GenericAll", map[3] as u64),
                ("TypeInfo.ValidAccessMask", k.valid() as u64),
                ("TypeInfo.RetainAccess", 0),
                ("TypeInfo.PoolType", k.pool() as u64),
            ] {
                self.set(m, at, T, f, v)
            }
            for (f, n) in procedures(k.name) {
                if let Some(p) = self.symbol(n) {
                    self.set(m, at, T, &format!("TypeInfo.{f}"), p)
                }
            }
            types.at.insert(nr, at);
            types.names.insert(k.name.into(), nr);
            Arc::make_mut(&mut self.k().things).insert(at, Thing::Type(nr));
        }
        if let Some(table) = self.symbol("ObTypeIndexTable") {
            self.put(m, table, &vec![0; 256 * 8]);
            self.put64(m, table + 8, 0xbad0_b0b0);
            for (nr, at) in &types.at {
                self.put64(m, table + *nr as u64 * 8, *at)
            }
        }
        for (v, kind) in VARIABLES {
            if let Some(at) = types.names.get(*kind).and_then(|n| types.at.get(n)) {
                let at = *at;
                self.var64(m, v, at);
            }
        }
        self.k().types = Arc::new(types)
    }

    fn new_type(&mut self, m: &mut Machine, nr: u32, name: &str) -> u64 {
        const T: &str = "_OBJECT_TYPE";
        let at = self.new_struct(m, T, &format!("{name:?}"), HEAD as u32);
        self.head(m, at, 2, 1, 0, 0x12);
        let to = self.at(at, T, "Name");
        self.put_text(m, to, name);
        for l in ["CallbackList", "TypeList"] {
            let list = self.at(at, T, l);
            self.put_list(m, list, &[])
        }
        for (f, v) in [
            ("DefaultObject", 0),
            ("Index", nr as u64),
            ("TotalNumberOfObjects", 1),
            ("TotalNumberOfHandles", 1),
            ("HighWaterNumberOfObjects", 1),
            ("HighWaterNumberOfHandles", 1),
            ("TypeLock", 0),
            ("Key", tag(&key_of(name)) as u64),
        ] {
            self.set(m, at, T, f, v)
        }
        at
    }

    pub fn type_name(&self, nr: u32) -> Option<&str> {
        self.ke().types.names.iter().find(|n| *n.1 == nr).map(|n| &**n.0)
    }

    pub fn object_number(&mut self, m: &Machine, at: u64) -> Option<u32> {
        if let Some(id) = self.number_of(at).or_else(|| self.ke().ob.get(&at).copied()) {
            return Some(id);
        }
        match self.kobj(at)?.clone() {
            Thing::Device(_) => {
                let n = self.ke().io.devices.iter().find(|d| d.1.at == at).map(|d| *d.0)?;
                Some(self.device_number(n))
            }
            Thing::Made(..) | Thing::Driver(_) | Thing::Type(_) | Thing::Callback(_) => {
                let id = self.new_obj(Ob::Made(at));
                self.k().ob.insert(at, id);
                let _ = m;
                Some(id)
            }
            _ => None,
        }
    }

    pub fn made_gone(&mut self, m: &mut Machine, at: u64) {
        if self.k().ob.remove(&at).is_some() {
            self.deref(m, at);
        }
    }

    pub fn type_at(&self, kind: &str) -> u64 {
        let t = &self.ke().types;
        t.names.get(kind).and_then(|n| t.at.get(n)).copied().unwrap_or(0)
    }

    fn head(&mut self, m: &mut Machine, body: u64, nr: u32, refs: u64, info: u8, flags: u8) {
        let at = body - HEAD;
        let cookie = self.ke().misc.cookie;
        // the type index is encoded with a cookie and a byte of the header's own address
        let index = nr as u8 ^ cookie ^ (at >> 8) as u8;
        let b = Bytes::new().u64(refs).u64(0).u64(0).u8(index).u8(0).u8(info).u8(flags).u32(0).u64(0).u64(0).0;
        self.put(m, at, &b)
    }

    pub fn kind_at(&self, m: &Machine, body: u64) -> Option<u32> {
        let at = body.checked_sub(HEAD)?;
        let mut b = [0];
        (m.cpu.peek(at + 0x18, &mut b) == 1).then(|| (b[0] ^ self.ke().misc.cookie ^ (at >> 8) as u8) as u32)
    }

    pub fn new_object(
        &mut self,
        m: &mut Machine,
        kind: &str,
        size: u64,
        name: Option<(u64, &str)>,
        thing: Thing,
    ) -> Option<u64> {
        let nr = *self.ke().types.names.get(kind)?;
        let before = if name.is_some() { NAME + HEAD } else { HEAD };
        let t = tag(&key_of(kind));
        let at = self.pool(m, before + size, t, false, true)?;
        let body = at + before;
        self.head(m, body, nr, 1, if name.is_some() { 2 } else { 0 }, 2);
        if let Some((dir, n)) = name {
            let b = to_wide(n);
            let to = self.pool(m, b.len() as u64 + 2, tag(b"ObNm"), true, true)?;
            m.cpu.poke(to, &b);
            m.cpu.poke(
                at,
                &Bytes::new()
                    .u64(dir)
                    .u16(b.len() as u16)
                    .u16((b.len() as u16).saturating_add(2))
                    .u32(0)
                    .u64(to)
                    .u32(1)
                    .u32(0)
                    .0,
            );
        }
        Arc::make_mut(&mut self.k().things).insert(body, thing);
        Some(body)
    }

    pub fn kobj(&self, at: u64) -> Option<&Thing> {
        self.ke().things.get(&at)
    }

    pub fn thing_text(&self, at: u64) -> Option<String> {
        Some(match self.kobj(at)? {
            Thing::Ob(id) => self.objs.get(*id).map_or("a deleted object".into(), |o| self.describe(o)),
            Thing::Process(p) => format!("process {} {p}", self.process_name(*p)),
            Thing::Thread(t) => format!("thread {t}"),
            Thing::Driver(i) => format!("driver {}", self.ke().drivers.get(*i as usize).map_or("", |d| &d.name)),
            Thing::Device(_) => format!("device {}", self.device_name(at)),
            Thing::File(id) => match self.ob(*id) {
                Some(Ob::File(f)) => format!("file {}", f.path),
                _ => "a file object".into(),
            },
            Thing::Type(n) => format!("the type {}", self.type_name(*n).unwrap_or("?")),
            Thing::Made(name, ..) => format!("an object {name}"),
            Thing::Callback(n) => format!("callback {n}"),
            Thing::Other(n) => n.to_string(),
        })
    }

    pub fn show_object(&mut self, m: &mut Machine, id: u32) -> Option<u64> {
        if let Some(at) = self.ke().shown.get(&id) {
            return Some(*at);
        }
        let o = self.objs.get(id)?.clone();
        let kind = o.kind.type_name();
        let at = match &o.kind {
            Ob::Process(p) => return self.ke().procs.get(p).copied(),
            Ob::Thread(t) => return self.ke().sides.get(t).map(|s| s.ethread).filter(|e| *e != 0),
            Ob::File(f) if matches!(f.body, crate::windows::file::Body::Own(_)) => {
                return self.show_file(m, id, &f.clone())
            }
            Ob::File(f) => self.show_file(m, id, &f.clone())?,
            Ob::Event { auto, set } => {
                let (auto, set) = (*auto, *set);
                let at = self.named_object(m, "Event", 0x18, &o, id)?;
                let b = Bytes::new().u8(auto as u8).u8(0).u8(6).u8(0).u32(set as u32).u64(at + 8).u64(at + 8).0;
                m.cpu.poke(at, &b);
                at
            }
            Ob::Semaphore { count, max } => {
                let (count, max) = (*count, *max);
                let at = self.named_object(m, "Semaphore", 0x20, &o, id)?;
                m.cpu.poke(
                    at,
                    &Bytes::new().u8(5).u8(0).u8(8).u8(0).u32(count as u32).u64(at + 8).u64(at + 8).u32(max as u32).0,
                );
                at
            }
            Ob::Mutant { count, .. } => {
                let count = *count;
                let at = self.named_object(m, "Mutant", 0x38, &o, id)?;
                m.cpu.poke(at, &Bytes::new().u8(2).u8(0).u8(14).u8(0).u32(count as u32).u64(at + 8).u64(at + 8).0);
                at
            }
            Ob::Made(at) => return Some(*at),
            Ob::Device(crate::windows::file::Dev::Own(n)) => return self.ke().io.devices.get(n).map(|d| d.at),
            Ob::Token(t) => {
                let t = t.clone();
                self.show_token(m, id, &t)?
            }
            _ => {
                let at = self.new_veil(
                    m,
                    &format!("{kind} object"),
                    &format!("({})", self.describe(&o)),
                    0x200,
                    HEAD as u32,
                );
                let nr = *self.ke().types.names.get(kind)?;
                self.head(m, at, nr, 1, 0, 0);
                Arc::make_mut(&mut self.k().things).insert(at, Thing::Ob(id));
                at
            }
        };
        self.hold(id);
        Arc::make_mut(&mut self.k().shown).insert(id, at);
        Some(at)
    }

    fn named_object(
        &mut self,
        m: &mut Machine,
        kind: &str,
        size: u64,
        o: &crate::windows::obj::Obj,
        id: u32,
    ) -> Option<u64> {
        let name = (!o.name.is_empty()).then(|| o.name.to_string());
        self.new_object(m, kind, size, name.as_deref().map(|n| (0, n)), Thing::Ob(id))
    }

    pub fn show_state(&mut self, m: &mut Machine, id: u32) {
        let Some(at) = self.ke.as_ref().and_then(|k| k.shown.get(&id)).copied() else { return };
        let v = match self.ob(id) {
            Some(Ob::Event { set, .. }) => *set as u32,
            Some(Ob::Semaphore { count, .. }) => *count as u32,
            Some(Ob::Mutant { count, .. }) => *count as u32,
            _ => return,
        };
        m.cpu.poke(at + 4, &v.to_le_bytes());
    }

    pub fn refs(&self, m: &Machine, at: u64) -> i64 {
        peek_n(m, at - HEAD, 8) as i64
    }

    pub fn add_ref(&mut self, m: &mut Machine, at: u64, n: i64) -> i64 {
        let v = self.refs(m, at).wrapping_add(n);
        self.put64(m, at - HEAD, v as u64);
        v
    }

    pub fn deref(&mut self, m: &mut Machine, at: u64) -> i64 {
        let v = self.add_ref(m, at, -1);
        if v <= 0 {
            self.object_dies(m, at)
        }
        if self.ke().misc.kept.contains(&at) && self.kobj(at).is_some_and(|x| v <= ps::pointers(x)) {
            self.k().misc.kept.remove(&at);
            if let Some(id) = self.number_of(at) {
                self.unref(m, id)
            }
        }
        v
    }

    pub fn is_held_by_driver(&mut self, m: &Machine, id: u32) -> bool {
        let Some(k) = &self.ke else { return false };
        let at = match self.ob(id) {
            Some(Ob::Process(p)) => k
                .procs
                .get(p)
                .copied()
                .or_else(|| k.things.iter().rev().find(|(_, t)| **t == Thing::Process(*p)).map(|t| *t.0)),
            Some(Ob::Thread(t)) => k.sides.get(t).map(|s| s.ethread).filter(|e| *e != 0),
            _ => None,
        };
        let Some(at) = at.filter(|at| {
            self.kobj(*at).is_some_and(|x| self.refs(m, *at) > ps::pointers(x)) && self.number_of(*at) == Some(id)
        }) else {
            return false;
        };
        if self.k().misc.kept.insert(at) {
            self.hold(id)
        }
        true
    }

    fn object_dies(&mut self, m: &mut Machine, at: u64) {
        match self.kobj(at).cloned() {
            Some(Thing::Ob(id)) if self.ke().shown.get(&id) == Some(&at) => {
                Arc::make_mut(&mut self.k().shown).remove(&id);
                self.k().misc.let_go.remove(&id);
                self.free_body(m, at);
                if let Some(o) = self.objs.get(id).filter(|o| o.handles == 0) {
                    if let Ob::Plain(k @ (txn::TM | txn::RM | txn::EN)) = o.kind {
                        self.managed_closed(m, id, k)
                    }
                }
                self.unref(m, id)
            }
            Some(Thing::Device(_)) => self.device_dies(m, at),
            Some(Thing::File(_)) => self.file_dies(m, at),
            Some(Thing::Made(..)) => {
                let kind = self.kind_at(m, at).and_then(|n| self.ke().types.at.get(&n)).copied().unwrap_or(0);
                let f = if kind == 0 {
                    0
                } else {
                    self.kget(m, kind, "_OBJECT_TYPE", "TypeInfo.DeleteProcedure").unwrap_or(0)
                };
                match f {
                    0 => self.free_body(m, at),
                    _ => {
                        if self.k().misc.dying.insert(at) {
                            self.tell_drivers(m, news::Fact::Dies { at, func: f })
                        }
                    }
                }
            }
            _ => {}
        }
    }

    pub fn free_body(&mut self, m: &mut Machine, at: u64) {
        Arc::make_mut(&mut self.k().things).remove(&at);
        self.k().misc.dying.remove(&at);
        let before = if peek_n(m, at - HEAD + 0x1a, 1) & 2 != 0 { NAME + HEAD } else { HEAD };
        if self.piece_of(at - before).is_some_and(|p| p.0 == at - before) {
            self.free_pool(m, at - before);
        } else {
            self.free_veil(at)
        }
    }

    /// All handles together count as one reference to the object that a driver sees.
    pub fn handles_gone(&mut self, m: &mut Machine, id: u32) {
        let Some(at) = self.ke.as_ref().and_then(|k| k.shown.get(&id)).copied() else { return };
        if !matches!(self.ob(id), Some(Ob::Token(_))) && self.k().misc.let_go.insert(id) {
            self.deref(m, at);
        }
    }

    /// The process whose handles apply, taking KeStackAttachProcess into account. Processes that are
    /// only listed have no table, the system keeps their handles.
    pub fn holder(&self, m: &Machine) -> u32 {
        match self.away_in(m) {
            Some(p) if self.procs.contains_key(&p) => p,
            Some(_) => SYSTEM,
            None => m.pid(),
        }
    }

    pub fn away_in(&self, m: &Machine) -> Option<u32> {
        let away = self.ke.as_ref().and_then(|k| k.sides.get(&m.tid())).is_some_and(|s| !s.attached.is_empty());
        (away && Self::in_kernel(m)).then(|| m.thread().space)
    }

    /// Handles with the highest bit set belong to the system.
    pub fn driver_handle(&self, m: &Machine, h: u64) -> Result<Handle, Out> {
        self.handle(m, h)
    }

    pub fn give_handle(&mut self, m: &Machine, id: u32, access: u32, kernel: bool) -> u64 {
        let pid = if kernel { SYSTEM } else { self.holder(m) };
        let kind = self.ob(id).map_or("", |o| o.type_name());
        let h = self
            .add_handle(pid, Handle { obj: id, access: kinds::rights(kind, access), inherit: false, protect: false });
        if kernel {
            h | 0xffff_ffff_8000_0000
        } else {
            h
        }
    }

    pub fn number_of(&self, at: u64) -> Option<u32> {
        match self.kobj(at)? {
            Thing::Ob(id) | Thing::File(id) => Some(*id).filter(|id| *id != 0),
            Thing::Process(p) => self.procs.get(p).map(|p| p.obj),
            Thing::Thread(t) => self.tasks.get(t).map(|t| t.obj),
            _ => None,
        }
    }
}

fn key_of(kind: &str) -> [u8; 4] {
    *match kind {
        "Process" => b"Proc",
        "Thread" => b"Thre",
        "File" => b"File",
        "Driver" => b"Driv",
        "Device" => b"Devi",
        "Event" => b"Even",
        "Semaphore" => b"Sema",
        "Mutant" => b"Muta",
        "Token" => b"Toke",
        "Section" => b"Sect",
        "Key" => b"Key ",
        "Type" => b"ObjT",
        "Directory" => b"Dire",
        "SymbolicLink" => b"Symb",
        "Callback" => b"Call",
        "Timer" => b"Time",
        _ => b"Obje",
    }
}

fn procedures(kind: &str) -> &'static [(&'static str, &'static str)] {
    match kind {
        "Process" => &[
            ("OpenProcedure", "PspProcessOpen"),
            ("CloseProcedure", "PspProcessClose"),
            ("DeleteProcedure", "PspProcessDelete"),
            ("SecurityProcedure", "SeDefaultObjectMethod"),
        ],
        "Thread" => &[
            ("OpenProcedure", "PspThreadOpen"),
            ("DeleteProcedure", "PspThreadDelete"),
            ("SecurityProcedure", "SeDefaultObjectMethod"),
        ],
        "File" => &[
            ("CloseProcedure", "IopCloseFile"),
            ("DeleteProcedure", "IopDeleteFile"),
            ("ParseProcedure", "IopParseFile"),
            ("SecurityProcedure", "IopGetSetSecurityObject"),
            ("QueryNameProcedure", "IopQueryName"),
        ],
        "Device" => &[
            ("DeleteProcedure", "IopDeleteDevice"),
            ("ParseProcedure", "IopParseDevice"),
            ("SecurityProcedure", "IopGetSetSecurityObject"),
        ],
        "Driver" => &[("DeleteProcedure", "IopDeleteDriver"), ("SecurityProcedure", "SeDefaultObjectMethod")],
        "Key" => &[
            ("CloseProcedure", "CmpCloseKeyObject"),
            ("DeleteProcedure", "CmpDeleteKeyObject"),
            ("ParseProcedure", "CmpParseKey"),
            ("SecurityProcedure", "CmpSecurityMethod"),
            ("QueryNameProcedure", "CmpQueryKeyName"),
        ],
        "Section" => &[
            ("OpenProcedure", "MiSectionOpen"),
            ("CloseProcedure", "MiSectionClose"),
            ("DeleteProcedure", "MiSectionDelete"),
            ("SecurityProcedure", "SeDefaultObjectMethod"),
        ],
        "Token" => &[("DeleteProcedure", "SepTokenDeleteMethod"), ("SecurityProcedure", "SeDefaultObjectMethod")],
        "Directory" => &[
            ("CloseProcedure", "ObpCloseDirectoryObject"),
            ("DeleteProcedure", "ObpDeleteDirectoryObject"),
            ("SecurityProcedure", "SeDefaultObjectMethod"),
        ],
        "SymbolicLink" => &[
            ("DeleteProcedure", "ObpDeleteSymbolicLink"),
            ("ParseProcedure", "ObpParseSymbolicLinkEx"),
            ("SecurityProcedure", "SeDefaultObjectMethod"),
        ],
        _ => &[("SecurityProcedure", "SeDefaultObjectMethod")],
    }
}

pub const ROWS: Rows = &[
    ("ObfReferenceObject", |w, m, a| known(w, a[0]).map(|_| w.add_ref(m, a[0], 1) as u64)),
    ("ObfReferenceObjectWithTag", |w, m, a| known(w, a[0]).map(|_| w.add_ref(m, a[0], 1) as u64)),
    ("ObfDereferenceObject", give_back),
    ("ObfDereferenceObjectWithTag", give_back),
    ("ObDereferenceObjectDeferDelete", give_back),
    ("ObDereferenceObjectDeferDeleteWithTag", give_back),
    ("ObReferenceObjectExWithTag", |w, m, a| known(w, a[0]).map(|_| w.add_ref(m, a[0], a[1] as u32 as i64) as u64)),
    ("ObDereferenceObjectExWithTag", |w, m, a| {
        known(w, a[0])?;
        let n = (a[1] as u32 as i64).max(1).min(w.refs(m, a[0]).max(0) + 1);
        w.add_ref(m, a[0], 1 - n);
        give_back(w, m, a)
    }),
    ("ObReferenceObjectSafe", |w, m, a| {
        known(w, a[0]).map(|_| (w.refs(m, a[0]) > 0 && w.add_ref(m, a[0], 1) > 0) as u64)
    }),
    ("ObReferenceObjectSafeWithTag", |w, m, a| {
        known(w, a[0]).map(|_| (w.refs(m, a[0]) > 0 && w.add_ref(m, a[0], 1) > 0) as u64)
    }),
    ("ObReferenceObjectByPointer", |w, m, a| by_pointer(w, m, a[0], a[2])),
    ("ObReferenceObjectByPointerWithTag", |w, m, a| by_pointer(w, m, a[0], a[2])),
    ("ObReferenceObjectByHandle", |w, m, a| by_handle(w, m, a, a[4], a[5])),
    ("ObReferenceObjectByHandleWithTag", |w, m, a| by_handle(w, m, a, a[5], a[6])),
    ("ObReferenceObjectByName", by_name),
    ("ObOpenObjectByPointer", |w, m, a| open_pointer(w, m, a[0], a[1], a[3], a[5], a[6])),
    ("ObOpenObjectByPointerWithTag", |w, m, a| open_pointer(w, m, a[0], a[1], a[3], a[5], a[7])),
    ("ObCreateObjectType", create_type),
    ("ObCreateObjectTypeEx", |w, m, a| create_type(w, m, &[a[0], a[1], a[2], a[4]])),
    ("ObCreateObject", create_object),
    ("ObCreateObjectEx", create_object),
    ("ObInsertObject", insert_object),
    ("ObInsertObjectEx", |w, m, a| insert_object(w, m, &[a[0], a[1], a[2], a[3], a[5], a[6]])),
    ("ObCloseHandle", |w, m, a| w.close_any(m, a[0])),
    ("ObGetObjectType", |w, m, a| {
        let nr = known(w, a[0]).and_then(|_| w.kind_at(m, a[0]).ok_or(Out::Real))?;
        Ok(w.ke().types.at.get(&nr).copied().unwrap_or(0))
    }),
    ("ObQueryNameString", name_string),
    ("ObMakeTemporaryObject", |w, _, a| {
        if let Some(o) = w.number_of(a[0]).and_then(|id| w.objs.get_mut(id)) {
            o.permanent = false
        }
        Ok(0)
    }),
    ("ObSetHandleAttributes", |w, m, a| w.driver_handle(m, a[0]).map(|_| 0)),
    ("ObIsKernelHandle", |_, _, a| Ok(((a[0] as i64) < 0 && !matches!(a[0] as i64, -6..=-1)) as u64)),
    ("ObRegisterCallbacks", super::misc::object_callbacks),
    ("ObUnRegisterCallbacks", super::misc::object_callbacks_end),
    ("ObGetFilterVersion", |_, _, _| Ok(0x100)),
];

fn known(w: &Windows, at: u64) -> Result<(), Out> {
    if w.kobj(at).is_some() {
        Ok(())
    } else {
        unknown(format!("{at:#x} is not an object of the emulated kernel"))
    }
}

fn give_back(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    known(w, a[0])?;
    let n = w.refs(m, a[0]);
    if n <= 0 {
        let kind = w.kind_at(m, a[0]).and_then(|n| w.ke().types.at.get(&n)).copied().unwrap_or(0);
        return w.break_down(
            m,
            0x18,
            [kind, a[0], 2, (n - 1) as u64],
            "it dereferences an object more often than it was referenced",
        );
    }
    Ok(w.deref(m, a[0]) as u64)
}

fn by_pointer(w: &mut Windows, m: &mut Machine, at: u64, kind: u64) -> Ans {
    known(w, at)?;
    let nr = w.kind_at(m, at).unwrap_or(0);
    if kind != 0 && w.ke().types.at.get(&nr) != Some(&kind) {
        return Err(Out::St(st::OBJECT_TYPE_MISMATCH));
    }
    w.add_ref(m, at, 1);
    Ok(0)
}

fn by_handle(w: &mut Windows, m: &mut Machine, a: &[u64], to: u64, info: u64) -> Ans {
    let (h, access, kind, mode) = (a[0], a[1] as u32, a[2], a[3] as u8);
    m.cpu.poke(to, &[0; 8]);
    let e = w.driver_handle(m, h)?;
    let is = match w.ob(e.obj) {
        Some(Ob::Made(at)) => w.kind_at(m, *at).and_then(|n| w.ke().types.at.get(&n)).copied().unwrap_or(0),
        o => w.type_at(o.map_or("", |o| o.type_name())),
    };
    if kind != 0 && is != kind {
        return Err(Out::St(st::OBJECT_TYPE_MISMATCH));
    }
    if mode != 0 && e.access & access != access {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let at = w.show_object(m, e.obj).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    if w.k().misc.let_go.remove(&e.obj) {
        w.add_ref(m, at, 1);
    }
    w.add_ref(m, at, 1);
    m.cpu.poke(to, &at.to_le_bytes());
    if info != 0 {
        m.cpu.poke(info, &Bytes::new().u32(e.inherit as u32 * 2 | e.protect as u32).u32(e.access).0);
    }
    Ok(0)
}

fn by_name(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let name = text(m, a[0])?;
    let there = match (w.driver_by_path(&name), name.strip_prefix(r"\Driver\").or(name.strip_prefix(r"\FileSystem\"))) {
        (Some(at), _) => Some(at),
        (None, Some(n)) => w.standing_driver(m, n),
        _ => None,
    };
    let at = match there {
        Some(at) => at,
        None => match w.walk(0, &name, true)? {
            Walk::Is(id) => w.show_object(m, id).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?,
            Walk::Device(..) => match w.device_by_path(&name) {
                Some(at) => at,
                None => w.played_device(m, &name)?,
            },
            Walk::Free(..) => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
        },
    };
    let nr = w.kind_at(m, at).unwrap_or(0);
    if a[4] != 0 && w.ke().types.at.get(&nr) != Some(&a[4]) {
        return Err(Out::St(st::OBJECT_TYPE_MISMATCH));
    }
    w.add_ref(m, at, 1);
    m.cpu.poke(a[7], &at.to_le_bytes());
    Ok(0)
}

fn open_pointer(w: &mut Windows, m: &mut Machine, at: u64, flags: u64, access: u64, mode: u64, to: u64) -> Ans {
    let _ = mode;
    known(w, at)?;
    let had = w.number_of(at).is_some() || w.ke().ob.contains_key(&at);
    let Some(id) = w.object_number(m, at) else {
        return unknown(format!("opening a handle to {} is not supported", w.thing_text(at).unwrap_or_default()));
    };
    if !had && matches!(w.ob(id), Some(Ob::Made(_))) {
        w.add_ref(m, at, 1);
    }
    let h = w.give_handle(m, id, if access == 0 { 0x1f_0000 } else { access as u32 }, flags & 0x200 != 0);
    if w.k().misc.let_go.remove(&id) {
        w.add_ref(m, at, 1);
        if matches!(w.ob(id), Some(Ob::File(f)) if matches!(f.body, crate::windows::file::Body::Own(_))) {
            w.unref(m, id)
        }
    }
    m.cpu.poke(to, &h.to_le_bytes());
    Ok(0)
}

fn create_type(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let name = text(m, a[0])?;
    let len = peek_n(m, a[1], 2);
    if name.is_empty() || !(0x70..=0x100).contains(&len) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    // types that exist only once a Windows driver has created them
    const LATER: &[&str] = &["Filter", "Pcw", "Dxgk", "NdisCm"];
    let there = w.ke().types.names.get(&*name).copied();
    if there.is_some() && (!LATER.iter().any(|l| name.starts_with(l)) || w.ke().types.made.contains(&name)) {
        return Err(Out::St(st::OBJECT_NAME_COLLISION));
    }
    let nr = there.unwrap_or(w.ke().types.at.keys().max().map_or(2, |n| n + 1));
    if nr > 250 {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let at = w.new_type(m, nr, &name);
    let mut b = vec![0; len.min(0x78) as usize];
    m.cpu.peek(a[1], &mut b);
    if let Some(f) = w.off("_OBJECT_TYPE", "TypeInfo") {
        w.put(m, at + f.at as u64, &b)
    }
    let t = Arc::make_mut(&mut w.k().types);
    t.at.insert(nr, at);
    t.names.insert(name.as_str().into(), nr);
    t.made.insert(name);
    Arc::make_mut(&mut w.k().things).insert(at, Thing::Type(nr));
    if let Some(table) = w.symbol("ObTypeIndexTable") {
        w.put64(m, table + nr as u64 * 8, at)
    }
    m.cpu.poke(a[3], &at.to_le_bytes());
    Ok(0)
}

fn create_object(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let Some(Thing::Type(nr)) = w.kobj(a[1]).cloned() else { return unknown("creating an object of an unknown type") };
    let at = attr(m, a[2])?;
    let size = a[5] as u32 as u64;
    if size > 1 << 24 {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let name = at.name.unwrap_or_default();
    let short = name.rsplit('\\').next().unwrap_or("").to_string();
    let kind = w.type_name(nr).unwrap_or("").to_string();
    let to = w
        .new_object(
            m,
            &kind,
            size.max(16),
            (!short.is_empty()).then_some((0, short.as_str())),
            Thing::Made(name.as_str().into(), at.root, at.flags),
        )
        .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(a[8], &to.to_le_bytes());
    Ok(0)
}

fn insert_object(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let at = a[0];
    let Some(Thing::Made(name, root, flags)) = w.kobj(at).cloned() else {
        return unknown("inserting an object that no driver has created");
    };
    let fail = |w: &mut Windows, m: &mut Machine, s: u32| {
        w.deref(m, at);
        Err(Out::St(s))
    };
    let mut place = None;
    if !name.is_empty() {
        let root = if root == 0 { 0 } else { w.handle(m, root as u64)?.obj };
        if let Ok(Walk::Is(id)) = w.walk(root, &name, true) {
            if root == 0
                && id < w.ke().misc.system_objs
                && matches!(w.ob(id), Some(Ob::Plain(_)))
                && w.drop_name(m, &name)
            {
                m.note(format!("the driver replaces the system object {name}"), Sure::Partial)
            }
        }
        match w.walk(root, &name, true) {
            Ok(Walk::Free(dir, last)) => place = Some((dir, last)),
            Ok(_) => return fail(w, m, st::OBJECT_NAME_COLLISION),
            Err(Out::St(s)) => return fail(w, m, s),
            Err(e) => return Err(e),
        }
    }
    if place.is_some() || a[5] != 0 {
        let had = w.ke().ob.contains_key(&at);
        let id = w.object_number(m, at).ok_or(Out::Real)?;
        if !had {
            w.add_ref(m, at, 1);
        }
        if let Some((dir, last)) = place {
            w.enter(dir, &last, id);
            if flags & 0x10 != 0 {
                w.objs.get_mut(id).unwrap().permanent = true
            }
        }
        if a[5] != 0 {
            let h = w.give_handle(m, id, a[2] as u32, flags & 0x200 != 0);
            m.cpu.poke(a[5], &h.to_le_bytes());
        }
    }
    if a[3] as u32 != 0 {
        w.add_ref(m, at, a[3] as u32 as i64);
        if a[4] != 0 {
            m.cpu.poke(a[4], &at.to_le_bytes());
        }
    }
    if a[5] != 0 {
        w.deref(m, at);
    }
    Ok(0)
}

fn name_string(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    known(w, a[0])?;
    let name = w.object_path(m, a[0]);
    let t = to_wide(&name);
    let need = if t.is_empty() { 16 } else { 16 + t.len() as u64 + 2 };
    m.cpu.poke(a[3], &(need as u32).to_le_bytes());
    if (a[2] as u32 as u64) < need {
        return Err(Out::St(if (a[2] as u32) < 16 { st::INFO_LENGTH_MISMATCH } else { st::INFO_LENGTH_MISMATCH }));
    }
    let b = match t.len() {
        0 => vec![0; 16],
        n => Bytes::new().u16(n as u16).u16((n as u16).saturating_add(2)).u32(0).u64(a[1] + 16).raw(&t).u16(0).0,
    };
    m.cpu.poke(a[1], &b);
    Ok(0)
}

impl Windows {
    pub fn object_path(&self, m: &Machine, at: u64) -> String {
        match self.kobj(at) {
            Some(Thing::Ob(id)) => match self.ob(*id) {
                Some(Ob::File(f)) => f.nt.to_string(),
                Some(Ob::Key(k)) => self.reg.path(*k),
                _ => self.full_path(*id),
            },
            Some(Thing::File(id)) => match self.ob(*id) {
                Some(Ob::File(f)) => f.nt.to_string(),
                _ => format!("{}{}", self.device_path_at(peek_n(m, at + 8, 8)), super::cm::unicode(m, at + 0x58)),
            },
            Some(Thing::Driver(i)) => {
                self.ke().drivers.get(*i as usize).map_or(String::new(), |d| format!(r"\Driver\{}", d.name))
            }
            Some(Thing::Device(_)) => self.device_path_at(at),
            Some(Thing::Made(name, ..)) => name.to_string(),
            _ => String::new(),
        }
    }

    pub fn close_any(&mut self, m: &mut Machine, h: u64) -> Ans {
        let (pid, n) = if (h as i64) < 0 { (SYSTEM, h as u32 & 0x7fff_ffff) } else { (self.holder(m), h as u32) };
        self.close_in(m, pid, n).map(|s| s as u64)
    }
}
