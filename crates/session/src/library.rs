//! `trace library`: the calls a program makes into Windows or the C library, with names, flags and
//! results. `trace expects`: what the program does with each of those results.

use crate::expr;
use crate::fold::{different, folded};
use crate::known::{Area, Call, Reader};
use crate::labels::{Id, Row, Source, Use, CALLS, PLACES};
use crate::names::{Names, Own};
use crate::origin::{compared, quoted, value_text, Follow};
use crate::runtime::{start_up, Made};
use crate::say::{count, short, some, Reply};
use crate::session::{Res, Session};
use crate::survey::{Survey, Wish};
use crate::timeline::Moment;
use crate::trace::Raw;
use pretend_core::arch::Arch;
use pretend_core::cpu::Seen;
use pretend_core::interp::Observer;
use pretend_core::ir::Flow as Way;
use pretend_core::zones::Trail;
use pretend_core::Cpu;
use pretend_os::event::What;
use pretend_os::machine::{Flow, Machine, Watcher};
use pretend_os::net::glob;
use pretend_os::world::TSC_PER_NS;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const HOUSEKEEPING: &str = " EnterCriticalSection LeaveCriticalSection TryEnterCriticalSection InitializeCriticalSection InitializeCriticalSectionEx InitializeCriticalSectionAndSpinCount DeleteCriticalSection AcquireSRWLockExclusive ReleaseSRWLockExclusive AcquireSRWLockShared ReleaseSRWLockShared InitializeSListHead InterlockedFlushSList HeapAlloc HeapFree HeapReAlloc HeapSize GetProcessHeap TlsAlloc TlsFree TlsGetValue TlsSetValue FlsAlloc FlsFree FlsGetValue FlsSetValue GetLastError SetLastError EncodePointer DecodePointer malloc free calloc realloc memcpy memmove memset memcpy_s strlen wcslen errno_location ctype_b_loc stack_chk_fail AddRef Release RtlAllocateHeap RtlReAllocateHeap RtlFreeHeap RtlSizeHeap RtlFlsGetValue2 RtlFlsSetValue RtlInterlockedFlushSList SysFreeString VariantInit VariantClear CoTaskMemFree ";

const MOST: usize = 100_000;
/// Results that are followed in each part of a run.
const FOLLOWED: usize = 5_000;
/// How far they are followed beyond the end of their part.
const REACH: u64 = 20_000_000;

struct Item {
    at: u64,
    time: u64,
    end: u64,
    pc: u64,
    site: u64,
    tid: u32,
    known: Option<Call>,
    args: Vec<String>,
    back: Option<(u64, String)>,
    name: String,
    raw: Option<Box<Raw>>,
    letters: Option<(u64, u64)>,
    hops: u8,
    direct: Option<String>,
    own: bool,
}

struct Open {
    sp: u64,
    ret: u64,
    item: Option<usize>,
    hidden: Option<Box<Call>>,
}

/// Zones of code for [`Watch`]. Files have one each, so that a jump from the loader into a library
/// is seen.
const OWN: u16 = 1;
const HOME: u16 = 2;
const STRAY: u16 = 3;
const LIBRARY: u16 = 4;
const ENTRY: u16 = 5;
const FILES: u16 = 6;
/// Blocks after the entry into an unknown function in which a jump may still lead to the real one.
const HOPS: u32 = 64;
/// Instructions of a stub that jumps on to an import.
const STUB: u64 = 3;

fn is_own(zone: u16) -> bool {
    matches!(zone, OWN | HOME)
}

/// Thread and stack pointer at the start, above which the first function has returned, and where it
/// returns to.
#[derive(Clone, Copy)]
pub struct Home {
    tid: u32,
    sp: u64,
    back: u64,
}

impl Home {
    pub fn of(m: &mut Machine) -> Option<Home> {
        if m.cpu.icount == 0 {
            return None;
        }
        let back = expr::return_address(&mut m.cpu)?;
        Some(Home { tid: m.tid(), sp: m.cpu.regs.sp(), back: m.cpu.regs.arch.code_at(back) })
    }
}

/// When the first function returned, and the calls not listed until then.
#[derive(Clone, Copy)]
struct Left {
    at: u64,
    more: u64,
    house: u64,
}

/// How many calls each part of a run has recorded so far.
#[derive(Default)]
pub struct Counts([AtomicUsize; 16]);

/// What a later part of a run saw that may belong to a call from an earlier one.
pub enum Stray {
    Back { tid: u32, pc: u64, sp: u64, at: u64 },
    Enter { tid: u32, sp: u64 },
}

pub struct Watch {
    own: Own,
    knows: u32,
    bits: u32,
    windows: bool,
    managed: bool,
    reader: Reader,
    names: Names,
    show: Vec<String>,
    open: HashMap<u32, Vec<Open>>,
    others: HashMap<u32, Trail>,
    zones: HashMap<u64, u16>,
    dull: HashMap<u64, bool>,
    hops: u32,
    near: bool,
    tid: u32,
    items: Vec<Item>,
    more: u64,
    house: u64,
    home: Option<Home>,
    left: Option<Left>,
    logged: u64,
    /// The clock when the processor counted from 0.
    began: u64,
    script: bool,
    pid: u32,
    files: Vec<(u64, u64)>,
    part: Option<(usize, Arc<Counts>)>,
    /// Threads that were about to enter another zone when the part ended. Later calls of the others
    /// belong to the next part.
    closing: Option<HashSet<u32>>,
    silent: bool,
    strays: Vec<Stray>,
    highest: HashMap<(u32, u64), u64>,
    main: Option<u64>,
    /// Thread and moment when the C runtime called into code of the program.
    lent: Option<(u32, u64)>,
}

pub fn is_housekeeping(name: &str) -> bool {
    HOUSEKEEPING.contains(&format!(" {} ", name.rsplit(['!', '.']).next().unwrap()))
}

pub fn asked(a: &Value) -> Vec<String> {
    let split = |s: &str| s.split(['|', ',']).map(|x| x.trim().to_string()).collect::<Vec<_>>();
    match &a["show"] {
        Value::Array(v) => v.iter().filter_map(|x| x.as_str()).flat_map(split).collect(),
        Value::String(s) => split(s),
        _ => vec![],
    }
}

pub fn wanted(show: &[String], name: &str) -> bool {
    show.is_empty()
        || show.iter().any(|w| {
            if w.contains('*') {
                glob(w, name) || name.rsplit_once('.').is_some_and(|n| glob(w, n.1))
            } else {
                name.to_lowercase().contains(&w.to_lowercase())
            }
        })
}

impl Watch {
    pub fn new(
        m: &mut Machine,
        names: &mut Names,
        show: Vec<String>,
        home: Option<Home>,
        part: Option<(usize, Arc<Counts>)>,
    ) -> Watch {
        let script = Own::script(m);
        let mut w = Watch {
            script: script.is_some(),
            own: script.unwrap_or_else(|| names.own(m)),
            knows: m.sys.modules,
            bits: names.bits(m),
            windows: matches!(m.sys.os, pretend_os::Os::Windows(_)),
            managed: names.is_managed(),
            reader: Reader::new(m, names),
            names: names.clone(),
            show,
            open: HashMap::new(),
            others: HashMap::new(),
            zones: HashMap::new(),
            dull: HashMap::new(),
            hops: 0,
            near: false,
            tid: m.tid(),
            items: vec![],
            more: 0,
            house: 0,
            home,
            left: None,
            logged: m.sys.log.len(),
            began: m.unix().wrapping_sub(m.now()),
            pid: m.pid(),
            files: vec![],
            part,
            closing: None,
            silent: false,
            strays: vec![],
            highest: HashMap::new(),
            main: names.main(m).map(|a| a.0),
            lent: None,
        };
        w.saw();
        w.reader.objects.script = w.script;
        w
    }

    /// The program that a packer unpacked takes over. No file is loaded for that, but from here on
    /// other code belongs to the program.
    pub fn taken_over(&mut self, m: &mut Machine) {
        if !self.script {
            self.own = self.names.own(m);
            self.saw();
            self.reader.loaded(m, &mut self.names);
            self.divide(&mut m.cpu)
        }
    }

    /// Whether parts of a run can be watched on their own.
    pub fn is_divisible(&self) -> bool {
        !self.managed && !self.script && !self.reader.within
    }

    pub fn has_objects(&self) -> bool {
        self.reader.objects.any()
    }

    fn room(&self) -> usize {
        let before = |(k, c): &(usize, Arc<Counts>)| c.0[..*k].iter().map(|n| n.load(Ordering::Relaxed)).sum();
        MOST.saturating_sub(self.part.as_ref().map_or(0, before))
    }

    fn add(&mut self, i: Item) {
        self.items.push(i);
        if let Some((k, c)) = &self.part {
            c.0[*k].store(self.items.len(), Ordering::Relaxed)
        }
    }

    /// Ends the part: from here on only calls that are still open matter.
    pub fn close(&mut self, m: &mut Machine) {
        let crosses = |zone: u16, pc: u64, bits: u32| {
            let next = m.cpu.zones.at(pc, bits);
            zone != 0 && next != 0 && next != zone
        };
        let mut waiting: HashSet<u32> = m
            .sys
            .threads
            .iter()
            .filter(|t| t.id != self.tid && !t.dead)
            .filter(|t| self.others.get(&t.id).is_some_and(|l| crosses(l.zone, t.regs.at(), t.regs.bits)))
            .map(|t| t.id)
            .collect();
        if m.tid() == self.tid && crosses(m.cpu.trail().zone, m.cpu.regs.at(), m.cpu.regs.bits) {
            waiting.insert(self.tid);
        }
        self.closing = Some(waiting)
    }

    pub fn is_settled(&self) -> bool {
        self.closing.as_ref().is_some_and(|c| c.is_empty())
            && self.open.values().flatten().all(|o| o.item.is_none() && o.hidden.is_none())
    }

    fn stray(&mut self, pc: u64, sp: u64, new: impl FnOnce() -> Stray) {
        if self.part.as_ref().is_none_or(|p| p.0 == 0) || self.closing.is_some() {
            return;
        }
        let most = self.highest.entry((self.tid, pc)).or_insert(0);
        if sp > *most {
            *most = sp;
            self.strays.push(new())
        }
    }

    pub fn strays(&mut self) -> Vec<Stray> {
        std::mem::take(&mut self.strays)
    }

    /// The moment at which a call of an earlier part returned.
    pub fn returns(&mut self, x: &Stray) -> Option<u64> {
        match *x {
            Stray::Enter { tid, sp } => {
                let open = self.open.get_mut(&tid)?;
                while open.last().is_some_and(|o| o.sp < sp) {
                    open.pop();
                }
                None
            }
            Stray::Back { tid, pc, sp, at } => {
                self.open.get(&tid)?.iter().any(|o| o.ret == pc && o.sp <= sp).then_some(at)
            }
        }
    }

    pub fn take_back(&mut self, m: &mut Machine, x: &Stray) {
        if let Stray::Back { tid, pc, at, .. } = *x {
            self.reader.system(m);
            self.tid = tid;
            self.back(&mut m.cpu, pc, at)
        }
    }

    pub fn append(&mut self, later: Watch) {
        let first = self.items.len();
        let room = MOST.saturating_sub(first).min(later.items.len());
        if let Some(l) = later.left.filter(|_| self.left.is_none()) {
            let cut = later.items[room..].iter().filter(|i| i.at < l.at).count() as u64;
            self.left = Some(Left { at: l.at, more: self.more + l.more + cut, house: self.house + l.house })
        }
        self.more += later.more + (later.items.len() - room) as u64;
        self.house += later.house;
        self.items.extend(later.items.into_iter().take(room));
        for (tid, open) in later.open {
            let open = open.into_iter().filter(|o| o.item.is_some_and(|i| i < room));
            self.open.entry(tid).or_default().extend(open.map(|o| Open { item: o.item.map(|i| i + first), ..o }))
        }
        for f in later.files {
            if !self.files.contains(&f) {
                self.files.push(f)
            }
        }
        self.reader = later.reader
    }

    pub fn start(&mut self, c: &mut Cpu) {
        c.zones.off = false;
        c.change_trail(Trail::default());
        self.divide(c)
    }

    pub fn stop(&mut self, c: &mut Cpu) {
        c.zones.off = false;
        c.set_zones(None)
    }

    fn divide(&mut self, c: &mut Cpu) {
        for r in self.own.others() {
            let new = FILES.saturating_add(self.zones.len() as u16);
            self.zones.entry(r.0).or_insert(new);
        }
        let files: Vec<(u64, u64, u16)> = self.own.others().iter().map(|r| (r.0, r.1, self.zones[&r.0])).collect();
        let entries: HashSet<u64> = if self.reader.within {
            self.reader.entries().filter(|a| !self.own.is_other(*a)).collect()
        } else {
            HashSet::new()
        };
        let (own, home, bits) = (self.own.clone(), self.home.map(|h| h.back), self.bits);
        c.set_zones(Some(Arc::new(move |at, b| {
            if b != bits {
                return 0;
            }
            if Some(at) == home {
                return HOME;
            }
            if own.has(at) {
                return OWN;
            }
            if entries.contains(&at) {
                return ENTRY;
            }
            let i = files.partition_point(|r| r.0 <= at);
            match files.get(i.wrapping_sub(1)).filter(|r| at < r.1) {
                Some(r) => r.2,
                None if own.is_inside(at) => LIBRARY,
                None => STRAY,
            }
        })))
    }

    /// Whether every block matters for now, and not only those that enter another zone.
    fn attend(&mut self, own: bool) {
        self.near = match own {
            true => self.reader.within && self.open.get(&self.tid).is_some_and(|o| !o.is_empty()),
            false => self.hops > 0,
        }
    }

    fn is_dull(&mut self, at: u64) -> bool {
        let known = |r: &Reader| {
            r.name_of(at).is_some_and(|n| HOUSEKEEPING.contains(&format!(" {} ", n.rsplit('.').next().unwrap())))
        };
        self.show.is_empty() && !self.script && *self.dull.entry(at).or_insert_with(|| known(&self.reader))
    }

    fn saw(&mut self) {
        for r in self.own.others() {
            if !self.files.contains(r) {
                self.files.push(*r)
            }
        }
    }

    fn enter(&mut self, c: &mut Cpu, from: u64, way: Way, at: u64) {
        let pc = c.regs.at();
        let Some(ret) = expr::return_address(c).map(|r| c.regs.arch.code_at(r)) else { return };
        let sp = c.regs.sp();
        let open = self.open.entry(self.tid).or_default();
        while open.last().is_some_and(|o| o.sp < sp) || open.len() > 10_000 {
            open.pop();
        }
        if self.silent {
            open.push(Open { sp, ret, item: None, hidden: None });
            return;
        }
        if open.is_empty() {
            let tid = self.tid;
            self.stray(0, sp, || Stray::Enter { tid, sp })
        }
        let open = self.open.entry(self.tid).or_default();
        let items = &self.items;
        if self.reader.within && open.iter().any(|o| o.item.is_some_and(|i| items[i].known.is_some())) {
            return;
        }
        if self.is_dull(pc) {
            self.house += 1;
            self.reader.failed = 0;
            self.open.entry(self.tid).or_default().push(Open { sp, ret, item: None, hidden: None });
            return;
        }
        let known = self.reader.enter(c);
        if known.is_none() {
            self.hops = HOPS
        }
        let fits = match &known {
            Some(k) => wanted(&self.show, &k.name()),
            None => self.managed || self.show.is_empty(),
        };
        let house = fits
            && self.show.is_empty()
            && known.as_ref().map_or(self.script, |k| match self.script {
                true => {
                    k.said.is_none()
                        && (!["CoCreateInstance", "CoGetClassObject", "CoGetObject", "MkParseDisplayName"]
                            .iter()
                            .any(|n| k.f.name.starts_with(n))
                            || k.args.iter().any(|a| {
                                a == "riid=ISystemDebugEventFire"
                                    || a.starts_with("rclsid=JScript")
                                    || a.starts_with("rclsid=VBScript")
                            }))
                }
                false => HOUSEKEEPING.contains(&format!(" {} ", k.f.name.rsplit('.').next().unwrap())),
            });
        self.house += house as u64;
        let fits = fits && !house;
        let item = (fits && self.items.len() < self.room()).then_some(self.items.len());
        let mut hidden = None;
        if item.is_some() {
            let args = if known.is_some() { vec![] } else { (0..3).map(|i| value(c, self.windows, i)).collect() };
            let site = if way == Way::Call { from } else { ret };
            let raw = (self.managed && known.is_none()).then(|| Raw::read(c));
            self.add(Item {
                at,
                time: self.began.wrapping_add(c.tsc() / TSC_PER_NS),
                end: 0,
                pc,
                site,
                tid: self.tid,
                known,
                args,
                back: None,
                name: String::new(),
                raw,
                letters: None,
                hops: 0,
                own: false,
                direct: None,
            })
        } else {
            self.more += fits as u64;
            hidden = known.filter(|k| k.f.gives_objects()).map(Box::new)
        }
        self.open.entry(self.tid).or_default().push(Open { sp, ret, item, hidden })
    }

    fn back(&mut self, c: &mut Cpu, pc: u64, at: u64) {
        let sp = c.regs.sp();
        let tid = self.tid;
        let open = self.open.entry(tid).or_default();
        if let Some(o) = open.last().filter(|o| self.managed && o.sp == sp && o.ret != pc) {
            if let Some(i) = o.item {
                self.items[i].own = true
            }
            open.pop();
            return;
        }
        let Some(k) = open.iter().rposition(|o| o.ret == pc && o.sp <= sp) else {
            return self.stray(pc, sp, || Stray::Back { tid, pc, sp, at });
        };
        let item = open[k].item;
        if let Some(mut k) = open[k].hidden.take() {
            self.reader.leave(c, &mut k)
        }
        open.truncate(k);
        let Some(i) = item.map(|i| &mut self.items[i]) else { return };
        i.end = at;
        match &mut i.known {
            Some(k) => {
                self.reader.leave(c, k);
                i.back = k.back.clone()
            }
            None => {
                let v = c.regs.result();
                i.back = Some((v, format!(" = {}", value_text(c, v))));
                if let Some(r) = &mut i.raw {
                    r.gave(c, v);
                    i.letters = letters(c, v)
                }
            }
        }
    }
}

fn letters(c: &mut Cpu, v: u64) -> Option<(u64, u64)> {
    crate::origin::managed_string(c, v)?;
    let w = c.regs.word() as u64;
    Some((v + w + 4, 2 * expr::peek_n(c, v + w, 4)?.min(1 << 16)))
}

fn value(c: &mut Cpu, windows: bool, i: usize) -> String {
    let v = expr::arg_in(c, windows, (0, 0), i).unwrap_or(0);
    value_text(c, v)
}

impl Observer for Watch {
    const OPS: bool = false;
    const BORDERS: bool = true;
    fn near(&self) -> bool {
        self.near
    }

    fn crossed(&mut self, c: &mut Cpu, was: u16, now: u16) -> bool {
        let gone = self.home.is_some_and(|h| h.tid == self.tid && c.regs.sp() > h.sp);
        if gone && self.left.is_none() && self.closing.is_none() {
            self.left = Some(Left { at: c.icount, more: self.more, house: self.house })
        }
        self.silent = self.closing.as_mut().is_some_and(|c| !c.remove(&self.tid));
        let t = c.trail();
        let (way, from, now) = (t.flow(), c.regs.arch.code_at(t.pc), is_own(now));
        self.hops = if matches!(way, Way::Call | Way::Ret) { 0 } else { self.hops.saturating_sub(1) };
        // packers leave stubs that jump on to an import, and the C runtime also calls through them
        let lent = self.lent.take().filter(|l| l.0 == self.tid && c.icount - l.1 <= STUB);
        if lent.is_some() && way == Way::Jump && is_own(was) && !now {
            return false;
        }
        if was == LIBRARY && now && way == Way::Call && self.main != Some(c.regs.at()) {
            self.lent = Some((self.tid, c.icount))
        }
        self.step(c, is_own(was), now, way, from);
        self.attend(now);
        false
    }
}

impl Watch {
    fn step(&mut self, c: &mut Cpu, was: bool, now: bool, way: Way, from: u64) {
        let pc = c.regs.at();
        match (was, now) {
            (true, false) if way != Way::Ret || self.reader.knows(pc) => self.enter(c, from, way, c.icount),
            (false, true) => self.back(c, pc, c.icount),
            (true, true) if self.reader.within && way != Way::Call => self.back(c, pc, c.icount),
            // the last call of a function can be a jump, which returns to the caller of that function
            (false, false) if way == Way::Ret => {
                if self.open.get(&self.tid).and_then(|o| o.last()).is_some_and(|o| o.ret == pc) {
                    self.back(c, pc, c.icount)
                }
            }
            // helpers of .NET jump on to the method after compiling it
            (false, false) if self.managed => {
                let sp = c.regs.sp();
                let top = self.open.get(&self.tid).and_then(|o| o.last()).filter(|o| o.sp == sp).and_then(|o| o.item);
                if let Some(i) = top
                    .map(|i| &mut self.items[i])
                    .filter(|i| way == Way::Jump && i.known.is_none() && i.hops < 8 && pc.abs_diff(i.pc) > 256)
                {
                    (i.pc, i.hops, i.raw) = (pc, i.hops + 1, Some(Raw::read(c)))
                } else if self.reader.knows(pc) && way == Way::Call && !self.own.is_other(from) {
                    self.enter(c, from, way, c.icount)
                }
            }
            // the loader resolves a function on its first call and jumps on to it
            (false, false) if way == Way::Jump && self.reader.knows(pc) => {
                let sp = c.regs.sp();
                let open = self.open.get_mut(&self.tid).and_then(|o| o.last());
                if let Some(o) = open.filter(|o| o.sp == sp && o.item.is_none_or(|i| self.items[i].known.is_none())) {
                    let (ret, item) = (o.ret, o.item);
                    if expr::return_address(c).map(|r| c.regs.arch.code_at(r)) != Some(ret) {
                        return;
                    }
                    self.open.get_mut(&self.tid).map(|o| o.pop());
                    if item.is_some_and(|i| i + 1 == self.items.len()) {
                        self.items.pop();
                    }
                    self.enter(c, from, way, c.icount)
                }
            }
            _ => {}
        }
    }
}

impl Watcher for Watch {
    const SEES: bool = false;
    fn system(&mut self, m: &mut Machine, _: &[Seen], _: &[Flow]) {
        m.cpu.zones.off = m.pid() != self.pid;
        if m.cpu.zones.off {
            return;
        }
        if self.knows != m.sys.modules {
            self.knows = m.sys.modules;
            match self.script {
                true => self.own = Own::script(m).unwrap_or_default(),
                false => self.own.loaded(m),
            }
            self.saw();
            self.reader.loaded(m, &mut self.names);
            self.divide(&mut m.cpu)
        }
        self.reader.system(m);
        let gave = m.cpu.regs.result() as i64;
        if !self.windows && (-4095..0).contains(&gave) {
            self.reader.failed = -gave as u32
        }
        let last = m.cpu.trail();
        let direct = is_own(last.zone).then(|| m.cpu.regs.arch.code_at(last.pc));
        for e in m.sys.log.since(self.logged) {
            if let (Some(pc), What::Call { name, .. }) = (direct, &e.what) {
                if self.closing.is_none()
                    && wanted(&self.show, name)
                    && e.thread == self.tid
                    && self.items.len() < self.room()
                {
                    let line = crate::calls::line(e, &mut |a| format!("{a:#x}"));
                    let back = Some((m.cpu.regs.result(), String::new()));
                    self.add(Item {
                        at: e.at,
                        time: e.time,
                        end: m.cpu.icount,
                        pc,
                        site: pc,
                        tid: self.tid,
                        known: None,
                        args: vec![],
                        back,
                        name: name.to_string(),
                        raw: None,
                        letters: None,
                        hops: 0,
                        own: false,
                        direct: Some(line),
                    })
                }
            }
        }
        self.logged = m.sys.log.len();
        if m.tid() != self.tid {
            let next = self.others.remove(&m.tid()).unwrap_or_default();
            self.others.insert(self.tid, m.cpu.change_trail(next));
            (self.tid, self.hops) = (m.tid(), 0);
            self.attend(is_own(next.zone))
        }
    }
}

impl Item {
    fn made(&self, own: &Own) -> Made<'_> {
        let linked = self.known.is_some() && self.direct.is_none() && !own.is_other(self.pc);
        Made { name: &self.name, args: self.arguments(), site: self.site, thread: self.tid, linked }
    }

    fn arguments(&self) -> &[String] {
        self.known.as_ref().map_or(&self.args, |k| &k.args)
    }

    fn text(&self) -> String {
        match &self.known {
            _ if self.direct.is_some() => format!(
                "{}{}",
                self.direct.as_deref().unwrap(),
                if self.pc >= pretend_core::mem::HIGH { "" } else { "   without a library" }
            ),
            Some(k) if self.back.is_none() => format!("{}   did not return", k.text()),
            Some(k) => k.text(),
            None => format!(
                "{}({}){}",
                self.name,
                self.args.join(", "),
                self.back.as_ref().map_or("   did not return", |b| &b.1)
            ),
        }
    }

    fn json(&self, s: &mut Session, branch: u32) -> Value {
        let k = self.known.as_ref();
        json!({
            "at": s.name(Moment { branch, at: self.at }), "time": self.time, "name": self.name, "site": self.site, "thread": self.tid,
            "args": k.map_or(&self.args, |k| &k.args), "ret": self.back.as_ref().map(|b| b.0), "gives": k.map(|k| &k.gives),
        })
    }
}

/// An operation that used results of calls, and which ones.
struct Usage {
    key: (Use, u64),
    row: Row,
    from: Vec<(Source, u64)>,
}

/// A text of the program that something was compared with.
pub struct Compared {
    pub at: u64,
    pub text: String,
}

const COMPARES: &[&str] = &[
    "strcmp",
    "strncmp",
    "stricmp",
    "strcasecmp",
    "strnicmp",
    "strncasecmp",
    "wcscmp",
    "wcsicmp",
    "wcsncmp",
    "wcsnicmp",
    "strstr",
    "wcsstr",
    "strcasestr",
    "StrStr",
    "StrCmp",
    "lstrcmp",
    "CompareString",
    "PathMatchSpec",
    "fnmatch",
];

/// Whether a function compares two texts.
pub fn compares_texts(name: &str) -> bool {
    COMPARES.iter().any(|c| name.trim_matches('_').starts_with(c))
}

pub struct Found {
    items: Vec<Item>,
    more: u64,
    house: u64,
    /// The moments of the calls that the start-up code of the C runtime made, which are left out.
    runtime: Vec<u64>,
    /// When start-up code of the C runtime ran.
    pub started: Vec<(u64, u64)>,
    within: bool,
    files: Vec<(u64, u64)>,
    images: Vec<(u64, u64)>,
    pub pid: u32,
    from: Moment,
    end: Moment,
    left: Option<Left>,
}

pub struct Calls<'a> {
    items: &'a [Item],
    more: u64,
    house: u64,
    runtime: u64,
    from: Moment,
    end: Moment,
}

impl Found {
    pub fn ends(&self) -> Vec<(u64, usize)> {
        self.items.iter().enumerate().filter(|x| x.1.end > 0).map(|(i, x)| (x.end, i)).collect()
    }

    pub fn given(&self, i: usize) -> (String, String, Vec<(u64, u64)>, bool) {
        let x = &self.items[i];
        let areas =
            x.known.as_ref().map_or(&[][..], |k| &k.areas).iter().map(|a| (a.at, a.len)).chain(x.letters).collect();
        (x.text(), x.name.clone(), areas, x.known.as_ref().is_none_or(|k| k.f.back != "void"))
    }

    /// Where the texts are that a call compares.
    pub fn sides(&self, i: usize) -> Vec<u64> {
        let known = self.items[i].known.as_ref().filter(|k| compares_texts(&k.f.name));
        let args = known.iter().flat_map(|k| k.f.args.iter().zip(&k.values));
        args.filter(|(a, _)| a.1.starts_with("&str")).map(|(_, v)| *v).collect()
    }

    pub fn moments(&self) -> impl Iterator<Item = (usize, u64)> + '_ {
        self.items.iter().enumerate().map(|(i, x)| (i, x.at))
    }

    /// Tells whether a moment of a thread lies inside of one of the calls.
    pub fn inside(&self) -> impl Fn(u32, u64) -> bool {
        let mut spans: HashMap<u32, Vec<(u64, u64)>> = HashMap::new();
        for x in &self.items {
            let list = spans.entry(x.tid).or_default();
            // calls inside of calls end with the outer one
            let end = if x.end == 0 { u64::MAX } else { x.end }.max(list.last().map_or(0, |l| l.1));
            list.push((x.at, end))
        }
        move |tid, at| {
            let Some(list) = spans.get(&tid) else { return false };
            list.partition_point(|s| s.0 <= at).checked_sub(1).is_some_and(|i| at <= list[i].1)
        }
    }

    /// Where the list was full.
    pub fn full_at(&self) -> Option<u64> {
        self.items.last().filter(|_| self.more > 0).map(|i| i.at)
    }

    pub fn names(&self) -> impl Iterator<Item = (u64, &str, String)> {
        self.items.iter().map(|x| (x.at, &x.name[..], x.text()))
    }

    /// The fixed texts that the program compared something with. Fixed is what lies in a file, or
    /// what varies less than the other side.
    pub fn compared(&self) -> Vec<Compared> {
        let mut sites: Vec<(u64, Vec<(u64, [(u64, &str); 2])>)> = vec![];
        let mut by: HashMap<u64, usize> = HashMap::new();
        for i in &self.items {
            let Some(k) = i.known.as_ref().filter(|k| compares_texts(&k.f.name)) else { continue };
            let mut two = k.f.args.iter().enumerate().filter(|a| a.1 .1.starts_with("&str")).map(|(n, a)| {
                let text = k.args.iter().find_map(|t| t.strip_prefix(a.0)?.strip_prefix('='));
                (k.values[n], text.unwrap_or(""))
            });
            let (Some(a), Some(b)) = (two.next(), two.next()) else { continue };
            let n = *by.entry(i.site).or_insert_with(|| {
                sites.push((i.site, vec![]));
                sites.len() - 1
            });
            sites[n].1.push((i.at, [a, b]))
        }
        let in_file = |at: u64| self.images.iter().any(|f| f.0 <= at && at < f.1);
        let mut out = vec![];
        for (_, calls) in sites {
            let stands = [0, 1].map(|n| calls.iter().filter(|c| in_file(c.1[n].0)).count());
            let texts = [0, 1].map(|n| calls.iter().map(|c| c.1[n].1).collect::<HashSet<_>>().len());
            let side = match () {
                _ if stands[0] != stands[1] => (stands[1] > stands[0]) as usize,
                _ if texts[0] != texts[1] => (texts[1] < texts[0]) as usize,
                _ => continue,
            };
            let real = |t: &str| t.contains('"') && !t.ends_with("\"\"");
            out.extend(
                calls
                    .iter()
                    .filter(|c| real(c.1[side].1))
                    .map(|c| Compared { at: c.0, text: c.1[side].1.trim_start_matches('L').to_string() }),
            )
        }
        out.sort_by_key(|c| c.at);
        out
    }

    /// All calls, or those until the first function returned.
    fn calls(&self, first: bool) -> Calls<'_> {
        let (items, from) = (&self.items[..], self.from);
        match self.left.filter(|_| first) {
            Some(l) => {
                let n = items.partition_point(|i| i.at < l.at);
                let runtime = self.runtime.partition_point(|at| *at < l.at) as u64;
                let end = Moment { at: l.at, ..self.end };
                Calls { items: &items[..n], more: l.more, house: l.house, runtime, from, end }
            }
            None => {
                let runtime = self.runtime.len() as u64;
                Calls { items, more: self.more, house: self.house, runtime, from, end: self.end }
            }
        }
    }
}

impl Calls<'_> {
    fn left_out(&self, r: &mut Reply) {
        if self.house > 0 {
            r.gaps.push(format!("{} for memory and locks, shown with --show '*'", some(self.house, "call")))
        }
        if self.runtime > 0 {
            r.gaps.push(format!(
                "{} of the start-up code of the C runtime, shown with --show '*'",
                some(self.runtime, "call")
            ))
        }
    }
}

impl Session {
    /// The calls between two moments, by default all from main on.
    fn library_calls(&mut self, a: &Value, show: Vec<String>) -> Res<(Arc<Survey>, bool)> {
        let to = self.end_of(a)?;
        let from = self.from_or_main(a, to)?;
        let s = self.survey(from, to, Wish { calls: true, ..Wish::default() }, show)?;
        let main = a["from"].is_null() && a["until"].is_null() && from.at > 0;
        self.goto_in(s.calls().pid, s.calls().calls(main).end)?;
        Ok((s, main))
    }

    /// Gives the recorded calls their names.
    pub fn found(&mut self, mut w: Watch, from: Moment, end: Moment) -> Res<Found> {
        self.goto_in(w.pid, end)?;
        for i in w.items.iter_mut() {
            i.name = match &i.known {
                _ if i.direct.is_some() => std::mem::take(&mut i.name),
                Some(k) => k.name(),
                None => self.func_name(i.pc),
            };
            if let Some(raw) = i.raw.take() {
                let text = i.back.as_ref().map_or("", |b| &b.1[3..]);
                if let Some((args, back)) = self.managed_call(i.pc, &raw, text) {
                    i.args = args;
                    i.back = i.back.take().map(|b| (b.0, back))
                }
            }
        }
        if w.managed {
            let runtime = |n: &str| {
                n.starts_with("0x")
                    || n.contains('+') && !n.contains(".ni.dll+")
                    || ["clr.dll", "coreclr.dll", "clrjit.dll", "mscorwks.dll"].iter().any(|p| n.starts_with(p))
            };
            w.items.retain(|i| {
                i.known.is_some() || i.direct.is_some() || !i.own && !runtime(&i.name) && wanted(&w.show, &i.name)
            })
        }
        let n = w.items.len();
        let house =
            |i: &Item| i.known.is_none() && HOUSEKEEPING.contains(&format!(" {} ", i.name.rsplit('!').next().unwrap()));
        let inner = |i: &Item| {
            i.name.starts_with("runtime.")
                || house(i)
                || w.reader.within && i.known.is_none() && i.direct.is_none() && i.name.starts_with('_')
        };
        w.items.retain(|i| !w.show.is_empty() || !inner(i));
        w.house += (n - w.items.len()) as u64;
        let mut started: Vec<(u64, u64, usize)> = vec![];
        let mut runtime = vec![];
        if w.windows && w.show.is_empty() {
            let all: Vec<Made> = w.items.iter().map(|i| i.made(&w.own)).collect();
            let hidden = start_up(&all);
            for i in &hidden {
                let (x, end) = (&w.items[*i], w.items[*i].end.max(w.items[*i].at));
                runtime.push(x.at);
                match started.last_mut() {
                    Some((_, to, k)) if *k + 1 == *i => (*to, *k) = (end, *i),
                    _ => started.push((x.at, end, *i)),
                }
            }
            let hidden: HashSet<usize> = hidden.into_iter().collect();
            let mut k = 0;
            w.items.retain(|_| {
                k += 1;
                !hidden.contains(&(k - 1))
            })
        }
        let started = started.into_iter().map(|s| (s.0, s.1)).collect();
        let images = self.modules().iter().map(|m| (m.base, m.base + m.size)).collect();
        let within = w.reader.within;
        let Watch { items, more, house, files, pid, left, .. } = w;
        Ok(Found { items, more, house, runtime, started, within, files, images, pid, from, end, left })
    }

    pub fn trace_library(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let (s, main) = self.library_calls(a, asked(a))?;
        let found = s.calls().calls(main);
        let Calls { items, more, from, end, .. } = found;
        let mut r = Reply::new(format!(
            "{} of library functions by the program itself, {} to {}",
            some(items.len() as u64, "call"),
            self.name(from),
            self.full(end)
        ));
        let member = |i: &Item| {
            let said = i.known.as_ref().is_some_and(|k| k.said.is_some());
            (said || i.direct.is_some()).then(|| i.name.clone())
        };
        let keys: Vec<_> = items.iter().map(|i| (i.pc, i.site, member(i))).collect();
        let threads = items.iter().any(|i| i.tid != items[0].tid);
        let script = Own::script(&self.m).is_some();
        let timed = a["clock"] == true;
        if let Some(i) = items.first().filter(|_| timed) {
            r.line(format!(
                "the clock of the machine, from {} on, and the time since the call before",
                crate::calls::day(i.time)
            ));
        }
        let mut before = None;
        let mut line = |s: &mut Session, i: &Item| {
            let last = before.replace(i.time);
            let when = if timed { format!("{}  ", crate::calls::clock(i.time, last)) } else { String::new() };
            let who = if threads { format!("{when}t{} ", i.tid) } else { when };
            if script {
                return format!("{:>14}  {who}{}", count(i.at), i.text());
            }
            let site = s.names.of(&mut s.m, i.site).unwrap_or(format!("{:#x}", i.site));
            format!("{:>14}  {who}{}   {site}", count(i.at), i.text())
        };
        let parts = if timed { vec![(0, items.len(), 1)] } else { folded(&keys) };
        for (at, p, n) in parts {
            let part = &items[at..at + n * p];
            let news: Vec<String> =
                (0..p).map(|j| different(part[j..].iter().step_by(p).map(|i| i.arguments()))).collect();
            if n == 1 || items.len() <= max && news.iter().any(|d| !d.is_empty()) {
                part.iter().for_each(|i| r.lines.push(line(self, i)));
                continue;
            }
            part[..p].iter().for_each(|i| r.lines.push(line(self, i)));
            r.lines.push(format!("{:>14}  ... {} times in total, the last:", "", count(n as u64)));
            part[(n - 1) * p..].iter().for_each(|i| r.lines.push(line(self, i)));
            for (j, d) in news.iter().enumerate().filter(|d| !d.1.is_empty()) {
                r.lines.push(format!("{:>14}  ... the other calls of {}: {d}", "", part[j].name))
            }
        }
        let data: Vec<Value> = items.iter().take(5000).map(|i| i.json(self, end.branch)).collect();
        r.put("calls", data).put("total", items.len() as u64 + more);
        r.cut(max, &format!("--lines {}, --show 'Reg*|CreateFile*' for some of them", max * 4));
        r.sure = "exact for this run".into();
        if s.end.at < s.to.at {
            self.cut_off(s.end, s.to)
        }
        if more > 0 {
            r.partly(format!(
                "the list ends after {}, {} not in it. --from starts later",
                some(MOST as u64, "call"),
                some(more, "more call")
            ));
        }
        found.left_out(&mut r);
        if items.iter().any(|i| i.name.contains(".ni.dll+")) {
            r.next(self.framework_names());
        }
        if !items.is_empty() && !script {
            r.next(format!("pretend trace {} expects   what the program does with the results", self.id));
        }
        Ok(r)
    }

    /// Follows the results of calls and returns the operations that depended on them, up to when, how
    /// many calls were left out, and whether the sources are only approximate.
    fn uses_of(&mut self, items: &[Item], from: Moment, end: Moment) -> Res<(Vec<Usage>, Moment, u64, bool)> {
        let parts = self.parts(from, end)?;
        let done = self.each_part(&parts, end, |job, k, m, names| {
            let (first, until) = parts[k];
            let last = k + 1 == parts.len();
            let stop = if last { end.at } else { (until + REACH).min(end.at) };
            let mut f = Follow::new(m, names, vec![], true);
            let numbered = || items.iter().enumerate().take(PLACES as usize >> 32);
            let mut steps: Vec<(u64, bool, usize)> = vec![];
            for (i, x) in numbered() {
                if x.known.is_some() && x.at < first && (x.end == 0 || x.end > first) {
                    f.open.entry(x.tid).or_default().push(i as u64 + 1)
                }
                if x.known.is_some() && (first..stop).contains(&x.at) {
                    steps.push((x.at, true, i))
                }
                if x.end > first && x.end <= stop || k == 0 && x.end == first && x.end > 0 {
                    steps.push((x.end, false, i))
                }
            }
            steps.sort();
            f.inside(m);
            let (mut now, mut followed, mut left) = (first, 0, 0);
            f.t.start(&mut m.cpu);
            for (at, begins, i) in steps {
                now = job.follow(m, at, &mut f)?;
                if now < at {
                    break;
                }
                f.t.stop(&mut m.cpu);
                let (x, number) = (&items[i], i as u64 + 1);
                let open = f.open.entry(x.tid).or_default();
                if begins {
                    open.push(number)
                } else {
                    open.retain(|o| *o != number)
                }
                f.inside(m);
                let wanted = !begins && (at <= until || last);
                left += (wanted && followed >= FOLLOWED) as u64;
                if wanted && followed < FOLLOWED {
                    followed += 1;
                    let known = x.known.as_ref();
                    let areas = known.map_or(&[][..], |k| &k.areas).iter().map(|x| (x.at, x.len)).chain(x.letters);
                    let reg = crate::origin::answer(&m.cpu.regs);
                    f.t.l.answer(i as u32, areas, reg, known.is_none_or(|k| k.f.back != "void"))
                }
                f.t.start(&mut m.cpu)
            }
            if now == m.cpu.icount && now < stop && !job.over() {
                now = job.follow(m, stop, &mut f)?
            }
            f.t.stop(&mut m.cpu);
            let mut l = f.t.l;
            l.settle();
            let uses = std::mem::take(&mut l.uses).into_iter();
            let uses = uses.filter(|u| matches!(u.0 .0, Use::Compare | Use::Jump));
            let seen: Vec<Usage> = uses.map(|(key, row)| Usage { key, from: l.sources(row.labels), row }).collect();
            Ok((seen, now, now >= until, left, l.sets.widened))
        })?;
        let mut all: HashMap<(Use, u64), Usage> = HashMap::new();
        let (mut now, mut left, mut widened) = (from, 0, false);
        for (seen, end, whole, more, wide) in done {
            for s in seen {
                match all.get_mut(&s.key) {
                    Some(x) => {
                        x.row.join(s.row);
                        x.from.extend(s.from)
                    }
                    None => _ = all.insert(s.key, s),
                }
            }
            now.at = if whole { now.at.max(end) } else { end };
            left += more;
            widened |= wide;
            if !whole {
                break;
            }
        }
        let mut seen: Vec<Usage> = all.into_values().collect();
        seen.sort_by_key(|s| (s.row.first, s.key));
        Ok((seen, now, left, widened))
    }

    pub fn trace_expects(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let show = asked(a);
        let house = show.iter().any(|s| HOUSEKEEPING.split_whitespace().any(|n| wanted(std::slice::from_ref(s), n)));
        let (s, main) = self.library_calls(a, if house { vec!["*".into()] } else { vec![] })?;
        let (all, found) = (s.calls(), s.calls().calls(main));
        let Calls { items, more, from, end, .. } = found;
        let (seen, now, left, widened) = self.uses_of(items, from, end)?;
        let parts = self.parts(from, end)?.len();
        self.goto_in(all.pid, now)?;

        let mut sites: Vec<(u64, u64, Vec<usize>)> = vec![];
        let mut by: HashMap<(u64, u64, &str), usize> = HashMap::new();
        for (i, x) in items.iter().enumerate() {
            let k = *by.entry((x.pc, x.site, &x.name)).or_insert_with(|| {
                sites.push((x.pc, x.site, vec![]));
                sites.len() - 1
            });
            sites[k].2.push(i)
        }

        struct Used {
            site: usize,
            part: u32,
            bytes: Vec<(u64, u64)>,
            first: u64,
            text: String,
            calls: Vec<usize>,
        }
        let mut uses: Vec<Used> = vec![];
        let mut odd: HashMap<usize, u64> = HashMap::new();
        let mine = self.names.own(&mut self.m);
        // the start-up code of the C runtime inside a file that was mapped by hand calls what the program looked up
        let started = |at: u64| all.started.iter().any(|s| s.0 <= at + 1 && at <= s.1);
        let called: HashSet<u64> = items.iter().filter(|x| x.known.is_some()).map(|x| x.site).collect();
        for Usage { key: (use_, place), row, from } in seen {
            self.brake.check()?;
            let high = self.m.cpu.mem.guarded && place >> 47 & 1 != 0;
            let (pc, call) = (place & PLACES | if high { !PLACES } else { 0 }, (place >> CALLS) as usize);
            let in_file = all.files.iter().any(|f| f.0 <= pc && pc < f.1);
            let inner = match call {
                _ if mine.has(pc) && !in_file && !(call > 0 && all.within) => None,
                0 => continue,
                i => Some(i - 1),
            };
            let mut parts: HashMap<(usize, u32), Vec<(u64, u64)>> = HashMap::new();
            for (s, n) in from {
                if let Source::Answer(i, part, b) = s {
                    let x = &items[i as usize];
                    parts.entry((by[&(x.pc, x.site, &x.name[..])], part)).or_default().push((b, n))
                }
            }
            for ((site, part), mut bytes) in parts {
                bytes.sort();
                bytes.dedup();
                let x = &items[sites[site].2[0]];
                let text = match inner {
                    Some(i) => {
                        if passed_on(x.known.as_ref(), part) || sites[site].2.contains(&i) {
                            continue;
                        }
                        items[i].text()
                    }
                    None => {
                        let same = |v| row.values.iter().any(|x| x.0 == v || x.1 == v);
                        if use_ == Use::Jump && (called.contains(&pc) || started(row.first) && started(row.last))
                            || handle(x.known.as_ref(), part) && gave(x, part).is_some_and(|v| !same(v))
                        {
                            continue;
                        }
                        let op = self.insn_text(pc);
                        if use_ == Use::Compare && self.m.cpu.regs.arch == Arch::X86 && !is_comparison(&op) {
                            *odd.entry(site).or_default() += 1;
                            continue;
                        }
                        let how = match use_ {
                            Use::Jump => format!("goes to {}", self.show_addr(row.values[1].0)),
                            _ => compared(&row, op.starts_with("test")),
                        };
                        let jumps = match (row.times, use_) {
                            (..=1, _) => String::new(),
                            (n, Use::Jump) => format!("   {} times", count(n)),
                            (n, _) => format!("   jumps {} of {} times", count(row.taken), count(n)),
                        };
                        let place = self.names.of(&mut self.m, pc).unwrap_or(format!("{pc:#x}"));
                        format!("{op}   {how}{jumps}   {place}")
                    }
                };
                let same = |u: &Used| match (u.calls.first(), inner) {
                    (Some(a), Some(b)) => items[*a].site == items[b].site,
                    (None, None) => u.text == text,
                    _ => false,
                };
                match uses.iter_mut().find(|u| (u.site, u.part) == (site, part) && same(u)) {
                    Some(u) => {
                        u.bytes.extend(bytes);
                        u.calls.extend(inner.filter(|i| !u.calls.contains(i)))
                    }
                    None => uses.push(Used {
                        site,
                        part,
                        bytes,
                        first: row.first,
                        text,
                        calls: inner.into_iter().collect(),
                    }),
                }
            }
        }
        let used = |k: usize| uses.iter().any(|u| u.site == k);
        let shown: Vec<usize> = (0..sites.len()).filter(|k| wanted(&show, &items[sites[*k].2[0]].name)).collect();
        let n = shown.iter().filter(|k| used(**k)).count();
        let mut r = Reply::new(match shown.len() {
            0 => format!(
                "no calls of library functions by the program itself, {} to {}",
                self.name(from),
                self.full(end)
            ),
            all => format!(
                "{} of {} that call a library lead to a decision, {} to {}",
                count(n as u64),
                some(all as u64, "place"),
                self.name(from),
                self.full(now)
            ),
        });
        let (mut data, mut silent) = (vec![], vec![]);
        let mut hint = None;
        for k in shown {
            let (_, site, list) = &sites[k];
            let x = &items[list[0]];
            let given = self.given_to(items, list);
            let mut mine: Vec<&Used> = uses.iter().filter(|u| u.site == k).collect();
            let hidden = odd.get(&k).copied().filter(|_| mine.is_empty());
            if mine.is_empty() && given.is_empty() && hidden.is_none() {
                silent.push(x.name.clone());
                continue;
            }
            let matters = {
                let (args, _) = crate::report::split(&x.text());
                crate::topics::about(x.name.rsplit('!').next().unwrap_or(""), &args).is_some()
            };
            let named: Vec<&str> = mine.iter().filter(|u| u.part > 0).map(|u| &u.text[..]).collect();
            mine.retain(|u| u.part > 0 || !named.contains(&&u.text[..]));
            mine.sort_by_key(|u| (u.part, u.first));
            let place = self.names.of(&mut self.m, *site).unwrap_or(format!("{site:#x}"));
            let often = if list.len() > 1 {
                format!("   {} times, the first", count(list.len() as u64))
            } else {
                String::new()
            };
            r.line(format!("{}   {place}{often}", x.text()));
            let mut told = vec![];
            for (n, u) in mine.iter().enumerate() {
                let part = part_text(&items[list[0]], u.part, &mut u.bytes.clone(), self);
                let own = u.calls.is_empty();
                if n < 8 {
                    let often = if u.calls.len() > 1 {
                        format!("   {} times, the first", count(u.calls.len() as u64))
                    } else {
                        String::new()
                    };
                    r.line(format!("    {part}  {}{often}", u.text));
                }
                if own && u.part == 0 && hint.is_none_or(|h: (bool, u64)| matters && !h.0) {
                    hint = Some((matters, x.end))
                }
                told.push(json!({"part": part, "use": u.text, "own": own, "times": u.calls.len().max(1), "first": self.name(Moment { at: u.first, ..end })}))
            }
            if mine.len() > 8 {
                r.line(format!("    {} more", mine.len() - 8));
            }
            if let Some(n) = hidden {
                r.line(format!(
                    "    {} calculated with it and no comparison was visible, as in virtual machines",
                    some(n, "instruction")
                ));
                if hint.is_none_or(|h| matters && !h.0) {
                    hint = Some((matters, x.end))
                }
            }
            if !given.is_empty() {
                r.line(format!("    given to {}", given.join(", ")));
            }
            data.push(json!({"name": x.name, "site": site, "times": list.len(), "call": x.text(), "uses": told, "given_to": given}))
        }
        silent.sort();
        silent.dedup();
        if !silent.is_empty() {
            let more = silent.len().saturating_sub(12);
            silent.truncate(12);
            r.line(format!(
                "results that are {} checked: {}{}",
                if now.at < end.at { "not yet" } else { "never" },
                silent.join(", "),
                if more > 0 { format!(" and {more} more") } else { String::new() }
            ));
        }
        r.put("sites", data);
        r.cut(max, &format!("--lines {}, --show 'Reg*|CreateFile*' for some of them", max * 4));
        r.sure = "exact for this run".into();
        if now.at < end.at || s.end.at < s.to.at {
            self.cut_off(now, s.to)
        }
        if parts > 1 {
            r.gaps.push(format!("decisions more than about {} million instructions after a result", REACH / 1_000_000))
        }
        if left + more > 0 {
            r.partly(format!(
                "what the program does with the results of {} was not followed",
                some(left + more, "call")
            ));
        }
        found.left_out(&mut r);
        if widened {
            r.gaps.push("which of several calls a result came from, where many are combined".into())
        }
        if let Some((_, at)) = hint {
            let reg = self.reg_name(crate::origin::answer(&self.m.cpu.regs) as usize);
            r.next(format!(
                "pretend try {} {} --set \"{reg}={{0,1}}\"   what the program does with a different result",
                self.id,
                quoted(&self.name(Moment { at, ..end }))
            ));
        }
        Ok(r)
    }

    fn given_to(&mut self, items: &[Item], list: &[usize]) -> Vec<String> {
        let mut out: Vec<String> = vec![];
        for i in list.iter().take(50) {
            let x = &items[*i];
            let Some(k) = &x.known else { continue };
            let mut got: Vec<u64> = vec![];
            if points(k.f.back) {
                got.extend(k.back.as_ref().map(|b| b.0))
            }
            got.extend((1..=k.areas.len() as u32).filter(|p| passed_on(Some(k), *p)).filter_map(|p| gave(x, p)));
            got.retain(|v| *v > 9 && *v < u64::MAX - 100 && *v != 0xffff_ffff);
            for v in got {
                for y in items[i + 1..].iter().take(20_000) {
                    let Some(q) = &y.known else { continue };
                    if q.values.iter().zip(&q.f.args).any(|(w, a)| *w == v && points(a.1)) {
                        if !out.contains(&y.name) {
                            out.push(y.name.clone())
                        }
                        // from here on the number may stand for something else
                        if ["Close", "Free", "Delete", "Release", "Destroy", "close", "free"]
                            .iter()
                            .any(|p| y.name.contains(p))
                        {
                            break;
                        }
                    }
                }
            }
        }
        if out.len() > 8 {
            let more = out.len() - 8;
            out.truncate(8);
            out.push(format!("{more} more"))
        }
        out
    }
}

fn points(t: &str) -> bool {
    let number =
        ["u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64", "isize", "f32", "f64", "bool", "void", "code", "guid"];
    !number.contains(&t)
        && !t.starts_with("&str")
        && (t.starts_with(['&', '*'])
            || crate::objects::object(t)
            || t == "handle"
            || t == "usize"
            || matches!(t, "HANDLE" | "HWND" | "HKEY" | "SOCKET"))
}

/// Whether an instruction that sets flags is one that compilers use to compare.
fn is_comparison(op: &str) -> bool {
    const PLAIN: &[&str] = &["cmp", "test", "sub", "dec", "inc", "and", "or", "add", "neg", "bt", "shr", "sar"];
    const PARTS: &[&str] =
        &["rep", "ucomis", "comis", "ptest", "pcmp", "vp", "vucomis", "vcomis", "lock", "scas", "cmps"];
    let word = op.split(' ').next().unwrap_or("");
    PLAIN.contains(&word) || PARTS.iter().any(|p| word.starts_with(p))
}

fn kind(k: Option<&Call>, part: u32) -> &'static str {
    let Some(k) = k else { return "" };
    if part == 0 {
        return k.f.back;
    }
    let name = k.areas.get(part as usize - 1).map_or("", |a| a.name);
    k.f.args.iter().find(|p| p.0 == name).and_then(|p| p.1.strip_prefix('*')).unwrap_or("")
}

fn passed_on(k: Option<&Call>, part: u32) -> bool {
    let t = kind(k, part);
    !t.is_empty() && points(t)
}

fn handle(k: Option<&Call>, part: u32) -> bool {
    let t = kind(k, part);
    crate::objects::object(t)
        || t == "*void" && part > 0
        || matches!(t, "handle" | "HANDLE" | "HWND" | "HKEY" | "SOCKET")
}

fn gave(x: &Item, part: u32) -> Option<u64> {
    let k = x.known.as_ref()?;
    if part == 0 {
        return k.back.as_ref().map(|b| b.0);
    }
    let a = k.areas.get(part as usize - 1).filter(|a| a.len <= 8)?;
    let t = k.gives.iter().find_map(|g| g.strip_prefix(a.name)?.strip_prefix("=0x"))?;
    u64::from_str_radix(t.split(' ').next()?, 16).ok()
}

fn part_text(x: &Item, part: u32, bytes: &mut Vec<(u64, u64)>, s: &mut Session) -> String {
    if part == 0 {
        return "result".into();
    }
    if x.letters.is_some() {
        return "text".into();
    }
    let Some(a): Option<&Area> = x.known.as_ref().and_then(|k| k.areas.get(part as usize - 1)) else {
        return short("memory");
    };
    bytes.sort();
    let from = bytes.first().map_or(0, |b| b.0);
    let to = bytes.iter().map(|b| b.0 + b.1).max().unwrap_or(0);
    let reader = Reader::plain(s.names.bits(&mut s.m) as u8 / 8);
    let field = reader.field(&a.kind, from);
    if x.known.as_ref().is_some_and(|k| k.said.is_some()) && a.name.starts_with("varres") {
        return "result".into();
    }
    match (field.is_empty(), reader.size(&a.kind).0) {
        (false, _) => format!("{}.{field}", a.name),
        (_, n) if a.len <= n => a.name.into(),
        _ if from == 0 && to >= a.len => a.name.into(),
        _ => format!("{}[{from}..{to}]", a.name),
    }
}

impl crate::labels::Labels {
    pub fn answer(&mut self, item: u32, areas: impl Iterator<Item = (u64, u64)>, reg: u8, result: bool) {
        for (k, (at, n)) in areas.enumerate() {
            let first = self.fresh(Source::Answer(item, k as u32 + 1, 0), n);
            for i in 0..n {
                let s: Id = self.sets.one(first + i as u32);
                self.set_mem(at + i, s)
            }
        }
        if result {
            let first = self.fresh(Source::Answer(item, 0, 0), 1);
            let s = self.sets.one(first);
            self.set(reg, [s; 8])
        }
    }
}
