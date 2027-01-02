//! What a run did as far as it shows outside of the process, and how two programs differ in it.

use crate::known::error_name;
use crate::names;
use crate::open::HOST;
use crate::say::{count, short, some, text};
use crate::session::Session;
use crate::timeline::State;
use pretend_os::event::What;
use pretend_os::kernel::outside::is_told;
use pretend_os::vfs::{self, Data};
use pretend_os::windows::{filetime, reg};
use pretend_os::{Machine, Os};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hasher};

const MOST_CALLS: usize = 1_000_000;
/// Bytes of an output that are kept to show a difference. Behind them only the check sum counts.
const MOST_KEPT: u64 = 16 << 20;
/// Bytes of all changed files that are compared. A file can be far longer than what was written into it.
const MOST_READ: u64 = 1 << 30;
const MOST_CHANGES: usize = 100_000;
/// The library was loaded, but its own code refused to stay.
const DLL_INIT_FAILED: i64 = 1114;
/// The system remembers the paths of this many changed files.
const MOST_FILES: usize = 10_000;

/// Where a run is at its last moment.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Stand {
    /// With its code, whether it crashed, and both in words.
    Ended(i64, bool, String),
    /// Nothing goes on without something from outside.
    Waits(String),
    /// Only timers go on. A run with a limit does not stop there, one without it does.
    Sleeps,
    /// The library is loaded, and its starter has not ended the process yet.
    Loaded,
    /// The library could not be loaded, and why. Nothing of it ran.
    Unloaded(String),
    /// The emulator does not know what the program asks for.
    Stops(String),
    /// It was not followed further.
    Cut,
    /// Time or memory was used up.
    Limit,
}

impl Stand {
    fn is_whole(&self) -> bool {
        matches!(self, Stand::Ended(..) | Stand::Waits(_) | Stand::Loaded)
    }

    pub fn has_run(&self) -> bool {
        !matches!(self, Stand::Unloaded(_))
    }

    /// The program may be less far than the other one, although it could go on.
    fn is_early(&self) -> bool {
        matches!(self, Stand::Sleeps | Stand::Limit)
    }

    fn text(&self) -> String {
        match self {
            Stand::Ended(_, _, t) => format!("ends with {t}"),
            Stand::Waits(w) => format!("waits ({})", short(w)),
            Stand::Sleeps => "only sleeps".into(),
            Stand::Loaded => "is loaded".into(),
            Stand::Unloaded(w) => format!("could not be loaded ({w})"),
            Stand::Stops(n) => format!("stops at {}, which the emulator does not know", short(n)),
            Stand::Cut => "still runs".into(),
            Stand::Limit => "still runs, a limit stopped it".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Sort {
    File,
    Registry,
    Net,
    Process,
}

/// Something that a program changed or did outside of its own memory.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Deed {
    sort: Sort,
    /// The folder, key or kind. A name that chance makes varies in it.
    group: String,
    name: String,
}

/// What is there at the end.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Now {
    Gone,
    Folder,
    Done,
    Holds { len: u64, sum: u64 },
}

pub(super) type Changes = BTreeMap<Deed, Now>;

/// How a new program is the same as the old one.
#[derive(Debug)]
pub(super) struct Alike {
    pub text: String,
    /// What could not be compared, with the reason.
    pub gaps: Vec<String>,
}

#[derive(Debug)]
pub(super) struct Unlike {
    pub text: String,
    /// It is about files, the registry, the network or processes, where chance and the clock leave traces.
    pub changes: bool,
}

pub(super) struct Did {
    pub stand: Stand,
    /// Both outputs, and for a driver its messages and what it answered.
    printed: Vec<Vec<u8>>,
    /// Length and check sum of outputs that are not kept as a whole.
    long: [(u64, u64); 2],
    pub changes: Changes,
    /// What the packer had changed before the program itself began.
    pub early: Changes,
    /// The changed files are longer than what is compared of them.
    huge: bool,
    /// Files that it created, wrote or deleted, also those that are gone again.
    touched: BTreeSet<String>,
    /// System calls by name, and all of them. A very long run forgets the names of some.
    calls: BTreeMap<String, u64>,
    total: u64,
    forgot: bool,
    /// The answers to the calls made by hand, `Null` for one that could not be repeated.
    pub told: Vec<Value>,
    /// Where the program is loaded, and the libraries that get replaced by their address in the old run.
    pub places: BTreeMap<Option<u64>, u64>,
}

/// Length and check sum of something that is read in parts, up to `most` bytes.
fn sum(len: u64, most: u64, mut read: impl FnMut(u64, &mut [u8]) -> usize) -> (u64, u64) {
    let (mut h, mut at, mut part) = (DefaultHasher::new(), 0, vec![0; 1 << 16]);
    while at < len.min(most) {
        let n = read(at, &mut part);
        if n == 0 {
            break;
        }
        h.write(&part[..n]);
        at += n as u64
    }
    (len, h.finish())
}

fn held(b: &[u8]) -> Now {
    let mut h = DefaultHasher::new();
    h.write(b);
    Now::Holds { len: b.len() as u64, sum: h.finish() }
}

/// The registry, to tell later what a program changed in it.
pub(super) fn hive(m: &Machine) -> Option<reg::Hive> {
    match &m.sys.os {
        Os::Windows(w) => Some(w.reg.clone()),
        _ => None,
    }
}

/// The folder of the user, whose name another machine changes.
fn home(m: &Machine) -> String {
    let w = &m.sys.world;
    if w.files.fold {
        w.files.meant(&w.me.home())
    } else {
        format!("/home/{}", w.me.user)
    }
}

fn from_home(path: &str, home: &str) -> String {
    let rest = path.strip_prefix(home).filter(|r| r.is_empty() || r.starts_with('/'));
    rest.map_or(path.into(), |r| format!("~{r}"))
}

fn content(m: &mut Machine, id: vfs::Id, left: &mut u64) -> Now {
    let Some(n) = m.sys.world.files.get(id) else { return Now::Gone };
    let len = match &n.kind {
        vfs::Kind::Dir(_) => return Now::Folder,
        vfs::Kind::Link(to) => return held(to),
        vfs::Kind::Special(k) => return held(&k.to_le_bytes()),
        // a file of the host is never written, and reading it may need the host
        vfs::Kind::File(Data::Host(h)) => return held(h.path.to_string_lossy().as_bytes()),
        vfs::Kind::File(d) => d.len(),
    };
    let (len, sum) = sum(len, *left, |at, b| m.file_read(id, at, b));
    *left = left.saturating_sub(len);
    Now::Holds { len, sum }
}

/// Starts of processes and services in words without the numbers that every run gives anew.
fn started(text: &str) -> Option<String> {
    let new = text.strip_prefix("started process ").or_else(|| text.strip_prefix("the system started process "));
    if let Some((_, line)) = new.and_then(|t| t.split_once(": ")) {
        return Some(format!("starts {line}"));
    }
    let number = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if let Some((_, line)) = text.split_once(" runs ").filter(|x| number(x.0)) {
        return Some(format!("starts {line}"));
    }
    if text.starts_with("ends process ") {
        return Some("ends another process".into());
    }
    if text.starts_with("wrote ") && text.contains(" bytes into process ") {
        return Some("writes into another process".into());
    }
    let service = ["starts the service ", "created the service ", "changed the service "];
    service.iter().any(|s| text.starts_with(s)).then(|| text.into())
}

/// What the program changed up to now, in the files, the registry, on the network and in other processes. `first`
/// is the registry before its first instruction.
pub(super) fn changes(m: &mut Machine, first: Option<&reg::Hive>) -> Changes {
    let mut out = Changes::new();
    let (home, all, mut left) = (home(m), m.sys.world.files.changed.clone(), MOST_READ);
    for (path, _) in all.iter().filter(|x| *x.1 != "created and deleted") {
        let found = m.sys.world.files.walk(vfs::ROOT, path.as_bytes(), false);
        let now = found.ok().and_then(|x| x.id).map_or(Now::Gone, |id| content(m, id, &mut left));
        let name = from_home(path, &home);
        let group = name.rsplit_once('/').map_or("", |x| x.0).to_string();
        out.insert(Deed { sort: Sort::File, group, name }, now);
    }
    if let Some(first) = first {
        registry(m, first, &mut out)
    }
    for e in m.sys.log.iter() {
        let (sort, name) = match &e.what {
            What::Net { text } => (Sort::Net, text.to_string()),
            What::Process { text } => match started(text) {
                Some(t) => (Sort::Process, t),
                None => continue,
            },
            _ => continue,
        };
        if out.len() < MOST_CHANGES {
            let group = name.split(' ').next().unwrap_or("").to_string();
            out.insert(Deed { sort, group, name }, Now::Done);
        }
    }
    let mut nth = BTreeMap::<String, u64>::new();
    for (_, c) in m.sys.world.net.conns.iter().filter(|(_, c)| c.outside && !c.sent.is_empty()) {
        let group = c.at();
        let n = nth.entry(group.clone()).or_default();
        *n += 1;
        let name = format!("connection {n} to {group}");
        out.insert(Deed { sort: Sort::Net, group, name }, held(&c.sent));
    }
    out
}

fn registry(m: &Machine, first: &reg::Hive, out: &mut Changes) {
    let Os::Windows(w) = &m.sys.os else { return };
    let begin = filetime(m.sys.world.clock.start);
    for id in w.reg.keys.changed(&first.keys) {
        // the system fills in some keys when something first asks for them, with an older date
        let Some(k) = w.reg.keys.get(id).filter(|k| k.written >= begin && !k.gone) else { continue };
        let path = reg::short(&w.reg.path(id));
        let old = first.keys.get(id);
        let mut put = |name: String, now: Now| {
            out.insert(Deed { sort: Sort::Registry, group: path.clone(), name }, now);
        };
        if old.is_none() {
            put(path.clone(), Now::Folder)
        }
        let full = |v: &reg::Value| format!("{path}\\{}", if v.name.is_empty() { "(default)" } else { &v.name[..] });
        let named = |k: Option<&reg::Key>| -> BTreeMap<String, reg::Value> {
            k.into_iter().flat_map(|k| k.values.iter()).map(|v| (v.name.to_uppercase(), v.clone())).collect()
        };
        let (was, now) = (named(old), named(Some(k)));
        for (n, v) in &now {
            if was.get(n).is_none_or(|x| x.kind != v.kind || x.data != v.data) {
                put(full(v), held(&[&v.kind.to_le_bytes()[..], &v.data[..]].concat()))
            }
        }
        for (_, v) in was.iter().filter(|x| !now.contains_key(x.0)) {
            put(full(v), Now::Gone)
        }
        let Some(old) = old else { continue };
        for s in old.subs.keys().filter(|s| !k.subs.contains_key(*s)) {
            put(format!("{path}\\{s}"), Now::Gone)
        }
    }
}

/// Whether time alone wakes something up.
fn has_timer(m: &Machine) -> bool {
    let next = match &m.sys.os {
        Os::Linux(l) => l.next_timer(m),
        Os::Windows(w) => w.next_timer(m),
        Os::Bare | Os::Raw(_) => None,
    };
    let waits = m.sys.threads.iter().filter(|t| !t.dead).filter_map(|t| t.wait.as_ref()?.until);
    waits.chain(next).any(|t| t < u64::MAX / 4)
}

fn printed(m: &Machine) -> Vec<Vec<u8>> {
    let kernel = matches!(&m.sys.os, Os::Windows(w) if w.ke.is_some());
    let out = m.sys.world.out.iter().map(|o| {
        let mut b = vec![0; o.len().min(MOST_KEPT) as usize];
        o.read(0, &mut b);
        b
    });
    let messages = m.sys.log.iter().filter_map(|e| match &e.what {
        What::Process { text } => text.strip_prefix("prints ").map(String::from),
        What::Call { name, args, ret, text, .. } if kernel && is_told(name) => {
            Some(format!("{name} {args} = {ret:#x} {text}"))
        }
        _ => None,
    });
    out.chain([messages.collect::<Vec<_>>().join("\n").into_bytes()]).collect()
}

/// The name of a call without places in it, `DPC` for `DPC my.sys+0x1230`. A routine that moved has another place in a
/// new driver, although it is the same one.
fn kind(name: &str) -> Cow<'_, str> {
    let is_place = |w: &&str| w.starts_with("0x") || w.contains("+0x") || w.contains('!');
    if !name.contains(' ') {
        return name.into();
    }
    name.split(' ').filter(|w| !is_place(w)).collect::<Vec<_>>().join(" ").into()
}

/// The words of a text without its numbers, which can be others in every run.
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.starts_with(|c: char| c.is_ascii_digit()))
}

/// System calls that change nothing outside of the process, by the start of their names. The system makes others of
/// these when it resolves the imports of a program itself, or loads it at another address.
fn is_quiet(name: &str) -> bool {
    const WINDOWS: &[&str] = &[
        "Access",
        "Alert",
        "Allocate",
        "Apphelp",
        "AreMappedFiles",
        "Associate",
        "Cancel",
        "Clear",
        "Close",
        "Compare",
        "Continue",
        "CreateEvent",
        "CreateIoCompletion",
        "CreateKeyedEvent",
        "CreateMutant",
        "CreateSection",
        "CreateSemaphore",
        "CreateThread",
        "CreateTimer",
        "CreateWaitCompletion",
        "CreateWorkerFactory",
        "Delay",
        "Duplicate",
        "Enumerate",
        "FlushInstruction",
        "FlushProcessWrite",
        "Free",
        "Get",
        "Is",
        "LockVirtual",
        "Map",
        "Open",
        "Protect",
        "Query",
        "RaiseException",
        "Read",
        "Release",
        "RemoveIoCompletion",
        "Reset",
        "SetEvent",
        "SetInformationObject",
        "SetInformationProcess",
        "SetInformationThread",
        "SetInformationVirtual",
        "SetInformationWorker",
        "SetIoCompletion",
        "SetTimer",
        "ShutdownWorker",
        "SignalAndWait",
        "TerminateThread",
        "Test",
        "Trace",
        "UnlockVirtual",
        "Unmap",
        "Wait",
        "WorkerFactory",
        "Yield",
    ];
    const LINUX: &[&str] = &[
        "_llseek",
        "access",
        "arch_prctl",
        "brk",
        "clock_get",
        "clock_nanosleep",
        "close",
        "dup",
        "epoll_",
        "eventfd",
        "exit",
        "faccessat",
        "fadvise",
        "fcntl",
        "fstat",
        "futex",
        "get",
        "lseek",
        "lstat",
        "madvise",
        "membarrier",
        "mincore",
        "mmap",
        "mprotect",
        "mremap",
        "munmap",
        "nanosleep",
        "newfstat",
        "open",
        "pipe",
        "pkey_",
        "poll",
        "ppoll",
        "prctl",
        "pread",
        "prlimit",
        "pselect",
        "read",
        "restart_syscall",
        "rseq",
        "rt_sig",
        "sched_",
        "select",
        "set_robust_list",
        "set_thread_area",
        "set_tid_address",
        "sigaltstack",
        "stat",
        "sysinfo",
        "time",
        "uname",
    ];
    let starts = |list: &[&str], n: &str| list.iter().any(|q| n.starts_with(q));
    match name.strip_prefix("Nt").or_else(|| name.strip_prefix("Zw")) {
        Some(n) => starts(WINDOWS, n),
        None => starts(LINUX, name),
    }
}

/// The first few of a list, and how many there are besides.
fn few(list: &[String]) -> String {
    let more = list.len().saturating_sub(3);
    let more = if more > 0 { format!(" and {more} more") } else { String::new() };
    list[..list.len().min(3)].join(", ") + &more
}

fn other(d: &Deed, old: Option<&Now>, new: Option<&Now>) -> String {
    use Now::*;
    let name = short(&d.name);
    let now = |n: &Now| match n {
        Gone => "deleted".to_string(),
        Folder => "a folder".into(),
        Done => "done".into(),
        Holds { len, .. } => some(*len, "byte"),
    };
    match (d.sort, old, new) {
        (Sort::Process, _, None) => format!("does not do this: {name}"),
        (Sort::Process, ..) => format!("does what the old one does not: {name}"),
        (Sort::Net, Some(Holds { .. }), Some(_)) => format!("sends other data in {name}"),
        (Sort::Net, Some(Holds { .. }), None) => format!("sends nothing in {name}"),
        (Sort::Net, _, Some(Holds { .. })) => format!("sends data in {name}, which the old one does not"),
        (Sort::Net, _, None) => format!("does not do this on the network: {name}"),
        (Sort::Net, ..) => format!("does on the network what the old one does not: {name}"),
        (_, Some(Gone), None) => format!("does not delete {name}"),
        (_, _, None) => format!("does not write {name}"),
        (_, None, Some(Gone)) => format!("deletes {name}, which the old one does not"),
        (_, None, _) => format!("writes {name}, which the old one does not"),
        (_, Some(Holds { len: a, .. }), Some(Holds { len: b, .. })) if a == b => {
            format!("writes other bytes to {name}, {} as before", some(*b, "byte"))
        }
        (_, Some(a @ Holds { .. }), Some(b @ Holds { .. })) => {
            format!("writes {} to {name} instead of {}", now(b), now(a))
        }
        (_, Some(a), Some(b)) => format!("leaves {name} as {} instead of {}", now(b), now(a)),
    }
}

/// Whether the program that loads a library is there without one.
fn starter_is_alone(m: &Machine) -> bool {
    names::modules(m).first().is_some_and(|x| x.name.eq_ignore_ascii_case(HOST))
}

impl Did {
    /// What the program of a session did up to the moment where the session is. `limit` says that a limit stopped it
    /// there.
    pub fn of(s: &mut Session, first: Option<&reg::Hive>, limit: bool) -> Did {
        let loaded = s.ready_place().is_some_and(|p| p == s.m.cpu.regs.at());
        let branch = s.here_now().branch;
        let stand = match (&s.m.sys.ended, &s.line.branch(branch).state) {
            (Some(e), _) if starter_is_alone(&s.m) && !matches!(e.code, 0 | DLL_INIT_FAILED) => {
                let name = error_name(0x8007_0000 | e.code as u32 & 0xffff).filter(|_| e.code >> 16 == 0);
                Stand::Unloaded(format!("error {}", name.unwrap_or(e.code.to_string())))
            }
            (Some(e), _) => Stand::Ended(e.code, e.crash.is_some(), e.text.clone()),
            _ if loaded => Stand::Loaded,
            (_, State::Stuck(_)) if has_timer(&s.m) => Stand::Sleeps,
            (_, State::Stuck(w)) => Stand::Waits(w.clone()),
            (_, State::Unknown(u)) => Stand::Stops(u.name.clone()),
            _ if limit => Stand::Limit,
            _ => Stand::Cut,
        };
        let changes = changes(&mut s.m, first);
        let len = |x: (&Deed, &Now)| match x.1 {
            Now::Holds { len, .. } if x.0.sort == Sort::File => *len,
            _ => 0,
        };
        let huge = changes.iter().map(len).fold(0, u64::saturating_add) > MOST_READ;
        let (m, home) = (&s.m, home(&s.m));
        let long = [0, 1].map(|i| {
            let o = &m.sys.world.out[i];
            if o.len() > MOST_KEPT {
                sum(o.len(), MOST_READ, |at, b| o.read(at, b))
            } else {
                (o.len(), 0)
            }
        });
        let mut calls = BTreeMap::<String, u64>::new();
        let names = m.sys.log.iter().filter_map(|e| match &e.what {
            What::Call { name, .. } => Some(name),
            _ => None,
        });
        let mut seen = 0u64;
        for n in names.take(MOST_CALLS) {
            seen += 1;
            let n = kind(n);
            match calls.get_mut(&*n) {
                Some(k) => *k += 1,
                None => _ = calls.insert(n.into_owned(), 1),
            }
        }
        let total: u64 = m.sys.log.calls.iter().sum();
        Did {
            stand,
            printed: printed(m),
            long,
            changes,
            early: Changes::new(),
            huge,
            touched: m.sys.world.files.changed.keys().map(|p| from_home(p, &home)).collect(),
            calls,
            total,
            forgot: seen < total,
            told: vec![],
            places: BTreeMap::new(),
        }
    }

    /// How a new program did the same as this one, or the first difference. `chance` has the changes of two runs of
    /// the old program, on different machines at different times: what varies there says nothing.
    pub fn judge(&self, new: &Did, chance: Option<(&Changes, &Changes)>) -> Result<Alike, Unlike> {
        let unlike = |changes: bool| move |t: String| Unlike { text: format!("the new program {t}"), changes };
        let unloaded = || self.other_end(new).filter(|_| !self.stand.has_run() || !new.stand.has_run());
        if let Some(t) = unloaded().or_else(|| self.other_output(new)).or_else(|| self.other_end(new)) {
            return Err(unlike(false)(t));
        }
        let lengths = |d: &Did| [d.long[0].0, d.long[1].0, d.printed.last().map_or(0, |b| b.len() as u64)];
        // one that was stopped may have printed less
        let length: u64 = lengths(self).into_iter().zip(lengths(new)).map(|(a, b)| a.min(b)).sum();
        let what = match (length, matches!(self.stand, Stand::Ended(..))) {
            (0, true) => "the same end".to_string(),
            (0, false) => "nothing different so far".to_string(),
            (n, true) => format!("the same {} of output and the same end", some(n, "byte")),
            (n, false) => format!("the same {} of output so far", some(n, "byte")),
        };
        let calls = format!("{} instead of {}", some(new.total, "system call"), count(self.total));
        if new.stand.is_early() {
            let more = if new.stand == Stand::Limit { ". --time gives it more" } else { "" };
            let gap = format!(
                "the new program may be less far than the old one (it {}), so only the start of its output was compared{more}",
                new.stand.text()
            );
            return Ok(Alike { text: format!("{what}, {calls}"), gaps: vec![gap] });
        }
        let changes = self.other_changes(new, chance).map_err(unlike(true))?;
        if !self.stand.is_whole() {
            let mut gap = format!(
                "the old program {} at the end of its run, so only what it did until then was compared: its output, and that the new one uses the same files and connections",
                self.stand.text()
            );
            let own: Vec<String> = self.own_calls(new).filter(|c| !is_quiet(c.0)).map(|c| c.0.into()).collect();
            if !own.is_empty() {
                gap += &format!(". The new one also made calls that the old one had not made by then: {}", few(&own))
            }
            let mut gaps = vec![gap];
            if self.long.iter().zip(&new.long).any(|(a, b)| a.0.min(b.0) > MOST_KEPT) {
                gaps.push(format!("only the first {} MB of the output were compared", MOST_KEPT >> 20))
            }
            return Ok(Alike { text: format!("{what}{changes}, {calls}"), gaps });
        }
        let own = self.other_calls(new, &what).map_err(unlike(false))?;
        let mut gaps = vec![];
        if self.huge || new.huge {
            let huge = "the changed files have more than 1 GB together, and only the length of the rest was compared";
            gaps.push(huge.into())
        }
        if self.is_full() || new.is_full() {
            gaps.push("there are too many changed files or events, and only the first ones were compared".into())
        }
        let waits = match (&self.stand, &new.stand) {
            (Stand::Waits(a), Stand::Waits(b)) if !words(a).eq(words(b)) => {
                format!(", the new one {} and the old one {}", new.stand.text(), self.stand.text())
            }
            _ => String::new(),
        };
        Ok(Alike { text: format!("{what}{changes}, {calls}{own}{waits}"), gaps })
    }

    /// More changes than these are not listed.
    fn is_full(&self) -> bool {
        self.touched.len() >= MOST_FILES || self.changes.len() >= MOST_CHANGES
    }

    fn other_output(&self, new: &Did) -> Option<String> {
        let whole = self.stand.is_whole() && new.stand.is_whole();
        let early = new.stand.is_early();
        // a start without anything is the start of every output
        let silent = new.printed.iter().all(|b| b.is_empty());
        let same = |a: &[u8], b: &[u8]| match whole {
            true => a == b,
            false => b.starts_with(a) || early && !silent && a.starts_with(b),
        };
        let Some((a, b)) = self.printed.iter().zip(&new.printed).find(|(a, b)| !same(a, b)) else {
            let long = whole && self.long != new.long;
            return long.then(|| format!("prints something else behind the first {} MB", MOST_KEPT >> 20));
        };
        let at = a.iter().zip(b).position(|(a, b)| a != b).unwrap_or(a.len().min(b.len()));
        let from = a[..at].iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1).max(at.saturating_sub(40));
        let line = |b: &[u8]| {
            let l = b[from..].split(|c| *c == b'\n').next().unwrap_or(&[]);
            if from == b.len() {
                "nothing more".into()
            } else {
                text(l, 80)
            }
        };
        Some(format!("prints {} instead of {}", line(b), line(a)))
    }

    fn other_end(&self, new: &Did) -> Option<String> {
        use Stand::*;
        let same = match (&self.stand, &new.stand) {
            (Unloaded(_), Unloaded(_)) => return Some(format!("{}, and the old one neither", new.stand.text())),
            (Ended(a, b, _), Ended(c, d, _)) => (a, b) == (c, d),
            (Ended(..) | Unloaded(_), _) | (_, Ended(_, true, _) | Unloaded(_)) => false,
            // a run that was not finished says nothing about what comes later
            (Sleeps | Stops(_) | Cut | Limit, _) | (_, Sleeps | Limit) => true,
            (Waits(_), Waits(_)) | (Loaded, Loaded) => true,
            _ => false,
        };
        (!same).then(|| format!("{}, the old one {}", new.stand.text(), self.stand.text()))
    }

    /// The first change that only one of both made, or how many both made. If the old program was stopped, the new one
    /// went on, so only what it never came to counts.
    fn other_changes(&self, new: &Did, chance: Option<(&Changes, &Changes)>) -> Result<String, String> {
        let stopped = !self.stand.is_whole();
        // names that only one of two runs of the old program has, by their group
        let mut names = BTreeMap::<(Sort, &str), [u64; 2]>::new();
        if let Some((a, b)) = chance {
            for (i, (a, b)) in [(a, b), (b, a)].into_iter().enumerate() {
                for d in a.keys().filter(|d| !b.contains_key(*d)) {
                    names.entry((d.sort, &d.group[..])).or_default()[i] += 1
                }
            }
        }
        let (mut odd, mut left) = (BTreeMap::<(Sort, &str), [u64; 2]>::new(), vec![]);
        let all: BTreeSet<&Deed> = self.changes.keys().chain(new.changes.keys()).collect();
        let mut same = [0; 4];
        for d in all {
            let (a, b) = (self.changes.get(d), new.changes.get(d));
            if a == b {
                same[d.sort as usize] += 1;
                continue;
            }
            if b.is_none() && a == self.early.get(d) {
                continue;
            }
            let gone_again = d.sort == Sort::Registry || new.touched.contains(&d.name);
            if stopped && (a.is_none() || b.is_some() || gone_again) {
                continue;
            }
            let group = (d.sort, &d.group[..]);
            let chance = chance.is_some_and(|(x, y)| match (x.get(d), y.get(d)) {
                (Some(x), Some(y)) => x != y && a.is_some() && b.is_some(),
                _ => names.contains_key(&group),
            });
            if !chance {
                return Err(other(d, a, b));
            }
            left.push(short(&d.name));
            if a.is_none() || b.is_none() {
                odd.entry(group).or_default()[b.is_some() as usize] += 1
            }
        }
        // the names may vary, but not how many there are, unless that varies as well
        let uneven = odd.iter().find(|(g, n)| n[0] != n[1] && names.get(*g).is_none_or(|n| n[0] == n[1]));
        if let Some(((_, g), n)) = uneven.filter(|_| !stopped) {
            let what = some(n[1], "new change");
            return Err(format!("makes {what} in {} in place of {} of the old one", short(g), n[0]));
        }
        let words = ["file", "registry value", "network event", "process event"];
        let list = same.iter().zip(words).filter(|x| *x.0 > 0).map(|(n, w)| some(*n, w));
        let list = list.collect::<Vec<_>>().join(", ");
        let mut text = if list.is_empty() { list } else { format!(", the same changes outside ({list})") };
        if !left.is_empty() {
            text += &format!(", without what the old program does differently every time ({})", few(&left))
        }
        Ok(text)
    }

    /// Calls that the new program makes and the old one never made.
    fn own_calls<'a>(&'a self, new: &'a Did) -> impl Iterator<Item = (&'a str, u64)> {
        let all = new.calls.iter().filter(move |c| !self.forgot && !self.calls.contains_key(c.0));
        all.map(|c| (&c.0[..], *c.1))
    }

    /// Calls of the protection are missing in the new program, but it has none of its own.
    fn other_calls(&self, new: &Did, what: &str) -> Result<String, String> {
        if let Some((n, k)) = self.own_calls(new).find(|c| !is_quiet(c.0)) {
            return Err(format!("has {what}, but makes {} of {n}, which the old one never makes", some(k, "call")));
        }
        if let Some(more) = new.total.checked_sub(self.total).filter(|n| *n > 0) {
            return Err(format!("has {what}, but {} that the old one did not make", some(more, "system call")));
        }
        let mut text = String::new();
        let own: Vec<String> = self.own_calls(new).map(|c| c.0.into()).collect();
        if !own.is_empty() {
            text += &format!(", only the new one uses {}", few(&own))
        }
        let more = |c: &(&String, &u64)| !is_quiet(c.0) && self.calls.get(c.0).is_some_and(|k| k < c.1);
        let often = new.calls.iter().filter(more).map(|(n, k)| format!("{n} {} times", count(*k)));
        let often: Vec<String> = often.collect();
        if !often.is_empty() && !self.forgot {
            text += &format!(", more often than before {}", few(&often))
        }
        // calls of the protection cannot be told from those of the program
        let gone = self.calls.keys().filter(|n| !new.forgot && !is_quiet(n) && !new.calls.contains_key(*n));
        let gone: Vec<String> = gone.cloned().collect();
        if !gone.is_empty() {
            text += &format!(", the new one no longer uses {}", few(&gone))
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};
    use serde_json::json;

    fn deed(name: &str) -> Deed {
        let (group, sort) = match name.rsplit_once('/') {
            Some((g, _)) => (g, Sort::File),
            None => (name.split(' ').next().unwrap(), Sort::Net),
        };
        Deed { sort, group: group.into(), name: name.into() }
    }

    fn list(all: &[(&str, &str)]) -> Changes {
        all.iter().map(|(name, holds)| (deed(name), held(holds.as_bytes()))).collect()
    }

    fn did(stand: Stand, printed: &str, changes: Changes) -> Did {
        Did {
            stand,
            printed: vec![printed.into(), vec![], vec![]],
            long: [(printed.len() as u64, 0), (0, 0)],
            touched: changes.keys().map(|d| d.name.clone()).collect(),
            changes,
            early: Changes::new(),
            huge: false,
            calls: BTreeMap::new(),
            total: 0,
            forgot: false,
            told: vec![],
            places: BTreeMap::new(),
        }
    }

    fn ended(changes: &[(&str, &str)]) -> Did {
        did(Stand::Ended(0, false, "code 0".into()), "", list(changes))
    }

    #[test]
    fn names_that_chance_makes_only_have_to_be_as_many() {
        let old = ended(&[("t/a1", "x"), ("t/log", "y")]);
        let chance = list(&[("t/b7", "x"), ("t/log", "y")]);
        let chance = Some((&old.changes, &chance));
        let judge = |new: &[(&str, &str)], chance| old.judge(&ended(new), chance).map(|a| a.text).map_err(|u| u.text);
        let new = [("t/c3", "x"), ("t/log", "y")];
        assert!(judge(&new, None).unwrap_err().contains("does not write t/a1"));
        let t = judge(&new, chance).unwrap();
        assert!(t.contains("(1 file), without what the old program does differently every time (t/a1, t/c3)"), "{t}");
        let more = [("t/c3", "x"), ("t/d4", "x"), ("t/log", "y")];
        let e = judge(&more, chance).unwrap_err();
        assert!(e.contains("makes 2 new changes in t in place of 1 of the old one"), "{e}");
        // a name that is always there has to be right
        let e = judge(&[("t/c3", "x"), ("t/log", "z")], chance).unwrap_err();
        assert!(e.contains("writes other bytes to t/log"), "{e}");
        let e = judge(&[("t/c3", "x"), ("t/log", "y"), ("other/f", "")], chance).unwrap_err();
        assert!(e.contains("writes other/f, which the old one does not"), "{e}")
    }

    #[test]
    fn what_the_packer_changed_is_not_expected() {
        let mut old = ended(&[("t/a", "x"), ("t/b", "y")]);
        assert!(old.judge(&ended(&[("t/b", "y")]), None).is_err());
        old.early = list(&[("t/a", "x"), ("t/b", "first")]);
        assert!(old.judge(&ended(&[("t/b", "y")]), None).is_ok());
        // the program itself wrote this one again
        let e = old.judge(&ended(&[]), None).unwrap_err();
        assert!(e.changes && e.text.contains("does not write t/b"), "{e:?}")
    }

    #[test]
    fn a_run_that_was_stopped_only_shows_a_start() {
        let old = did(Stand::Cut, "abc", list(&[("t/a", "x"), ("connect to h:1", "")]));
        let more = list(&[("t/a", "longer"), ("t/b", "y"), ("connect to h:1", "")]);
        let r = old.judge(&did(Stand::Cut, "abcdef", more.clone()), None).unwrap();
        assert!(r.gaps.len() == 1 && r.gaps[0].contains("the old program still runs"), "{r:?}");
        // it had enough instructions to come as far
        let e = old.judge(&did(Stand::Cut, "ab", more.clone()), None).unwrap_err();
        assert!(e.text.contains(" instead of "), "{e:?}");
        let r = old.judge(&did(Stand::Limit, "ab", more.clone()), None).unwrap();
        assert!(r.gaps[0].contains("--time") && r.text.starts_with("the same 2 bytes of output so far"), "{r:?}");
        assert!(old.judge(&did(Stand::Limit, "", more), None).is_err());
        let less = list(&[("connect to h:1", "")]);
        let e = old.judge(&did(Stand::Cut, "abcdef", less), None).unwrap_err();
        assert!(e.text.contains("does not write t/a"), "{e:?}")
    }

    #[test]
    fn a_library_that_was_not_loaded_did_nothing_the_same() {
        let no = || did(Stand::Unloaded("error 487".into()), "", Changes::new());
        let e = no().judge(&no(), None).unwrap_err().text;
        assert_eq!(e, "the new program could not be loaded (error 487), and the old one neither");
        for old in [Stand::Loaded, Stand::Ended(487, false, "code 487".into()), Stand::Cut, Stand::Limit] {
            let old = did(old, "loaded", Changes::new());
            let e = old.judge(&no(), None).unwrap_err().text;
            assert!(e.starts_with("the new program could not be loaded (error 487), the old one "), "{e}");
            assert!(no().judge(&old, None).unwrap_err().text.ends_with("the old one could not be loaded (error 487)"))
        }
    }

    #[test]
    fn a_program_that_goes_on_is_no_program_that_waits() {
        let waits = || did(Stand::Waits("thread 1 waits for a signal".into()), "a", Changes::new());
        assert!(waits().judge(&waits(), None).is_ok_and(|r| r.gaps.is_empty()));
        for other in [Stand::Cut, Stand::Loaded, Stand::Stops("odd".into()), Stand::Ended(0, false, "code 0".into())] {
            let e = waits().judge(&did(other, "a", Changes::new()), None).unwrap_err();
            assert!(e.text.ends_with("the old one waits (thread 1 waits for a signal)"), "{e:?}")
        }
        let r = waits().judge(&did(Stand::Sleeps, "a", Changes::new()), None).unwrap();
        assert!(r.gaps[0].contains("only sleeps"), "{r:?}");
        let on = |what: &str| did(Stand::Waits(format!("thread 7 waits for {what}")), "a", Changes::new());
        assert!(!waits().judge(&on("a signal"), None).unwrap().text.contains("waits"));
        let t = waits().judge(&on("an event"), None).unwrap().text;
        assert!(t.contains("the new one waits (thread 7 waits for an event) and the old one waits"), "{t}")
    }

    #[test]
    fn long_things_are_read_up_to_a_limit() {
        let read = |odd: u64| {
            move |at: u64, b: &mut [u8]| {
                b.iter_mut().enumerate().for_each(|(i, b)| *b = (at + i as u64 == odd) as u8);
                b.len()
            }
        };
        let of = |odd, most| sum(300_000, most, read(odd));
        assert_eq!(of(200_000, u64::MAX), of(200_000, u64::MAX));
        assert_ne!(of(200_000, u64::MAX), of(200_001, u64::MAX));
        assert_eq!(of(200_000, 1 << 16), of(200_001, 1 << 16));
        assert_eq!(sum(u64::MAX, u64::MAX, |_, _| 0).0, u64::MAX)
    }

    #[test]
    fn values_of_the_registry_are_compared_with_those_of_before() {
        let (e, a) = (Engine::new(Roots { linux: None, windows: None }), json!({"raw": true, "file": {"name": "t"}}));
        let mut m = crate::open::open(&e, "s1", &a, vec![0x90, 0xc3]).unwrap().0.m;
        let mut w = pretend_os::windows::Windows::default();
        w.reg = reg::Hive::empty();
        let k = w.reg.make(r"\Registry\Machine\SOFTWARE\T");
        for (name, kind) in [("Same", 4), ("Other", 4), ("Gone", 4)] {
            w.reg.set(k, name, kind, vec![1, 0, 0, 0])
        }
        let first = w.reg.clone();
        w.reg.set(k, "OTHER", 4, vec![2, 0, 0, 0]);
        w.reg.set(k, "", 1, vec![]);
        let x = w.reg.keys.get_mut(k).unwrap();
        std::sync::Arc::make_mut(&mut x.values).retain(|v| &*v.name != "Gone");
        x.written = filetime(m.sys.world.clock.start + 5);
        m.sys.os = Os::Windows(std::sync::Arc::new(w));
        let mut out = Changes::new();
        registry(&m, &first, &mut out);
        let names: Vec<(String, bool)> = out.iter().map(|(d, n)| (d.name.clone(), *n == Now::Gone)).collect();
        let path = |n: &str| format!(r"HKLM\SOFTWARE\T\{n}");
        assert_eq!(names, [(path("(default)"), false), (path("Gone"), true), (path("Other"), false)])
    }

    #[test]
    fn numbers_of_processes_are_no_difference() {
        assert_eq!(started("started process 4312: \"cmd\" /c x"), started("started process 8: \"cmd\" /c x"));
        assert_eq!(started("1003 runs /bin/sh: sh -c x").unwrap(), "starts /bin/sh: sh -c x");
        assert_eq!(started("wrote 0x20 bytes into process 9 at 0x1000").unwrap(), "writes into another process");
        assert_eq!(started("process 8 ended with code 0"), None);
        assert_eq!(started("looks up what runs here: x"), None)
    }

    #[test]
    fn a_routine_at_another_place_is_no_other_call() {
        for (name, then) in [
            ("DPC my.sys+0x1230", "DPC"),
            ("DPC 0xffffa00012340000", "DPC"),
            ("registry value \"a b\" for my!Entry+0x10", "registry value \"a b\" for"),
            ("my!Entry on processor 1", "on processor 1"),
            ("NtClose", "NtClose"),
        ] {
            assert_eq!(kind(name), then)
        }
    }

    #[test]
    fn names_of_calls_tell_what_stays_inside() {
        for n in ["NtProtectVirtualMemory", "NtMapViewOfSection", "NtTerminateThread", "mprotect", "clock_gettime"] {
            assert!(is_quiet(n), "{n}")
        }
        let loud = ["NtWriteFile", "NtSetValueKey", "NtTerminateProcess", "NtShutdownSystem", "NtRaiseHardError"];
        for n in loud.iter().chain(&["ZwDeleteFile", "unlink", "setuid", "kill", "number 453"]) {
            assert!(!is_quiet(n), "{n}")
        }
    }
}
