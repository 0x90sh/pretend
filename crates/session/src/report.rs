//! `trace report`: one page about a run: what the file is, what it asked and checked, what it set
//! up, and what of that was never used.

use crate::asks::Question;
use crate::decides::Ran;
use crate::library::Compared;
use crate::say::{count, short, size, some, Reply};
use crate::session::{Res, Session};
use crate::survey::Wish;
use crate::timeline::Moment;
use crate::topics::{about, GROUPS};
use pretend_os::event::What;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const NAMES: usize = 5;
const FACTS: usize = 24;
const CONNECTIONS: usize = 8;

#[derive(Default)]
struct Row {
    names: Vec<String>,
    known: BTreeSet<String>,
    times: u64,
    first: u64,
}

impl Row {
    fn add(&mut self, name: String, at: u64, times: u64) {
        if self.times == 0 || at < self.first {
            self.first = at
        }
        self.times += times;
        if self.known.insert(name.clone()) {
            self.names.push(name)
        }
    }

    fn evidence(&self) -> String {
        if self.times == 1 {
            format!("once, {}", count(self.first))
        } else {
            format!("{} times from {}", count(self.times), count(self.first))
        }
    }

    fn text(&self, most: usize) -> String {
        let mut t = self.names.iter().take(most).cloned().collect::<Vec<_>>().join(", ");
        if self.names.len() > most {
            t += &format!(" and {} more", self.names.len() - most)
        }
        t
    }
}

#[derive(Default)]
struct Table(Vec<(&'static str, String, Row)>);
impl Table {
    fn add(&mut self, group: &'static str, what: &str, name: String, at: u64, times: u64) {
        let i = self.0.iter().position(|x| x.0 == group && x.1 == what).unwrap_or_else(|| {
            self.0.push((group, what.into(), Row::default()));
            self.0.len() - 1
        });
        self.0[i].2.add(name, at, times)
    }

    fn write(&self, r: &mut Reply, order: &[&str]) {
        for g in order {
            for (i, (_, what, row)) in self.0.iter().filter(|x| x.0 == *g).enumerate() {
                let head = if i == 0 { *g } else { "" };
                // what is missing decides what a program does, so these are listed in full
                let names = row.text(if what == NOT_FOUND { FACTS } else { NAMES });
                let names = if names == *what || names.is_empty() { String::new() } else { format!(": {names}") };
                r.line(format!("    {head:<10} {what}{names}   {}", row.evidence()));
            }
        }
    }

    fn json(&self, order: &[&str]) -> Value {
        let rows = self.0.iter().filter(|x| order.contains(&x.0));
        rows.map(|(g, what, row)| json!({"group": g, "about": what, "names": row.names, "times": row.times, "first": row.first})).collect()
    }
}

struct Did {
    at: u64,
    name: String,
    args: String,
    back: String,
}

const SETS_UP: &[(&str, &str, &str, &str)] = &[
    ("IoCreateDevice|WdmlibIoCreateDeviceSecure|IoCreateDeviceSecure", "devices", "device", "devicename"),
    ("IoCreateSymbolicLink|IoCreateUnprotectedSymbolicLink|ZwCreateSymbolicLinkObject", "devices", "symbolic link", "symboliclinkname"),
    ("IoRegisterDeviceInterface", "devices", "interface", "interfaceclassguid"),
    ("IoAttachDevice", "devices", "attached to another device", ""),
    ("PsCreateSystemThread|IoCreateSystemThread", "threads", "system thread", "startroutine"),
    ("CreateThread|CreateRemoteThread|_beginthread", "threads", "thread", "startaddress"),
    ("CreateRemoteThread|QueueUserAPC|WriteProcessMemory|VirtualAllocEx|KeInsertQueueApc", "threads", "access to other threads or programs", ""),
    ("PsSetCreateProcessNotify", "callbacks", "process start and exit", "notifyroutine"),
    ("PsSetCreateThreadNotify", "callbacks", "thread start and exit", "notifyroutine"),
    ("PsSetLoadImageNotify", "callbacks", "image loads", "notifyroutine"),
    ("ObRegisterCallbacks", "callbacks", "process and thread handles", ""),
    ("CmRegisterCallback", "callbacks", "registry access", "function"),
    ("FltRegisterFilter|FltStartFiltering", "callbacks", "file access", ""),
    ("FwpsCalloutRegister|FwpmFilterAdd", "callbacks", "network connections", ""),
    ("KeRegisterNmiCallback|KeRegisterBugCheck|KeRegisterProcessorChange|IoRegisterShutdown|IoRegisterLastChance|IoRegisterPlugPlay|ExRegisterCallback|PoRegister|SeRegister|IoRegisterBoot|IoRegisterDriverReinit|KeRegisterBoundCallback|IoRegisterFsRegistration", "callbacks", "other system events", "callbackroutine"),
    ("EtwRegister|EventRegister", "callbacks", "trace event source", ""),
    ("AddVectoredExceptionHandler|SetUnhandledExceptionFilter|SetWindowsHook|SetWinEventHook", "callbacks", "program or desktop events", ""),
    ("KeSetTimer|ExSetTimer|IoStartTimer|SetTimer|CreateTimerQueueTimer|SetThreadpoolTimer", "timers", "timers", ""),
    ("KeInsertQueueDpc|IoQueueWorkItem|ExQueueWorkItem|KeIpiGenericCall|KeGenericCallDpc", "timers", "deferred or cross-processor work", ""),
    ("StartServiceCtrlDispatcher|RegisterServiceCtrlHandler", "services", "runs as a service", "servicename|start"),
    ("CreateService|OpenService|OpenSCManager|StartService|ControlService|DeleteService", "services", "services", "servicename"),
    ("ZwSetValueKey|RegSetValue|RegSetKeyValue|RtlWriteRegistryValue|ZwCreateKey|RegCreateKey|ZwDeleteKey|ZwDeleteValueKey|RegDelete", "registry", "registry writes", "valuename|subkey|attributes|path"),
    ("ZwLoadDriver|NtLoadDriver", "services", "driver loads", ""),
    ("CreateProcess|ShellExecute|WinExec", "programs", "started programs", "commandline|applicationname|file"),
    ("CreateMutex|OpenMutex|CreateEvent|OpenEvent|CreateSemaphore|OpenSemaphore|CreateFileMapping|OpenFileMapping|CreateNamedPipe", OBJECTS, "named objects", "name"),
    ("=InternetOpenA|=InternetOpenW|=WinHttpOpen", "network", "user agent", "agent"),
];

const NOT_FOUND: &str = "not found";
/// Parts of the names, or whole names behind a `=`.
const READS: &[(&str, &str, &str, &str)] = &[
    (
        "ZwOpenFile|ZwCreateFile|IoCreateFile|CreateFileW|CreateFileA|FltCreateFile|=open|=open64|=openat|=fopen|=fopen64|=wfopen|=fopen_s|=wfopen_s|=sopen|=wopen|=OpenFile|=opendir",
        "files",
        "read",
        "filename|objectattributes|path|attributes",
    ),
    (
        "GetFileAttributes|FindFirstFile|PathFileExists|PathIsDirectory|=stat|=stat64|=lstat|=lstat64|=fstatat|=statx|=access|=faccessat|=waccess|=access_s|=stat64i32|=wstat64|=readlink",
        "files",
        "found",
        "filename|path",
    ),
    (
        "ZwOpenKey|ZwQueryValueKey|RegOpenKey|RegQueryValue|RegGetValue|RtlQueryRegistryValues|ZwEnumerateKey",
        "registry",
        "read",
        "attributes|subkey|valuename|key|name",
    ),
];

const MOST_CONDITIONS: usize = 24;
const OBJECTS: &str = "objects";
const TRIES: &[(&str, &str)] = &[
    ("process", "process:notepad.exe"),
    ("thread", "process:notepad.exe"),
    ("image", "image:version.dll"),
    ("registry", "registry:HKLM\\Software\\Test\\Value=1"),
    ("handle", "handle:explorer.exe"),
    ("trace", "etw:*"),
];

fn sets_up(name: &str, words: &str) -> bool {
    words.split('|').any(|w| w.strip_prefix('=').map_or_else(|| name.starts_with(w), |w| name == w))
}

fn argument(args: &str, words: &str) -> Option<String> {
    let l = crate::decides::pieces(args);
    let of = |w: &str| l.iter().find_map(|p| p.split_once('=').filter(|x| x.0.to_lowercase().contains(w))).map(|x| x.1);
    let v = words
        .split('|')
        .filter(|w| !w.is_empty())
        .find_map(of)
        .or_else(|| l.iter().find(|p| p.contains('"')).map(|p| p.split_once('=').map_or(*p, |x| x.1)))?;
    Some(short(v.trim().trim_start_matches('L').trim_matches('"')).replace(r"\\", r"\"))
}

/// Whether a name has one of the parts, or is one of the words behind a `=`.
fn is_one(name: &str, words: &str) -> bool {
    let bare = name.trim_start_matches('_');
    words.split('|').any(|w| w.strip_prefix('=').map_or_else(|| name.contains(w), |w| bare == w))
}

/// How long the program slept, in the order of the first time.
fn sleeps(did: &[Did]) -> Option<(String, Row)> {
    let (mut row, mut times) = (Row::default(), vec![]);
    for d in did.iter().filter(|d| matches!(&d.name[..], "Sleep" | "SleepEx" | "usleep" | "sleep")) {
        let n = crate::decides::pieces(&d.args).first()?.rsplit('=').next()?.parse::<u64>().ok()?;
        let ms = match &d.name[..] {
            "usleep" => n / 1000,
            "sleep" => n * 1000,
            _ => n,
        };
        if ms > 0 && ms < u32::MAX as u64 {
            row.add(String::new(), d.at, 1);
            match times.iter_mut().find(|t: &&mut (u64, u64)| t.0 == ms) {
                Some(t) => t.1 += 1,
                None => times.push((ms, 1)),
            }
        }
    }
    let one = |(ms, n): &(u64, u64)| {
        let t = match (ms / 1000, ms % 1000) {
            (0, ms) => format!("{ms} ms"),
            (s, 0) => format!("{} s", count(s)),
            (s, ms) => format!("{} s", format!("{}.{ms:03}", count(s)).trim_end_matches('0')),
        };
        if *n > 1 {
            format!("{t} ({} times)", count(*n))
        } else {
            t
        }
    };
    let more = if times.len() > NAMES { format!(" and {} other times", times.len() - NAMES) } else { String::new() };
    let text = times.iter().take(NAMES).map(one).collect::<Vec<_>>().join(", ");
    (row.times > 0).then(|| (format!("sleeps {text}{more}"), row))
}

impl Session {
    #[allow(clippy::type_complexity)]
    fn deeds(&mut self, from: Moment, to: Moment) -> Res<(Vec<Did>, Vec<Compared>, Vec<(u64, u64)>, Vec<String>)> {
        let driver = pretend_os::kernel::is_alone(&self.m) && !crate::names::asked_drivers(&self.m).is_empty();
        let mut gaps = vec![];
        if driver {
            self.goto(to)?;
            let own = self.names.own(&mut self.m);
            let l = self.m.sys.log.iter().filter(|e| e.at >= from.at && own.has(e.pc)).filter_map(|e| match &e.what {
                What::Call { name, args, text, .. } => {
                    Some(Did { at: e.at, name: name.to_string(), args: args.to_string(), back: text.to_string() })
                }
                _ => None,
            });
            let l = l.collect();
            let (gone, first) = self.m.sys.log.gone();
            if gone > 0 {
                gaps.push(format!(
                    "{} from number {} on, a long run keeps only the first and last ones",
                    some(gone, "call"),
                    count(first)
                ))
            }
            return Ok((l, vec![], vec![], gaps));
        }
        let s = self.survey(from, to, Wish { calls: true, ..Wish::default() }, vec![])?;
        let found = s.calls();
        let l = found.names().map(|(at, name, text)| {
            let (head, rest) = split(&text);
            Did { at, name: name.rsplit('!').next().unwrap().to_string(), args: head, back: rest }
        });
        let mut l: Vec<Did> = l.collect();
        // system calls without a library call, as from obfuscated code or a runtime of its own
        let (inside, last) = (found.inside(), found.full_at().unwrap_or(to.at));
        let (pid, own) = (self.m.pid(), self.names.own(&mut self.m));
        // on Windows the system itself asks a lot, for example after a crash
        let windows = matches!(self.m.sys.os, pretend_os::Os::Windows(_));
        for e in self.m.sys.log.iter().filter(|e| e.pid == pid && e.at >= from.at && e.at <= last) {
            let What::Call { name, args, text, .. } = &e.what else { continue };
            if (!windows || own.has(e.pc)) && about(name, args).is_some() && !inside(e.thread, e.at) {
                l.push(Did { at: e.at, name: name.to_string(), args: args.to_string(), back: text.to_string() })
            }
        }
        l.sort_by_key(|d| d.at);
        Ok((l, found.compared(), found.started.clone(), gaps))
    }

    pub fn trace_report(&mut self, a: &Value, max: usize) -> Res<Reply> {
        let (from, to) = self.stretch(a)?;
        let tip = if a["until"].is_string() { to } else { self.line.branch(to.branch).tip() };
        self.goto(tip)?;
        let state = self.how_it_stands();
        let logged = pretend_os::kernel::is_alone(&self.m) && !crate::names::asked_drivers(&self.m).is_empty();
        let s = self.survey(from, to, Wish { asks: true, code: true, calls: !logged }, vec![])?;
        self.goto(s.end)?;
        let mut q = self.asked(&s.asked, s.end, false);
        let ran = self.how_much_ran(&s.ran);
        let end = if logged { to } else { q.end };
        let (did, compared, started, gaps) = self.deeds(from, end)?;
        self.goto(end)?;

        let mut r = Reply::new(format!("report on {}, {} to {}", self.file, self.name(from), self.full(end)));
        r.line(self.what.clone());
        let (whole, used) = ran.parts.iter().fold((0, 0), |s, p| (s.0 + p.1, s.1 + p.2));
        let made =
            if ran.made.0 > 0 { format!(", and {} created at run time", size(ran.made.0)) } else { String::new() };
        r.line(format!(
            "{} of {} of its code ran, {}{made}",
            size(used),
            size(whole),
            crate::decides::percent(used, whole)
        ));
        let new = self.made_code(end.branch)?;
        self.show_origins(&new, &mut r)?;
        self.made_lines(&new, 0).into_iter().for_each(|l| _ = r.line(l));
        r.put("unpacked", self.made_json(&new));
        state.iter().for_each(|l| _ = r.line(l.clone()));
        r.lines.extend(self.machine_line(from, end, crate::machine::SHORT));
        self.goto(end)?;

        let mut asked = Table::default();
        let mut other: BTreeMap<String, Row> = BTreeMap::new();
        for d in &did {
            if ["Dereference", "IofCallDriver", "Close", "Acquire", "Release"].iter().any(|n| d.name.contains(n)) {
                continue;
            }
            let other = d.name.contains("Query")
                && !["Key", "File", "Object", "Performance", "Virtual", "Registry"].iter().any(|n| d.name.contains(n));
            if let Some((g, what)) = about(&d.name, &d.args).or(other.then_some(("system", "other queries"))) {
                asked.add(g, what, crate::decides::question(&d.name, &d.args), d.at, 1)
            }
        }
        // the start-up code of the C runtime asks for the features of the processor
        q.list.retain(|x| !started.iter().any(|s| s.0 <= x.row.first && x.row.last <= s.1));
        self.questions_by_topic(&q.list, &mut asked, &mut other);
        let before = r.lines.len();
        asked.write(&mut r, GROUPS);
        for (what, row) in &other {
            r.line(format!("    {:<10} {what}: {}   {}", "code", row.text(NAMES), row.evidence()));
        }
        let mut read = Table::default();
        for d in &did {
            if let Some((_, g, verb, words)) = READS.iter().find(|x| is_one(&d.name, x.0)) {
                let gone = ["NOT_FOUND", "ENOENT", "BAD_NET"].iter().any(|e| d.back.contains(e));
                if let Some(n) = argument(&d.args, words) {
                    read.add(g, if gone { NOT_FOUND } else { verb }, n, d.at, 1)
                }
            }
        }
        read.write(&mut r, &["files", "registry"]);
        let mut texts = Row::default();
        compared.iter().for_each(|c| texts.add(c.text.clone(), c.at, 1));
        if texts.times > 0 {
            r.line(format!("    {:<10} with fixed texts: {}   {}", "compared", texts.text(FACTS), texts.evidence()));
        }
        if let Some((text, row)) = sleeps(&did) {
            r.line(format!("    {:<10} {text}   {}", "waiting", row.evidence()));
        }
        let crypto = self.crypto(&did, &ran);
        if let Some((t, guess)) = &crypto {
            r.line(format!(
                "    {:<10} {t}{}",
                "crypto",
                if *guess { ". These functions ran, but that this driver called them is a guess" } else { "" }
            ));
        }

        let own = self.names.found.clone();
        let own = own.by_at.values().filter(|f| !f.library && f.is_name() && ran.has(f.at));
        let own: Vec<&str> = own.map(|f| &f.name[..]).take(16).collect();
        if !own.is_empty() {
            let head = if crypto.is_none() { "crypto" } else { "" };
            r.line(format!("    {head:<10} in its own code: {}   pretend look {} functions", own.join(", "), self.id));
        }

        match r.lines.len() > before {
            true => r.lines.insert(before, "asked and checked:".into()),
            false => r.lines.push("it did not query the machine".into()),
        }

        // conditions that were met count as well: this machine is more generous than many real ones
        let until = if logged { None } else { self.main_returns(a, from, end)? };
        let (conditions, seen) = match logged {
            true => (vec![], None),
            false => self.conditions(from, until.unwrap_or(end), &q.list, s, &ran)?,
        };
        self.goto(end)?;
        if !conditions.is_empty() {
            r.line("conditions on the answers, with the value and the limit:");
            let more = conditions.len().saturating_sub(MOST_CONDITIONS);
            conditions.iter().take(MOST_CONDITIONS).for_each(|l| _ = r.line(l.clone()));
            if more > 0 {
                r.line(format!("    ... {} more, pretend trace {} map --lines 400", count(more as u64), self.id));
            }
        }
        if let Some(m) = seen {
            r.gaps.push(format!(
                "conditions after {}, pretend trace {} map --time 300 takes longer",
                self.name(m),
                self.id
            ))
        }
        r.put("conditions", conditions);

        let mut made = Table::default();
        let mut refused = Row::default();
        for d in &did {
            if ["0xc0", "INVALID", "DENIED", "0 ERROR", "NOT_FOUND", "PRIVILEGE"].iter().any(|b| d.back.starts_with(b))
                || d.back.contains("DENIED")
            {
                if SETS_UP.iter().any(|x| sets_up(&d.name, x.0)) {
                    refused.add(format!("{} = {}", d.name, short(d.back.split("   ").next().unwrap_or(""))), d.at, 1)
                }
                continue;
            }
            for (_, g, what, words) in SETS_UP
                .iter()
                .filter(|x| sets_up(&d.name, x.0) || sets_up(d.name.trim_start_matches("Rtl"), x.0))
                .take(1)
            {
                let n = argument(&d.args, words).filter(|_| !words.is_empty());
                if n.is_none() && *g == OBJECTS {
                    continue;
                }
                made.add(g, what, n.unwrap_or(d.name.clone()), d.at, 1)
            }
        }
        let log = self.m.sys.log.clone();
        for e in log.iter().filter(|e| e.at >= from.at && e.at <= end.at) {
            match &e.what {
                What::File { what, path } => made.add(
                    if what.contains("registry") { "registry" } else { "files" },
                    what,
                    path.to_string(),
                    e.at,
                    1,
                ),
                What::Net { text } => {
                    let text = crate::say::cut(text, 300);
                    let known = made.0.iter().filter(|x| x.0 == "network").count();
                    match known < CONNECTIONS || made.0.iter().any(|x| x.1 == text) {
                        true => made.add("network", &text, String::new(), e.at, 1),
                        false => made.add("network", "other connections", String::new(), e.at, 1),
                    }
                }
                _ => {}
            }
        }

        const ORDER: &[&str] = &[
            "devices",
            "threads",
            "callbacks",
            "timers",
            "services",
            "programs",
            OBJECTS,
            "files",
            "registry",
            "network",
        ];
        if !made.0.is_empty() {
            r.line("set up:");
            made.write(&mut r, ORDER);
        }

        if refused.times > 0 {
            r.line(format!("refused attempts: {}   {}", refused.text(NAMES), refused.evidence()));
        }

        let mut outside = Table::default();
        let mut faults = Row::default();
        let own = self.names.own(&mut self.m);
        let fatal = self.fatal();
        for e in log.iter().filter(|e| e.at >= from.at && e.at <= end.at) {
            match &e.what {
                What::Call { name, args, text, .. } if pretend_os::kernel::outside::is_told(name) => {
                    let what = args.split(", ").take(2).collect::<Vec<_>>().join(", ");
                    outside.add("outside", &format!("{name} {}", short(&what)), short(text), e.at, 1)
                }
                What::Fault { name, handled: true, .. } if own.has(e.pc) && fatal != Some(e.at) => {
                    faults.add(name.to_string(), e.at, 1)
                }
                _ => {}
            }
        }
        if !outside.0.is_empty() {
            r.line("external requests:");
            outside.0.iter().take(12).for_each(|(_, what, row)| {
                _ = r.line(format!("    {what} = {}   {}", row.text(NAMES), row.evidence()))
            });
        }
        let thrown =
            self.trace_exceptions(&json!({"from": self.name(from), "until": self.name(to)}), 1).map_or(vec![], |r| {
                let rows = r.data["rows"].as_array().cloned().unwrap_or_default();
                rows.into_iter().filter(|x| x["code"].is_u64()).collect::<Vec<Value>>()
            });
        self.brake.check()?;
        self.goto(end)?;
        if !thrown.is_empty() {
            let mut kinds = Row::default();
            for t in thrown.iter().rev() {
                let word = |k: &str| t[k].as_str().unwrap_or("").to_string();
                let text = if t["text"].is_string() { format!(": {}", short(&word("text"))) } else { String::new() };
                kinds.add(format!("{}{text} at {}", word("type"), word("from")), t["at"].as_u64().unwrap_or(0), 1)
            }
            r.line(format!(
                "exceptions thrown: {}, the last first: {}   pretend trace {} exceptions",
                count(thrown.len() as u64),
                kinds.text(NAMES),
                self.id
            ));
        }
        if faults.times > 0 {
            r.line(format!(
                "exceptions raised and handled by its own code: {}   {}",
                faults.text(NAMES),
                faults.evidence()
            ));
        }

        let unused = self.unused(
            &did,
            &log.iter()
                .filter(|e| e.at >= from.at)
                .filter_map(|e| {
                    if let What::Call { name, args, .. } = &e.what {
                        Some(format!("{name}({args})"))
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>(),
        );
        let gone = if state.iter().any(|l| l.ends_with("unloaded")) {
            format!(" --at {}", self.name(end))
        } else {
            String::new()
        };
        let unused: Vec<_> = unused.into_iter().filter(|u| gone.is_empty() || !u.1.starts_with("unload:")).collect();
        if !unused.is_empty() {
            r.line("set up and never used in this run:");
            for (what, how) in &unused {
                let how = if how.is_empty() {
                    String::new()
                } else {
                    format!("   pretend run {}{gone} --set '{how}'", self.id)
                };
                r.line(format!("    {what}{how}"));
            }
        }
        r.put("what", self.what.clone())
            .put("asked", asked.json(GROUPS))
            .put("read", read.json(&["files", "registry"]))
            .put("set_up", made.json(ORDER))
            .put("outside", outside.json(&["outside"]));
        r.put("unused", unused.iter().map(|u| json!({"what": u.0, "try": u.1})).collect::<Vec<_>>());
        r.put("code", json!({"bytes": whole, "ran": used, "outside_of_files": ran.made.0}));
        r.put("crypto", crypto.map(|c| c.0));
        r.cut(max.max(80), "--json lists all of it");
        r.sure = "the lines are exact for this run, the topic of a question is derived from its name".into();
        if q.end.at < to.at {
            let what = if logged { "a list of questions without a call and of the code that ran" } else { "the part" };
            r.partly(format!("{what} after {} is missing, the time limit was reached", self.name(q.end)));
            r.next(format!("pretend trace {} report --time {}", self.id, self.limits.time.as_secs() * 4));
        }
        r.gaps.extend(gaps);
        r.gaps.push("calls to system functions that run as real code, for example string comparison".into());
        r.next(format!("pretend trace {} map   which of these results kept a path from running", self.id));
        if let Some(q) = q
            .list
            .iter()
            .filter(|q| q.kind < 2)
            .min_by_key(|q| (about(&q.name, "").is_none_or(|a| a.0 != "debugger"), q.row.first))
        {
            let word = q.name.split([' ', '.']).next().unwrap_or("");
            r.next(format!(
                "pretend trace {} asks --show {word}   every place that asked for it without a call",
                self.id
            ));
        }
        Ok(r)
    }

    /// The exception that ended the program, by the moment it was raised. The program had a chance to
    /// handle it and did not.
    fn fatal(&self) -> Option<u64> {
        let e = self.m.sys.ended.as_ref()?;
        let died = e.crash.is_some() || e.code as u32 >> 30 == 3;
        let faults = self.m.sys.log.iter().filter(|x| matches!(x.what, What::Fault { handled: true, .. }));
        faults.filter(|x| e.crash.as_ref().is_none_or(|c| c.pc == x.pc)).last().map(|x| x.at).filter(|_| died)
    }

    fn how_it_stands(&mut self) -> Vec<String> {
        let crash = self.m.sys.ended.as_ref().and_then(|e| e.crash.clone());
        if let Some(c) = crash {
            let place = self.show_addr(c.pc);
            return vec![format!("it crashed: {} at {place}. {}", c.what, c.text)];
        }
        if let Some(Ok(l)) = pretend_os::kernel::state::look(&self.m, "drivers") {
            let l: Vec<String> = l
                .into_iter()
                .filter(|x| x.0.starts_with("driver "))
                .map(|x| x.0.split(", at 0x").next().unwrap_or("").to_string())
                .collect();
            if !l.is_empty() {
                return l;
            }
        }
        let end = self
            .m
            .sys
            .log
            .iter()
            .filter_map(|e| if let What::End { text } = &e.what { Some(text.to_string()) } else { None })
            .last();
        vec![end.map_or("it is still running".into(), |t| format!("it ended: {t}"))]
    }

    fn questions_by_topic(&mut self, list: &[Question], asked: &mut Table, other: &mut BTreeMap<String, Row>) {
        let mut code = Row::default();
        for q in list {
            let (at, n) = (q.row.first, q.row.times);
            match q.kind {
                0 | 1 => {
                    let name = q.name.clone();
                    match about(&name, "") {
                        Some((g, what)) => asked.add(g, what, plain(&name), at, n),
                        None if q.kind == 1 => {
                            other.entry("system fields".into()).or_default().add(plain(&name), at, n)
                        }
                        None => other.entry("instructions".into()).or_default().add(name, at, n),
                    }
                }
                2 => code.add(q.name.trim_start_matches("code of ").to_string(), at, n),
                3 => other.entry("reads its own code as data".into()).or_default().add("its own code".into(), at, n),
                _ => other.entry("reads its own code as data".into()).or_default().add(
                    "code outside of files".into(),
                    at,
                    n,
                ),
            }
        }
        if code.times > 0 {
            other.insert("reads code of other modules as data".into(), code);
        }
    }

    fn crypto(&mut self, did: &[Did], ran: &Ran) -> Option<(String, bool)> {
        let is = |n: &str| {
            [
                "BCrypt",
                "NCrypt",
                "CryptEncrypt",
                "CryptDecrypt",
                "CryptHash",
                "CryptProtect",
                "CryptUnprotect",
                "CryptGenKey",
                "CryptDerive",
            ]
            .iter()
            .any(|p| n.starts_with(p))
        };
        let mut names: Vec<String> = vec![];
        let mut algorithms: BTreeSet<String> = BTreeSet::new();
        for d in did.iter().filter(|d| is(&d.name)) {
            if !names.contains(&d.name) {
                names.push(d.name.clone())
            }
            if let Some(n) = argument(&d.args, "algid").filter(|_| d.name.contains("OpenAlgorithm")) {
                algorithms.insert(n);
            }
        }
        let guess = names.is_empty();
        if let (true, pretend_os::Os::Windows(w)) = (guess, &self.m.sys.os) {
            let lib = w.ke.as_ref().and_then(|k| k.images.iter().find(|i| i.name.eq_ignore_ascii_case("cng.sys")))?;
            names = lib
                .exports
                .by
                .iter()
                .filter(|x| is(x.0) && ran.has(lib.base + *x.1 as u64))
                .map(|x| x.0.to_string())
                .collect();
        }
        if names.is_empty() {
            return None;
        }
        let what = if algorithms.is_empty() {
            String::new()
        } else {
            format!("{} with ", algorithms.into_iter().collect::<Vec<_>>().join(", "))
        };
        let more = names.len().saturating_sub(8);
        names.truncate(8);
        Some((
            format!("{what}{}{}", names.join(", "), if more > 0 { format!(" and {more} more") } else { String::new() }),
            guess,
        ))
    }

    fn unused(&mut self, did: &[Did], ran: &[String]) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = vec![];
        if pretend_os::kernel::state::look(&self.m, "drivers").is_none_or(|l| l.is_err()) {
            return out;
        }
        let rows =
            |s: &Session, t: &str| pretend_os::kernel::state::look(&s.m, t).and_then(|x| x.ok()).unwrap_or_default();
        let part =
            |l: &[(&'static str, String)], n: &str| l.iter().find(|p| p.0 == n).map_or(String::new(), |p| p.1.clone());
        let mine: Vec<String> =
            rows(self, "drivers").iter().filter(|x| x.0.starts_with("driver ")).map(|x| part(&x.1, "name")).collect();
        let own = |place: &str| mine.iter().any(|n| place.to_lowercase().starts_with(&n.to_lowercase()));
        let places: BTreeSet<&str> = ran
            .iter()
            .flat_map(|l| l.match_indices('(').map(|(i, _)| l[..i].rsplit(' ').next().unwrap_or("")))
            .collect();
        let called = |place: &str| places.contains(place);
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut routines: Vec<(String, String)> =
            rows(self, "callbacks").iter().map(|x| (part(&x.1, "kind"), part(&x.1, "function"))).collect();
        for d in did.iter().filter(|d| d.name.contains("Callback") || d.name.contains("NotifyRoutine")) {
            let kind = ["Process", "Thread", "Image", "Cm"]
                .iter()
                .find(|k| d.name.contains(**k))
                .map_or("other", |k| if *k == "Cm" { "registry" } else { k });
            if let Some(f) = argument(&d.args, "routine|function") {
                routines.push((kind.to_lowercase(), f))
            }
        }
        for (kind, f) in routines {
            if own(&f) && !called(&f) && seen.insert(f.clone()) {
                let how = TRIES.iter().find(|t| t.0 == kind).map_or("", |t| t.1);
                out.push((format!("{kind} callback {f}"), how.into()))
            }
        }
        for x in rows(self, "devices") {
            let (name, driver, functions) = (part(&x.1, "name"), part(&x.1, "driver"), part(&x.1, "functions"));
            if !mine.contains(&driver) || name.is_empty() {
                continue;
            }
            let door = self.door_of(&name, did).unwrap_or(format!(r"\\.\GLOBALROOT{name}"));
            let handler = functions.split(", ").find_map(|f| f.strip_prefix("device control ")).map(str::to_string);
            let sent: Vec<&String> =
                ran.iter().filter(|l| l.starts_with("IRP_MJ_DEVICE_CONTROL ") && l.contains(&name)).collect();
            let codes = handler.as_ref().map_or(vec![], |h| self.codes_in(h));
            let left: Vec<u32> =
                codes.into_iter().filter(|c| !sent.iter().any(|l| l.contains(&format!("{c:#x}")))).collect();
            if !left.is_empty() {
                let l: Vec<String> = left.iter().take(8).map(|c| format!("{c:#x}")).collect();
                let more = if left.len() > 8 { format!(" and {} more", left.len() - 8) } else { String::new() };
                out.push((
                    format!("request codes of {name} that its code compares with (a guess): {}{more}", l.join(", ")),
                    format!("ioctl:{door}:{:#x}=hex:00", left[0]),
                ))
            } else if sent.is_empty() && handler.is_some() {
                out.push((format!("requests to {name}, none has been sent"), format!("ioctl:{door}:0xCODE=hex:00")))
            }
        }
        for x in rows(self, "drivers").iter().filter(|x| x.0.starts_with("driver ") && part(&x.1, "state") == "runs") {
            let object = u64::from_str_radix(part(&x.1, "object").trim_start_matches("0x"), 16).unwrap_or(0);
            let mut b = [0; 8];
            self.m.cpu.peek(object + 0x68, &mut b);
            if u64::from_le_bytes(b) != 0 {
                out.push((format!("unloading {}", part(&x.1, "name")), format!("unload:{}", part(&x.1, "name"))))
            }
        }
        out
    }

    fn door_of(&mut self, device: &str, did: &[Did]) -> Option<String> {
        let d = did.iter().find(|d| {
            d.name.contains("SymbolicLink") && argument(&d.args, "devicename").is_some_and(|n| n == device)
        })?;
        let link = argument(&d.args, "symboliclinkname")?;
        Some(format!(r"\\.\{}", link.rsplit('\\').next()?))
    }

    fn codes_in(&mut self, place: &str) -> Vec<u32> {
        let Ok(start) = self.addr(place) else { return vec![] };
        let (mut out, mut todo, mut seen): (Vec<u32>, Vec<(u64, u32)>, HashMap<u64, ()>) =
            (vec![], vec![(start, 0)], HashMap::new());
        while let Some((at, depth)) = todo.pop() {
            if seen.insert(at, ()).is_some() || seen.len() > 40 {
                continue;
            }
            for (_, _, t) in self.insns(at, 400) {
                let number = |t: &str| {
                    t.rsplit([',', ' '])
                        .next()
                        .and_then(|x| x.strip_prefix("0x"))
                        .and_then(|x| u64::from_str_radix(x, 16).ok())
                };
                if t.starts_with("cmp ") || t.starts_with("sub ") || t.starts_with("mov ") {
                    let plain = t.split("   ;").next().unwrap().trim();
                    // CTL_CODE: device type in the upper half, then access, function and method
                    if let Some(v) = number(plain).filter(|v| {
                        *v >> 32 == 0
                            && matches!(*v >> 16, 0x22 | 0x12 | 0x9 | 0x7 | 0x2d | 0x8000..=0xfffe)
                            && *v & 0xffff != 0
                    }) {
                        if !plain.starts_with("mov ") && !out.contains(&(v as u32)) && out.len() < 64 {
                            out.push(v as u32)
                        }
                    }
                } else if t.starts_with("call 0x") && depth < 2 {
                    if let Some(to) = number(t.split("   ;").next().unwrap().trim()) {
                        todo.push((to, depth + 1))
                    }
                } else if t.starts_with("ret") || t.starts_with("int3") {
                    break;
                }
            }
        }
        out.sort_unstable();
        out
    }
}

pub fn split(text: &str) -> (String, String) {
    let Some(i) = text.find('(') else { return (String::new(), text.into()) };
    let b = text.as_bytes();
    let (mut depth, mut quote) = (0, false);
    for k in i..b.len() {
        match b[k] {
            b'"' if !crate::decides::escaped(b, k) => quote = !quote,
            b'(' if !quote => depth += 1,
            b')' if !quote => {
                depth -= 1;
                if depth == 0 {
                    return (text[i + 1..k].into(), text[k + 1..].trim_start_matches([' ', '=']).into());
                }
            }
            _ => {}
        }
    }
    (text[i + 1..].into(), String::new())
}

fn plain(name: &str) -> String {
    if name.starts_with('_') {
        name.split(" of ").next().unwrap_or(name).to_string()
    } else {
        name.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_calls() {
        assert!(is_one("GetFileAttributesA", READS[1].0) && is_one("_waccess", READS[1].0));
        assert!(!is_one("fdopen", READS[0].0) && !is_one("RegOpenKeyExA", READS[0].0));
        assert!(sets_up("WinHttpOpen", "=WinHttpOpen") && !sets_up("WinHttpOpenRequest", "=WinHttpOpen"));
        let sleep =
            |ms: u64, at| Did { at, name: "Sleep".into(), args: format!("milliseconds={ms}"), back: String::new() };
        let (text, row) = sleeps(&[sleep(500, 10), sleep(180_000, 20), sleep(500, 30)]).unwrap();
        assert_eq!((&text[..], row.times, row.first), ("sleeps 500 ms (2 times), 180 s", 3, 10));
    }

    #[test]
    fn arguments() {
        assert_eq!(
            split(r#"RegOpenKeyExW(key=HKLM, subkey=L"a)b") = 0   gives result=5"#),
            (r#"key=HKLM, subkey=L"a)b""#.into(), "0   gives result=5".into())
        );
        assert_eq!(
            argument(r#"driverobject=0x1 (driver x), devicename="\\Device\\PdX", a=1"#, "devicename").unwrap(),
            r"\Device\PdX"
        );
        assert_eq!(argument("notifyroutine=watch.sys+0x13e8, remove=0", "notifyroutine").unwrap(), "watch.sys+0x13e8");
        assert_eq!(argument("a=1, b=2", "name"), None);
        assert_eq!(argument(r#"path="C:\\Logs\\", size=0, more="\"x, y""#, "path").unwrap(), r"C:\Logs\");
        assert_eq!(split(r#"f(path="C:\\", b="(")=1"#).0, r#"path="C:\\", b="(""#);
    }
}
