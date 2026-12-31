//! The task scheduler, which `taskschd.dll` and `schtasks` reach over [MS-TSCH]. Each task is a file
//! below `System32\Tasks`, and access to the file is access to the task.

pub mod times;
pub mod work;
pub mod xml;

use super::kinds;
use super::rpc::{In, Ndr, No, Service};
use super::secure::{fresh, settle, Ace, Sd, AUTO_DACL, GUARD_DACL};
use super::token::{sid, Sid, Token};
use super::*;
use crate::event::What;
use crate::vfs::{Id, Node};
use manifest::Tag;
use pretend_keep::Keep;
use xml::{leaf, Bad};

pub const TASKS: Service = Service {
    id: "86d35949-83c9-4044-b424-db363231fd0c",
    name: "task scheduler",
    port: "LRPC-5e27b9c3f1a04d68ab",
    call,
};

pub const TABLE: &str = include_str!("table.txt");
const HOME: &str = "/C:/Windows/System32/Tasks";

#[derive(Clone, Keep)]
pub struct Known {
    path: String,
    hidden: bool,
    enabled: bool,
    last: Option<(u64, u32)>,
    due: Option<u64>,
    own: bool,
}

#[derive(Clone, Keep)]
struct Run {
    id: [u8; 16],
    task: String,
    pid: u32,
    action: usize,
    name: String,
    args: Vec<String>,
    until: u64,
}

#[derive(Clone, Default, Keep)]
pub struct Book {
    ready: bool,
    tasks: BTreeMap<String, Known>,
    runs: Vec<Run>,
    next: Option<u64>,
}

impl Book {
    fn plan(&mut self) {
        let dues = self.tasks.values().filter_map(|t| t.due);
        self.next = dues.chain(self.runs.iter().map(|r| r.until)).filter(|t| *t != u64::MAX).min()
    }
}

mod no {
    pub const NOT_FOUND: u32 = 0x8007_0002;
    pub const DENIED: u32 = 0x8007_0005;
    pub const NAME: u32 = 0x8007_007b;
    pub const NOT_EMPTY: u32 = 0x8007_0091;
    pub const EXISTS: u32 = 0x8007_00b7;
    pub const NO_ACCOUNT: u32 = 0x8007_0534;
    pub const PASSWORD: u32 = 0x8007_052e;
    pub const NOT_BUILT: u32 = 0x8000_4001;
    pub const INVALID: u32 = 0x8007_0057;
    pub const NOT_RUNNING: u32 = 0x8004_130b;
    pub const PAST: u32 = 0x8004_131e;
}

mod so {
    pub const HAS_NOT_RUN: u32 = 0x4_1303;
    pub const NO_MORE_RUNS: u32 = 0x4_1304;
    pub const NOT_SCHEDULED: u32 = 0x4_1305;
    pub const RUNNING: u32 = 0x4_1301;
}

mod with {
    pub const ONLY_LOOK: u32 = 1;
    pub const CREATE: u32 = 2;
    pub const UPDATE: u32 = 4;
    pub const DISABLED: u32 = 8;
    pub const NO_ENTRY: u32 = 0x10;
    pub const NO_START: u32 = 0x20;
}

const READ: u32 = 0x12_0089;
const WRITE: u32 = 2;
const RUN: u32 = 0x20;
const DELETE: u32 = 0x1_0000;

fn key(path: &str) -> String {
    path.to_lowercase()
}

fn place(path: &str) -> String {
    format!("{HOME}{}", path.replace('\\', "/")).trim_end_matches('/').into()
}

fn tidy(path: &str) -> Option<String> {
    let p = path.trim_matches('\\');
    let fine = |n: &str| {
        !n.is_empty()
            && n != "."
            && n != ".."
            && !n.contains(['/', ':', '*', '?', '"', '<', '>', '|'])
            && !n.chars().any(|c| (c as u32) < 32)
    };
    ((p.is_empty() || p.split('\\').all(fine)) && p.len() < 1024).then(|| format!(r"\{p}"))
}

impl Windows {
    pub fn tasks_ready(&mut self, m: &mut Machine) {
        if self.schedule.ready {
            return;
        }
        Arc::make_mut(&mut self.schedule).ready = true;
        let installed = root::INSTALLED;
        let text = times::written((installed / 1_000_000_000) as i64);
        let folder = |f: &str| format!(r"\Microsoft\Windows\{f}");
        let mut sds: HashMap<&str, &str> = HashMap::new();
        for l in TABLE.lines() {
            if let Some((n, t)) = l.strip_prefix("sd|").and_then(|l| l.split_once('|')) {
                sds.insert(n, t);
            }
            for f in l.strip_prefix("folders|").iter().flat_map(|l| l.split('|')) {
                root::put_folder(&mut m.sys.world.files, &place(&folder(f)), installed)
            }
        }
        let started = m.unix() - m.now();
        let system = Token::of_system(18, "");
        for (i, r) in xml::rows(TABLE).enumerate() {
            let sd = sds.get(r.sd).copied().unwrap_or("");
            let task = r.task(sd, &text);
            let at = place(&r.path);
            let up = at.rsplit_once('/').unwrap().0;
            root::put_folder(&mut m.sys.world.files, up, installed);
            let mut node = self.task_file(&task);
            node.times = [installed; 4];
            if let Some(given) = sddl::from_text(sd) {
                let above = m.sys.world.files.find(up).map(|n| self.file_sd(m, n));
                node.sd = descriptor(&system, Some(&given), above.as_ref()).ok().map(|s| Arc::new(s.bytes(7)))
            }
            let _ = m.sys.world.files.put(&at, node);
            let settings = |n: &str| task.kid("Settings").and_then(|s| s.say(n)) == Some("true");
            let enabled = task.kid("Settings").and_then(|s| s.say("Enabled")) != Some("false");
            let runs = |n: &str| {
                task.kid("Triggers").is_some_and(|t| t.kid(n).is_some_and(|t| t.say("Enabled") != Some("false")))
            };
            let ran = enabled
                && (runs("LogonTrigger")
                    || runs("BootTrigger")
                    || task.kid("Settings").is_some_and(|s| s.kid("MaintenanceSettings").is_some()));
            let last =
                ran.then(|| (started + (20 + i as u64 * 97 % 900) * 1_000_000_000, 0)).filter(|l| l.0 < m.unix());
            let known = Known { hidden: settings("Hidden"), enabled, last, due: None, own: false, path: r.path };
            Arc::make_mut(&mut self.schedule).tasks.insert(key(&known.path), known);
        }
    }

    fn task_file(&self, t: &Tag) -> Node {
        Node::file([&[0xff, 0xfe][..], &to_wide(&xml::write(t))].concat(), root::ARCHIVE)
    }

    fn task_node(&self, m: &Machine, path: &str) -> Option<Id> {
        m.sys.world.files.find(&place(path))
    }

    fn task_xml(&self, m: &mut Machine, path: &str) -> Option<Tag> {
        let node = self.task_node(m, path)?;
        let d = m.file_whole(node)?;
        xml::read(&from_wide(d.strip_prefix(&[0xff, 0xfe])?)).ok()
    }

    fn may_task(&self, m: &Machine, path: &str, want: u32) -> bool {
        let Some(n) = self.task_node(m, path) else { return false };
        self.judge(m, &self.file_sd(m, n), want, &kinds::map("File"), 0).is_ok()
    }

    fn known_task(&self, m: &Machine, path: &str, want: u32) -> Result<Known, u32> {
        let t = self.schedule.tasks.get(&key(path)).ok_or(no::NOT_FOUND)?;
        self.task_node(m, path).ok_or(no::NOT_FOUND)?;
        if self.may_task(m, path, want) {
            Ok(t.clone())
        } else {
            Err(no::DENIED)
        }
    }

    fn register(&mut self, m: &mut Machine, x: New) -> Result<String, Bad> {
        let bad = |code: u32| Bad { code, line: 0, column: 0, node: String::new(), value: String::new() };
        let mut task = xml::read(&x.text)?;
        let own = task.kid("RegistrationInfo").and_then(|r| r.say("URI")).map(|u| u.to_string());
        let path = match x.path.filter(|p| !p.is_empty()).or(own) {
            Some(p) => p,
            None => format!(r"\{}", guid_text(&self.chance(m))),
        };
        let path = tidy(&path).filter(|p| p.len() > 1).ok_or(bad(no::NAME))?;
        let old = self.schedule.tasks.get(&key(&path)).cloned();
        if x.flags & with::ONLY_LOOK != 0 {
            return Ok(path);
        }
        match (&old, x.flags) {
            (Some(_), f) if f & with::UPDATE == 0 => return Err(bad(no::EXISTS)),
            (None, f) if f & with::CREATE == 0 => return Err(bad(no::NOT_FOUND)),
            _ if self.task_node(m, &path).and_then(|n| m.sys.world.files.get(n)).is_some_and(|n| n.is_dir()) => {
                return Err(bad(no::EXISTS))
            }
            _ => {}
        }
        let who = self.acting(m);
        let admin = who.has(&sid(5, &[32, 544]), false);
        let runs_as = self.principal(m, &mut task, &x.creds, x.logon).map_err(|(code, value)| Bad {
            node: "UserId".into(),
            value,
            ..bad(code)
        })?;
        let ahead = self.minutes_ahead();
        let now = m.unix() as i64 / 1_000_000_000 + ahead * 60;
        let me = |t: &Tag| t.say("UserId").is_some_and(|u| self.sid_named(m, u).is_some_and(|s| s == who.user));
        for t in task.kid("Triggers").iter().flat_map(|t| &t.kids) {
            if !admin
                && (t.name == "BootTrigger"
                    || matches!(&*t.name, "LogonTrigger" | "SessionStateChangeTrigger") && !me(t))
            {
                return Err(bad(no::DENIED));
            }
            if let Some(end) = t.say("EndBoundary").filter(|e| times::moment(e, ahead).is_some_and(|e| e < now)) {
                return Err(Bad { node: "EndBoundary".into(), value: end.into(), ..bad(no::PAST) });
            }
        }
        let highest = task
            .kid("Principals")
            .and_then(|p| p.kids.first())
            .is_some_and(|p| p.say("RunLevel") == Some("HighestAvailable"));
        if !admin && (runs_as != who.user || highest || x.logon == 2) {
            return Err(bad(no::DENIED));
        }
        let given = x.sddl.as_deref().map(|t| sddl::from_text(t).ok_or(bad(no::INVALID))).transpose()?;
        let info = task.part("RegistrationInfo");
        info.kids.retain(|k| k.name != "URI" && (given.is_none() || k.name != "SecurityDescriptor"));
        info.kids.push(leaf("URI", &path));
        info.kids.extend(x.sddl.as_deref().map(|t| leaf("SecurityDescriptor", t)));
        if x.flags & with::DISABLED != 0 {
            task.part("Settings").set("Enabled", "false")
        }

        let at = place(&path);
        let up = at.rsplit_once('/').unwrap().0.to_string();
        let above = self.task_folder(m, &up).map_err(bad)?;
        if old.is_none() && self.file_access(m, above, WRITE, false).is_err()
            || old.is_some() && !self.may_task(m, &path, WRITE)
        {
            return Err(bad(no::DENIED));
        }
        let mut node = self.task_file(&task);
        node.times = [m.unix(); 4];
        node.sd = match self.task_node(m, &path).filter(|_| given.is_none()) {
            Some(n) => Some(Arc::new(self.file_sd(m, n).bytes(7))),
            None => {
                let mut sd =
                    descriptor(&who, given.as_ref(), Some(&self.file_sd(m, above))).map_err(|_| bad(no::DENIED))?;
                if x.flags & with::NO_ENTRY == 0 {
                    sd.dacl.get_or_insert_default().push(Ace::new(0, 0, READ, &runs_as))
                }
                Some(Arc::new(sd.bytes(7)))
            }
        };
        m.sys.world.files.put(&at, node).map_err(|_| bad(0x8007_0070))?;
        m.sys.world.files.note(at, if old.is_some() { "wrote" } else { "created" });

        let settings = |n: &str| task.kid("Settings").and_then(|s| s.say(n)).map(|v| matches!(v, "true" | "1"));
        let (hidden, enabled) = (settings("Hidden") == Some(true), settings("Enabled") != Some(false));
        let said = format!(
            "{} the task {path}: {}",
            if old.is_some() { "changed" } else { "registered" },
            self.told(m, &task, &runs_as)
        );
        m.event(What::Process { text: said.into() });
        let last = old.and_then(|o| o.last);
        let known = Known { path: path.clone(), hidden, enabled, last, due: None, own: true };
        Arc::make_mut(&mut self.schedule).tasks.insert(key(&path), known);
        self.next_start(m, &path, x.flags & with::NO_START == 0);
        Ok(path)
    }

    fn task_folder(&mut self, m: &mut Machine, at: &str) -> Result<Id, u32> {
        if let Some(n) = m.sys.world.files.find(at) {
            return if m.sys.world.files.get(n).is_some_and(|n| n.is_dir()) { Ok(n) } else { Err(no::EXISTS) };
        }
        let up = self.task_folder(m, at.rsplit_once('/').ok_or(no::NAME)?.0)?;
        // FILE_ADD_SUBDIRECTORY
        if self.file_access(m, up, 4, false).is_err() {
            return Err(no::DENIED);
        }
        let mut n = root::folder(m.unix());
        n.sd =
            fresh(&self.acting(m), None, Some(&self.file_sd(m, up)), "File", true).ok().map(|s| Arc::new(s.bytes(7)));
        m.sys.world.files.note(at.into(), "created");
        m.sys.world.files.put(at, n).map_err(|_| no::DENIED)
    }

    fn chance(&self, m: &mut Machine) -> [u8; 16] {
        let mut b = [0; 16];
        b.chunks_mut(8).for_each(|c| c.copy_from_slice(&m.cpu.random().to_le_bytes()));
        // UUID version 4
        (b[7], b[8]) = (b[7] & 0xf | 0x40, b[8] & 0x3f | 0x80);
        b
    }

    fn sid_named(&self, m: &Machine, name: &str) -> Option<Sid> {
        if let Some(t) = name.strip_prefix("S-1-") {
            let mut n = t.split('-').map(|n| n.parse::<u64>().ok());
            return Some(Sid(n.next()??, n.map(|n| n.map(|n| n as u32)).collect::<Option<_>>()?));
        }
        let plain = match name.to_ascii_lowercase().as_str() {
            "system" | "localsystem" | r"nt authority\system" => return Some(sid(5, &[18])),
            "localservice" => "LOCAL SERVICE",
            "networkservice" => "NETWORK SERVICE",
            _ => name,
        };
        lsa::by_name(self, &m.sys.world, plain).map(|a| a.sid)
    }

    fn principal(
        &self,
        m: &mut Machine,
        task: &mut Tag,
        creds: &[(String, String)],
        logon: u32,
    ) -> Result<Sid, (u32, String)> {
        let who = self.acting(m).user.clone();
        let author = task.kid("Actions").and_then(|a| a.get("Context")).unwrap_or("Author").to_string();
        let list = task.part("Principals");
        if list.kids.is_empty() {
            let mut p = leaf("Principal", "");
            p.attrs.push(("id".into(), author));
            list.kids.push(p)
        }
        let id = list.kids[0].get("id").unwrap_or("Author").to_string();
        let actions = task.part("Actions");
        if actions.get("Context").is_none() {
            actions.attrs.push(("Context".into(), id))
        }
        let p = &mut task.part("Principals").kids[0];
        if let Some((user, _)) = creds.first().filter(|c| !c.0.is_empty()) {
            p.kids.retain(|k| k.name != "GroupId");
            p.set("UserId", user)
        }
        let group = p.say("GroupId").map(|g| g.to_string());
        let name = group.clone().or(p.say("UserId").map(|u| u.to_string()));
        let found = match &name {
            Some(n) => self.sid_named(m, n).ok_or((no::NO_ACCOUNT, n.clone()))?,
            None => who,
        };
        p.set(if group.is_some() { "GroupId" } else { "UserId" }, &found.text());
        let service = found.0 == 5 && matches!(found.1[..], [18..=20]);
        if group.is_some() || service {
            p.kids.retain(|k| k.name != "LogonType");
        } else if let Some(way) = match logon {
            1 => Some("Password"),
            2 => Some("S4U"),
            6 => Some("InteractiveTokenOrPassword"),
            3 => Some("InteractiveToken"),
            _ if p.kid("LogonType").is_none() => Some("InteractiveToken"),
            _ => None,
        } {
            p.set("LogonType", way)
        }
        if let Some((user, password)) = creds.first().filter(|c| !service && logon == 1 && !c.1.is_empty()) {
            m.event(What::Process {
                text: format!("requests to run a task as {user} with the password {password:?}").into(),
            });
            return Err((no::PASSWORD, String::new()));
        }
        Ok(found)
    }

    fn task_list(&self, m: &Machine, path: &str, folders: bool, hidden: bool) -> Result<Vec<String>, u32> {
        let node = self
            .task_node(m, path)
            .filter(|n| m.sys.world.files.get(*n).is_some_and(|n| n.is_dir()))
            .ok_or(no::NOT_FOUND)?;
        let below = |n: &str| if path == "\\" { format!(r"\{n}") } else { format!(r"{path}\{n}") };
        if folders {
            let files = &m.sys.world.files;
            let dirs = files.list(node).into_iter().filter(|e| files.get(e.id).is_some_and(|n| n.is_dir()));
            let mut all: Vec<String> = dirs.map(|e| String::from_utf8_lossy(&e.name).into_owned()).collect();
            all.sort_by_key(|n| n.to_lowercase());
            return Ok(all);
        }
        let start = key(&below(""));
        let tasks = self
            .schedule
            .tasks
            .range(start.clone()..)
            .take_while(|t| t.0.starts_with(&start))
            .filter(|t| !t.0[start.len()..].contains('\\'));
        let seen = tasks.filter(|t| (hidden || !t.1.hidden) && self.may_task(m, &t.1.path, READ));
        Ok(seen.map(|t| t.1.path.rsplit('\\').next().unwrap_or("").to_string()).collect())
    }

    fn delete_task(&mut self, m: &mut Machine, path: &str) -> u32 {
        let Some(node) = self.task_node(m, path).filter(|_| path.len() > 1) else { return no::NOT_FOUND };
        if !self.may_task(m, path, DELETE) {
            return no::DENIED;
        }
        let dir = m.sys.world.files.get(node).is_some_and(|n| n.is_dir());
        if dir && !m.sys.world.files.list(node).is_empty() {
            return no::NOT_EMPTY;
        }
        let at = place(path);
        let (up, name) = at.rsplit_once('/').unwrap();
        let gone =
            m.sys.world.files.find(up).is_some_and(|up| m.sys.world.files.unlink(up, name.as_bytes(), dir).is_ok());
        if !gone {
            return no::DENIED;
        }
        m.sys.world.files.note(at.clone(), "deleted");
        m.event(What::Process {
            text: format!("deleted the {} {path}", if dir { "task folder" } else { "task" }).into(),
        });
        let book = Arc::make_mut(&mut self.schedule);
        book.tasks.remove(&key(path));
        book.plan();
        0
    }
}

fn descriptor(t: &Token, given: Option<&Sd>, above: Option<&Sd>) -> Result<Sd, Out> {
    let mut sd = fresh(t, None, above, "File", false)?;
    if let Some(g) = given {
        sd.owner = g.owner.clone().or(sd.owner);
        sd.group = g.group.clone().or(sd.group);
        if let Some(list) = &g.dacl {
            let mut all = settle(list, &kinds::map("File"));
            all.iter_mut().for_each(|a| a.flags = 0);
            if g.control & GUARD_DACL == 0 {
                all.extend(sd.dacl.take().into_iter().flatten())
            }
            sd.dacl = Some(all)
        }
    }
    sd.control &= !(AUTO_DACL | GUARD_DACL);
    Ok(sd)
}

fn guid_text(b: &[u8; 16]) -> String {
    format!("{{{}}}", rpc::uuid_text(b).to_uppercase())
}

struct New {
    path: Option<String>,
    text: String,
    flags: u32,
    sddl: Option<String>,
    logon: u32,
    creds: Vec<(String, String)>,
}

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    w.tasks_ready(m);
    let maybe = |a: &mut In| -> Result<Option<String>, No> {
        if a.ptr()? {
            a.text().map(Some)
        } else {
            Ok(None)
        }
    };
    let path_of = |t: &str| tidy(t).ok_or(no::NAME);
    match op {
        // highest supported version of the task format, 1.6
        0 => Ok(o.u32(0x1_0006).u32(0)),
        1 => {
            let path = maybe(a)?;
            let text = a.text()?;
            let flags = a.u32()?;
            let sddl = maybe(a)?;
            let (logon, n) = (a.u32()?, a.u32()?);
            let mut creds = vec![];
            if a.ptr()? {
                if a.u32()? != n || n > 8 {
                    return Err(No::Garbled);
                }
                let there = (0..n).map(|_| Ok((a.ptr()?, a.ptr()?, a.u32()?))).collect::<Result<Vec<_>, No>>()?;
                for (user, password, _) in there {
                    let mut one = |t: bool| if t { a.text() } else { Ok(String::new()) };
                    creds.push((one(user)?, one(password)?))
                }
            }
            Ok(match w.register(m, New { path, text, flags, sddl, logon, creds }) {
                Ok(path) => o.ptr(true).text(&path).ptr(false).u32(0),
                Err(b) if b.line == 0 && b.node.is_empty() => o.ptr(false).ptr(false).u32(b.code),
                Err(b) => o
                    .ptr(false)
                    .ptr(true)
                    .u32(b.line)
                    .u32(b.column)
                    .ptr(true)
                    .ptr(true)
                    .text(&b.node)
                    .text(&b.value)
                    .u32(b.code),
            })
        }
        2 => {
            let path = a.text()?;
            a.text()?;
            let languages = a.u32()?;
            let text = path_of(&path)
                .and_then(|p| w.known_task(m, &p, READ))
                .and_then(|t| w.task_xml(m, &t.path).ok_or(no::NOT_FOUND));
            Ok(match text {
                Ok(mut t) => {
                    for k in t.part("RegistrationInfo").kids.iter_mut().filter(|_| languages > 0) {
                        if let Some(said) = k.text.trim().strip_prefix("$(").and_then(|n| m.said(n.strip_suffix(')')?))
                        {
                            k.text = said
                        }
                    }
                    o.ptr(true).text(&xml::write(&t)).u32(0)
                }
                Err(e) => o.ptr(false).u32(e),
            })
        }
        3 => {
            let path = a.text()?;
            let sddl = maybe(a)?;
            let made = path_of(&path).and_then(|p| {
                if w.task_node(m, &p).is_some() {
                    return Err(no::EXISTS);
                }
                let n = w.task_folder(m, &place(&p))?;
                if let Some(t) = sddl {
                    let given = sddl::from_text(&t).ok_or(no::INVALID)?;
                    let sd = fresh(&w.acting(m), Some(&given), None, "File", true).map_err(|_| no::DENIED)?;
                    m.sys.world.files.get_mut(n).unwrap().sd = Some(Arc::new(sd.bytes(7)))
                }
                m.event(What::Process { text: format!("created the task folder {p}").into() });
                Ok(())
            });
            Ok(o.u32(made.err().unwrap_or(0)))
        }
        4 => {
            let (path, sddl) = (a.text()?, a.text()?);
            // WRITE_DAC
            let set = path_of(&path).and_then(|p| {
                let n = w.task_node(m, &p).ok_or(no::NOT_FOUND)?;
                let given = sddl::from_text(&sddl).ok_or(no::INVALID)?;
                if !w.may_task(m, &p, 0x4_0000) {
                    return Err(no::DENIED);
                }
                let mut sd = descriptor(&w.acting(m), Some(&given), None).map_err(|_| no::DENIED)?;
                let old = w.file_sd(m, n);
                (sd.owner, sd.group) = (given.owner.or(old.owner), given.group.or(old.group));
                m.sys.world.files.get_mut(n).unwrap().sd = Some(Arc::new(sd.bytes(7)));
                m.event(What::Process { text: format!("changed the permissions of the task {p} to {sddl}").into() });
                Ok(())
            });
            Ok(o.u32(set.err().unwrap_or(0)))
        }
        5 => {
            let (path, info) = (a.text()?, a.u32()?);
            // READ_CONTROL
            let sd = path_of(&path).and_then(|p| {
                let n = w.task_node(m, &p).ok_or(no::NOT_FOUND)?;
                if w.may_task(m, &p, 0x2_0000) {
                    Ok(w.file_sd(m, n))
                } else {
                    Err(no::DENIED)
                }
            });
            Ok(match sd {
                Ok(sd) => o.ptr(true).text(&sddl::text(&sd, info)).u32(0),
                Err(e) => o.ptr(false).u32(e),
            })
        }
        6 | 7 => {
            let path = a.text()?;
            let (flags, start, most) = (a.u32()?, a.u32()? as usize, a.u32()? as usize);
            let all = match path_of(&path).and_then(|p| w.task_list(m, &p, op == 6, flags & 1 != 0)) {
                Ok(l) => l,
                Err(e) => return Ok(o.u32s(&[0, 0]).ptr(false).u32(e)),
            };
            let some: Vec<&String> = all.iter().skip(start).take(most).collect();
            let end = start.min(all.len()) + some.len();
            let more = (end < all.len()) as u32;
            if some.is_empty() {
                return Ok(o.u32s(&[end as u32, 0]).ptr(false).u32(more));
            }
            let o = o.u32s(&[end as u32, some.len() as u32]).ptr(true).u32(some.len() as u32);
            let o = some.iter().fold(o, |o, _| o.ptr(true));
            Ok(some.iter().fold(o, |o, n| o.text(n)).u32(more))
        }
        14 => Ok(o.u32(no::NOT_BUILT)),
        8..=13 | 15..=19 => w.work_call(m, op, a),
        _ => Err(No::Unknown("".into())),
    }
}
