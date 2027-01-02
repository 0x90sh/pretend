//! All sessions of one process, and the single entry point to them: a command by name with its
//! options.

use crate::acts::blob;
use crate::brake::{self, lock, Brake, Holder};
use crate::bring::{Line, PART};
use crate::clean::lift::packed::{Saving, Sink};
use crate::look::b64;
use crate::say::{count, lines, short, some, Reply};
use crate::session::{Res, Session};
use crate::{open, save, table};
use pretend_os::vfs::Vfs;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::{Duration, Instant};

/// The folder of the lists, the keys and the packed system files: `PRETEND_HOME`, or `.pretend` in
/// the home of the user.
pub fn home() -> PathBuf {
    // an empty name would put the key into the folder where the command runs
    if let Some(p) = std::env::var_os("PRETEND_HOME").filter(|p| !p.is_empty()) {
        return p.into();
    }
    let h = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map_or_else(std::env::temp_dir, PathBuf::from);
    h.join(".pretend")
}

pub fn list() -> PathBuf {
    home().join("windows.txt")
}

#[derive(Clone, Debug)]
pub struct Roots {
    pub linux: Option<PathBuf>,
    pub windows: Option<PathBuf>,
}

/// The root folder of a Linux system: the folder itself or `linux` in it.
pub fn linux_root(p: &Path) -> Option<PathBuf> {
    let is = |p: &PathBuf| ["lib64", "lib", "usr/lib"].iter().any(|d| p.join(d).is_dir());
    [p.join("linux"), p.to_path_buf()].into_iter().find(is)
}

impl Roots {
    /// Looks at `PRETEND_SYSROOT`, beside the program and above it, then at the Windows of this
    /// computer.
    pub fn find() -> Roots {
        let mut places: Vec<PathBuf> = vec![];
        if let Some(p) = std::env::var_os("PRETEND_SYSROOT") {
            places.push(p.into())
        }
        for start in [std::env::current_exe().ok(), std::env::current_dir().ok()].into_iter().flatten() {
            places.extend(start.ancestors().take(6).map(|p| p.join("sysroot")))
        }
        let sub = |n: &str, sign: &str| places.iter().map(|p| p.join(n)).find(|p| p.join(sign).exists());
        let own = cfg!(target_os = "linux").then(|| PathBuf::from("/"));
        let told = std::env::var_os("PRETEND_SYSROOT").and_then(|p| linux_root(Path::new(&p)));
        let linux = told.or(sub("linux", "lib64")).or(sub("linux", "lib")).or(own);
        let packs: Vec<_> = places
            .iter()
            .filter_map(|p| p.parent())
            .chain([home().as_path()])
            .map(|p| p.join("windows.pack"))
            .collect();
        places.extend(packs);
        places.push(std::env::var_os("SystemDrive").map_or("/mnt/c".into(), |d| PathBuf::from(d).join("/")));
        let windows = places.into_iter().find(|p| p.is_file() || p.join("Windows/System32/ntdll.dll").exists());
        Roots { linux, windows }
    }
}

/// The folders with Microsoft symbol files for drivers: `PRETEND_SYMBOLS`, a folder `symbols` beside
/// the program, above it or in `.pretend`, and the store of the Windows debuggers.
pub fn symbol_places(roots: &Roots) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::env::var_os("PRETEND_SYMBOLS").iter().flat_map(std::env::split_paths).collect();
    for start in [std::env::current_exe().ok(), std::env::current_dir().ok()].into_iter().flatten() {
        v.extend(start.ancestors().take(6).map(|p| p.join("symbols")))
    }
    v.push(home().join("symbols"));
    v.extend(roots.windows.iter().map(|w| w.join("ProgramData/Dbg/sym")));
    v.retain(|p| p.is_dir());
    v
}

pub struct Slot {
    pub id: String,
    pub s: Mutex<Session>,
    brake: Brake,
    used: AtomicU64,
    closed: AtomicBool,
    now: Mutex<Option<(String, Instant)>>,
    queue: Mutex<Vec<String>>,
}

impl Slot {
    fn leaves(&self, cmd: &str) {
        let mut q = lock(&self.queue);
        q.iter().position(|c| c == cmd).map(|i| q.remove(i));
    }

    fn at_work(&self) -> Option<String> {
        lock(&self.now).as_ref().map(|n| format!("{}, for {} s", n.0, n.1.elapsed().as_secs()))
    }

    fn free(&self) -> Option<MutexGuard<'_, Session>> {
        match self.s.try_lock() {
            Ok(s) => Some(s),
            Err(TryLockError::Poisoned(p)) => {
                self.s.clear_poison();
                Some(p.into_inner())
            }
            Err(TryLockError::WouldBlock) => None,
        }
    }
}

#[derive(Default)]
struct Sessions(Mutex<BTreeMap<u32, Arc<Slot>>>);

impl Holder for Sessions {
    fn give(&self) -> bool {
        let mut all: Vec<Arc<Slot>> = lock(&self.0).values().cloned().collect();
        all.sort_by_key(|s| s.used.load(Ordering::Relaxed));
        all.iter().any(|x| x.free().is_some_and(|mut s| s.give()))
    }

    fn who(&self) -> Option<String> {
        let all: Vec<Arc<Slot>> = lock(&self.0).values().cloned().collect();
        let x = all.iter().max_by_key(|s| s.brake.held()).filter(|s| s.brake.held() > 100 << 20)?;
        Some(format!(
            "The snapshots of {} hold {} MB, pretend open --close {} frees them",
            x.id,
            count(x.brake.held() >> 20),
            x.id
        ))
    }
}

const MOST_SESSIONS: usize = 64;
/// The sessions used last, which keep all snapshots, and the size below which one is left alone.
const RECENT: usize = 3;
const LIGHT: u64 = 32 << 20;
const MOST_TIME: Duration = Duration::from_secs(600);
/// The size of a file that can be opened. A saved session has the program, its snapshots and all recovered functions.
pub const MOST_FILE: usize = 600 << 20;
/// The longest line accepted from a connection, which has room for such a file as text.
const MOST_LINE: usize = MOST_FILE / 3 * 4;

/// `lift` and `clean` give every function its own time instead, because a long list on a busy computer
/// may need any time in all. A time from the user is for the work itself, and what comes before and after
/// it has the usual time on top.
fn most_time(cmd: &str, a: &Value) -> Duration {
    match (cmd, a["time"].as_f64()) {
        ("lift" | "clean", None) => Duration::MAX,
        (_, given) => MOST_TIME + Duration::from_secs_f64(given.unwrap_or(0.0).clamp(0.0, 86400.0)),
    }
}

pub struct Engine {
    pub roots: Roots,
    pub linux: OnceLock<Result<Vfs, String>>,
    pub windows: OnceLock<Result<Vfs, String>>,
    sessions: Arc<Sessions>,
    next: AtomicU32,
    clock: AtomicU64,
    pub taught: Mutex<Vec<(String, String)>>,
    failed: Mutex<Option<String>>,
    pub addr: OnceLock<String>,
    pub key: OnceLock<String>,
}

#[derive(Default)]
pub struct Caller {
    gone: AtomicBool,
    now: Mutex<Option<Brake>>,
    /// Takes parts of a file before the answer.
    parts: OnceLock<Sink>,
}

impl Caller {
    pub fn leave(&self) {
        self.gone.store(true, Ordering::SeqCst);
        if let Some(b) = &*lock(&self.now) {
            b.pull("your request")
        }
    }

    pub fn has_left(&self) -> bool {
        self.gone.load(Ordering::SeqCst)
    }

    pub fn at(&self, b: &Brake) {
        *lock(&self.now) = Some(b.clone());
        if self.gone.load(Ordering::SeqCst) {
            b.pull("your request")
        }
    }

    fn done(&self) {
        *lock(&self.now) = None
    }
}

thread_local! {
    static PLACE: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

struct Place(String);

pub fn fail_at(place: String) -> ! {
    std::panic::resume_unwind(Box::new(Place(place)))
}

/// Where the last panic came from, as a file and a line.
pub fn last_place() -> String {
    PLACE.take()
}

/// Runs something in which a function of the engine may panic. Its result is dropped then, the
/// process goes on, and `Err` holds the place.
pub fn safe<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let old = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |i| {
            if let Some(l) = i.location() {
                let f = l.file().replace('\\', "/");
                let f = f.find("crates/").map_or(f.rsplit('/').next().unwrap_or(""), |i| &f[i..]);
                let at = format!("{f}:{}", l.line());
                let _ = PLACE.try_with(|p| p.replace(at));
            }
            old(i)
        }))
    });
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|e| match e.downcast::<Place>() {
        Ok(p) => p.0,
        Err(e) => match e.downcast::<pretend_os::vfs::Lost>() {
            Ok(l) => format!("{NO_FAULT}{}", l.0),
            Err(_) => PLACE.take(),
        },
    })
}

const NO_FAULT: char = '\0';
fn fault(place: &str) -> String {
    if let Some(why) = place.strip_prefix(NO_FAULT) {
        return why.into();
    }
    format!("a fault in Pretend itself, not in the program (at {place})")
}

impl Engine {
    pub fn new(roots: Roots) -> Engine {
        pretend_os::kernel::pdb::look_in(symbol_places(&roots));
        let _ = pretend_os::kernel::show::SIGNS.set(crate::known::sign);
        let _ = pretend_os::vfs::CALLER.set(crate::bring::fetch);
        let sessions = Arc::new(Sessions::default());
        let holder: std::sync::Weak<Sessions> = Arc::downgrade(&sessions);
        brake::add_holder(holder);
        Engine {
            roots,
            linux: OnceLock::new(),
            windows: OnceLock::new(),
            sessions,
            next: AtomicU32::new(1),
            clock: AtomicU64::new(1),
            taught: Default::default(),
            failed: Default::default(),
            addr: OnceLock::new(),
            key: OnceLock::new(),
        }
    }

    pub fn slot(&self, a: &Value) -> Res<Arc<Slot>> {
        let all = lock(&self.sessions.0);
        let list = || all.values().map(|s| s.id.clone()).collect::<Vec<_>>().join(", ");
        let s = match a["session"].as_str() {
            None if !a["session"].is_null() => {
                return Err(format!("a session name looks like s1, not {}", short(&a["session"].to_string())))
            }
            Some("last") | None => match (all.len(), a["session"].is_null()) {
                (0, _) => return Err("no program is open. pretend open FILE opens one".into()),
                _ if lock(&self.failed).is_some() => {
                    return Err(format!(
                        "{} did not start, so it has no session. Open sessions: {}",
                        lock(&self.failed).as_ref().unwrap(),
                        list()
                    ))
                }
                (n, true) if n > 1 => {
                    return Err(format!("which session? Open sessions: {}, last is the most recently used one", list()))
                }
                _ => all.values().max_by_key(|s| s.used.load(Ordering::Relaxed)).unwrap().clone(),
            },
            Some(id) => {
                let n = id.strip_prefix('s').and_then(|n| n.parse::<u32>().ok());
                match n.and_then(|n| all.get(&n)) {
                    Some(s) => s.clone(),
                    None if all.is_empty() => {
                        return Err(format!(
                            "there is no session {}, nothing is open. pretend open FILE opens a program",
                            short(id)
                        ))
                    }
                    None => return Err(format!("there is no session {}. Open sessions: {}", short(id), list())),
                }
            }
        };
        *lock(&self.failed) = None;
        s.used.store(self.clock.fetch_add(1, Ordering::Relaxed), Ordering::Relaxed);
        Ok(s)
    }

    /// Frees memory when this process has too much: idle sessions let go of what can be rebuilt, the
    /// longest unused first.
    fn make_room(&self) -> Res<()> {
        let most = brake::most();
        if brake::memory() < most / 4 * 3 && !brake::tight() {
            return Ok(());
        }
        let mut all: Vec<Arc<Slot>> = lock(&self.sessions.0).values().cloned().collect();
        all.sort_by_key(|s| s.used.load(Ordering::Relaxed));
        for s in &all {
            if let Some(mut s) = s.free() {
                while (brake::memory() >= most / 2 || brake::tight()) && s.give() {
                    brake::give_back()
                }
            }
            if brake::memory() < most / 2 && !brake::tight() {
                return Ok(());
            }
        }
        if brake::memory() < most / 10 * 9 {
            return Ok(());
        }
        Err(format!(
            "all sessions together use {} MB, the limit is {} MB. {}--close all closes them all",
            count(brake::memory() >> 20),
            count(most >> 20),
            self.sessions.who().map_or("pretend open ".into(), |w| w + ", ")
        ))
    }

    /// Finished sessions that were not used for a while keep only what their runs are repeated from.
    fn settle(&self) {
        if brake::memory() < brake::most() / 4 && !brake::tight() {
            return;
        }
        let mut all: Vec<Arc<Slot>> = lock(&self.sessions.0).values().cloned().collect();
        all.sort_by_key(|s| std::cmp::Reverse(s.used.load(Ordering::Relaxed)));
        let mut any = false;
        for x in all.iter().skip(RECENT) {
            if let Some(mut s) = x.free().filter(|s| s.size() > LIGHT) {
                s.shrink();
                s.brake.holds(s.size());
                any = true
            }
        }
        if any {
            brake::give_back()
        }
    }

    pub fn handle(&self, cmd: &str, a: &Value, who: &Caller) -> Res<Reply> {
        let r = safe(|| self.act(cmd, a, who));
        who.done();
        self.settle();
        r.unwrap_or_else(|p| Err(fault(&p)))
    }

    fn act(&self, cmd: &str, a: &Value, who: &Caller) -> Res<Reply> {
        let Some(c) = table::find(cmd) else {
            let all: Vec<&str> = table::CMDS.iter().map(|c| c.name).collect();
            return Err(format!("unknown command {:?}. Commands: {}", short(cmd), all.join(", ")));
        };
        if !cfg!(test) || a["seed"] != 666 {
            c.check(a)?
        }
        let a = &*c.worded(a);
        match cmd {
            "open" => return self.open(a, who),
            "script" => return self.script(a, who),
            _ => {}
        }
        self.make_room()?;
        let slot = self.slot(a)?;
        let mut wait = 1;
        let came = Instant::now();
        let mut before = None;
        let mut s = loop {
            if let Some(s) = slot.free() {
                break s;
            }
            if before.is_none() {
                before = slot.at_work().map(|w| w.split(',').next().unwrap().to_string());
                lock(&slot.queue).push(cmd.into());
            }
            if who.gone.load(Ordering::SeqCst) {
                slot.leaves(cmd);
                return Err("the request was canceled".into());
            }
            std::thread::sleep(Duration::from_millis(wait));
            wait = (wait + 1).min(20)
        };
        let waited = came.elapsed().as_secs();
        if before.is_some() {
            slot.leaves(cmd)
        }
        *lock(&slot.now) = Some((cmd.into(), Instant::now()));
        if slot.closed.load(Ordering::SeqCst) {
            return Err(format!("session {} was closed in the meantime", slot.id));
        }
        s.brake.free();
        s.small = false;
        who.at(&s.brake);
        if who.gone.load(Ordering::SeqCst) {
            return Err("the request was canceled".into());
        }
        let _guard = brake::watch(&s.brake);
        let _time = s.brake.within(most_time(cmd, a));
        let r = safe(|| {
            s.of_process(a, |s| {
                if cmd != "teach" && cmd != "note" {
                    let branch = s.cur.branch;
                    s.made_code(branch).ok();
                    s.seek_main(a)?
                }
                let named = ["look", "trace", "origin", "call", "solve", "lift", "clean", "name"];
                if named.contains(&cmd) && s.wants_names(cmd, a) {
                    s.recognize()?
                }
                match cmd {
                    #[cfg(test)]
                    _ if a["seed"] == 666 => panic!("for the test"),
                    "run" => s.cmd_run(a),
                    "look" => s.timed(cmd, a, |s| s.look(a)),
                    "calls" => s.calls(a),
                    "trace" => s.timed(cmd, a, |s| s.trace(a)),
                    "origin" => s.timed(cmd, a, |s| s.origin(a)),
                    "try" => s.timed(cmd, a, |s| s.cmd_try(a)),
                    "solve" => s.cmd_solve(a),
                    "lift" => {
                        s.clean.saving = match (a["save"] == true, self.key.get(), who.parts.get()) {
                            (false, ..) => None,
                            (true, Some(k), Some(to)) => Some(Saving::new(k, to.clone())),
                            _ => return Err("--save needs an engine of its own, which pretend starts by itself".into()),
                        };
                        s.timed(cmd, a, |s| s.cmd_lift(a))
                    }
                    "name" => s.cmd_name(a),
                    "clean" => s.timed(cmd, a, |s| s.clean_here(self, a)),
                    "call" => s.cmd_call(a),
                    "teach" => {
                        let r = s.cmd_teach(a)?;
                        let mut t = lock(&self.taught);
                        if let Some(f) = a["forget"].as_str() {
                            t.retain(|o| f != "all" && o.0 != f)
                        } else if let Some(x) = s.rules.sources.last().filter(|_| a["keep"] == true) {
                            t.retain(|o| o.0 != x.file);
                            t.push((x.file.clone(), x.text.clone()))
                        }
                        Ok(r)
                    }
                    "note" if a["save"].is_string() || a["save"] == true => {
                        let d = save::write(s, self.key.get());
                        let mut r =
                            Reply::new(format!("{} with {}", s.id, some(s.line.branches.len() as u64, "branch")));
                        r.put("raw", json!({"b64": b64(&d)}));
                        if let Some(t) = s.not_saved() {
                            r.line(t);
                        }
                        Ok(r)
                    }
                    "note" => s.cmd_note(a),
                    _ => unreachable!(),
                }
            })
        });
        *lock(&slot.now) = None;
        s.brake.holds(s.size());
        match r {
            Ok(Err(_)) if s.brake.on() => Err(s.brake.told()),
            Ok(Ok(mut r)) => {
                if let (Some(b), 2..) = (before, waited) {
                    r.line(format!("waited {waited} s for pretend {b} on the same session"));
                }
                Ok(r)
            }
            Ok(r) => r,
            Err(place) => match safe(|| s.recover()) {
                Ok(()) => Err(format!("{}. The session continues at {}", fault(&place), s.name(s.cur))),
                Err(_) => {
                    self.close(|x| x.id == slot.id);
                    Err(format!("{}. Session {} is lost, open the program again", fault(&place), slot.id))
                }
            },
        }
    }

    fn close(&self, which: impl Fn(&Slot) -> bool) -> usize {
        let gone: Vec<Arc<Slot>> = lock(&self.sessions.0).extract_if(.., |_, s| which(s)).map(|x| x.1).collect();
        for s in &gone {
            s.closed.store(true, Ordering::SeqCst);
            s.brake.pull("the end of the session")
        }
        let n = gone.len();
        drop(gone);
        brake::give_back();
        n
    }

    fn open(&self, a: &Value, who: &Caller) -> Res<Reply> {
        if let Some(c) = a["close"].as_str() {
            let last = if c == "last" { self.slot(&json!({"session": c}))?.id.clone() } else { c.into() };
            let c = &last[..];
            let n = self.close(|s| c == "all" || s.id == c);
            return match n {
                0 if c != "all" => Err(format!("there is no session {}", short(c))),
                _ if c == "all" => Ok(Reply::new(format!("closed {}", some(n as u64, "session")))),
                _ => Ok(Reply::new(format!("closed {c}"))),
            };
        }
        if a["file"].is_null() {
            return Ok(self.list());
        }
        if lock(&self.sessions.0).len() >= MOST_SESSIONS {
            return Err(format!("the limit of {MOST_SESSIONS} open programs is reached. pretend open --close s1 closes one, --close all closes them all"));
        }
        self.make_room()?;
        let data = blob(&a["file"]).ok_or("open needs the content of a file")?;
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let id = format!("s{n}");
        let made =
            if save::is_saved(&data) { save::read(self, &id, a, &data, who) } else { open::open(self, &id, a, data) };
        *lock(&self.failed) =
            made.as_ref().err().map(|_| a["file"]["name"].as_str().unwrap_or("the last program").into());
        let (s, mut r) = made?;
        if let Some(t) = brake::lowered() {
            r.line(t);
        }
        let slot = Slot {
            id,
            brake: s.brake.clone(),
            s: Mutex::new(s),
            used: AtomicU64::new(self.clock.fetch_add(1, Ordering::Relaxed)),
            closed: AtomicBool::new(false),
            now: Default::default(),
            queue: Default::default(),
        };
        lock(&self.sessions.0).insert(n, Arc::new(slot));
        Ok(r)
    }

    fn list(&self) -> Reply {
        let all: Vec<_> = lock(&self.sessions.0).values().cloned().collect();
        let mut r = Reply::new(if all.is_empty() {
            "no program is open".into()
        } else {
            format!("{} open", some(all.len() as u64, "session"))
        });
        let mut v = vec![];
        for x in &all {
            match x.free() {
                Some(s) => {
                    let mb = s.size() >> 20;
                    r.line(format!(
                        "{}  {}  {}, at {}, {}{}",
                        s.id,
                        s.file,
                        s.what,
                        s.name(s.cur),
                        some(s.line.branches.len() as u64, "branch"),
                        if mb > 100 { format!(", about {} MB of memory", count(mb)) } else { String::new() }
                    ));
                    v.push(json!({"session": s.id, "file": s.file, "what": s.what, "at": s.name(s.cur)}))
                }
                None => {
                    let work = x.at_work();
                    r.line(format!(
                        "{}  is busy{}",
                        x.id,
                        work.as_ref().map_or(String::new(), |w| format!(" with pretend {w}"))
                    ));
                    v.push(json!({"session": x.id, "running": true, "work": work, "waiting": *lock(&x.queue)}))
                }
            }
        }
        r.put("sessions", v);
        if all.is_empty() {
            r.next("pretend open FILE");
        }
        r
    }

    fn script(&self, a: &Value, who: &Caller) -> Res<Reply> {
        let slot = self.slot(a)?;
        let addr = self.addr.get().ok_or("scripts need the background process")?;
        let (name, src) = match (a["source"].as_str(), blob(&a["file"])) {
            (Some(s), _) => ("script.py".to_string(), s.as_bytes().to_vec()),
            (None, Some(b)) => (a["file"]["name"].as_str().unwrap_or("script.py").to_string(), b),
            _ => return Err("script needs a Python file".into()),
        };
        let room =
            crate::rules::Private::new().map_err(|e| format!("cannot create a directory for the script: {e}"))?;
        let (own, dir) = (room.0.join("script"), room.0.join("module"));
        let name = name.rsplit(['/', '\\']).next().unwrap().to_string();
        let file = own.join(&name);
        let put = || {
            std::fs::create_dir(&own)?;
            std::fs::create_dir(&dir)?;
            std::fs::write(dir.join("pretend.py"), crate::rules::CLIENT)?;
            std::fs::write(&file, src)
        };
        put().map_err(|e| format!("cannot write the script: {e}"))?;
        let args: Vec<String> = a["args"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| x.as_str().map_or(x.to_string(), String::from))
            .collect();
        let t0 = Instant::now();
        let mut c = std::process::Command::new(crate::rules::python_name())
            .args(["-u", "-X", "utf8"])
            .arg(&file)
            .args(args)
            .current_dir(&own)
            .env("PYTHONPATH", &dir)
            // a script called dis.py must not replace the module of that name
            .env("PYTHONSAFEPATH", "1")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("PRETEND_ADDR", addr)
            .env("PRETEND_SESSION", &slot.id)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("Python did not start: {e}"))?;
        const MAX: usize = 4 << 20;
        let read = |mut p: Box<dyn Read + Send>| {
            std::thread::spawn(move || {
                let mut v = vec![];
                let mut b = [0; 65536];
                while let Ok(n @ 1..) = p.read(&mut b) {
                    if v.len() < MAX {
                        v.extend(&b[..n])
                    }
                }
                v
            })
        };
        let (o, e) = (read(Box::new(c.stdout.take().unwrap())), read(Box::new(c.stderr.take().unwrap())));
        let time = Duration::from_secs(a["time"].as_u64().unwrap_or(600).min(86400));
        let mut wait = 1;
        let end = loop {
            if let Some(s) = c.try_wait().map_err(|e| e.to_string())? {
                break Ok(s);
            }
            if t0.elapsed() > time || who.gone.load(Ordering::SeqCst) {
                let _ = c.kill();
                let _ = c.wait();
                break Err(format!("stopped after {} s", t0.elapsed().as_secs()));
            }
            std::thread::sleep(Duration::from_millis(wait));
            wait = (wait * 2).min(50)
        };
        let (o, e) = (o.join().unwrap_or_default(), e.join().unwrap_or_default());
        drop(room);
        let o = String::from_utf8_lossy(&o).replace("\r\n", "\n");
        let e = String::from_utf8_lossy(&e).replace("\r\n", "\n");
        let took = format!("{:.1} s", t0.elapsed().as_secs_f64());
        let mut r = Reply::new(match &end {
            Ok(s) if s.success() => format!("{name} finished, {took}"),
            Ok(s) => format!("{name} FAILED with exit code {}, {took}", s.code().unwrap_or(-1)),
            Err(w) => format!("{name} was {w}"),
        });
        o.lines().for_each(|l| {
            r.line(l);
        });
        if !e.trim().is_empty() {
            let e = e.replace(&own.display().to_string(), "").replace(&dir.display().to_string(), "");
            r.line("error output:");
            let l: Vec<&str> = e.lines().collect();
            l[l.len().saturating_sub(15)..].iter().for_each(|l| {
                r.line(*l);
            });
        }
        r.put("output", o).put("errors", e).put("good", matches!(&end, Ok(s) if s.success()));
        r.cut(a["lines"].as_u64().map_or(400, |_| lines(a)), "--lines");
        Ok(r)
    }
}

pub fn line(e: &Engine, l: &str, who: &Caller) -> String {
    match read(l) {
        Ok(q) => answer(e, &q, who),
        Err(e) => refuse(&e),
    }
}

fn read(l: &str) -> Res<Value> {
    serde_json::from_str::<Value>(l).map_err(|e| format!("invalid JSON: {e}"))
}

fn answer(e: &Engine, q: &Value, who: &Caller) -> String {
    let r = e.handle(q["cmd"].as_str().unwrap_or(""), &q["args"], who);
    let whole = |r: Reply| {
        let mut v = json!({"ok": true, "text": r.text()});
        v["data"] = r.json();
        let mut out = Vec::with_capacity(size(&v) + 1024);
        serde_json::to_writer(&mut out, &v).unwrap();
        out.push(b'\n');
        String::from_utf8(out).unwrap()
    };
    let t = safe(|| r.map(whole));
    t.unwrap_or_else(|p| Err(fault(&p))).unwrap_or_else(|e| refuse(&e))
}

fn size(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len() + 8,
        Value::Array(a) => a.iter().map(size).sum::<usize>() + 2,
        Value::Object(o) => o.iter().map(|(k, v)| k.len() + 8 + size(v)).sum::<usize>() + 2,
        _ => 8,
    }
}

fn refuse(e: &str) -> String {
    json!({"ok": false, "text": format!("error: {e}\n"), "data": {"error": e}}).to_string() + "\n"
}

fn next_line(r: &mut impl std::io::BufRead, most: usize) -> Option<Res<String>> {
    let (mut l, mut long) = (vec![], false);
    loop {
        let b = match r.fill_buf() {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(b) if !b.is_empty() => b,
            _ => return None,
        };
        let end = b.iter().position(|c| *c == b'\n');
        let n = end.map_or(b.len(), |i| i + 1);
        if l.len() + n > most {
            (l, long) = (vec![], true)
        }
        if !long {
            l.extend_from_slice(&b[..n])
        }
        r.consume(n);
        if end.is_some() {
            break;
        }
    }
    if long {
        return Some(Err(format!(
            "the line is longer than {} MB. Files of up to {} MB can be opened",
            MOST_LINE >> 20,
            MOST_FILE >> 20
        )));
    }
    Some(Ok(String::from_utf8(l).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())))
}

pub fn serve(
    e: &Arc<Engine>,
    from: impl Read + Send + 'static,
    to: impl Write + Send + 'static,
    token: Option<&str>,
    stop: &dyn Fn(),
) {
    let mut r = std::io::BufReader::with_capacity(1 << 16, from);
    // a stranger may hold only little memory before it has shown the token
    if token.is_some() {
        let first = next_line(&mut r, 1000).and_then(|l| l.and_then(|l| read(&l)).ok());
        if first.is_none_or(|v| v["token"].as_str() != token) {
            return;
        }
    }
    let who = Arc::new(Caller::default());
    let to = Arc::new(Line::new(to, who.clone()));
    let client = Arc::downgrade(&to);
    let _ = who.parts.set(Arc::new(move |b| {
        client.upgrade().is_some_and(|l| l.send(format!("{PART}\"{}\"}}\n", b64(b)).as_bytes()))
    }));
    let (send, lines) = std::sync::mpsc::channel::<Res<String>>();
    let waiting = Arc::new(AtomicUsize::new(0));
    let (me, queue, line) = (who.clone(), Arc::downgrade(&waiting), Arc::downgrade(&to));
    std::thread::spawn(move || {
        'all: while let Some(l) = next_line(&mut r, MOST_LINE) {
            if let Some(l) = l.as_ref().ok().filter(|l| l.starts_with(crate::bring::ANSWER)) {
                match line.upgrade() {
                    Some(to) => to.answered(l),
                    None => break,
                }
                continue;
            }
            let n = l.as_ref().map_or(0, |l| l.len()) + EXTRA;
            loop {
                let Some(q) = queue.upgrade() else { break 'all };
                if q.load(Ordering::Relaxed) <= MOST_LINE {
                    q.fetch_add(n, Ordering::Relaxed);
                    break;
                }
                drop(q);
                std::thread::sleep(Duration::from_millis(10))
            }
            if send.send(l).is_err() {
                break;
            }
        }
        me.leave()
    });
    const EXTRA: usize = 1000;
    for l in lines {
        waiting.fetch_sub(l.as_ref().map_or(0, |l| l.len()) + EXTRA, Ordering::Relaxed);
        let q = l.and_then(|l| read(&l));
        if let Ok(v) = &q {
            match v["cmd"].as_str() {
                Some("stop") => {
                    to.send(b"{\"ok\":true,\"text\":\"stopped\\n\",\"data\":{}}\n");
                    stop();
                    return;
                }
                Some("about") => {
                    let n = lock(&e.sessions.0).len();
                    let d = json!({"ok": true, "text": format!("pretend {}, {}\n", env!("CARGO_PKG_VERSION"), some(n as u64, "session")), "data": {"version": env!("CARGO_PKG_VERSION"), "build": build(), "sessions": n, "borrows": true, "pid": std::process::id(), "linux": e.roots.linux, "windows": e.roots.windows}});
                    if !to.send(format!("{d}\n").as_bytes()) {
                        return;
                    }
                    continue;
                }
                None if v["lends"] == true => {
                    to.lends();
                    continue;
                }
                _ => {}
            }
        }
        let busy = to.busy();
        let a = match q {
            Ok(q) => answer(e, &q, &who),
            Err(t) => refuse(&t),
        };
        drop(busy);
        if !to.send(a.as_bytes()) {
            return;
        }
    }
}

pub fn build() -> String {
    let f = std::env::current_exe().and_then(std::fs::metadata);
    let t = f.as_ref().ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    format!("{}-{}", f.map_or(0, |m| m.len()), t.map_or(0, |t| t.as_secs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_has_a_limit() {
        let mut two = &b"0123456789\nab\n"[..];
        assert!(next_line(&mut two, 5).unwrap().is_err());
        assert_eq!(next_line(&mut two, 5).unwrap().unwrap(), "ab\n");
    }

    fn engine(n: usize) -> Arc<Engine> {
        let e = Engine::new(Roots { linux: None, windows: None });
        for _ in 0..n {
            let a = json!({"file": {"b64": b64(&[0x48, 0xff, 0xc0, 0xeb, 0xfb])}, "raw": true});
            e.handle("open", &a, &Caller::default()).map_err(|e| panic!("{e}")).ok();
        }
        Arc::new(e)
    }

    fn say(e: &Engine, cmd: &str, a: Value) -> Result<String, String> {
        e.handle(cmd, &a, &Caller::default()).map(|r| r.text())
    }

    #[test]
    fn a_panic_costs_at_most_its_session() {
        let e = engine(2);
        say(&e, "run", json!({"session": "s1", "count": 1000})).unwrap();
        let r = say(&e, "look", json!({"session": "s1", "seed": 666})).unwrap_err();
        assert!(
            r.contains("a fault in Pretend itself") && r.contains("engine.rs:") && !r.contains("for the test"),
            "{r}"
        );
        assert!(say(&e, "look", json!({"session": "s1", "what": ["regs"]})).unwrap().contains("main@1,000"));
        say(&e, "run", json!({"session": "s1", "count": 1000})).unwrap();
        say(&e, "run", json!({"session": "s2", "count": 1000})).unwrap();
    }

    #[test]
    fn idle_sessions_give_back_what_can_be_calculated_again() {
        let e = engine(1);
        say(&e, "run", json!({"session": "s1", "count": 200_000_000})).unwrap();
        let look = || say(&e, "look", json!({"session": "s1", "what": ["regs"], "at": "main@123456789"})).unwrap();
        let before = look();
        let mut left = 100;
        while e.sessions.give() {
            left -= 1;
            assert!(left > 0)
        }
        let slot = lock(&e.sessions.0)[&1].clone();
        assert!(slot.free().unwrap().line.branch(0).snaps.len() <= 2);
        assert_eq!(look(), before)
    }

    #[test]
    fn a_long_list_of_functions_has_no_time_limit() {
        assert_eq!(most_time("clean", &json!({"session": "s1"})), Duration::MAX);
        assert_eq!(most_time("lift", &json!({"session": "s1", "time": 1500})), MOST_TIME + Duration::from_secs(1500));
        assert_eq!(most_time("trace", &json!({"session": "s1"})), MOST_TIME);
        let b = Brake::default();
        let (_watched, _time) = (brake::watch(&b), b.within(Duration::MAX));
        std::thread::sleep(Duration::from_millis(150));
        assert!(!b.on())
    }

    #[test]
    fn a_recorded_run_is_searched_to_its_end() {
        let e = engine(1);
        say(&e, "run", json!({"session": "s1", "count": 30_000})).unwrap();
        let slot = lock(&e.sessions.0)[&1].clone();
        let mut s = slot.free().unwrap();
        s.limits.count = 1000;
        let start = crate::timeline::Moment { branch: 0, at: 0 };
        let until = |n| crate::timeline::Until { count: Some(n), ..Default::default() };
        assert_eq!(s.search(start, &until(20_000)), Ok(None));
        assert_eq!(s.m.cpu.icount, 20_000);
        // new code has the limit, counted from the end of what was recorded
        assert!(
            matches!(s.run(start, &until(90_000), vec![]), Ok(crate::timeline::Halt::Limit(w)) if w.contains("1,000"))
        );
        assert_eq!(s.cur.at, 31_000)
    }

    #[test]
    fn answers_that_were_cut_off() {
        let e = engine(1);
        say(&e, "run", json!({"session": "s1", "count": 20_000_000})).unwrap();
        let ask = |time: f64| say(&e, "trace", json!({"session": "s1", "what": "functions", "time": time})).unwrap();
        let t = ask(0.01);
        assert!(t.contains("sure: incomplete, stopped by the time limit") && !t.contains("exact"), "{t}");
        assert!(t.contains("next: pretend trace s1 functions --from main@"), "{t}");
        assert!(ask(600.0).contains("sure: exact for this run"))
    }

    #[test]
    fn root_folders_of_linux() {
        let base = std::env::temp_dir().join(format!("pretend-roots-{}", std::process::id()));
        for d in ["whole/lib64", "holds/linux/usr/lib", "other/Windows"] {
            std::fs::create_dir_all(base.join(d)).unwrap()
        }
        let of = |d: &str| linux_root(&base.join(d));
        assert_eq!(of("whole"), Some(base.join("whole")));
        assert_eq!(of("holds"), Some(base.join("holds/linux")));
        assert_eq!((of("other"), of("none")), (None, None));
        std::fs::remove_dir_all(&base).unwrap()
    }

    #[test]
    fn two_clients_and_one_that_leaves() {
        let e = engine(2);
        let from = Instant::now();
        let run = |s: &'static str, time: u64, who: Arc<Caller>| {
            let e = e.clone();
            std::thread::spawn(move || {
                e.handle("run", &json!({"session": s, "time": time, "count": 1u64 << 60}), &who).map(|r| r.text())
            })
        };
        let who = Arc::new(Caller::default());
        let long = run("s1", 300, who.clone());
        std::thread::sleep(Duration::from_millis(200));
        let second = run("s1", 1, Default::default());
        say(&e, "run", json!({"session": "s2", "count": 1000})).unwrap();
        assert!(from.elapsed() < Duration::from_secs(5) && !long.is_finished() && !second.is_finished());
        who.leave();
        let r = long.join().unwrap().unwrap_or_else(|e| e);
        assert!(r.contains("stopped by"), "{r}");
        let r = second.join().unwrap().unwrap();
        assert!(r.contains("time limit"), "{r}");
        let last = run("s1", 300, Default::default());
        std::thread::sleep(Duration::from_millis(200));
        say(&e, "open", json!({"close": "s1"})).unwrap();
        let r = last.join().unwrap().unwrap_or_else(|e| e);
        assert!(r.contains("the end of the session"), "{r}");
        assert!(from.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn a_panic_belongs_to_its_thread() {
        let all = std::sync::Barrier::new(8);
        let here = line!();
        let fall = |odd: bool| {
            all.wait();
            if odd {
                panic!("one")
            }
            panic!("two")
        };
        std::thread::scope(|s| {
            for i in 0..8 {
                let fall = &fall;
                s.spawn(move || {
                    for _ in 0..20 {
                        let place = safe(|| fall(i % 2 == 1)).unwrap_err();
                        let line = here + if i % 2 == 1 { 4 } else { 6 };
                        assert_eq!(place, format!("crates/session/src/engine.rs:{line}"))
                    }
                });
            }
        });
        assert_eq!(safe(|| fail_at("there:7".into())).unwrap_err(), "there:7");
    }
}
