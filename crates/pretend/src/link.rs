//! The connection to the engine: a background process on this computer, or one in the container.

use crate::wall::Wall;
use crate::{lend, private, random};
use pretend_session::brake::{self, lock};
use pretend_session::bring::{PART, QUESTION};
use pretend_session::engine::{self, build, home, Engine, Roots};
use pretend_session::look::unb64;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Here,
    Container,
}

pub fn name() -> String {
    std::env::var("PRETEND_CONTAINER").ok().filter(|n| !n.is_empty()).unwrap_or("pretend".into())
}

pub const IMAGE: &str = "pretend:local";
const BUILD: &str = "docker build -t pretend:local .";

pub struct Link {
    r: BufReader<Box<dyn Read + Send>>,
    w: Box<dyn Write + Send>,
    pub cut: Cut,
    pub wall: Option<Arc<Wall>>,
}

#[derive(Clone)]
pub struct Cut(Arc<dyn Fn() + Send + Sync>);
impl Cut {
    pub fn now(&self) {
        (self.0)()
    }
}

pub struct Said {
    pub ok: bool,
    pub text: String,
    pub data: Value,
}

impl Link {
    pub fn ask(&mut self, cmd: &str, args: &Value) -> Result<Said, String> {
        self.ask_with(cmd, args, &mut |_| {})
    }

    /// Like `ask`, for a command that gives parts of a file before its answer.
    pub fn ask_with(&mut self, cmd: &str, args: &Value, part: &mut dyn FnMut(&[u8])) -> Result<Said, String> {
        let mut l = json!({"cmd": cmd, "args": args}).to_string();
        l.push('\n');
        self.w.write_all(l.as_bytes()).and_then(|_| self.w.flush()).map_err(|e| gone(e.to_string()))?;
        self.hear(room(), part)
    }

    /// Reads the answer, for which there are `most` bytes of memory, and hands out the files that the engine asks for
    /// before it.
    fn hear(&mut self, most: u64, part: &mut dyn FnMut(&[u8])) -> Result<Said, String> {
        let mut a = vec![];
        loop {
            a.clear();
            let n = Read::take(&mut self.r, most / 3).read_until(b'\n', &mut a).map_err(|e| gone(e.to_string()))?;
            if n == 0 {
                return Err(gone("connection closed".into()));
            }
            if n as u64 == most / 3 && !a.ends_with(b"\n") || size(&a) > most {
                self.cut.now();
                return Err(format!(
                    "the answer of the engine needs more than the {} MB of memory left for it. Request less at once",
                    most >> 20
                ));
            }
            if a.starts_with(PART.as_bytes()) {
                let v: Value = serde_json::from_slice(&a).map_err(|e| gone(e.to_string()))?;
                part(&v["part"].as_str().and_then(unb64).ok_or_else(|| gone("a part is malformed".into()))?);
                continue;
            }
            if !a.starts_with(QUESTION.as_bytes()) {
                break;
            }
            let back = lend::answer(&String::from_utf8_lossy(&a), self.wall.as_deref());
            self.w.write_all(back.as_bytes()).and_then(|_| self.w.flush()).map_err(|e| gone(e.to_string()))?
        }
        let mut v: Value = serde_json::from_slice(&a).map_err(|e| gone(e.to_string()))?;
        let data = v.get_mut("data").map(Value::take).unwrap_or_default();
        Ok(Said { ok: v["ok"] == true, text: v["text"].as_str().unwrap_or("").into(), data })
    }

    fn lends(mut self) -> Result<Link, String> {
        if self.ask("about", &Value::Null)?.data["borrows"] == true {
            self.w.write_all(b"{\"lends\":true}\n").map_err(|e| e.to_string())?
        }
        Ok(self)
    }
}

fn gone(e: String) -> String {
    format!("the engine did not answer ({e}). Its sessions may be lost, pretend open lists the remaining ones")
}

/// The memory for an answer of the engine, which a hostile program may have taken over.
fn room() -> u64 {
    brake::spare().max(192 << 20)
}

/// About the most memory that an answer takes. Its bytes exist up to three times until they are stored. Short values
/// need far more than their text: an object has room for 11 members at once, and a list for 4 values.
fn size(answer: &[u8]) -> u64 {
    let (mut all, mut text, mut escaped) = (0, false, false);
    for c in answer {
        all += match c {
            b'{' if !text => 700,
            b'[' | b',' if !text => 150,
            _ => 3,
        };
        text ^= *c == b'"' && !escaped;
        escaped = *c == b'\\' && !escaped
    }
    all
}

fn address_file() -> PathBuf {
    home().join("address")
}

#[cfg(unix)]
fn connect() -> std::io::Result<Link> {
    use std::os::unix::net::UnixStream;
    let s = UnixStream::connect(home().join("socket"))?;
    let (a, b) = (s.try_clone()?, s.try_clone()?);
    let cut = Cut(Arc::new(move || {
        let _ = b.shutdown(std::net::Shutdown::Both);
    }));
    Ok(Link { r: BufReader::new(Box::new(a)), w: Box::new(s), cut, wall: None })
}

#[cfg(not(unix))]
fn connect() -> std::io::Result<Link> {
    use std::net::TcpStream;
    let bad = || std::io::Error::new(std::io::ErrorKind::NotFound, "invalid address");
    let t = std::fs::read_to_string(address_file())?;
    let mut p = t.trim().split(':').skip(1);
    let (host, port, token) = (
        p.next().ok_or_else(bad)?,
        p.next().and_then(|p| p.parse::<u16>().ok()).ok_or_else(bad)?,
        p.next().ok_or_else(bad)?,
    );
    let addr = format!("{host}:{port}").parse().map_err(|_| bad())?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    s.set_nodelay(true)?;
    s.write_all(format!("{}\n", json!({"token": token})).as_bytes())?;
    let (a, b) = (s.try_clone()?, s.try_clone()?);
    let cut = Cut(Arc::new(move || {
        let _ = b.shutdown(std::net::Shutdown::Both);
    }));
    Ok(Link { r: BufReader::new(Box::new(a)), w: Box::new(s), cut, wall: None })
}

pub fn here() -> Result<Link, String> {
    if let Ok(mut l) = connect() {
        match l.ask("about", &Value::Null) {
            Ok(a) if a.data["build"] == build() => return Ok(l),
            Ok(a) if a.data["sessions"].as_u64().unwrap_or(0) > 0 => {
                eprintln!("note: the background process is a different build of Pretend and still has sessions. pretend stop ends it");
                return Ok(l);
            }
            _ => {
                let _ = l.ask("stop", &Value::Null);
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut c = Command::new(exe);
    c.arg("daemon").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
        c.env("GLIBC_TUNABLES", TUNED);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW and CREATE_NEW_PROCESS_GROUP
        c.creation_flags(0x0800_0000 | 0x200);
        keep_own_handles();
    }
    c.spawn().map_err(|e| format!("cannot start the background process: {e}"))?;
    let mut last = String::new();
    let t = std::time::Instant::now();
    while t.elapsed() < WAIT + Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(20));
        match connect() {
            Ok(l) => return Ok(l),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("the background process does not respond: {last}"))
}

/// A child on Windows gets every inheritable handle. If it held the output of this one, a program
/// that reads the output of `pretend` would wait until the background process ends.
#[cfg(windows)]
fn keep_own_handles() {
    use std::os::windows::io::{AsRawHandle, RawHandle};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetHandleInformation(h: RawHandle, mask: u32, flags: u32) -> i32;
    }
    for h in [std::io::stdin().as_raw_handle(), std::io::stdout().as_raw_handle(), std::io::stderr().as_raw_handle()] {
        if !h.is_null() {
            unsafe { SetHandleInformation(h, 1, 0) };
        }
    }
}

const WAIT: Duration = Duration::from_secs(10);
/// Commands that run at the same time may each start a background process. The one that holds this
/// lock file serves the folder and the others exit; the system releases the lock when the process
/// ends.
fn alone(dir: &Path) -> Result<Option<std::fs::File>, String> {
    let Ok(f) = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("lock")) else {
        return Ok(None);
    };
    let t = std::time::Instant::now();
    while t.elapsed() < WAIT {
        match f.try_lock() {
            Ok(()) => return Ok(Some(f)),
            Err(std::fs::TryLockError::Error(_)) => return Ok(None),
            Err(std::fs::TryLockError::WouldBlock) if connect().is_ok() => break,
            Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    Err("a background process is already running".into())
}

/// With `asks`, the key comes over standard input and a line on standard output says that the engine accepts
/// connections.
pub fn daemon(asks: bool) -> Result<(), String> {
    let dir = home();
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let _alone = alone(&dir)?;
    let e = Arc::new(Engine::new(Roots::find()));
    let given = asks.then(|| told(&mut std::io::stdin().lock())).flatten();
    given.or_else(|| key(&dir.join("key"))).and_then(|k| e.key.set(k).ok());
    let ready = || {
        if asks {
            let _ = std::io::stdout().write_all(b"ready\n");
        }
    };
    let early = e.clone();
    std::thread::spawn(move || pretend_session::open::warm(&early));
    let busy = Arc::new(AtomicI64::new(0));
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let last = Arc::new(AtomicU64::new(now()));
    if std::process::id() != 1 {
        let (busy, last, e) = (busy.clone(), last.clone(), e.clone());
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            let lost = e
                .addr
                .get()
                .is_some_and(|a| std::fs::read_to_string(address_file()).ok().as_deref() != Some(a.as_str()));
            if lost && busy.load(Ordering::SeqCst) == 0 {
                std::process::exit(0)
            }
            let t = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            if busy.load(Ordering::SeqCst) == 0 && t.saturating_sub(last.load(Ordering::SeqCst)) > 12 * 3600 {
                leave()
            }
        });
    }
    let run = |r: Box<dyn Read + Send>, w: Box<dyn Write + Send>, token: Option<String>| {
        let (e, busy, last) = (e.clone(), busy.clone(), last.clone());
        busy.fetch_add(1, Ordering::SeqCst);
        let _ = std::thread::Builder::new().stack_size(16 << 20).spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                engine::serve(&e, r, w, token.as_deref(), &|| leave())
            }));
            last.store(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()), Ordering::SeqCst);
            busy.fetch_sub(1, Ordering::SeqCst);
        });
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{UnixListener, UnixStream};
        let p = dir.join("socket");
        if UnixStream::connect(&p).is_ok() {
            return Err("a background process is already running".into());
        }
        let _ = std::fs::remove_file(&p);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        let l = UnixListener::bind(&p).map_err(|e| format!("cannot open {}: {e}", p.display()))?;
        let a = format!("unix:{}", p.display());
        let _ = private::replace(&address_file(), &a);
        let _ = e.addr.set(a);
        ready();
        for s in l.incoming().flatten() {
            if let Ok(r) = s.try_clone() {
                run(Box::new(r), Box::new(s), None)
            }
        }
    }

    #[cfg(not(unix))]
    {
        let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let token = random::token()?;
        let a = format!("tcp:127.0.0.1:{}:{token}", l.local_addr().map_err(|e| e.to_string())?.port());
        let p = address_file();
        private::replace(&p, &a).map_err(|e| format!("cannot write {}: {e}", p.display()))?;
        let _ = e.addr.set(a);
        ready();
        for s in l.incoming().flatten() {
            let _ = s.set_nodelay(true);
            if let Ok(r) = s.try_clone() {
                run(Box::new(r), Box::new(s), Some(token.clone()))
            }
        }
    }
    Ok(())
}

fn leave() -> ! {
    #[cfg(unix)]
    let _ = std::fs::remove_file(home().join("socket"));
    let _ = std::fs::remove_file(address_file());
    std::process::exit(0)
}

/// The number of hexadecimal digits in a key that signs the snapshots of saved sessions.
const DIGITS: usize = 48;

/// The key of this place, which is made when it does not exist yet. That of the container differs from that of
/// `--here`, so that a file signed in a container is never valid outside of one.
fn key(p: &Path) -> Option<String> {
    if !p.exists() {
        let mut k = random::token().ok()? + &random::token().ok()?;
        k.truncate(DIGITS);
        let _ = private::create(p).and_then(|mut f| f.write_all(k.as_bytes()));
    }
    let whole = || std::fs::read_to_string(p).ok().filter(|k| k.len() == DIGITS);
    // another command may have created the file at this moment and still writes it
    whole().or_else(|| {
        std::thread::sleep(Duration::from_millis(100));
        whole()
    })
}

/// The key for a container, which loses its own files when it ends.
fn told(from: &mut dyn BufRead) -> Option<String> {
    let mut l = String::new();
    Read::take(from, 100).read_line(&mut l).ok()?;
    Some(l.trim().to_string()).filter(|k| k.len() == DIGITS)
}

pub fn pipe(p: Place, inside: bool) -> Result<(), String> {
    let mut l = if inside {
        connect().map_err(|e| format!("cannot connect to the background process: {e}"))?
    } else {
        open(p)?
    };
    let cut = l.cut.clone();
    if inside {
        let mut w = l.w;
        std::thread::spawn(move || {
            copy(&mut std::io::stdin().lock(), &mut w);
            cut.now()
        });
        copy(&mut l.r, &mut std::io::stdout().lock());
        return Ok(());
    }
    let w = Arc::new(Mutex::new(l.w));
    let to = w.clone();
    std::thread::spawn(move || {
        lines(&mut std::io::stdin().lock(), u64::MAX, |b, _| {
            let mut w = lock(&to);
            w.write_all(b).and_then(|_| w.flush()).is_ok()
        });
        cut.now()
    });
    let mut out = std::io::stdout().lock();
    lines(&mut l.r, 1 << 20, |b, begins| {
        if begins && b.starts_with(QUESTION.as_bytes()) {
            let back = lend::answer(&String::from_utf8_lossy(b), None);
            let mut w = lock(&w);
            return w.write_all(back.as_bytes()).and_then(|_| w.flush()).is_ok();
        }
        out.write_all(b).and_then(|_| out.flush()).is_ok()
    });
    Ok(())
}

/// Hands out every line, one that is longer than `most` in pieces. Only the first piece begins the line.
fn lines(from: &mut dyn BufRead, most: u64, mut to: impl FnMut(&[u8], bool) -> bool) {
    let (mut b, mut begins) = (vec![], true);
    while let Ok(1..) = Read::take(&mut *from, most).read_until(b'\n', &mut b) {
        if !to(&b, begins) {
            return;
        }
        begins = b.ends_with(b"\n");
        b.clear()
    }
}

/// Forwards every piece at once. `std::io::copy` lets the kernel copy, which waits for more data.
fn copy(from: &mut dyn Read, to: &mut dyn Write) {
    let mut b = vec![0; 1 << 16];
    while let Ok(n @ 1..) = from.read(&mut b) {
        if to.write_all(&b[..n]).and_then(|_| to.flush()).is_err() {
            return;
        }
    }
}

#[cfg(unix)]
const TUNED: &str = "glibc.malloc.hugetlb=1";
const TUNED_IN: &str = "GLIBC_TUNABLES=glibc.malloc.hugetlb=1";

fn no_docker(e: std::io::Error) -> String {
    format!("Docker was not found ({:?}). Programs run in a container without network access. Start Docker, or use --here (PRETEND_PLACE=here for every command) to run without this extra isolation", e.kind())
}

fn docker(a: &[&str]) -> Result<String, String> {
    let mut c = Command::new("docker");
    c.args(a).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let (good, out, errors) = within(c, ANSWER)?.ok_or_else(|| silent(ANSWER))?;
    if good {
        Ok(out)
    } else {
        Err(errors)
    }
}

/// How long Docker may take to answer, and to start a container.
const ANSWER: Duration = Duration::from_secs(20);
const START: Duration = Duration::from_secs(90);

fn silent(time: Duration) -> String {
    format!(
        "Docker did not answer within {} s. Is its service running? docker version shows it. --here, or PRETEND_PLACE=here for every command, runs the engine on this computer without the extra isolation of a container",
        time.as_secs()
    )
}

/// Runs a command to its end, or kills it when the time is over. Without a running service the
/// client of Docker waits forever.
fn within(mut c: Command, time: Duration) -> Result<Option<(bool, String, String)>, String> {
    let mut c = c.spawn().map_err(no_docker)?;
    let (out, errors) = (collect(c.stdout.take()), collect(c.stderr.take()));
    let end = Instant::now() + time;
    let good = loop {
        match c.try_wait().map_err(|e| e.to_string())? {
            Some(s) => break s.success(),
            None if Instant::now() > end => {
                let _ = c.kill();
                let _ = c.wait();
                return Ok(None);
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    };
    Ok(Some((good, out.join().unwrap_or_default(), errors.join().unwrap_or_default())))
}

fn collect(p: Option<impl Read + Send + 'static>) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let mut b = vec![];
        let _ = p.map(|mut p| p.read_to_end(&mut b));
        String::from_utf8_lossy(&b).trim().to_string()
    })
}

/// Starts a container, which goes on without the client of Docker, and returns the first line that it prints. The
/// key goes over standard input: an environment variable is shown by `docker inspect`, and in `/proc` to every
/// process in the container.
fn launch(mut c: Command, key: &str, time: Duration) -> Result<String, String> {
    let c = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut c = c.spawn().map_err(no_docker)?;
    let errors = collect(c.stderr.take());
    let out = c.stdout.take().unwrap();
    let (send, first) = channel();
    std::thread::spawn(move || {
        let mut l = String::new();
        let _ = BufReader::new(out.take(1000)).read_line(&mut l);
        let _ = send.send(l.trim().to_string());
    });
    let end = Instant::now() + time;
    let _ = writeln!(c.stdin.take().unwrap(), "{key}");
    let first = first.recv_timeout(time);
    // without a line it failed, and the reason is complete when it has ended
    while first.as_ref().is_ok_and(|l| l.is_empty()) && Instant::now() < end && matches!(c.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(5))
    }
    let _ = c.kill();
    let _ = c.wait();
    match first {
        Ok(l) if l.is_empty() => Err(errors.join().unwrap_or_default()),
        Ok(l) => l.strip_prefix("error: ").map_or(Ok(l.clone()), |e| Err(e.into())),
        Err(_) => Err(silent(time)),
    }
}

/// Asks for the version of the engine in the container. `None` if it did not answer in time.
fn about(l: &mut Link) -> Option<bool> {
    let (cut, done) = (l.cut.clone(), Arc::new(AtomicBool::new(false)));
    let (late, over) = (Arc::new(AtomicBool::new(false)), done.clone());
    let set = late.clone();
    std::thread::spawn(move || {
        let end = Instant::now() + ANSWER;
        while Instant::now() < end {
            if over.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50))
        }
        set.store(true, Ordering::SeqCst);
        cut.now()
    });
    let good = l.ask("about", &Value::Null).is_ok();
    done.store(true, Ordering::SeqCst);
    (good || !late.load(Ordering::SeqCst)).then_some(good)
}

fn exec() -> Result<Link, String> {
    let mut c: Child = Command::new("docker")
        .args(["exec", "-i", &name(), "pretend", "pipe", "inside"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(no_docker)?;
    let (w, r) = (c.stdin.take().unwrap(), c.stdout.take().unwrap());
    let c = Arc::new(Mutex::new(c));
    let cut = Cut(Arc::new(move || {
        let mut c = lock(&c);
        let _ = c.kill();
        let _ = c.wait();
    }));
    Ok(Link { r: BufReader::new(Box::new(r)), w: Box::new(w), cut, wall: None })
}

pub fn container() -> Result<Link, String> {
    let mut l = exec()?;
    if about(&mut l).ok_or_else(|| silent(ANSWER))? {
        return Ok(l);
    }
    start()?;
    for _ in 0..50 {
        let mut l = exec()?;
        if about(&mut l).ok_or_else(|| silent(ANSWER))? {
            return Ok(l);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let n = name();
    Err(format!("the container {n} does not respond. docker logs {n} may show the reason"))
}

/// The options of `docker run` that do not depend on the files of the host. Without a limit for swap, Docker allows
/// as much of it as memory on top.
fn limits(name: &str, asks: bool, memory: Option<u64>) -> Vec<String> {
    let limits = [
        "run",
        if asks { "-i" } else { "-d" },
        "--rm",
        "--init",
        "--name",
        name,
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--env",
        TUNED_IN,
        "--pids-limit",
        "512",
        "--memory",
        "12g",
        "--memory-swap",
        "12g",
        "--user",
        "1000:1000",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=2g,mode=1777",
    ];
    let memory = memory.map(|m| ["--env".into(), format!("PRETEND_MEMORY={m}")]);
    limits.map(String::from).into_iter().chain(memory.into_iter().flatten()).collect()
}

pub fn start() -> Result<(), String> {
    let command = docker(&["image", "inspect", "-f", "{{json .Config.Cmd}}", IMAGE]).map_err(|e| {
        if e.to_lowercase().contains("no such image") {
            format!("the image {IMAGE} does not exist yet. {BUILD} makes it, in the folder with the source code. --here runs without the container")
        } else {
            e
        }
    })?;
    let asks = command.contains("\"key\"");
    if !asks {
        eprintln!("note: the image {IMAGE} is from an earlier version. {BUILD} makes the current one, in the folder with the source code")
    }
    let name = name();
    if docker(&["inspect", "-f", "{{.State.Running}}", &name]).is_ok_and(|s| s != "true") {
        docker(&["rm", &name])?;
    }
    let mut a = limits(&name, asks, brake::asked());
    if let Some(w) = Roots::find().windows {
        for (from, to) in shown(&w)? {
            a.extend(["--mount".into(), bind(&whole_path(from), &to)])
        }
    }
    let mut all = vec![];
    let mut more = vec![];
    for (i, p) in engine::symbol_places(&Roots::find()).into_iter().enumerate() {
        all.push(format!("/symbols/{i}"));
        more.extend(["--mount".into(), bind(&whole_path(p), &all[i])])
    }
    if !all.is_empty() {
        more.extend(["--env".into(), format!("PRETEND_SYMBOLS={}", all.join(":"))])
    }
    let _ = std::fs::create_dir_all(home());
    let key = key(&home().join("key-container")).unwrap_or_default();
    let start = |more: &[String]| {
        let mut c = Command::new("docker");
        c.args(a.iter().chain(more)).arg(IMAGE);
        launch(c, &key, START)
    };
    let there = |r: &Result<String, String>| r.as_ref().is_err_and(|e| e.contains("already in use"));
    let mut r = start(&more);
    if r.is_err() && !more.is_empty() && !there(&r) {
        r = start(&[])
    }
    match r {
        Ok(_) => Ok(()),
        Err(e) if e.contains("already in use") => Ok(()),
        Err(e) => Err(format!("the container did not start: {e}")),
    }
}

pub fn first_look(place: Place, args: &Value) {
    let whole = |w: &PathBuf| w.join("Windows/System32/config").exists();
    let linux = |b: &str| b.starts_with("f0VMR") || b.starts_with("IyE");
    let needs = place == Place::Container || args["file"]["b64"].as_str().is_some_and(|b| !linux(b));
    if needs && !engine::list().exists() && Roots::find().windows.as_ref().is_some_and(whole) {
        eprintln!("one-time setup: determining which files belong to Windows on the host")
    }
}

fn shown(w: &Path) -> Result<Vec<(PathBuf, String)>, String> {
    if w.is_file() {
        return Ok(vec![(w.into(), "/windows.pack".into())]);
    }
    if !w.join("Windows/System32/config").exists() {
        let parts = ["Windows", "Program Files", "Program Files (x86)", "files.txt"];
        let parts = parts.iter().filter(|p| w.join(p).exists()).map(|p| (w.join(p), format!("/sysroot/{p}")));
        return Ok(parts.chain(theme(w)).collect());
    }
    let mut parts = BTreeSet::new();
    for f in pretend_os::windows::pick::listed(w, Some(&engine::list()))? {
        let p: Vec<_> = f.from.split('/').collect();
        let deep = if p[1] == "Common Files" { 3 } else { 2 };
        parts.insert(p[..deep.min(p.len())].join("/"));
    }
    let parts = parts.into_iter().map(|p| (w.join(&p), format!("/sysroot/{p}")));
    Ok(parts.chain([(engine::list(), "/sysroot/files.txt".into())]).chain(theme(w)).collect())
}

fn theme(w: &Path) -> Option<(PathBuf, String)> {
    let files = pretend_os::windows::root::from_host(w, Some(&engine::list())).ok()?;
    let kept = files.themes.as_ref()?.kept()?.clone();
    Some((kept, format!("/sysroot/{}", pretend_os::windows::themes::NAME)))
}

/// Docker parses this as a line of CSV: a path with a comma is quoted, and a quote is doubled.
fn whole_path(p: PathBuf) -> String {
    let p = p.canonicalize().unwrap_or(p).display().to_string();
    match p.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => p.trim_start_matches(r"\\?\").into(),
    }
}

fn bind(from: &str, to: &str) -> String {
    let field = |t: String| if t.contains([',', '"', '\n']) { format!("\"{}\"", t.replace('"', "\"\"")) } else { t };
    format!("type=bind,{},{},readonly", field(format!("src={from}")), field(format!("dst={to}")))
}

pub fn open(p: Place) -> Result<Link, String> {
    match p {
        Place::Here => here(),
        Place::Container => container(),
    }?
    .lends()
}

pub fn stop(p: Place) -> Result<(), String> {
    match p {
        Place::Here => match connect() {
            Ok(mut l) => l.ask("stop", &Value::Null).map(|_| ()),
            Err(_) => Err("no background process is running".into()),
        },
        Place::Container => {
            if docker(&["ps", "-aq", "--filter", &format!("name=^{}$", name())])?.trim().is_empty() {
                return Err(format!(
                    "no container {} is running. For an engine without a container, use --here or PRETEND_PLACE=here",
                    name()
                ));
            }
            docker(&["rm", "-f", &name()]).map(|_| ())
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_container_is_built_like_the_program() {
        let (image, rust) = (include_str!("../../../Dockerfile"), include_str!("../../../rust-toolchain.toml"));
        let version = rust.split('"').nth(1).unwrap();
        assert!(image.contains(&format!("\nARG RUST={version}\n")) && image.contains(super::BUILD));
        assert!(super::BUILD.contains(super::IMAGE))
    }

    /// Not a test on its own: a command that never ends, for the one below.
    #[test]
    fn sleeps_for_the_next_test() {
        if std::env::var_os("PRETEND_TEST_SLEEP").is_some() {
            std::thread::sleep(std::time::Duration::from_secs(60))
        }
    }

    #[test]
    fn a_silent_command_is_stopped() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        let me = |sleep: bool| {
            let mut c = Command::new(std::env::current_exe().unwrap());
            c.args(["--exact", "link::tests::sleeps_for_the_next_test"]).stdout(Stdio::piped()).stderr(Stdio::piped());
            if sleep {
                c.env("PRETEND_TEST_SLEEP", "1");
            }
            c
        };
        let from = Instant::now();
        assert!(super::within(me(true), Duration::from_millis(300)).unwrap().is_none());
        assert!(from.elapsed() < Duration::from_secs(30));
        let (good, out, _) = super::within(me(false), Duration::from_secs(50)).unwrap().unwrap();
        assert!(good && out.contains("1 passed"), "{out}");
        let none = Command::new("there-is-no-such-program");
        assert!(super::within(none, Duration::from_secs(1)).unwrap_err().contains("PRETEND_PLACE=here"));
    }

    /// A shell of the host in place of the client of Docker.
    fn shell(unix: &str, windows: &str) -> std::process::Command {
        let (name, how, line) = if cfg!(windows) { ("cmd", "/c", windows) } else { ("sh", "-c", unix) };
        let mut c = std::process::Command::new(name);
        c.args([how, line]);
        c
    }

    #[test]
    fn a_container_gets_its_key_as_input() {
        let time = std::time::Duration::from_secs(50);
        let launch = |unix, windows| super::launch(shell(unix, windows), "0123456789abcdef", time);
        assert_eq!(launch("cat", "findstr 0").unwrap(), "0123456789abcdef");
        assert_eq!(launch("echo no >&2; exit 3", "echo no>&2& exit 3").unwrap_err(), "no");
        assert_eq!(launch("echo error: no", "echo error: no").unwrap_err(), "no");
        for asks in [true, false] {
            let a = super::limits("x", asks, None);
            let after = |o: &str| a[a.iter().position(|x| x == o).unwrap() + 1].as_str();
            assert_eq!(after("--memory"), after("--memory-swap"));
            assert_eq!(a.iter().filter(|x| *x == "--env").count(), 1);
            assert_eq!((after("--env"), after("run")), (super::TUNED_IN, if asks { "-i" } else { "-d" }));
            let more = super::limits("x", asks, Some(4000));
            assert_eq!(more[a.len()..], ["--env", "PRETEND_MEMORY=4000"])
        }
    }

    #[test]
    fn a_key_is_whole_or_missing() {
        let d = std::env::temp_dir().join(format!("pretend-key-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let made = super::key(&d.join("key")).unwrap();
        assert!(made.len() == 48 && made.bytes().all(|c| c.is_ascii_hexdigit()), "{made}");
        assert_eq!(super::key(&d.join("key")), Some(made));
        std::fs::write(d.join("short"), "0123").unwrap();
        assert_eq!(super::key(&d.join("short")), None);
        std::fs::remove_dir_all(&d).unwrap();

        let k = "0123456789abcdef".repeat(3);
        let told = |t: &str| super::told(&mut t.as_bytes());
        assert_eq!(told(&format!("{k}\r\nrest")), Some(k.clone()));
        assert_eq!((told(""), told("\n"), told(&k[1..]), told(&k.repeat(9))), (None, None, None, None));
    }

    fn link(says: impl std::io::Read + Send + 'static) -> super::Link {
        super::Link {
            r: std::io::BufReader::new(Box::new(says)),
            w: Box::new(std::io::sink()),
            cut: super::Cut(std::sync::Arc::new(|| {})),
            wall: None,
        }
    }

    #[test]
    fn an_answer_has_a_limit() {
        let answer = b"{\"want\":{\"id\":1}}\n{\"ok\":true,\"text\":\"fine\",\"data\":{\"a\":[1]}}\n";
        let said = link(&answer[..]).hear(10_000, &mut |_| {}).unwrap();
        assert!(said.ok && said.text == "fine" && said.data == serde_json::json!({"a": [1]}), "{}", said.data);
        assert!(link(std::io::repeat(b'x')).hear(3 << 20, &mut |_| {}).err().unwrap().contains("than the 3 MB"));
        assert!(link(std::io::empty()).hear(10_000, &mut |_| {}).err().unwrap().contains("connection closed"));
        assert!(!link(&b"[1]\n"[..]).hear(10_000, &mut |_| {}).unwrap().ok);
        let parts = &b"{\"part\":\"YWI=\"}\n{\"part\":\"Yw==\"}\n{\"ok\":true}\n"[..];
        let mut file = vec![];
        assert!(link(parts).hear(10_000, &mut |b| file.extend_from_slice(b)).unwrap().ok && file == b"abc");
        // 140 KB, which need 13 MB as values and almost nothing in a text
        let small = ",{\"\":0}".repeat(20_000);
        let says = |v: serde_json::Value| link(std::io::Cursor::new(format!("{{\"data\":{v}}}\n")));
        let list = || format!("[0{small}]").parse::<serde_json::Value>().unwrap();
        assert!(says(list()).hear(3 << 20, &mut |_| {}).err().unwrap().contains("than the 3 MB"));
        assert_eq!(says(list()).hear(30 << 20, &mut |_| {}).unwrap().data.as_array().unwrap().len(), 20_001);
        assert_eq!(says(small.as_str().into()).hear(3 << 20, &mut |_| {}).unwrap().data, small);
    }

    #[test]
    fn long_lines_come_in_pieces() {
        let mut all = vec![];
        super::lines(&mut &b"ab\ncdefgh\nij"[..], 4, |b, begins| {
            all.push((String::from_utf8_lossy(b).into_owned(), begins));
            true
        });
        let all: Vec<_> = all.iter().map(|(b, begins)| (b.as_str(), *begins)).collect();
        assert_eq!(all, [("ab\n", true), ("cdef", true), ("gh\n", false), ("ij", true)]);
    }

    #[test]
    fn mounts_of_docker() {
        assert_eq!(
            super::bind(r"D:\sys root\Windows", "/sysroot/Windows"),
            r"type=bind,src=D:\sys root\Windows,dst=/sysroot/Windows,readonly"
        );
        assert_eq!(super::bind("/a,b/\"c\"", "/x"), r#"type=bind,"src=/a,b/""c""",dst=/x,readonly"#);
    }
}
