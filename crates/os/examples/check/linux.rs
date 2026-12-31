//! Runs command lines on the host and in the emulator and compares output, exit code and the
//! remaining files. The commands come from files with one per line, or from `-c`.

use pretend_os::event::{Sure, What};
use pretend_os::linux::{load, root};
use pretend_os::machine::Machine;
use pretend_os::vfs::{Id, Kind, Vfs};
use pretend_os::world::World;
use pretend_os::Stop;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Default, Clone)]
struct Opts {
    twice: bool,
    cut: u64,
    alone: bool,
    trace: bool,
    smoke: bool,
    own: bool,
    list: bool,
    time: u64,
    disk: u64,
    jobs: usize,
    bin: Option<PathBuf>,
}

#[derive(PartialEq, Clone, Default)]
struct Left {
    out: Vec<u8>,
    err: Vec<u8>,
    end: String,
    files: String,
}

struct Run {
    left: Left,
    stop: Option<String>,
    count: u64,
    seconds: f64,
    log: u64,
    notes: BTreeSet<String>,
}

fn env(work: &Path, lt: &Path) -> Vec<(String, String)> {
    let path = format!("{}/bin:/usr/bin:/bin:/usr/sbin:/sbin", lt.display());
    [
        ("PATH", &path[..]),
        ("HOME", work.to_str().unwrap()),
        ("LANG", "C.UTF-8"),
        ("TZ", "UTC0"),
        ("TERM", "dumb"),
        ("USER", "alex"),
        ("LOGNAME", "alex"),
    ]
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .into()
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).into_iter().flatten().flatten() {
        let (f, t) = (e.path(), to.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            copy(&f, &t)
        } else {
            std::fs::copy(&f, &t).unwrap();
        }
    }
}

fn hash(b: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    b.hash(&mut h);
    h.finish()
}

fn real_files(dir: &Path, name: &str, out: &mut String) {
    let mut list: Vec<_> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.file_name()).collect();
    list.sort();
    for n in list {
        let p = dir.join(&n);
        let name = format!("{name}{}", n.to_string_lossy());
        let md = std::fs::symlink_metadata(&p).unwrap();
        let mode = md.permissions().mode() & 0o7777;
        if md.is_symlink() {
            let _ = writeln!(out, "{name} -> {}", std::fs::read_link(&p).unwrap().display());
        } else if md.is_dir() {
            let _ = writeln!(out, "{name}/ {mode:o}");
            real_files(&p, &(name + "/"), out)
        } else if md.is_file() {
            let b = std::fs::read(&p).unwrap_or_default();
            let _ = writeln!(out, "{name} {mode:o} {} {:x}", b.len(), hash(&b));
        } else {
            let _ = writeln!(out, "{name} special {mode:o}");
        }
    }
}

fn machine_files(m: &mut Machine, dir: Id, name: &str, out: &mut String) {
    let mut list = m.sys.world.files.list(dir);
    list.sort_by(|a, b| a.name.cmp(&b.name));
    for e in list {
        let name = format!("{name}{}", String::from_utf8_lossy(&e.name));
        let n = m.sys.world.files.get(e.id).unwrap().clone();
        let mode = n.mode;
        match n.kind {
            Kind::Link(to) => {
                let _ = writeln!(out, "{name} -> {}", String::from_utf8_lossy(&to));
            }
            Kind::Dir(_) => {
                let _ = writeln!(out, "{name}/ {mode:o}");
                machine_files(m, e.id, &(name + "/"), out)
            }
            Kind::File(_) => {
                let b = m.file_whole(e.id).unwrap_or_default();
                let _ = writeln!(out, "{name} {mode:o} {} {:x}", b.len(), hash(&b));
            }
            Kind::Special(_) => {
                let _ = writeln!(out, "{name} special {mode:o}");
            }
        }
    }
}

fn native(line: &str, work: &Path, lt: &Path, o: &Opts) -> (Left, f64) {
    let _ = std::fs::remove_dir_all(work);
    copy(&lt.join("data"), work);
    let t = Instant::now();
    let wall = "/usr/sbin/ip link set lo up; exec /usr/bin/setpriv --inh-caps=-all --ambient-caps=-all /usr/bin/setsid /bin/sh -c \"$0\"";
    let mut c = Command::new(if o.own { "/usr/bin/setsid" } else { "/usr/bin/unshare" });
    c.args(if o.own {
        vec!["/bin/sh", "-c", line]
    } else {
        vec!["--map-current-user", "--keep-caps", "--net", "/bin/sh", "-c", wall, line]
    });
    c.env_clear().envs(env(work, lt)).current_dir(work);
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    drop(child.stdin.take());
    let read = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut v = vec![];
            let _ = r.read_to_end(&mut v);
            v
        })
    };
    let out = read(Box::new(child.stdout.take().unwrap()));
    let err = read(Box::new(child.stderr.take().unwrap()));
    let end = loop {
        match child.try_wait().unwrap() {
            Some(s) => {
                break s.signal().map_or_else(|| format!("exit {}", s.code().unwrap()), |s| format!("signal {s}"))
            }
            None if t.elapsed() > Duration::from_secs(o.time) => {
                let _ = Command::new("kill").args(["-9", "--", &format!("-{}", child.id())]).status();
                let _ = child.wait();
                break "too slow".into();
            }
            None => std::thread::sleep(Duration::from_millis(1)),
        }
    };
    let (out, err) = (out.join().unwrap(), err.join().unwrap());
    let seconds = t.elapsed().as_secs_f64();
    let mut files = String::new();
    real_files(work, "", &mut files);
    (Left { out, err, end, files }, seconds)
}

fn give(v: &mut Vfs, at: &str) {
    let mut todo: Vec<Id> = v.find(at).into_iter().collect();
    while let Some(id) = todo.pop() {
        todo.extend(v.list(id).iter().map(|e| e.id));
        let n = v.get_mut(id).unwrap();
        (n.uid, n.gid) = (1000, 1000)
    }
}

fn open(line: &str, work: &Path, lt: &Path, base: &Vfs, o: &Opts) -> Result<Machine, String> {
    let mut w = World::new(false);
    w.files = base.clone();
    root::person(&mut w);
    let at = work.to_str().unwrap();
    root::put_host(&mut w.files, &lt.join("data"), at);
    give(&mut w.files, at);
    let mut args = ["/bin/sh", "-c", line].map(|s| s.as_bytes().to_vec()).to_vec();
    let mut path = "/bin/sh".to_string();
    if o.bin.is_some() {
        args = line.split(' ').map(|s| s.as_bytes().to_vec()).collect();
        path = format!("{}/bin/{}", lt.display(), line.split(' ').next().unwrap())
    }
    let env = env(work, lt).into_iter().map(|(k, v)| format!("{k}={v}").into_bytes()).collect();
    load::open(w, &load::Start { path, args, env, cwd: at.into() }, 1).map_err(|e| format!("{e:?}"))
}

fn emulate(line: &str, work: &Path, lt: &Path, base: &Vfs, o: &Opts, pieces: Option<(u64, u64)>) -> Run {
    let mut m = match open(line, work, lt, base, o) {
        Ok(m) => m,
        Err(e) => {
            return Run {
                left: Left::default(),
                stop: Some(e),
                count: 0,
                seconds: 0.0,
                log: 0,
                notes: Default::default(),
            }
        }
    };
    m.sys.world.files.max_written = o.disk << 20;
    let t = Instant::now();
    let mut chance = 0x9e37_79b9_7f4a_7c15u64;
    let stop = loop {
        let step = match pieces {
            None => 5_000_000,
            Some((all, n)) => {
                chance ^= chance << 13;
                chance ^= chance >> 7;
                chance ^= chance << 17;
                1 + chance % (2 * all / n + 2)
            }
        };
        match m.run(m.cpu.icount + step) {
            Stop::Limit => {
                if t.elapsed() > Duration::from_secs(o.time * if pieces.is_some() { 4 } else { 1 }) {
                    break Some(format!("too slow, {} instructions", m.cpu.icount));
                }
            }
            Stop::Ended => break None,
            s => break Some(format!("{s:?}")),
        }
        if pieces.is_some() {
            let s = m.snap();
            m = Machine::from_snap(&s);
        }
    };
    let seconds = t.elapsed().as_secs_f64();
    if o.trace && pieces.is_none() {
        trace(&m);
        eprintln!("{:?}", m.sys.ended);
        for t in m.sys.threads.iter() {
            eprintln!(
                "thread {} of {} at {:#x}: {:?}",
                t.id,
                t.pid,
                t.regs.pc,
                t.wait.as_ref().map(|w| (&w.on, w.until, &w.what))
            )
        }
    }
    let mut h = DefaultHasher::new();
    let mut notes = BTreeSet::new();
    for e in m.sys.log.iter() {
        format!("{e:?}").hash(&mut h);
        match &e.what {
            What::Note { text, sure } if *sure != Sure::Exact => {
                notes.insert(format!("{sure:?}: {text}"));
            }
            _ => {}
        }
    }
    let end = match &m.sys.ended {
        Some(e) if e.text.starts_with("killed by") => format!("signal {}", e.code - 128),
        Some(e) => format!("exit {}", e.code),
        None => String::new(),
    };
    let mut files = String::new();
    if let Some(id) = m.sys.world.files.find(work.to_str().unwrap()) {
        machine_files(&mut m, id, "", &mut files)
    }
    let (out, err) = (m.sys.world.out[0].whole().to_vec(), m.sys.world.out[1].whole().to_vec());
    Run { left: Left { out, err, end, files }, stop, count: m.cpu.icount, seconds, log: h.finish(), notes }
}

fn trace(m: &Machine) {
    for e in m.sys.log.iter() {
        match &e.what {
            What::Call { name, args, text, sure, .. } => {
                eprintln!(
                    "{:>12} {} {name}({args}) = {text} {}",
                    e.at,
                    e.thread,
                    if *sure == Sure::Exact { String::new() } else { format!("{sure:?}") }
                )
            }
            w => eprintln!("{:>12} {} {w:?}", e.at, e.thread),
        }
    }
}

fn compare(what: &str, want: &[u8], got: &[u8], out: &mut String) {
    if want == got {
        return;
    }
    let (a, b) = (String::from_utf8_lossy(want), String::from_utf8_lossy(got));
    let (a, b): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let _ = writeln!(out, "    {what}, {} lines and {}", a.len(), b.len());
    let (mut i, mut k, mut left) = (0, 0, 25);
    while (i < a.len() || k < b.len()) && left > 0 {
        if i < a.len() && a.get(i) == b.get(k) {
            (i, k) = (i + 1, k + 1);
            continue;
        }
        let near = (1..60).flat_map(|d| (0..=d).map(move |x| (x, d - x)));
        let (x, y) = near
            .into_iter()
            .find(|(x, y)| a.get(i + x).is_some_and(|l| b.get(k + y) == Some(l)))
            .unwrap_or((a.len() - i, b.len() - k));
        for (sign, l) in a[i..i + x].iter().map(|l| ("want", l)).chain(b[k..k + y].iter().map(|l| ("got ", l))) {
            if left > 0 {
                let _ = writeln!(
                    out,
                    "      {:4} {sign} {}",
                    if sign == "want" { i } else { k } + 1,
                    l.chars().take(300).collect::<String>()
                );
                left -= 1
            }
        }
        (i, k) = (i + x, k + y);
    }
    if left == 25 {
        *out += "      only the ends of lines\n"
    }
}

fn one(line: &str, i: usize, lt: &Path, base: &Vfs, o: &Opts) -> (bool, String, Option<Run>) {
    let work = lt.join(format!("w/{i:03}"));
    let mut s = String::new();
    let first = emulate(line, &work, lt, base, o, None);
    if o.alone {
        let _ = std::io::stdout().write_all(&first.left.out);
        let _ = std::io::stderr().write_all(&first.left.err);
        let _ = writeln!(
            s,
            "[{} {} instructions, {:.0} MIPS] {}",
            first.left.end,
            first.count,
            first.count as f64 / first.seconds / 1e6,
            first.stop.as_deref().unwrap_or("")
        );
        first.notes.iter().for_each(|n| s += &format!("  {n}\n"));
        return (first.stop.is_none(), s, Some(first));
    }
    if o.smoke {
        let ok = first.stop.is_none() && !first.left.end.starts_with("signal");
        let last =
            String::from_utf8_lossy(&first.left.err).lines().last().unwrap_or("").chars().take(120).collect::<String>();
        let stop: String = first.stop.as_deref().unwrap_or("").chars().take(700).collect();
        let notes: Vec<&str> = first.notes.iter().map(|n| &n[..]).collect();
        let _ = writeln!(s, "    {} | {stop} | {} | {last}", first.left.end, notes.join("; "));
        return (ok, s, Some(first));
    }
    let (want, _) = native(line, &work, lt, o);
    let _ = std::fs::remove_dir_all(&work);
    let mut ok = first.stop.is_none() && first.left == want;
    if !ok {
        if let Some(e) = &first.stop {
            let _ = writeln!(s, "    stopped: {}", e.chars().take(1500).collect::<String>());
        }
        compare("end", want.end.as_bytes(), first.left.end.as_bytes(), &mut s);
        compare("output", &want.out, &first.left.out, &mut s);
        compare("errors", &want.err, &first.left.err, &mut s);
        compare("files", want.files.as_bytes(), first.left.files.as_bytes(), &mut s);
        first.notes.iter().for_each(|n| s += &format!("    {n}\n"));
    }
    let same = |r: &Run| r.left == first.left && r.count == first.count && r.log == first.log;
    if o.twice && first.stop.is_none() {
        let r = emulate(line, &work, lt, base, o, None);
        if !same(&r) {
            ok = false;
            let _ = writeln!(
                s,
                "    a second run is different: {} and {} instructions, {}",
                first.count,
                r.count,
                r.stop.unwrap_or_default()
            );
        }
    }
    if o.cut > 0 && first.stop.is_none() {
        let r = emulate(line, &work, lt, base, o, Some((first.count, o.cut)));
        if !same(&r) {
            ok = false;
            let _ = writeln!(
                s,
                "    a run in pieces is different: {} and {} instructions, {}",
                first.count,
                r.count,
                r.stop.unwrap_or_default()
            );
        }
    }
    (ok, s, Some(first))
}

pub fn main() {
    let mut o = Opts {
        time: 60,
        disk: 64,
        jobs: std::env::var("PRETEND_JOBS").ok().and_then(|v| v.parse().ok()).unwrap_or(4),
        ..Default::default()
    };
    let mut lines: Vec<String> = vec![];
    let (mut libs, mut cross) = (vec![], PathBuf::from("/"));
    let mut a = std::env::args().skip(1);
    while let Some(x) = a.next() {
        let mut next = || a.next().expect("a value");
        match &x[..] {
            "--twice" => o.twice = true,
            "--cut" => o.cut = next().parse().unwrap(),
            "--alone" => o.alone = true,
            "--trace" => o.trace = true,
            "--smoke" => o.smoke = true,
            "--own" => o.own = true,
            "--list" => o.list = true,
            "--time" => o.time = next().parse().unwrap(),
            "--disk" => o.disk = next().parse().unwrap(),
            "--bin" => o.bin = Some(next().into()),
            "--cross" => cross = next().into(),
            "--libs" => libs.push(next()),
            "--jobs" => o.jobs = next().parse().unwrap(),
            "-c" => lines.push(next()),
            f => lines.extend(
                std::fs::read_to_string(f)
                    .unwrap()
                    .lines()
                    .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
                    .map(String::from),
            ),
        }
    }
    let lt = std::env::var("PRETEND_LT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(std::env::var("HOME").unwrap()).join(".cache/pretend/lt"));
    std::fs::create_dir_all(lt.join("w")).unwrap();
    std::fs::create_dir_all(lt.join("data")).unwrap();
    let mut base = root::from_host(Path::new("/"), root::SYSTEM);
    root::basics(&mut base);
    for dir in &libs {
        root::other_libs(&mut base, &cross, dir)
    }
    root::put_host(&mut base, o.bin.as_ref().unwrap_or(&lt.join("bin")), lt.join("bin").to_str().unwrap());

    let (next, right) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let done: Mutex<Vec<(u64, f64)>> = Mutex::new(vec![]);
    std::thread::scope(|s| {
        for _ in 0..o.jobs.clamp(1, lines.len().max(1)) {
            let run = || loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(line) = lines.get(i) else { return };
                let line = &line[..];
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| one(line, i, &lt, &base, &o)));
                let (ok, text, run) = r.unwrap_or_else(|_| (false, "    the machine panicked\n".into(), None));
                right.fetch_add(ok as usize, Ordering::Relaxed);
                let numbers =
                    run.as_ref().map_or(String::new(), |r| format!("{:.1}M {:.1}s", r.count as f64 / 1e6, r.seconds));
                if o.alone {
                    print!("{text}")
                } else if !ok {
                    print!("WRONG {line}   {numbers}\n{text}")
                } else if o.list {
                    println!("right {line}   {numbers}")
                }
                let _ = std::io::stdout().flush();
                if let Some(r) = run {
                    done.lock().unwrap().push((r.count, r.seconds))
                }
            };
            std::thread::Builder::new().stack_size(32 << 20).spawn_scoped(s, run).unwrap();
        }
    });
    let done = done.into_inner().unwrap();
    let (n, t) = done.iter().fold((0, 0.0), |s, d| (s.0 + d.0, s.1 + d.1));
    if !o.alone {
        println!(
            "{} of {} right, {:.0} million instructions, {:.0} MIPS",
            right.into_inner(),
            lines.len(),
            n as f64 / 1e6,
            n as f64 / t.max(1e-9) / 1e6
        )
    }
}
