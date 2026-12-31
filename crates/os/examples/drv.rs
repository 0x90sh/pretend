//! Loads drivers in the emulator, given as files or as names in System32\drivers: `drv [options]
//! file.sys...`. Every `--do ioctl:DEVICE:CODE=hex` sends a request, in order.

use pretend_os::event::What;
use pretend_os::kernel::{boot, outside::Do, pdb};
use pretend_os::machine::Os;
use pretend_os::owner::Owner;
use pretend_os::vfs::Node;
use pretend_os::windows::{load, root};
use pretend_os::world::World;
use pretend_os::{Machine, Snap, Stop, Sure};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut flag = |n: &str| args.iter().position(|a| a == n).map(|i| args.remove(i)).is_some();
    let (all, unload, guess, short, plug) =
        (flag("--all"), flag("--unload"), flag("--guess"), flag("--short"), flag("--plug"));
    let mut number = |n: &str, usual: u64| match args.iter().position(|a| a == n) {
        Some(i) => {
            let v = args[i + 1].parse().expect("a number");
            args.drain(i..i + 2);
            v
        }
        None => usual,
    };
    let (limit, seconds) = (number("--limit", 200_000_000), number("--seconds", 0));
    let mut todo = vec![];
    while let Some(i) = args.iter().position(|a| a == "--do") {
        let t = args.remove(i + 1);
        args.remove(i);
        let (left, value) = t.split_once('=').map_or((&t[..], None), |(l, v)| (l, Some(v)));
        let (word, what) = left.split_once(':').expect("WORD:WHAT");
        let hex = value.map(|v| {
            (0..v.len() / 2).map(|i| u8::from_str_radix(&v[2 * i..2 * i + 2], 16).expect("hex")).collect::<Vec<u8>>()
        });
        todo.push(Do::of(word, what, None, hex.as_deref()).expect("something to do"))
    }
    let o = Options { all, unload, short, plug, guess, limit, todo };
    let sys = std::env::var("PRETEND_SYSROOT").unwrap_or("C:/".into());
    let sym = std::env::var("PRETEND_SYMBOLS").unwrap_or("target/symbols".into());
    pdb::look_in(sym.split(';').map(|s| s.into()).collect());
    let mut files = root::from_host(Path::new(&sys), Some(Path::new("target/windows.txt"))).expect("files of Windows");
    root::basics(&mut files);
    let own: Vec<(String, Vec<u8>)> = args
        .iter()
        .filter(|f| Path::new(f).exists())
        .map(|f| (name_of(f), std::fs::read(f).expect("the driver")))
        .collect();
    for (name, d) in own {
        files
            .put(&load::vfs_path(&format!(r"C:\Windows\System32\drivers\{name}")), Node::file(d, root::ARCHIVE))
            .expect("room for the driver");
    }
    let fresh = || -> Machine {
        let mut w = World::of(Owner::new(true, 1, None), true);
        w.files = files.clone();
        root::person(&mut w);
        boot::open(w).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1)
        })
    };
    let now: Arc<Mutex<(String, Instant)>> = Arc::new(Mutex::new((String::new(), Instant::now())));
    if seconds > 0 {
        let now = now.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(200));
            let n = now.lock().unwrap();
            if !n.0.is_empty() && n.1.elapsed().as_secs() >= seconds {
                println!("{}: too slow, more than {seconds} s", n.0);
                std::process::exit(3)
            }
        });
    }
    let mut m = fresh();
    let mut start = m.snap();
    for f in &args {
        let name = name_of(f);
        *now.lock().unwrap() = (name.clone(), Instant::now());
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| one(&mut m, &start, &name, &o)));
        match r {
            Ok(line) => println!("{line}"),
            Err(e) => {
                let t = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or(e.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                println!("{name}: PANIC {}", t.replace('\n', " "));
                m = fresh();
                start = m.snap()
            }
        }
    }
}

fn name_of(f: &str) -> String {
    f.rsplit(['/', '\\']).next().unwrap_or(f).to_string()
}

struct Options {
    all: bool,
    unload: bool,
    short: bool,
    plug: bool,
    guess: bool,
    limit: u64,
    todo: Vec<Do>,
}

fn one(m: &mut Machine, start: &Snap, name: &str, o: &Options) -> String {
    let t = Instant::now();
    m.restore(start);
    m.sys.guess = o.guess;
    let service = name.rsplit_once('.').map_or(name, |n| n.0).to_string();
    let from = m.sys.log.len();
    if let Os::Windows(w) = &mut m.sys.os {
        Arc::make_mut(w).driver_service(&service, &format!(r"System32\drivers\{name}"))
    }
    m.kernel_do(&Do::Load(service.clone())).expect("a Windows");
    let mut s = m.run(o.limit);
    let mut todo = o.todo.clone();
    if o.plug {
        todo.insert(0, Do::Plug(service.clone()))
    }
    if o.unload {
        todo.push(Do::Unload(service))
    }
    for d in &todo {
        if !matches!(s, Stop::Stuck(_) | Stop::Ticks(_)) {
            break;
        }
        if let Err(e) = m.kernel_do(d) {
            if !o.short {
                println!("{d:?}: {e}")
            }
            continue;
        }
        s = m.run(o.limit)
    }
    if !o.short {
        for e in m.sys.log.since(from) {
            let line = match &e.what {
                What::Call { name, args, text, sure, .. } => format!(
                    "{name}({args}) = {text}{}",
                    if *sure == Sure::Exact { String::new() } else { format!("  [{sure:?}]") }
                ),
                What::Module { name, base, size } if o.all => format!("module {name} at {base:#x}, {size:#x}"),
                What::Process { text } | What::End { text } => text.to_string(),
                What::Note { text, sure } => format!("{sure:?}: {text}"),
                What::Fault { name, at, .. } => format!("exception {name} at {at:#x}"),
                _ => continue,
            };
            println!("{:>10} {:>5}  {line}", e.at, e.thread)
        }
    }
    let place = match &m.sys.os {
        Os::Windows(w) => w.place_name(m.cpu.regs.pc),
        _ => String::new(),
    };
    if o.all && matches!(s, Stop::Limit) {
        if let Os::Windows(w) = &m.sys.os {
            w.ke()
                .drivers
                .iter()
                .filter(|d| !d.library)
                .for_each(|d| println!("driver {}: {:?}, missing {:?}", d.name, d.phase, d.missing))
        }
        for (i, t) in m.sys.threads.iter().enumerate().filter(|x| !x.1.dead) {
            let at = if i == m.sys.cur { m.cpu.regs.pc } else { t.regs.pc };
            let on = t.wait.as_ref().map_or("runs".to_string(), |w| w.on.to_string());
            if let (Os::Windows(w), false) =
                (&m.sys.os, t.wait.as_ref().is_some_and(|w| pretend_os::kernel::state::is_idle(&w.on)))
            {
                println!("thread {} at {}: {on}", t.id, w.place_name(at))
            }
        }
    }
    let how = match s {
        Stop::Unknown(u) => {
            let args: Vec<_> = u.args.iter().map(|a| format!("{}={}", a.name, a.text)).collect();
            format!("UNKNOWN {} {}: {}  ({})", u.kind, u.name, u.note, args.join(", "))
        }
        Stop::Stuck(t) | Stop::Ticks(t) => format!("waits: {t}"),
        Stop::Ended => format!("ended: {}", m.sys.ended.as_ref().map_or("", |e| &e.text)),
        s => format!("{s:?}"),
    };
    format!("{name}: {how} after {} instructions at {place}, {:.0?}", m.cpu.icount, t.elapsed()).replace('\n', " ")
}
