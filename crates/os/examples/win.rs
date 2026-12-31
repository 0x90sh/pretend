//! Runs a Windows program in the emulator, given as a file or as a name in System32: `win [options]
//! program args...`. `--act` performs user input when the program waits for it, or at an instruction
//! with `@number` in front.

use pretend_core::cpu::Regs;
use pretend_os::event::What;
use pretend_os::machine::{Machine, Os};
use pretend_os::owner::Owner;
use pretend_os::vfs::Node;
use pretend_os::windows::load::{self, Start, Streams};
use pretend_os::windows::root;
use pretend_os::windows::screen::{self, Act, Entry, Pane};
use pretend_os::windows::shot;
use pretend_os::world::World;
use pretend_os::Stop;
use std::path::Path;

fn name_of(m: &mut Machine, at: u64) -> String {
    let Os::Windows(w) = m.sys.os.clone() else { return String::new() };
    let pid = m.pid();
    let Some(x) = w.modules(pid).into_iter().find(|x| at >= x.base && at < x.base + x.size) else {
        return format!("{at:#x}");
    };
    let file = x.path.rsplit('\\').next().unwrap().to_string();
    let off = (at - x.base) as u32;
    let near = w.exports(m, pid, x.base).into_iter().filter(|e| e.0 <= off).max_by_key(|e| e.0);
    match near {
        Some((rva, n)) => format!("{file}!{n}+{:#x} (rva {off:#x})", off - rva),
        None => format!("{file}+{off:#x}"),
    }
}

fn stack(m: &mut Machine) {
    let r: Regs = m.cpu.regs.clone();
    eprintln!("  at {}", name_of(m, r.pc));
    let mut show = |sp: u64, word: u64| {
        let mut shown = 0;
        for i in 0..2400u64 {
            let mut b = [0; 8];
            if shown == 90 || m.cpu.peek(sp + i * word, &mut b[..word as usize]) != word as usize {
                break;
            }
            let n = name_of(m, u64::from_le_bytes(b));
            if n.contains("rva") {
                shown += 1;
                eprintln!("  +{:03x} {n}", i * word)
            }
        }
    };
    if r.bits == 32 {
        show(r.r[4], 4)
    } else {
        show(r.r[4], 8);
        if r.r[14] >> 32 == 0 {
            eprintln!("  32 bit stack");
            show(r.r[14], 4)
        }
    }
    eprint!("mxcsr={:x} fcw={:x} ", m.cpu.regs.mxcsr, m.cpu.regs.x87.cw);
    for (i, n) in
        ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
            .iter()
            .enumerate()
    {
        eprint!("{n}={:x} ", r.r[i]);
    }
    eprintln!()
}

fn show(p: &Pane, deep: usize, out: &mut Vec<String>) {
    fn menu(all: &[Entry]) -> String {
        let one = |e: &Entry| {
            let marks = format!("{}{}", if e.checked { "+" } else { "" }, if e.enabled { "" } else { "-" });
            let below = if e.entries.is_empty() { String::new() } else { format!(" {}", menu(&e.entries)) };
            format!("{marks}{} {:?}{below}", e.id, e.text)
        };
        format!("[{}]", all.iter().map(one).collect::<Vec<_>>().join(", "))
    }
    let mut l = format!("{:1$}{2} {3} {4:?}", "", deep * 2, p.class, p.id, p.text);
    for (yes, word) in [
        (!p.visible, "hidden"),
        (!p.enabled, "disabled"),
        (p.focused, "focus"),
        (p.front, "front"),
        (p.default, "default"),
        (p.password, "password"),
    ] {
        if yes {
            l += &format!(" {word}")
        }
    }
    if let Some(c) = p.checked {
        l += &format!(" checked={c:?}")
    }
    if !p.entries.is_empty() {
        l += &format!(" {:?} chosen {:?}", p.entries, p.chosen)
    }
    if let Some(r) = &p.range {
        l += &format!(" {}", screen::range_text(r))
    }
    if !p.menu.is_empty() {
        l += &format!(" menu {}", menu(&p.menu))
    }
    out.push(l);
    p.children.iter().for_each(|c| show(c, deep + 1, out))
}

fn look(m: &mut Machine) -> Vec<String> {
    let mut out = vec![];
    screen::list(m).iter().for_each(|p| show(p, 0, &mut out));
    out
}

fn act(m: &mut Machine, what: &str) {
    let all = screen::list(m);
    let (verb, rest) = what.split_once(' ').unwrap_or((what, ""));
    let (place, text) = rest.split_once(' ').unwrap_or((rest, ""));
    let find = |t: &str| if t.is_empty() { 0 } else { screen::find(&all, t).unwrap_or(1) };
    let a = match verb {
        "type" | "add" => Act::Type { window: find(place), text: text.replace("\\n", "\n"), add: verb == "add" },
        "choose" => Act::Choose { window: find(place), entry: text.parse().unwrap() },
        "click" => match rest.split_once(',').and_then(|(x, y)| Some([x.parse().ok()?, y.parse().ok()?])) {
            Some(at) => Act::Click { window: 0, at: Some(at) },
            None => Act::Click { window: find(rest), at: None },
        },
        "picture" => {
            let what = match text {
                "" => shot::What::Windows,
                "console" => shot::What::Console(1),
                t => shot::What::Window(find(t)),
            };
            match shot::take(m, what) {
                Some(s) => {
                    std::fs::write(place, &s.png).unwrap();
                    eprintln!("[picture {}x{} from {}, {}]", s.size[0], s.size[1], s.at[0], s.at[1])
                }
                None => eprintln!("[nothing to see]"),
            }
            return;
        }
        "menu" => Act::Menu { window: 0, id: rest.parse().unwrap() },
        "tool" => Act::Menu { window: find(place), id: text.parse().unwrap() },
        "key" => Act::Key { window: 0, key: rest.into() },
        "close" => Act::Close { window: find(rest) },
        x => panic!("{x}?"),
    };
    if let Err(e) = screen::act_on(m, &a) {
        eprintln!("[{what}: {e}]")
    }
}

struct User {
    acts: Vec<String>,
    screen: bool,
    done: usize,
    seen: Vec<String>,
}

impl User {
    fn run(&mut self, m: &mut Machine, limit: u64) -> Stop {
        loop {
            let next = self.acts.get(self.done).cloned();
            let (at, what) = match next.as_deref().and_then(|n| n.strip_prefix('@')?.split_once(' ')) {
                Some((at, what)) => (at.parse().unwrap(), what.to_string()),
                None => (u64::MAX, next.clone().unwrap_or_default()),
            };
            let s = m.run(limit.min(at));
            let ready = matches!(s, Stop::Stuck(_) | Stop::Ticks(_)) && at == u64::MAX || m.cpu.icount >= at;
            if next.is_none() || !ready {
                return s;
            }
            if self.screen {
                look(m).iter().for_each(|l| eprintln!("{l}"))
            }
            if what == "look" {
                self.seen.extend(look(m))
            } else {
                act(m, &what)
            }
            self.done += 1
        }
    }
}

fn result(m: &Machine, s: &Stop) -> (Vec<String>, u64, i32) {
    let mut log: Vec<String> = m.sys.log.iter().map(|e| format!("{e:?}")).collect();
    log.push(match s {
        Stop::Unknown(u) => format!("unknown {} {}: {}", u.kind, u.name, u.note),
        s => format!("{s:?}"),
    });
    (log, m.cpu.icount, m.sys.ended.as_ref().map_or(99, |e| e.code as i32))
}

fn compare(w: World, start: &Start, limit: u64, acts: &[String]) {
    use std::io::Write;
    let user = || User { acts: acts.to_vec(), screen: false, done: 0, seen: vec![] };
    let whole = || {
        let mut m = load::open(w.clone(), start).unwrap();
        let mut user = user();
        let s = user.run(&mut m, limit);
        (result(&m, &s), m, user.seen)
    };
    let (a, m, seen) = whole();
    let (b, _, again) = whole();
    let mut p = load::open(w.clone(), start).unwrap();
    let piece = (a.1 / 37).max(1000);
    let mut user = user();
    let s = loop {
        let to = (p.cpu.icount + piece).min(limit);
        match user.run(&mut p, to) {
            Stop::Limit if to < limit => p = Machine::from_snap(&p.snap()),
            s => break s,
        }
    };
    let c = result(&p, &s);
    assert!(seen == again && seen == user.seen, "the screens are different");
    seen.iter().for_each(|l| println!("{l}"));
    std::io::stdout().write_all(&m.sys.world.out[0].whole()).unwrap();
    let mut err = std::io::stderr();
    err.write_all(&m.sys.world.out[1].whole()).unwrap();
    let last = a.0.last().unwrap();
    for (what, x) in [("the second run", &b), ("the run in pieces", &c)] {
        if x != &a {
            let i = a.0.iter().zip(&x.0).take_while(|(x, y)| x == y).count();
            let (p, q) = (a.0.get(i).unwrap_or(last), x.0.get(i).unwrap_or(last));
            writeln!(
                err,
                "\n[check different: {what} from event {i} on, {} and {} instructions\n  {p:.400}\n  {q:.400}]",
                a.1, x.1
            )
            .unwrap();
            std::process::exit(a.2)
        }
    }
    let ended = m.sys.ended.is_some();
    let calls = m.sys.log.calls.iter().sum::<u64>();
    writeln!(err, "\n[check {}{} instructions, {calls} calls]", if ended { "same, " } else { "" }, a.1).unwrap();
    if !ended {
        writeln!(err, "{last:.800}").unwrap()
    }
    std::process::exit(a.2)
}

fn place(m: &Machine, at: u64) -> String {
    let Os::Windows(w) = &m.sys.os else { return format!("{at:x}") };
    match w.modules(m.pid()).iter().find(|x| at.wrapping_sub(x.base) < x.size) {
        Some(x) => format!("{}+{:x}", x.path.rsplit('\\').next().unwrap(), at - x.base),
        None => format!("{at:x}"),
    }
}

fn main() {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    let mut dir = std::env::var("PRETEND_SYSROOT").unwrap_or("C:/".into());
    let (mut trace, mut check, mut guess, mut play, mut limit, mut streams, mut put) =
        (false, false, false, false, 2_000_000_000, Streams::Pipes, vec![]);
    let (mut steps, mut watch) = (u64::MAX, None);
    let mut show: Option<(u64, usize)> = None;
    let mut seed = 1;
    let mut user = User { acts: vec![], screen: false, done: 0, seen: vec![] };
    while a.first().is_some_and(|x| x.starts_with("--")) {
        match a.remove(0).as_str() {
            "--sysroot" => dir = a.remove(0),
            "--trace" => trace = true,
            "--check" => check = true,
            "--guess" => guess = true,
            "--play" => play = true,
            "--console" => streams = Streams::Console,
            "--limit" => limit = a.remove(0).parse().unwrap(),
            "--steps" => steps = a.remove(0).parse().unwrap(),
            "--watch" => watch = Some(u64::from_str_radix(&a.remove(0), 16).unwrap()),
            "--show" => {
                show = a
                    .remove(0)
                    .split_once(',')
                    .map(|(at, n)| (u64::from_str_radix(at, 16).unwrap(), n.parse().unwrap()))
            }
            "--put" => put.push(a.remove(0)),
            "--act" => user.acts.push(a.remove(0)),
            "--seed" => seed = a.remove(0).parse().unwrap(),
            "--screen" => user.screen = true,
            x => panic!("{x}?"),
        }
    }
    let mut w = World::of(Owner::new(true, seed, None), true);
    w.files = root::from_host(Path::new(&dir), Some(&std::env::current_exe().unwrap().with_file_name("windows.txt")))
        .expect("system files");
    root::basics(&mut w.files);
    root::person(&mut w);
    if play {
        w.net.mode = pretend_os::net::Mode::Play
    }
    let home = format!(r"{}\Desktop", w.me.home());
    for p in put {
        let (host, guest) = p.split_once('=').unwrap();
        w.files.put(&load::vfs_path(guest), Node::file(std::fs::read(host).unwrap(), root::ARCHIVE)).unwrap();
    }
    let path = if Path::new(&a[0]).exists() {
        let name = Path::new(&a[0]).file_name().unwrap().to_string_lossy().into_owned();
        let path = format!("{home}\\{name}");
        for more in ["", ".manifest", ".config"] {
            if let Ok(d) = std::fs::read(format!("{}{more}", a[0])) {
                w.files.put(&load::vfs_path(&format!("{path}{more}")), Node::file(d, root::ARCHIVE)).unwrap();
            }
        }
        path
    } else {
        match a[0].strip_prefix("../") {
            Some(name) => format!(r"C:\Windows\{name}"),
            None => format!(r"C:\Windows\System32\{}", a[0]),
        }
    };
    use std::io::Read;
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let mut v = vec![];
        std::io::stdin().read_to_end(&mut v).unwrap();
        w.input.data = v.into();
    }
    let command = std::iter::once(path.clone()).chain(a.iter().skip(1).cloned()).collect::<Vec<_>>().join(" ");
    let start = Start {
        path,
        command,
        env: root::default_env(&w),
        cwd: home,
        streams,
        admin: std::env::var_os("PRETEND_ADMIN").map(|_| true),
        service: std::env::var("PRETEND_SERVICE").ok(),
    };
    if check {
        return compare(w, &start, limit, &user.acts);
    }
    let t = std::time::Instant::now();
    let mut m = load::open(w, &start).unwrap();
    m.sys.guess = guess;
    if std::env::var_os("PRETEND_JIT").is_some() {
        m.cpu.code.jit = Some(pretend_core::jit::Jit::new().unwrap());
        if let Some(h) = std::env::var("PRETEND_HOT").ok().and_then(|h| h.parse().ok()) {
            m.cpu.code.hot = h
        }
    }
    let opened = t.elapsed();
    let t = std::time::Instant::now();
    let mut s = user.run(&mut m, limit.min(steps));
    let number = |m: &mut Machine| watch.and_then(|at| m.cpu.read_u32(at).ok());
    let mut old = number(&mut m);
    if watch.is_some() {
        eprintln!("{} {old:x?}", m.cpu.icount)
    }
    while m.cpu.icount >= steps && m.cpu.icount < limit && matches!(s, Stop::Limit) {
        let before = m.cpu.regs.pc;
        s = m.run(m.cpu.icount + 1);
        if watch.is_some() {
            let new = number(&mut m);
            if new != old {
                eprintln!("{} {} {old:x?} -> {new:x?}", m.cpu.icount, place(&m, before))
            }
            old = new;
            continue;
        }
        let r = &m.cpu.regs;
        if r.pc.wrapping_sub(before) > 15 {
            let (pc, g) = (r.pc, r.r);
            eprintln!(
                "{} {} rax={:x} rcx={:x} rdx={:x} r8={:x} r9={:x}",
                m.cpu.icount,
                place(&m, pc),
                g[0],
                g[1],
                g[2],
                g[8],
                g[9]
            )
        }
    }
    let t = t.elapsed();
    if trace {
        for e in m.sys.log.iter() {
            match &e.what {
                What::Call { name, args, text, sure, .. } => {
                    eprintln!(
                        "{:>12} {} {name}({args}) = {text} {}",
                        e.at,
                        e.thread,
                        if *sure as u8 > 0 { "GUESSED" } else { "" }
                    )
                }
                w => eprintln!("{:>12} {} {w:?}", e.at, e.thread),
            }
        }
    }
    if !trace {
        for e in m.sys.log.iter() {
            if let What::Note { text, sure } = &e.what {
                eprintln!("note {sure:?}: {text}")
            }
        }
    }
    if let Some((at, n)) = show {
        let b = m.cpu.read_vec(at, n * 4).unwrap_or_default();
        eprintln!("{:x?}", b.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect::<Vec<_>>())
    }
    if user.screen {
        look(&mut m).iter().for_each(|l| eprintln!("{l}"))
    }
    use std::io::Write;
    std::io::stdout().write_all(&m.sys.world.out[0].whole()).unwrap();
    std::io::stderr().write_all(&m.sys.world.out[1].whole()).unwrap();
    match &s {
        Stop::Ended => {
            let end = m.sys.ended.clone().unwrap();
            eprintln!("[{}] {:?}", end.text, end.crash)
        }
        Stop::Unknown(u) => {
            let args: Vec<String> = u.args.iter().map(|a| format!("{}={}", a.name, a.text)).collect();
            eprintln!("[unknown {} {} ({:#x}): {}\n  {}]", u.kind, u.name, u.nr, u.note, args.join(", "));
            stack(&mut m)
        }
        s => {
            eprintln!("[{s:?}]");
            stack(&mut m)
        }
    }
    eprintln!(
        "[{} instructions, {:.0} MIPS, opened in {opened:?}]",
        m.cpu.icount,
        m.cpu.icount as f64 / t.as_secs_f64() / 1e6
    );
    if let Some(e) = &m.sys.ended {
        std::process::exit(e.code as i32)
    }
    std::process::exit(99)
}
