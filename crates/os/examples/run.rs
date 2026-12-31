//! Runs a Linux program of the host in the emulator: `run [--root /] [--trace] program args...`.

use pretend_os::event::What;
use pretend_os::linux::{load, root};
use pretend_os::vfs::Node;
use pretend_os::world::World;
use pretend_os::Stop;
use std::path::Path;

fn main() {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    let mut dir = "/".to_string();
    let mut trace = false;
    while a.first().is_some_and(|x| x.starts_with("--")) {
        match a.remove(0).as_str() {
            "--root" => dir = a.remove(0),
            "--trace" => trace = true,
            x => panic!("{x}?"),
        }
    }
    let t = std::time::Instant::now();
    let mut w = World::new(false);
    w.files = root::from_host(Path::new(&dir), root::SYSTEM);
    root::basics(&mut w.files);
    root::person(&mut w);
    eprintln!("[root {:?}]", t.elapsed());
    let name = Path::new(&a[0]).file_name().unwrap().to_string_lossy().into_owned();
    let path = format!("/home/alex/{name}");
    w.files.put(&path, Node::file(std::fs::read(&a[0]).unwrap(), 0o755)).unwrap();
    use std::io::Read;
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let mut v = vec![];
        std::io::stdin().read_to_end(&mut v).unwrap();
        w.input.data = v.into();
    }
    let args = std::iter::once(path.clone()).chain(a.iter().skip(1).cloned()).map(|s| s.into_bytes()).collect();
    let st = load::Start { path, args, env: root::default_env(&w.me), cwd: "/home/alex".into() };
    let t = std::time::Instant::now();
    let mut m = load::open(w, &st, 1).unwrap();
    eprintln!("[open {:?}]", t.elapsed());
    let t = std::time::Instant::now();
    let s = m.run(20_000_000_000);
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
    print!("{}", String::from_utf8_lossy(&m.sys.world.out[0].whole()));
    eprint!("{}", String::from_utf8_lossy(&m.sys.world.out[1].whole()));
    match &s {
        Stop::Ended => eprintln!("[{}]", m.sys.ended.as_ref().unwrap().text),
        s => eprintln!("[{s:?} at {:#x}]", m.cpu.regs.pc),
    }
    eprintln!("[{} instructions, {:.0} MIPS]", m.cpu.icount, m.cpu.icount as f64 / t.as_secs_f64() / 1e6);
}
