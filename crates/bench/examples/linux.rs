//! Runs a Linux program with the interpreter and with compiled code and compares both:
//! `cargo run --release -p pretend-bench --example linux -- /usr/bin/gzip -9`
//!
//! Input comes from stdin. PRETEND_ALL=1 compiles every block before its first run, PRETEND_HOT sets
//! the number of runs before a block is compiled, PRETEND_LIMIT limits the instructions,
//! PRETEND_FAST=1 skips the interpreter.

use pretend_core::jit::{self, Jit};
use pretend_os::linux::{load, root};
use pretend_os::vfs::Node;
use pretend_os::world::World;
use std::io::Read;
use std::path::Path;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut input = vec![];
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut first = None;
    let limit = std::env::var("PRETEND_LIMIT").ok().and_then(|x| x.parse().ok()).unwrap_or(20_000_000_000);
    for hot in [None, Some(0), Some(10_000), Some(200), Some(10_000)] {
        let set = |k: &str| std::env::var(k).ok();
        if hot == Some(0) && set("PRETEND_ALL").is_none() || hot != Some(10_000) && set("PRETEND_FAST").is_some() {
            continue;
        }
        let mut w = World::new(false);
        w.files = root::from_host(Path::new("/"), root::SYSTEM);
        root::basics(&mut w.files);
        root::person(&mut w);
        let path = format!("/home/alex/{}", Path::new(&a[0]).file_name().unwrap().to_string_lossy());
        w.files.put(&path, Node::file(std::fs::read(&a[0]).unwrap(), 0o755)).unwrap();
        w.input.data = input.clone().into();
        let args = std::iter::once(path.clone()).chain(a.iter().skip(1).cloned()).map(|s| s.into_bytes()).collect();
        let st = load::Start { path, args, env: root::default_env(&w.me), cwd: "/home/alex".into() };
        let mut m = load::open(w, &st, 1).unwrap();
        if let Some(h) = hot.map(|h| set("PRETEND_HOT").and_then(|x| x.parse().ok()).unwrap_or(h)) {
            m.cpu.code.jit = Some(Jit::new().unwrap());
            m.cpu.code.hot = h;
        }
        let old = jit::stats();
        let t = std::time::Instant::now();
        let stop = format!("{:?}", m.run(limit));
        let t = t.elapsed().as_secs_f64();
        let new = jit::stats();
        let out = m.sys.world.out[0].whole().to_vec();
        println!(
            "hot {hot:?}: {stop}, {} instructions, {t:.2} s, {:.0} million per second, {} bytes of output, {:.1} % compiled, {:.0} per run, {} regions of {} instructions in {:.2} s, of 1000 instructions {:.2} searched a page and {:.2} a block",
            m.cpu.icount,
            m.cpu.icount as f64 / t / 1e6,
            out.len(),
            m.cpu.code.lane.insns as f64 / m.cpu.icount as f64 * 100.0,
            m.cpu.code.lane.insns as f64 / m.cpu.code.lane.runs as f64,
            new.regions - old.regions,
            new.insns - old.insns,
            (new.nanos - old.nanos) as f64 / 1e9,
            m.cpu.code.lane.fills as f64 / m.cpu.icount as f64 * 1000.0,
            m.cpu.code.lane.searches as f64 / m.cpu.icount as f64 * 1000.0
        );
        let now = (stop, m.cpu.icount, m.cpu.regs.normal(), m.cpu.mem.pages, out);
        let first = first.get_or_insert_with(|| now.clone());
        assert!(
            *first == now,
            "the fast path went another way: {:?} and {:?}",
            (&first.0, first.1, first.3),
            (&now.0, now.1, now.3)
        );
    }
}
