//! Measures the cost of loading, snapshots, restoring and hooks.
//! `cargo run --release -p pretend-bench --example costs`, Linux only because it also loads a system
//! binary.

use pretend_bench::*;
use pretend_core::code::Block;
use pretend_core::cpu::{Cpu, Exit};
use pretend_core::interp::Observer;
use pretend_core::jit::Jit;
use pretend_os::linux::{load, root};
use pretend_os::machine::{Machine, Os};
use pretend_os::vfs::Node;
use pretend_os::world::World;
use std::path::Path;
use std::time::Instant;

fn middle(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2] * 1e6
}

fn time<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let t = Instant::now();
    let r = f();
    (r, t.elapsed().as_secs_f64())
}

struct Count(u64);
impl Observer for Count {
    const OPS: bool = false;
    fn insn(&mut self, _c: &mut Cpu, _b: &Block, _n: usize) -> bool {
        self.0 += 1;
        false
    }
}

fn states(name: &str, m: &mut Machine, step: u64) {
    let (mut take, mut back, mut var) = (vec![], vec![], vec![]);
    let mut snaps = vec![];
    for _ in 0..400 {
        let to = m.cpu.icount + step;
        let _ = m.run(to);
        if m.sys.ended.is_some() {
            break;
        }
        let (s, t) = time(|| m.snap());
        take.push(t);
        snaps.push(s)
    }
    for i in 0..2000 {
        let s = &snaps[i * 7919 % snaps.len()];
        back.push(time(|| m.restore(s)).1);
    }
    let base = snaps[snaps.len() / 2].clone();
    let rounds = std::env::var("PRETEND_ROUNDS").map_or(5000, |r| r.parse().unwrap());
    for i in 0..rounds {
        var.push(
            time(|| {
                m.restore(&base);
                if m.sys.log.is_empty() {
                    m.cpu.regs.r[0] = i
                }
                let _ = m.run(base.icount + 1000);
            })
            .1,
        )
    }
    println!(
        "{name:<22} snapshot {:>6.2} us   back {:>6.2} us   variant of 1,000 instructions {:>6.2} us   ({} snapshots)",
        middle(take),
        middle(back),
        middle(var),
        snaps.len()
    );
}

fn main() {
    println!("open a machine: {:.0} us", middle((0..200).map(|_| time(|| machine("g_sort", 1)).1).collect()));
    for (name, n) in PROGRAMS {
        let c = machine(name, n / 4);
        let mut m = Machine::new(c.mem.clone(), Os::Bare, World::new(false));
        m.cpu.regs = c.regs.clone();
        m.cpu.code.jit = Some(Jit::new().unwrap());
        states(name, &mut m, 100_000)
    }
    let mut w = World::new(false);
    w.files = root::from_host(Path::new("/"), root::SYSTEM);
    root::basics(&mut w.files);
    root::person(&mut w);
    let path = "/home/alex/perl".to_string();
    w.files.put(&path, Node::file(std::fs::read("/usr/bin/perl").unwrap(), 0o755)).unwrap();
    let args = [&path, "-e", "my %h; $h{$_ % 977} .= $_ for 1..200000; print scalar keys %h"]
        .map(|s| s.as_bytes().to_vec())
        .to_vec();
    let st = load::Start { path, args, env: root::default_env(&w.me), cwd: "/home/alex".into() };
    let (m, t) = time(|| load::open(w, &st, 1).unwrap());
    println!("open perl: {:.0} us", t * 1e6);
    let mut m = m;
    m.cpu.code.jit = Some(Jit::new().unwrap());
    states("perl", &mut m, 1_000_000);

    println!("\nhooks, million instructions per second");
    let (mut a, mut b, mut c, mut d) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    for (name, n) in PROGRAMS {
        let n = n / 8;
        let mut m = machine(name, n / 64 + 1);
        m.code.jit = None;
        let mut seen = std::collections::HashMap::new();
        struct Busy<'a>(&'a mut std::collections::HashMap<u64, u64>);
        impl Observer for Busy<'_> {
            const OPS: bool = false;
            fn insn(&mut self, c: &mut Cpu, _b: &Block, _n: usize) -> bool {
                *self.0.entry(c.regs.pc).or_default() += 1;
                false
            }
        }
        m.run_observed(u64::MAX, &mut Busy(&mut seen));
        let (addr, _) = seen.into_iter().max_by_key(|x| x.1).unwrap();

        let plain = {
            let mut m = machine(name, n);
            let t = time(|| m.run(u64::MAX)).1;
            m.icount as f64 / t / 1e6
        };
        let every = {
            let mut m = machine(name, n);
            let mut o = Count(0);
            let t = time(|| m.run_observed(u64::MAX, &mut o)).1;
            assert_eq!(o.0, m.icount);
            m.icount as f64 / t / 1e6
        };
        let (one, hits) = {
            let mut m = machine(name, n);
            m.code.set_breaks([addr].into());
            let mut hits = 0u64;
            let t = time(|| {
                while m.run(u64::MAX) == Exit::Break {
                    hits += 1;
                    m.pass = true
                }
            })
            .1;
            (m.icount as f64 / t / 1e6, hits)
        };
        let asked = {
            let mut m = machine(name, n);
            m.code.set_breaks([addr].into());
            m.gate = Some(Box::new(|_| true));
            let t = time(|| m.run(u64::MAX)).1;
            m.icount as f64 / t / 1e6
        };
        let fast = |at: Option<u64>, gate: bool| {
            let mut m = machine(name, n);
            m.code.jit = Some(Jit::new().unwrap());
            m.code.set_breaks(at.into_iter().collect());
            m.gate = gate.then(|| Box::new(|_: &mut Cpu| true) as pretend_core::cpu::Gate);
            let t = time(|| {
                while m.run(u64::MAX) == Exit::Break {
                    m.pass = true
                }
            })
            .1;
            m.icount as f64 / t / 1e6
        };
        let (free, stops, passes) = (fast(None, false), fast(Some(addr), false), fast(Some(addr), true));
        println!("{name:<8} compiled: without {free:>6.0}   one address {stops:>6.0}   with a condition {passes:>6.0}");
        println!("{name:<8} without {plain:>6.0}   every instruction {every:>6.0}   one address {one:>6.0}   with a condition {asked:>6.0} ({hits} hits)");
        (a, b, c, d) = (a + plain.ln(), b + every.ln(), c + one.ln(), d + asked.ln());
    }
    println!(
        "geomean  without {:>6.0}   every instruction {:>6.0}   one address {:>6.0}   with a condition {:>6.0}",
        (a / 4.0).exp(),
        (b / 4.0).exp(),
        (c / 4.0).exp(),
        (d / 4.0).exp()
    );
}
