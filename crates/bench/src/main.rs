//! `pretend-bench [runs] [program]` prints million instructions per second, best of several runs.

use pretend_bench::*;
use pretend_core::jit::{self, Jit};
use std::time::Instant;

fn best(name: &str, n: u64, jit: bool, runs: u32) -> (f64, f64, u64) {
    let mut r = (0.0, f64::MAX, 0);
    for _ in 0..runs {
        let mut c = machine(name, n);
        if jit {
            c.code.jit = Some(Jit::new().expect("no compiler"));
        }
        let t = Instant::now();
        c.run(u64::MAX);
        let s = t.elapsed().as_secs_f64();
        assert_eq!(c.regs.pc, STOP, "{name} stopped early");
        r = (c.icount as f64 / 1e6, s.min(r.1), c.regs.r[0]);
    }
    r
}

fn main() {
    let arg = |n: usize| std::env::args().nth(n);
    let runs = arg(1).map_or(5, |a| a.parse().expect("number of runs"));
    let only = arg(2).unwrap_or_default();
    println!("million instructions per second, best of {runs}");
    println!("{:<8} {:>12} {:>10}   compiled in the first run", "program", "interpreter", "fast path");
    let (mut logs, mut count) = ([0.0f64; 2], 0);
    for (name, n) in PROGRAMS.into_iter().filter(|p| p.0.contains(&only)) {
        let old = jit::stats();
        let first = best(name, n / 4, true, 1);
        let new = jit::stats();
        let (mi, ti, want) = best(name, n / 4, false, runs);
        assert_eq!((first.0, first.2), (mi, want), "the fast path is wrong on {name}");
        let (mj, tj, _) = best(name, n, true, runs);
        let insns = (new.insns - old.insns).max(1) as f64;
        println!(
            "{name:<8} {:>12.0} {:>10.0}   {} regions, {insns} instructions, {:.1} us and {:.0} bytes of code per instruction",
            mi / ti,
            mj / tj,
            new.regions - old.regions,
            (new.nanos - old.nanos) as f64 / 1e3 / insns,
            (new.bytes - old.bytes) as f64 / insns
        );
        logs[0] += (mi / ti).ln();
        logs[1] += (mj / tj).ln();
        count += 1;
    }
    println!("{:<8} {:>12.0} {:>10.0}", "geomean", (logs[0] / count as f64).exp(), (logs[1] / count as f64).exp());
}
