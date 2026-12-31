//! Random functions whose values are where a reader does not see them: in the fields of a structure, behind a
//! dispatcher with small numbers, in several results and in registers that only AVX-512 has. They have to do the
//! same after they were simplified, also with pointers that lead to the same memory or to the stack of the caller.
//!
//! `DICE_FROM` and `DICE_COUNT` set the first seed and the number of functions, for a longer search.

use pretend_simplify::{simplify, Settings, PASSES};
use pretend_ssa::check::check;
use pretend_ssa::random::{func, paste, same, smaller, Wish};
use pretend_ssa::{text, Func, Level};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Inputs for each function, of every kind that [`same`] has.
const INPUTS: u64 = 6;

fn simplified(f: &Func) -> Result<Func, String> {
    let mut g = f.clone();
    let done = catch_unwind(AssertUnwindSafe(|| simplify(&mut g, &Settings::default())));
    let r = done.map_err(|_| "a pass panics".to_string())??;
    if !r.thrown.is_empty() {
        return Err(r.thrown.join("\n"));
    }
    Ok(g)
}

fn compared(f: &Func, input: u64) -> Result<bool, String> {
    same(f, &simplified(f)?, input)
}

/// The first pass that changes what a function does, with the function before and after it.
fn culprit(f: &Func, input: u64) -> String {
    let mut old = f.clone();
    for p in PASSES.iter().cycle().take(PASSES.len() * 8) {
        let mut new = old.clone();
        let done = catch_unwind(AssertUnwindSafe(|| (p.run)(&mut new, &Settings::default())));
        if done.is_err() {
            return format!("the pass \"{}\" panics with\n{}", p.name, text::print(&old));
        }
        if !check(&new).is_empty() || same(f, &new, input).is_err() {
            return format!("the pass \"{}\" turns\n{}into\n{}", p.name, text::print(&old), text::print(&new));
        }
        old = new
    }
    "no single pass does it".into()
}

fn told(f: &Func, input: u64, why: &str) -> String {
    let f = smaller(f, |f| compared(f, input).is_err());
    let now = compared(&f, input).err().unwrap_or_default();
    format!("{why}\n\nThe same with less, for input {input}: {now}\n{}\n\n{}", paste(&f), culprit(&f, input))
}

fn all(count: u64, wish: impl Fn(u64) -> Wish) {
    let set = |name: &str| std::env::var(name).ok().and_then(|s| s.parse::<u64>().ok());
    let (first, count) = (set("DICE_FROM").unwrap_or(0), set("DICE_COUNT").unwrap_or(count));
    let (mut done, mut before, mut after) = (0, 0, 0);
    let size = |f: &Func| f.blocks.iter().map(|b| b.insts.len()).sum::<usize>();
    for seed in first..first + count {
        let f = func(seed, &wish(seed));
        assert_eq!(check(&f), Vec::<String>::new(), "seed {seed}\n{}", text::print(&f));
        let g = simplified(&f).unwrap_or_else(|e| panic!("{}", told(&f, seed, &format!("seed {seed}: {e}"))));
        (before, after) = (before + size(&f), after + size(&g));
        for input in seed * INPUTS..(seed + 1) * INPUTS {
            match same(&f, &g, input) {
                Ok(yes) => done += yes as u64,
                Err(e) => panic!("{}", told(&f, input, &format!("seed {seed}, input {input}: {e}"))),
            }
        }
    }
    println!("{done} of {} runs compared, {before} instructions became {after}", count * INPUTS);
    assert!(done * 2 > count * INPUTS && after < before, "{done} of {}, {after} of {before}", count * INPUTS)
}

fn bits(seed: u64) -> u32 {
    if seed % 4 == 0 {
        32
    } else {
        64
    }
}

#[test]
fn registers_in_a_structure() {
    all(150, |s| Wish { fields: true, alloc: s % 5 == 0, ..Wish::all(bits(s), 5 + s as usize % 40) })
}

#[test]
fn small_numbers_that_decide() {
    all(90, |s| Wish { states: true, flat: false, vectors: false, ..Wish::all(bits(s), 8 + s as usize % 30) })
}

/// The interpreter as a whole: what comes next is a field like the registers.
#[test]
fn numbers_in_a_structure_that_decide() {
    all(90, |s| {
        let calls = s % 3 > 0;
        Wish { fields: true, states: true, flat: false, calls, ..Wish::all(bits(s), 8 + s as usize % 30) }
    })
}

#[test]
fn results_in_many_registers() {
    let levels = [Level::Avx512, Level::Sse2, Level::Avx512, Level::Avx2];
    all(120, |s| {
        let wide = Wish::wide(bits(s), 5 + s as usize % 30, levels[s as usize / 4 % 4]);
        Wish { many: true, fields: s % 3 == 0, ..wide }
    })
}
