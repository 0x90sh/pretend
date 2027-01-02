//! Simplifies functions: removes what has no effect, brings mixed arithmetic back to its plain form,
//! and restores conditions, variables and control flow.

mod arrive;
mod bytes;
mod calls;
mod carry;
mod choose;
pub mod conditions;
mod constants;
mod dead;
mod divide;
mod edit;
#[cfg(test)]
mod examples;
mod facts;
mod flow;
mod lanes;
mod loops;
pub mod mba;
mod memory;
mod mixes;
mod numbers;
mod orders;
mod parts;
mod places;
mod plain;
pub mod prove;
mod ranges;
mod reuse;
mod rounds;
pub mod rules;
mod same;
mod states;
mod sums;
mod tails;
mod thread;
pub mod trees;
mod width;

pub use edit::{edge_mut, sweep};
use pretend_form::brake::Brake;
use pretend_ssa::check::check;
use pretend_ssa::Func;
use rules::Rule;
pub use states::copy;
pub use thread::{repair, Copies};

pub struct Pass {
    pub name: &'static str,
    pub about: &'static str,
    /// The number of changes, 0 if there was nothing to do.
    pub run: fn(&mut Func, &Settings) -> usize,
}

#[derive(Clone, Default)]
pub struct Settings {
    pub brake: Brake,
    /// Rules in addition to the built-in ones.
    pub rules: Vec<Rule>,
    /// Names of passes that are left out.
    pub without: Vec<String>,
    /// Memory that keeps its value: start and content.
    pub fixed: Vec<(u64, Vec<u8>)>,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Name and number of changes of each pass, in the order of the first change.
    pub passes: Vec<(&'static str, usize)>,
    /// Instructions before and after.
    pub size: (usize, usize),
    /// Results of passes that were invalid and are not used, in words.
    pub thrown: Vec<String>,
}

/// In the order they run. The list repeats until nothing changes.
pub const PASSES: &[Pass] = &[
    pass("constants", "constants and known bits through branches and block parameters", constants::run),
    pass("blocks", "unreachable, empty and straight blocks", flow::run),
    pass("algebra", "plain algebra, divisions, rotations and bytes put together", plain::run),
    pass("equal", "values that are always equal", same::run),
    pass("mba", "mixed arithmetic and bitwise operations to their plain form", mba::run),
    pass("conditions", "bits from flags and masks to comparisons", conditions::run),
    pass("lanes", "arithmetic, masks and comparisons in vectors to their plain form", lanes::run),
    pass("rules", "rules as text, those of the user first", rules::run),
    pass("opaque", "conditions that are always the same, or are so behind the branches that lead there", prove::run),
    pass("facts", "what a branch says about the values behind it", facts::run),
    pass("width", "unread bits, narrow operations and variables", width::run),
    pass("dead", "instructions, parameters and results without a use", dead::run),
    pass("carried", "variables of which only the complement, the negative or a sum is used", carry::run),
    pass("memory", "known loads, places on the stack and behind pointers as values, unread stores", memory::run),
    pass("calls", "arguments that are leftovers, saved registers, unused parameters", calls::run),
    pass("states", "decisions of flattened code, with a version of each block for its state", states::run),
    pass("threads", "jumps past decisions that are known, leftovers of flattened code", thread::run),
    pass("decisions", "comparisons with constants as one switch, small branches as a choice", choose::run),
    pass("loops", "one test at the top of a loop instead of one before it and one at its end", loops::run),
    pass("rounds", "the first round of a loop from in front of it back into the loop", rounds::run),
    pass("tails", "equal ends of blocks", tails::run),
];

const fn pass(name: &'static str, about: &'static str, run: fn(&mut Func, &Settings) -> usize) -> Pass {
    Pass { name, about, run }
}

const MOST_ROUNDS: usize = 24;
/// The passes that leave out formulas for which they found nothing better before.
const FORMULAS: [&str; 2] = ["mba", "conditions"];

pub fn simplify(f: &mut Func, s: &Settings) -> Result<Report, String> {
    trees::forget();
    let mut run = Run { good: f.clone(), report: Report { size: (size(f), 0), ..Report::default() } };
    let mut passes: Vec<&Pass> = PASSES.iter().filter(|p| !s.without.iter().any(|w| w == p.name)).collect();
    let (mut quiet, mut next, mut work) = (0, 0, prove::WORK_IN_ALL);
    // whether nothing has changed since every formula was looked at
    let mut looked = true;
    for _ in 0..MOST_ROUNDS * passes.len() {
        s.brake.check()?;
        let Some(p) = passes.get(next).copied() else { break };
        let n = (p.run)(f, s);
        match run.pass(f, p, n) {
            Some(0) => quiet += 1,
            Some(_) => (quiet, looked) = (0, false),
            None => {
                passes.remove(next);
                next %= passes.len().max(1);
                continue;
            }
        }
        next = (next + 1) % passes.len();
        if quiet >= passes.len() {
            let is = |p: &&Pass| FORMULAS.contains(&p.name);
            let formulas = passes.iter().position(is).zip(passes.iter().rposition(is));
            if let (false, Some((first, last))) = (looked, formulas) {
                // blocks that are joined by now can have an equal value in front of what was the best form
                trees::look_again();
                (quiet, next, looked) = (passes.len() - 1 - (last - first), first, true);
                continue;
            }
            // a solver takes longer than everything else, so it only sees what is left
            let Some(p) = passes.iter().find(|p| p.name == "opaque") else { break };
            let n = prove::last(f, s, &mut work);
            s.brake.check()?;
            if run.pass(f, p, n).unwrap_or(0) == 0 {
                break;
            }
            (quiet, looked) = (0, false)
        }
    }
    trees::forget();
    run.report.size.1 = size(f);
    Ok(run.report)
}

fn size(f: &Func) -> usize {
    f.blocks.iter().map(|b| b.insts.len()).sum()
}

struct Run {
    /// The function as it was after the last pass with a valid result.
    good: Func,
    report: Report,
}

impl Run {
    /// Counts the changes of a pass, or takes them back if they made the function invalid.
    fn pass(&mut self, f: &mut Func, p: &Pass, n: usize) -> Option<usize> {
        if let Some(bad) = check(f).first() {
            let note = format!("The pass \"{}\" is left out from here on, its result was invalid: {bad}", p.name);
            f.clone_from(&self.good);
            f.notes.push(note.clone());
            self.good.notes.push(note.clone());
            self.report.thrown.push(note);
            return None;
        }
        if n == 0 {
            return Some(0);
        }
        self.good.clone_from(f);
        match self.report.passes.iter_mut().find(|x| x.0 == p.name) {
            Some(x) => x.1 += n,
            None => self.report.passes.push((p.name, n)),
        }
        Some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::random::{func, same, Wish};
    use pretend_ssa::{text, Level};

    /// The first pass that changes what a function does, with the function before and after it.
    fn culprit(f: &Func, input: u64) -> String {
        let mut old = f.clone();
        for p in PASSES.iter().cycle().take(PASSES.len() * MOST_ROUNDS) {
            let mut new = old.clone();
            (p.run)(&mut new, &Settings::default());
            let bad = check(&new);
            let end = same(f, &new, input);
            if !bad.is_empty() || end.is_err() {
                return format!("{}: {bad:?} {end:?}\n{}\n{}", p.name, text::print(&old), text::print(&new));
            }
            old = new
        }
        "no single pass".into()
    }

    #[test]
    fn random_functions_do_the_same_afterwards() {
        let (mut compared, mut before, mut after) = (0, 0, 0);
        for seed in 0..600 {
            let bits = if seed % 4 == 0 { 32 } else { 64 };
            let wish = Wish { alloc: seed % 3 == 0, ..Wish::all(bits, 5 + seed as usize % 60) };
            let mut f = func(seed, &wish);
            // functions of the program that are known keep more than their convention says
            let all = pretend_ssa::RegSet::new(0, 0xffff);
            f.calls.iter_mut().filter(|_| seed % 5 == 0).for_each(|c| c.abi.keeps = c.abi.keeps.either(all));
            let mut g = f.clone();
            let r = simplify(&mut g, &Settings::default()).unwrap();
            assert_eq!(r.thrown, Vec::<String>::new(), "seed {seed}");
            before += r.size.0;
            after += r.size.1;
            for input in 0..6 {
                match same(&f, &g, input) {
                    Ok(done) => compared += done as usize,
                    Err(e) => panic!("seed {seed}, input {input}: {e}\n{}", culprit(&f, input)),
                }
            }
        }
        assert!(compared > 3000, "{compared}");
        assert!(after * 2 < before, "{before} instructions became {after}")
    }

    /// Simplifies a function of numbers, checks that it does the same, and gives its text.
    fn shorter(body: &str) -> String {
        let head = "func 0x1000 64 ?\nabi (rcx: i64, rdx: i64, r8: i64, r9: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64, v2: i64, v3: i64)\n";
        let f = text::parse(&format!("{head}{body}")).unwrap();
        let mut g = f.clone();
        let r = simplify(&mut g, &Settings::default()).unwrap();
        assert_eq!(r.thrown, Vec::<String>::new());
        (0..12).for_each(|i| assert_eq!(same(&f, &g, i), Ok(true), "{}", text::print(&g)));
        text::print(&g)
    }

    /// Both sums are as short as they can be, and only the known branch makes one of them enough.
    #[test]
    fn equal_formulas_meet_after_blocks_are_joined() {
        let t = shorter(
            "  v4: i64 = stack -0x18\n  v5: i32 = con 0x1\n  v6: i32 = store v4 v5\n  v7: i32 = load v4
  v8: i32 = con 0x0\n  v9: i1 = ne v7 v8\n  if v9 b1() b2()
b1()\n  v10: i64 = sub v0 v1\n  v11: i64 = add v10 v2\n  v12: i64 = store v3 v11\n  jump b2()
b2()\n  v13: i64 = sub v1 v2\n  v14: i64 = sub v0 v13\n  ret v14\n",
        );
        assert_eq!((t.matches(" = sub ").count(), t.matches(" = add ").count()), (1, 1), "{t}")
    }

    #[test]
    fn formulas_go_on_with_what_memory_gives() {
        // x + y as (x ^ y) + 2 * (x & y), with one half of it on the stack
        let t = shorter(
            "  v4: i64 = xor v0 v1\n  v5: i64 = stack -0x18\n  v6: i64 = store v5 v4\n  v7: i64 = load v5
  v8: i64 = and v0 v1\n  v9: i64 = add v8 v8\n  v10: i64 = add v7 v9\n  ret v10\n",
        );
        assert!(t.contains(" = add ") && !t.contains(" = xor ") && !t.contains(" = and "), "{t}")
    }

    #[test]
    fn invalid_results_are_taken_back() {
        let text = "func 0x1000 64 ?\nabi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64)\n  v1: i64 = add v0 v0\n  ret v1\n";
        let mut f = text::parse(text).unwrap();
        let mut run = Run { good: f.clone(), report: Report::default() };
        let bad = pass("bad", "", |f, _| {
            f.block_mut(pretend_ssa::ENTRY).insts.clear();
            1
        });
        let n = (bad.run)(&mut f, &Settings::default());
        assert_eq!(run.pass(&mut f, &bad, n), None);
        assert_eq!(check(&f), Vec::<String>::new());
        assert_eq!((f.block(pretend_ssa::ENTRY).insts.len(), run.report.thrown.len(), f.notes.len()), (1, 1, 1))
    }

    #[test]
    fn numbers_and_lanes_do_the_same_afterwards() {
        let levels = [Level::Sse2, Level::Sse4, Level::Avx, Level::Avx2, Level::Avx512];
        let mut compared = 0;
        for seed in 0..300 {
            let bits = if seed % 4 == 0 { 32 } else { 64 };
            let wish = Wish::wide(bits, 5 + seed as usize % 60, levels[seed as usize % 5]);
            let f = func(seed, &Wish { modes: seed % 3 == 0, ..wish });
            let mut g = f.clone();
            let r = simplify(&mut g, &Settings::default()).unwrap();
            assert_eq!(r.thrown, Vec::<String>::new(), "seed {seed}");
            for input in 0..6 {
                match same(&f, &g, input) {
                    Ok(done) => compared += done as usize,
                    Err(e) => panic!("seed {seed}, input {input}: {e}\n{}", culprit(&f, input)),
                }
            }
        }
        assert!(compared > 1500, "{compared}")
    }
}
