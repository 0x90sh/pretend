//! Hides simple expressions behind mixed arithmetic in many ways and counts how many come back.

mod hide;

use hide::*;
use pretend_simplify::{simplify, Settings};
use pretend_ssa::check::check;
use pretend_ssa::random::{self, Wish};
use pretend_ssa::{text, Op, Ty};
use std::collections::BTreeMap;

const WIDTHS: [Ty; 4] = [Ty::I8, Ty::I16, Ty::I32, Ty::I64];

/// Simplifies hidden forms of random expressions. Returns how many are not larger than the plain
/// expression, of how many.
fn rate(name: &str, seed: u64, many: usize, hide: impl Fn(&mut Dice, &E, Ty) -> E) -> (usize, usize) {
    let mut dice = Dice(seed);
    let show = std::env::var("SHOW").is_ok_and(|s| name.contains(&s));
    let (mut good, mut size) = (0, [0.0; 3]);
    let start = std::time::Instant::now();
    for round in 0..many {
        let ty = WIDTHS[round % 4];
        let plain = simple(&mut dice, ty);
        let hidden = hide(&mut dice, &plain, ty);
        let (p, before) = (function(ty, &plain), function(ty, &hidden));
        let mut f = before.clone();
        simplify(&mut f, &Settings::default()).unwrap();
        assert_eq!(check(&f), Vec::<String>::new());
        for _ in 0..24 {
            let v: [u64; VARS] = std::array::from_fn(|_| dice.word(ty));
            assert_eq!(value(&before, &v), value(&f, &v), "{name}, round {round}: {plain:?}\n{}", text::print(&f));
            assert_eq!(value(&before, &v), value(&p, &v), "{name}, round {round}: the hidden form is wrong")
        }
        let cost = [&p, &before, &f].map(cost);
        size.iter_mut().zip(cost).for_each(|(s, c)| *s += c);
        if cost[2] <= cost[0] {
            good += 1
        } else if show {
            println!("round {round} {plain:?} costs {cost:?}\n{}", text::print(&f))
        }
    }
    let [plain, hidden, now] = size.map(|s| s / many as f64);
    println!(
        "{name:32} {good:4} of {many}   plain {plain:6.1}  hidden {hidden:9.1}  now {now:6.1}   {:.2?}",
        start.elapsed()
    );
    (good, many)
}

#[test]
fn hidden_expressions_come_back() {
    let seed = std::env::var("SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1u64);
    let many = std::env::var("MANY").ok().and_then(|s| s.parse().ok()).unwrap_or(60usize);
    let mut all = BTreeMap::new();
    let only = std::env::var("ONLY").unwrap_or_default();
    let mut run = |name: &'static str, hide: &dyn Fn(&mut Dice, &E, Ty) -> E| {
        if !name.contains(&only) {
            return;
        }
        all.insert(name, rate(name, seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ name.len() as u64, many, hide));
    };
    for (name, vars) in [("linear, 2 names", 2), ("linear, 3 names", 3), ("linear, 4 names", 4), ("linear, 5 names", 5)]
    {
        run(name, &|d, e, ty| linear(d, e, ty, vars, 1));
    }
    run("linear, nested twice", &|d, e, ty| linear(d, e, ty, 2, 2));
    run("linear, nested three times", &|d, e, ty| linear(d, e, ty, 2, 3));
    run("products", &|d, e, ty| products(d, e, ty));
    run("polynomials", &|d, e, ty| polynomials(d, e, ty, 1));
    run("polynomials, twice", &|d, e, ty| polynomials(d, e, ty, 2));
    run("only nand and nor", &|d, e, ty| gates(d, e, ty));
    run("split into parts", &|d, e, ty| parts(d, e, ty));
    run("hidden numbers", &|d, e, ty| numbers(d, e, ty));
    run("everything", &|d, e, ty| {
        let e = products(d, e, ty);
        let e = linear(d, &e, ty, 2, 1);
        polynomials(d, &e, ty, 1)
    });
    let sum = all.values().fold((0, 0), |s, x| (s.0 + x.0, s.1 + x.1));
    println!("{} of {}", sum.0, sum.1);
    for (name, (good, many)) in all {
        assert!(good * 10 >= many * 7, "{name}: {good} of {many}")
    }
}

#[test]
fn an_expression_over_blocks() {
    let mut f = text::parse(
        "func 0x1000 64 ?
abi (rcx: i32, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32, v1: i32) @0x1000
  v2: i32 = or v0 v1
  v3: i32 = con 0x7
  v4: i1 = slt v0 v3
  if v4 b1() b2()
b1() @0x1010
  v5: i32 = and v0 v1
  v6: i32 = add v2 v5
  ret v6
b2() @0x1020
  v7: i32 = and v0 v1
  v8: i32 = sub v2 v7
  ret v8
",
    )
    .unwrap();
    simplify(&mut f, &Settings::default()).unwrap();
    let s = text::print(&f);
    assert!(s.contains("add v0 v1") && s.contains("xor v0 v1") && !s.contains(" and "), "{s}");
    assert_eq!(check(&f), Vec::<String>::new());
    assert!(f.ids().all(|b| f.block(b).insts.iter().all(|v| f.op(*v) != Op::Or)))
}

#[test]
fn known_expressions() {
    let (x, y) = (&var(0), &var(1));
    let not = |a: &E| un(Op::Not, a);
    let (or, and, xor) = (&bin(Op::Or, x, y), &bin(Op::And, x, y), &bin(Op::Xor, x, y));
    let (only_x, only_y) = (&bin(Op::And, x, &not(y)), &bin(Op::And, &not(x), y));
    let times = |a: &E, k: u64| bin(Op::Mul, a, &con(k));
    let plus = |a: &E, k: u64| bin(Op::Add, a, &con(k));
    let sum = &bin(Op::Add, x, y);
    // a sum behind two affine functions of a byte that undo each other
    let byte = bin(Op::Add, xor, &times(and, 2));
    let byte = plus(&times(&plus(&times(&byte, 39), 23), 151), 111);
    let product = bin(Op::Add, &bin(Op::Mul, only_x, only_y), &bin(Op::Mul, and, or));
    let five = bin(Op::Sub, &bin(Op::Add, &times(or, 5), &times(only_x, 2)), &times(only_y, 3));
    let five = bin(Op::Sub, &five, &times(xor, 2));
    let known = [
        (Ty::I8, byte, sum.clone()),
        (Ty::I32, product.clone(), bin(Op::Mul, x, y)),
        (Ty::I64, product, bin(Op::Mul, x, y)),
        (Ty::I32, bin(Op::Sub, &bin(Op::Add, or, y), only_y), sum.clone()),
        (Ty::I64, bin(Op::Sub, &bin(Op::Add, xor, y), only_y), or.clone()),
        (Ty::I16, five, times(x, 5)),
    ];
    for (ty, hidden, plain) in known {
        let mut f = function(ty, &hidden);
        simplify(&mut f, &Settings::default()).unwrap();
        assert!(cost(&f) <= cost(&function(ty, &plain)), "{ty:?} {plain:?}: {}", text::print(&f));
        let mut dice = Dice(9);
        for _ in 0..50 {
            let v: [u64; VARS] = std::array::from_fn(|_| dice.word(ty));
            assert_eq!(value(&f, &v), value(&function(ty, &plain), &v), "{ty:?} {plain:?}")
        }
    }
}

/// Functions with branches, memory and calls in which some operations are hidden end up about as long
/// as without that, and do the same.
#[test]
fn hidden_parts_of_whole_functions() {
    let (mut plain, mut now, mut before) = (0, 0, 0);
    for seed in 0..60 {
        let mut wish = Wish::all(if seed % 4 == 0 { 32 } else { 64 }, 5 + seed as usize);
        wish.memory = seed % 3 != 0;
        let mut f = random::func(seed, &wish);
        let hidden = hidden(&f, seed);
        let mut g = hidden.clone();
        let r = simplify(&mut g, &Settings::default()).unwrap();
        (before, now) = (before + r.size.0, now + r.size.1);
        for input in 0..4 {
            assert!(random::same(&f, &g, input).is_ok(), "seed {seed}, input {input}:\n{}", text::print(&hidden))
        }
        plain += simplify(&mut f, &Settings::default()).unwrap().size.1
    }
    println!("{before} instructions became {now}, and {plain} if nothing is hidden");
    assert!(now * 4 < plain * 5)
}

/// Thousands of operations that share their parts take no more than a moment, and no value changes.
#[test]
fn large_shared_trees() {
    let mut dice = Dice(5);
    let many = std::env::var("LARGE").ok().and_then(|s| s.parse().ok()).unwrap_or(2_000usize);
    for (ty, many) in [(Ty::I32, many), (Ty::I64, many), (Ty::I8, many / 2)] {
        let mut all: Vec<E> = (0..VARS).map(var).collect();
        for _ in 0..many {
            let near = |d: &mut Dice, n: usize| if d.below(5) == 0 { d.below(n) } else { n - 1 - d.below(12.min(n)) };
            let (a, b) = (all[near(&mut dice, all.len())].clone(), all[near(&mut dice, all.len())].clone());
            let op = dice.of(&[Op::Add, Op::Sub, Op::Xor, Op::And, Op::Or, Op::Mul, Op::Add, Op::Xor]);
            let b = if dice.below(4) == 0 { con(dice.word(ty)) } else { b };
            all.push(bin(op, &a, &b))
        }
        let last = all[all.len() - 12..].iter().cloned().reduce(|a, b| bin(Op::Xor, &a, &b)).unwrap();
        let before = function(ty, &last);
        let mut f = before.clone();
        let start = std::time::Instant::now();
        simplify(&mut f, &Settings::default()).unwrap();
        println!("{} operations of {ty:?} in {:.2?}", before.block(pretend_ssa::ENTRY).insts.len(), start.elapsed());
        assert_eq!(check(&f), Vec::<String>::new());
        for _ in 0..40 {
            let v: [u64; VARS] = std::array::from_fn(|_| dice.word(ty));
            assert_eq!(value(&before, &v), value(&f, &v))
        }
    }
}
