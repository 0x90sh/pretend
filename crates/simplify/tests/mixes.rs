//! Comparisons of values that went through steps which lose nothing, such as `x ^ x >> 7` or `x * 5`.

mod hide;

use hide::*;
use pretend_simplify::{simplify, Settings};
use pretend_ssa::check::check;
use pretend_ssa::random::same;
use pretend_ssa::{text, Build, End, Func, Op, Ty, Val, ENTRY};

const WIDTHS: [Ty; 4] = [Ty::I8, Ty::I16, Ty::I32, Ty::I64];

/// A step and its number.
#[derive(Clone, Copy, Debug)]
enum Step {
    With(Op, u64),
    From(u64),
    Alone(Op),
    Fold(Op, u64),
}

impl Step {
    fn any(d: &mut Dice, ty: Ty) -> Step {
        let w = ty.bits() as usize;
        let by = 1 + d.below(w - 1) as u64;
        match d.below(12) {
            0 => Step::With(Op::Add, d.word(ty)),
            1 => Step::With(Op::Sub, d.word(ty)),
            2 => Step::With(Op::Xor, d.word(ty)),
            3 | 4 => Step::With(Op::Mul, d.word(ty) | 1),
            5 => Step::With(d.of(&[Op::Rol, Op::Ror]), by),
            6 => Step::From(d.word(ty)),
            7 => Step::Alone(d.of(&[Op::Not, Op::Neg])),
            8 if w > 8 => Step::Alone(Op::Bswap),
            9 => Step::Fold(Op::Shl, by),
            _ => Step::Fold(Op::Shr, by),
        }
    }

    fn of(self, x: &E) -> E {
        match self {
            Step::With(op, k) => bin(op, x, &con(k)),
            Step::From(k) => bin(Op::Sub, &con(k), x),
            Step::Alone(op) => un(op, x),
            Step::Fold(op, n) => {
                let moved = bin(op, x, &con(n));
                let (a, b) = if n % 2 == 0 { (x, &moved) } else { (&moved, x) };
                bin(Op::Xor, a, b)
            }
        }
    }
}

fn mix(steps: &[Step], x: &E) -> E {
    steps.iter().fold(x.clone(), |x, s| s.of(&x))
}

fn shorter(before: &Func) -> Func {
    let mut f = before.clone();
    let r = simplify(&mut f, &Settings::default()).unwrap();
    assert_eq!((check(&f), r.thrown), (vec![], vec![]));
    f
}

/// Simplifies comparisons and counts how many cost no more than the plain ones.
fn rate(name: &str, ty: Ty, many: usize, mut one: impl FnMut(&mut Dice) -> (E, E)) -> usize {
    let mut dice = Dice(name.len() as u64 ^ (ty.bits() as u64) << 32);
    let show = std::env::var("SHOW").is_ok_and(|s| name.contains(&s));
    let mut good = 0;
    for round in 0..many {
        let (hidden, plain) = one(&mut dice);
        let (before, p) = (function(ty, &hidden), function(ty, &plain));
        let f = shorter(&before);
        for i in 0..24 {
            let mut v: [u64; VARS] = std::array::from_fn(|_| dice.word(ty));
            if i % 2 == 0 {
                v[1] = v[0]
            }
            let all = [&before, &f, &p].map(|f| value(f, &v));
            assert!(all[0] == all[1] && all[0] == all[2], "{name}, round {round}: {all:?}\n{}", text::print(&f))
        }
        if cost(&f) <= cost(&shorter(&p)) {
            good += 1
        } else if show {
            println!("{name}, round {round}\n{}\n{}", text::print(&before), text::print(&f))
        }
    }
    println!("{name:28} {ty:?} {good:4} of {many}");
    good
}

fn steps(d: &mut Dice, ty: Ty) -> Vec<Step> {
    (0..1 + d.below(7)).map(|_| Step::any(d, ty)).collect()
}

#[test]
fn only_what_went_into_the_steps_is_compared() {
    let many = std::env::var("MANY").ok().and_then(|s| s.parse().ok()).unwrap_or(100usize);
    for ty in WIDTHS {
        let is = |d: &mut Dice| d.of(&[Op::Eq, Op::Ne]);
        let two = rate("two values", ty, many, |d| {
            let (op, s) = (is(d), steps(d, ty));
            (bin(op, &mix(&s, &var(0)), &mix(&s, &var(1))), bin(op, &var(0), &var(1)))
        });
        let number = rate("a number", ty, many, |d| {
            let (op, s, k) = (is(d), steps(d, ty), d.word(ty));
            let after = value(&function(ty, &mix(&s, &var(0))), &[k; VARS]);
            (bin(op, &mix(&s, &var(0)), &con(after)), bin(op, &var(0), &con(k)))
        });
        // one side had a step of its own before
        let own = rate("one step more", ty, many, |d| {
            let (op, s, t) = (is(d), steps(d, ty), Step::any(d, ty));
            (bin(op, &mix(&s, &t.of(&var(0))), &mix(&s, &var(1))), bin(op, &t.of(&var(0)), &var(1)))
        });
        for good in [two, number, own] {
            assert!(good * 10 >= many * 9, "{ty:?}: {good} of {many}")
        }
    }
}

/// Also with steps that lose bits or have several results in common, which cannot be undone.
#[test]
fn every_byte_is_compared_as_before() {
    let mut d = Dice(3);
    let ty = Ty::I8;
    let any = |d: &mut Dice| {
        let by = d.below(10) as u64;
        match d.below(8) {
            0 => Step::With(Op::Mul, d.word(ty)),
            1 => Step::With(d.of(&[Op::And, Op::Or, Op::Shl, Op::Shr, Op::Sar]), by),
            2 => Step::Fold(d.of(&[Op::Rol, Op::Ror, Op::Sar, Op::And, Op::Mul, Op::Shl, Op::Shr]), by),
            _ => Step::any(d, ty),
        }
    };
    for round in 0..600 {
        let shared: Vec<Step> = (0..d.below(5)).map(|_| any(&mut d)).collect();
        let first: Vec<Step> = (0..d.below(3)).map(|_| any(&mut d)).collect();
        let a = mix(&shared, &mix(&first, &var(0)));
        let pairs = round % 20 == 0;
        let b = if pairs { mix(&shared, &var(1)) } else { con(d.word(ty)) };
        let before = function(ty, &bin(d.of(&[Op::Eq, Op::Ne]), &a, &b));
        let f = shorter(&before);
        for x in 0..256 {
            for y in 0..if pairs { 256 } else { 1 } {
                let v = [x, y, 0, 0, 0, 0];
                assert_eq!(value(&before, &v), value(&f, &v), "{v:?}\n{}\n{}", text::print(&before), text::print(&f))
            }
        }
    }
}

/// The text of a function of two numbers after it was simplified.
fn code(body: &str) -> String {
    let head = "func 0x1000 64 ?\nabi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0\nb0(v0: i64, v1: i64)\n";
    let before = text::parse(&format!("{head}{body}")).unwrap_or_else(|e| panic!("{e}\n{body}"));
    let f = shorter(&before);
    (0..40).for_each(|i| assert_eq!(same(&before, &f, i), Ok(true), "{}", text::print(&f)));
    text::print(&f)
}

fn count(text: &str, op: &str) -> usize {
    text.matches(&format!(" = {op} ")).count()
}

#[test]
fn steps_that_lose_something_stay() {
    for (what, k, op) in [("mul", 6, "mul"), ("and", 0xff0, "and"), ("shr", 3, "shr")] {
        let t = code(&format!(
            "  v2: i64 = con {k:#x}\n  v3: i64 = {what} v0 v2\n  v4: i64 = {what} v1 v2\n  v5: i1 = eq v3 v4
  v6: i64 = zext v5\n  ret v6\n"
        ));
        assert!(count(&t, op) + count(&t, "xor") > 0, "{t}")
    }
    // the complement of a value has the same result
    let t = code(
        "  v2: i64 = con 0x1\n  v3: i64 = rol v0 v2\n  v4: i64 = xor v0 v3\n  v5: i64 = con 0x6\n  v6: i1 = eq v4 v5
  v7: i64 = zext v6\n  ret v7\n",
    );
    assert!(count(&t, "xor") == 1 && count(&t, "rol") == 1, "{t}");
    // an order is not the same after a step
    let t = code(
        "  v2: i64 = con 0x5\n  v3: i64 = mul v0 v2\n  v4: i64 = mul v1 v2\n  v5: i1 = ult v3 v4\n  v6: i64 = zext v5
  ret v6\n",
    );
    assert_eq!(count(&t, "mul"), 2, "{t}");
    // one factor for both would be a large number
    let t = code(
        "  v2: i64 = con 0x3\n  v3: i64 = mul v0 v2\n  v4: i64 = con 0x5\n  v5: i64 = mul v1 v4\n  v6: i1 = eq v3 v5
  v7: i64 = zext v6\n  ret v7\n",
    );
    assert!(t.contains("con 0x3") && t.contains("con 0x5"), "{t}")
}

#[test]
fn steps_at_other_widths() {
    let steps = |v: &str, n: usize| {
        format!(
            "  v{}: i64 = shr {v} v3\n  v{}: i64 = xor {v} v{}\n  v{}: i64 = mul v{} v4\n",
            n,
            n + 1,
            n,
            n + 2,
            n + 1
        )
    };
    let numbers =
        "  v2: i32 = trunc v0\n  v3: i64 = con 0x7\n  v4: i64 = con 0xff51afd7ed558ccd\n  v5: i32 = trunc v1\n";
    let (a, b) = (steps("v6", 10), steps("v7", 20));
    // the lower half before the steps
    let t = code(&format!(
        "{numbers}  v6: i64 = zext v2\n  v7: i64 = zext v5\n{a}{b}  v8: i1 = eq v12 v22\n  v9: i64 = zext v8\n  ret v9\n"
    ));
    assert!(count(&t, "xor") + count(&t, "mul") + count(&t, "shr") == 0 && count(&t, "eq") == 1, "{t}");
    // a number that no lower half leads to
    let t = code(&format!("{numbers}  v6: i64 = zext v2\n{a}  v7: i1 = eq v12 v4\n  v8: i64 = zext v7\n  ret v8\n"));
    assert!(count(&t, "eq") == 1 && t.contains("con 0x1"), "{t}");
    let t = code(&format!("{numbers}  v6: i64 = zext v2\n{a}  v7: i1 = ne v12 v3\n  v8: i64 = zext v7\n  ret v8\n"));
    assert!(t.ends_with("con 0x1\n  ret v8\n") || count(&t, "ne") == 0, "{t}");
    // the lower half of the result says nothing about the upper half of the values
    let (a, b) = (steps("v0", 10), steps("v1", 20));
    let t = code(&format!(
        "{numbers}{a}{b}  v6: i32 = trunc v12\n  v7: i32 = trunc v22\n  v8: i1 = eq v6 v7\n  v9: i64 = zext v8\n  ret v9\n"
    ));
    assert!(count(&t, "shr") >= 1, "{t}")
}

#[test]
fn shifts_by_nothing_and_by_too_much() {
    for (by, same) in [(0, "0x0"), (0x40, "v0"), (0x47, "v0")] {
        let t = code(&format!(
            "  v2: i64 = con {by:#x}\n  v3: i64 = shr v0 v2\n  v4: i64 = xor v0 v3\n  v5: i1 = eq v4 v1\n  v6: i64 = zext v5\n  ret v6\n"
        ));
        assert!(count(&t, "xor") + count(&t, "shr") == 0 && t.contains(same), "{t}")
    }
}

/// Values that are needed anyway are not computed a second time in another way.
#[test]
fn other_users_keep_their_values() {
    let used = |op: &str, k: u64, n: u64| {
        code(&format!(
            "  v2: i64 = con {k:#x}\n  v3: i64 = con {n:#x}\n  v4: i64 = {op} v0 v2\n  v5: i64 = {op} v1 v3\n  v6: i1 = eq v4 v5
  v7: i64 = mul v4 v5\n  v8: i64 = select v6 v0 v7\n  ret v8\n"
        ))
    };
    for (op, k, n, most) in [("mul", 0x35, 0x11, 4), ("rol", 5, 9, 2)] {
        let t = used(op, k, n);
        assert!(count(&t, op) <= most && !t.contains(" = eq v0 "), "{t}");
        // nothing new is needed for these
        let t = used(op, k, k);
        assert!(t.contains(" = eq v0 v1") && count(&t, op) <= most, "{t}")
    }
}

/// Far more steps than are looked at for one comparison.
#[test]
fn a_long_chain_has_an_end() {
    let ty = Ty::I64;
    let mut f = Func::new(0x1000, 64);
    f.abi = function(ty, &var(0)).abi;
    let vars: Vec<Val> = (0..VARS).map(|_| f.new_param(ENTRY, ty)).collect();
    let mut b = Build::new(&mut f, ENTRY);
    let [x, y] = [vars[0], vars[1]]
        .map(|v| (0..20_000u64).fold(v, |v, i| b.with([Op::Xor, Op::Rol][i as usize % 2], v, i % 63 + 1)));
    let e = b.bin(Op::Eq, x, y);
    let e = b.zext(e, ty);
    f.block_mut(ENTRY).end = End::Ret(vec![e]);
    let start = std::time::Instant::now();
    let g = shorter(&f);
    println!("{} lines, {:.2?}", text::print(&g).lines().count(), start.elapsed());
    for v in [[3; VARS], [1, 2, 3, 4, 5, 6]] {
        assert_eq!(value(&f, &v), value(&g, &v))
    }
}
