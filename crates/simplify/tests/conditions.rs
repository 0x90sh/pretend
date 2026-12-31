//! Flags computed by hand, conditions that never change, and functions that are the same.

mod hide;

use hide::Dice;
use pretend_form::smt::Solver;
use pretend_simplify::prove::{self, Answer};
use pretend_simplify::{simplify, trees, Settings};
use pretend_ssa::abi::{Conv, Part, Spot};
use pretend_ssa::check::check;
use pretend_ssa::random::same;
use pretend_ssa::{fold, text, Build, End, Func, Op, Ty, Val, ENTRY};

type Make = fn(&mut Build, Val, Val) -> Val;

fn top(b: &mut Build, v: Val) -> Val {
    let n = b.f.ty(v).bits() as u64 - 1;
    let v = b.with(Op::Shr, v, n);
    b.trunc(v, Ty::I1)
}

/// Every flag of a - b, a + b and logical operations from its definition, with what it means.
const FLAGS: &[(&str, Make, Make)] = &[
    (
        "borrow of a difference",
        |b, x, y| {
            let (d, n) = (b.bin(Op::Sub, x, y), b.un(Op::Not, x));
            let (p, q) = (b.bin(Op::And, n, y), b.bin(Op::Or, n, y));
            let q = b.bin(Op::And, q, d);
            let r = b.bin(Op::Or, p, q);
            top(b, r)
        },
        |b, x, y| b.bin(Op::Ult, x, y),
    ),
    (
        "borrow with xor",
        |b, x, y| {
            let d = b.bin(Op::Sub, x, y);
            let (p, q) = (b.bin(Op::Xor, x, y), b.bin(Op::Xor, d, y));
            let r = b.bin(Op::Or, p, q);
            let r = b.bin(Op::Xor, x, r);
            top(b, r)
        },
        |b, x, y| b.bin(Op::Ult, x, y),
    ),
    (
        "sign other than overflow",
        |b, x, y| {
            let d = b.bin(Op::Sub, x, y);
            let (p, q) = (b.bin(Op::Xor, x, y), b.bin(Op::Xor, x, d));
            let o = b.bin(Op::And, p, q);
            let (o, s) = (top(b, o), top(b, d));
            b.bin(Op::Ne, o, s)
        },
        |b, x, y| b.bin(Op::Slt, x, y),
    ),
    (
        "greater, signed: not zero and sign equals overflow",
        |b, x, y| {
            let d = b.bin(Op::Sub, x, y);
            let (p, q) = (b.bin(Op::Xor, x, y), b.bin(Op::Xor, x, d));
            let o = b.bin(Op::And, p, q);
            let r = b.bin(Op::Xor, o, d);
            let (l, z) = (top(b, r), b.with(Op::Eq, d, 0));
            let r = b.bin(Op::Or, l, z);
            b.un(Op::Not, r)
        },
        |b, x, y| b.bin(Op::Slt, y, x),
    ),
    (
        "below or equal: carry or zero",
        |b, x, y| {
            let d = b.bin(Op::Sub, x, y);
            let (c, z) = (b.bin(Op::Ult, x, d), b.with(Op::Eq, d, 0));
            b.bin(Op::Or, c, z)
        },
        |b, x, y| b.bin(Op::Ule, x, y),
    ),
    (
        "carry of a sum",
        |b, x, y| {
            let s = b.bin(Op::Add, x, y);
            let (p, q) = (b.bin(Op::And, x, y), b.bin(Op::Or, x, y));
            let n = b.un(Op::Not, s);
            let q = b.bin(Op::And, q, n);
            let r = b.bin(Op::Or, p, q);
            top(b, r)
        },
        |b, x, y| {
            let s = b.bin(Op::Add, x, y);
            b.bin(Op::Ult, s, x)
        },
    ),
    (
        "zero from x | -x",
        |b, x, _| {
            let n = b.un(Op::Neg, x);
            let o = b.bin(Op::Or, x, n);
            let t = top(b, o);
            b.un(Op::Not, t)
        },
        |b, x, _| b.with(Op::Eq, x, 0),
    ),
    (
        "zero from ~x & (x - 1)",
        |b, x, _| {
            let (n, m) = (b.un(Op::Not, x), b.with(Op::Sub, x, 1));
            let a = b.bin(Op::And, n, m);
            top(b, a)
        },
        |b, x, _| b.with(Op::Eq, x, 0),
    ),
    (
        "equal by xor",
        |b, x, y| {
            let d = b.bin(Op::Xor, x, y);
            b.with(Op::Eq, d, 0)
        },
        |b, x, y| b.bin(Op::Eq, x, y),
    ),
    (
        "equal by not and and",
        |b, x, y| {
            let n = b.un(Op::Not, y);
            let s = b.bin(Op::Add, x, n);
            b.with(Op::Eq, s, u64::MAX)
        },
        |b, x, y| b.bin(Op::Eq, x, y),
    ),
    (
        "a bit out of packed flags",
        |b, x, y| {
            let d = b.bin(Op::Sub, x, y);
            let (c, z, s) = (b.bin(Op::Ult, x, y), b.with(Op::Eq, d, 0), top(b, d));
            let mut w = b.con(Ty::I32, 2);
            for (n, f) in [(c, 0), (z, 6), (s, 7)] {
                let v = b.zext(n, Ty::I32);
                let v = b.with(Op::Shl, v, f);
                w = b.bin(Op::Or, w, v)
            }
            let v = b.with(Op::And, w, 0x41);
            b.with(Op::Eq, v, 0)
        },
        |b, x, y| b.bin(Op::Ult, y, x),
    ),
    (
        "comparisons with numbers on both sides",
        |b, x, _| {
            let (l, e) = (b.with(Op::Ult, x, 5), b.with(Op::Eq, x, 5));
            b.bin(Op::Or, l, e)
        },
        |b, x, _| b.with(Op::Ult, x, 6),
    ),
];

fn both(ty: Ty, make: Make) -> (Func, Val) {
    let mut f = Func::new(0x1000, 64);
    f.abi = Conv::Win64.abi(&[ty; 2], Some(Ty::I8));
    let (x, y) = (f.new_param(ENTRY, ty), f.new_param(ENTRY, ty));
    let mut b = Build::new(&mut f, ENTRY);
    let v = make(&mut b, x, y);
    f.abi.rets = vec![Part { at: Spot::Reg(0), ty: f.ty(v) }];
    f.block_mut(ENTRY).end = End::Ret(vec![v]);
    (f, v)
}

fn count(f: &Func) -> usize {
    f.block(ENTRY).insts.iter().filter(|v| !matches!(f.op(**v), Op::Con(_))).count()
}

#[test]
fn flags_become_comparisons() {
    let mut bad = vec![];
    for (name, hard, plain) in FLAGS {
        for ty in [Ty::I8, Ty::I16, Ty::I32, Ty::I64] {
            let ((mut f, _), (p, _)) = (both(ty, *hard), both(ty, *plain));
            let before = f.clone();
            simplify(&mut f, &Settings::default()).unwrap();
            assert_eq!(check(&f), Vec::<String>::new());
            let mut dice = Dice(7);
            for i in 0..300 {
                let x = dice.word(ty);
                let v = [x, if i % 4 == 0 { x } else { dice.word(ty) }];
                assert_eq!(hide::value(&before, &v), hide::value(&f, &v), "{name}: {v:x?}\n{}", text::print(&f));
                assert_eq!(hide::value(&p, &v), hide::value(&f, &v), "{name}: the plain form is wrong")
            }
            if count(&f) > count(&p) {
                bad.push(format!("{name}, {ty:?}: {}", text::print(&f)))
            }
        }
    }
    println!("{} of {} flags come back", FLAGS.len() * 4 - bad.len(), FLAGS.len() * 4);
    assert!(bad.is_empty(), "{}", bad.join("\n"))
}

/// Choices without a branch between the values or their sum, by whether the first one is below the
/// second one, both signed.
const CHOICES: &[(&str, Make)] = &[
    ("two masks", |b, x, y| {
        let c = b.bin(Op::Slt, x, y);
        let c = b.zext(c, b.f.ty(x));
        let (m, n) = (b.un(Op::Neg, c), b.with(Op::Sub, c, 1));
        let (p, q) = (b.bin(Op::And, m, x), b.bin(Op::And, n, y));
        b.bin(Op::Or, p, q)
    }),
    ("a mask over the difference", |b, x, y| {
        let c = b.bin(Op::Slt, x, y);
        let m = b.sext(c, b.f.ty(x));
        let d = b.bin(Op::Xor, x, y);
        let d = b.bin(Op::And, d, m);
        b.bin(Op::Xor, y, d)
    }),
    ("factors", |b, x, y| {
        let c = b.bin(Op::Slt, x, y);
        let c = b.zext(c, b.f.ty(x));
        let one = b.con(b.f.ty(x), 1);
        let n = b.bin(Op::Sub, one, c);
        let (p, q) = (b.bin(Op::Mul, c, x), b.bin(Op::Mul, n, y));
        b.bin(Op::Add, p, q)
    }),
    ("the sign of flags as a mask", |b, x, y| {
        let d = b.bin(Op::Sub, x, y);
        let (p, q) = (b.bin(Op::Xor, x, y), b.bin(Op::Xor, x, d));
        let o = b.bin(Op::And, p, q);
        let l = b.bin(Op::Xor, o, d);
        let bits = b.f.ty(x).bits() as u64;
        let m = b.with(Op::Sar, l, bits - 1);
        let n = b.un(Op::Not, m);
        let (p, q) = (b.bin(Op::And, m, x), b.bin(Op::And, n, y));
        b.bin(Op::Add, p, q)
    }),
];

#[test]
fn masks_become_choices() {
    let mut bad = vec![];
    for (name, make) in CHOICES {
        for ty in [Ty::I8, Ty::I32, Ty::I64] {
            let (mut f, _) = both(ty, *make);
            simplify(&mut f, &Settings::default()).unwrap();
            assert_eq!(check(&f), Vec::<String>::new());
            let mut dice = Dice(3);
            for _ in 0..200 {
                let v = [dice.word(ty), dice.word(ty)];
                let less = fold::signed(v[0], ty) < fold::signed(v[1], ty);
                assert_eq!(hide::value(&f, &v), v[if less { 0 } else { 1 }], "{name}: {v:x?}\n{}", text::print(&f))
            }
            if count(&f) > 2 {
                bad.push(format!("{name}, {ty:?}: {}", text::print(&f)))
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"))
}

#[test]
fn a_parity_by_hand_is_counted() {
    let (mut f, _) = both(Ty::I32, |b, x, y| {
        let mut v = b.bin(Op::Sub, x, y);
        for by in [4, 2, 1] {
            let s = b.with(Op::Shr, v, by);
            v = b.bin(Op::Xor, v, s)
        }
        let v = b.with(Op::And, v, 1);
        b.with(Op::Eq, v, 0)
    });
    let before = f.clone();
    simplify(&mut f, &Settings::default()).unwrap();
    assert_eq!(check(&f), Vec::<String>::new());
    let mut dice = Dice(3);
    for _ in 0..200 {
        let v = [dice.word(Ty::I32), dice.word(Ty::I32)];
        assert_eq!(hide::value(&f, &v), hide::value(&before, &v))
    }
    let s = text::print(&f);
    assert!(s.contains("popcnt") && !s.contains("shr"), "{s}")
}

/// Bits that are the same for all values, and some that only look like it.
const OPAQUE: &[(&str, Option<bool>, Make)] = &[
    ("x * (x + 1) is even", Some(true), |b, x, _| {
        let n = b.with(Op::Add, x, 1);
        let p = b.bin(Op::Mul, x, n);
        let p = b.with(Op::And, p, 1);
        b.with(Op::Eq, p, 0)
    }),
    ("7 y^2 - 1 is no square", Some(false), |b, x, y| {
        let (p, q) = (b.bin(Op::Mul, x, x), b.bin(Op::Mul, y, y));
        let q = b.with(Op::Mul, q, 7);
        let q = b.with(Op::Sub, q, 1);
        b.bin(Op::Eq, p, q)
    }),
    ("a square modulo 4 is 0 or 1", Some(false), |b, x, _| {
        let p = b.bin(Op::Mul, x, x);
        let p = b.with(Op::And, p, 3);
        b.with(Op::Eq, p, 2)
    }),
    ("x^3 - x is a multiple of 3 only without wrapping", None, |b, x, _| {
        let p = b.bin(Op::Mul, x, x);
        let p = b.bin(Op::Mul, p, x);
        let d = b.bin(Op::Sub, p, x);
        let r = b.with(Op::RemU, d, 3);
        b.with(Op::Eq, r, 0)
    }),
    ("x | y is not below x", Some(false), |b, x, y| {
        let o = b.bin(Op::Or, x, y);
        b.bin(Op::Ult, o, x)
    }),
    ("x & y <= x and x + y - (x & y) == x | y", Some(true), |b, x, y| {
        let (a, o, s) = (b.bin(Op::And, x, y), b.bin(Op::Or, x, y), b.bin(Op::Add, x, y));
        let (l, d) = (b.bin(Op::Ule, a, x), b.bin(Op::Sub, s, a));
        let e = b.bin(Op::Eq, d, o);
        b.bin(Op::And, l, e)
    }),
    ("one number of all is different", None, |b, x, _| {
        let m = b.with(Op::Mul, x, 0x2b);
        b.with(Op::Eq, m, 0x57)
    }),
];

#[test]
fn conditions_that_never_change() {
    for (name, want, make) in OPAQUE {
        for ty in [Ty::I8, Ty::I32] {
            let (f, v) = both(ty, *make);
            let work = prove::WORK;
            let (yes, no) = (prove::always(&f, v, work), prove::never(&f, v, work));
            println!("{name}, {ty:?}: {yes:?}, {no:?}");
            match want {
                Some(true) => assert!(matches!(yes, Answer::Yes(_)) && matches!(no, Answer::No(_)), "{name}"),
                Some(false) => assert!(matches!(no, Answer::Yes(_)) && matches!(yes, Answer::No(_)), "{name}"),
                None => {
                    for (a, on) in [(yes, 0), (no, 1)] {
                        let Answer::No(at) = a else { panic!("{name}, {ty:?}: {a:?}") };
                        let v: Vec<u64> = f
                            .block(ENTRY)
                            .params
                            .iter()
                            .map(|p| at.iter().find(|x| x.0 == *p).map_or(0, |x| x.1))
                            .collect();
                        assert_eq!(hide::value(&f, &v), on, "{name}: {at:?}")
                    }
                }
            }
        }
    }
}

#[test]
fn a_branch_that_is_always_taken() {
    let mut f = text::parse(
        "func 0x1000 64 ?
abi (rcx: i32, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32, v1: i32) @0x1000
  v2: i32 = con 0x1
  v3: i32 = add v0 v2
  v4: i32 = mul v0 v3
  v5: i32 = and v4 v2
  v6: i32 = con 0x0
  v7: i1 = eq v5 v6
  if v7 b1() b2()
b1() @0x1010
  ret v1
b2() @0x1020
  ret v0
",
    )
    .unwrap();
    simplify(&mut f, &Settings::default()).unwrap();
    assert_eq!(check(&f), Vec::<String>::new());
    let s = text::print(&f);
    assert!(!s.contains("if ") && !s.contains("mul"), "{s}")
}

const PLAIN: &str = "func 0x1000 64 ?
abi (rcx: i64, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i64, v1: i32) @0x1000
  v2: i32 = load v0
  v3: i32 = xor v2 v1
  v4: i32 = store v0 v3
  ret v3
";

#[test]
fn whole_functions() {
    let f = text::parse(PLAIN).unwrap();
    let hard = "  v2: i32 = load v0
  v3: i32 = or v1 v2
  v4: i32 = and v2 v1
  v5: i32 = sub v3 v4
  v6: i32 = store v0 v5
  jump b1(v5)
b1(v7: i32) @0x1010
  ret v7
";
    let head = PLAIN.split("  v2").next().unwrap();
    let g = text::parse(&format!("{head}{hard}")).unwrap();
    let work = prove::WORK;
    assert_eq!(prove::same(&f, &g, work), Ok(Answer::Yes(prove::How::Form)));
    let wrong = text::parse(&format!("{head}{}", hard.replace("sub v3", "xor v2"))).unwrap();
    assert!(matches!(prove::same(&f, &wrong, work), Ok(Answer::No(_))));
    let less = text::parse(&format!("{head}  v2: i32 = load v0\n  v3: i32 = xor v2 v1\n  ret v3\n")).unwrap();
    assert!(prove::same(&f, &less, work).is_err())
}

/// A sum of two numbers with signs in two halves, as a machine with short registers calculates it.
#[test]
fn upper_half_of_a_sum() {
    let text = "func 0x1000 64 ?
abi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64)
  v2: i32 = trunc v0
  v3: i32 = trunc v1
  v4: i32 = con 0x1f
  v5: i32 = sar v2 v4
  v6: i32 = sar v3 v4
  v7: i32 = add v2 v3
  v8: i1 = ult v7 v2
  v9: i32 = zext v8
  v10: i32 = add v5 v6
  v11: i32 = add v10 v9
  v12: i32 = con LIMIT
  v13: i1 = slt SIDES
  v14: i32 = con 0x7fffffff
  v15: i32 = select v13 v14 v7
  v16: i64 = zext v15
  ret v16
";
    // the upper half is 0 or all ones
    for (limit, sides, decided) in [
        ("0x0", "v12 v11", true),
        ("0xffffffff", "v11 v12", true),
        ("0x0", "v11 v12", false),
        ("0xffffffff", "v12 v11", false),
    ] {
        let before = text::parse(&text.replace("LIMIT", limit).replace("SIDES", sides)).unwrap();
        let mut f = before.clone();
        assert_eq!(prove::run(&mut f, &Settings::default()) > 0, decided, "{limit} {sides}");
        assert_eq!(check(&f), Vec::<String>::new());
        (0..12).for_each(|i| assert_eq!(same(&before, &f, i), Ok(true), "{limit} {sides}"))
    }
}

/// An address that can lead into the stack or somewhere else decides nothing about what is there.
#[test]
fn places_that_can_be_in_the_stack() {
    let work = prove::WORK;
    let start = "b0(v0: i64, v1: i64)
  v2: i64 = stack -0x20
  v3: i64 = con 0x18
  v4: i64 = and v1 v3
  v5: i1 = eq v4 v3
  v6: i64 = store v2 v1
";
    let of = |body: &str| {
        let head = "func 0x140001000 64 f\nabi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0\n";
        text::parse(&format!("{head}{start}{body}")).unwrap()
    };
    let store = "  v7: i64 = select v5 v2 v0\n  v8: i64 = store v7 v3\n";
    let load = "  v7: i64 = add v2 v4\n  v8: i64 = load v7\n  ret v8\n";
    let kept = "  v7: i64 = store v0 v2\n  v8: i64 = load v0\n  v9: i64 = load v8\n  ret v9\n";
    let changed = |t: &str| t.replace("  v7", "  v10: i64 = store v2 v0\n  v7");
    for (one, two) in [
        (format!("{store}  v9: i64 = load v2\n  ret v9\n"), format!("{store}  ret v1\n")),
        (load.to_string(), changed(load)),
        (kept.to_string(), changed(kept)),
    ] {
        let got = prove::same(&of(&one), &of(&two), work);
        assert!(got.is_err(), "{got:?}\n{one}\n{two}")
    }
}

/// The work of the solver is what ends its part, and an answer from before costs the same again.
#[test]
fn questions_of_a_function_share_their_work() {
    if Solver::find().is_none() {
        return;
    }
    // a square is never 7 below a multiple of 8 that is 7 times a square
    let mut text = String::from(
        "func 0x1000 64 ?
abi (rcx: i32, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32, v1: i32)
  v2: i32 = mul v0 v0
  v3: i32 = mul v1 v1
  v4: i32 = con 0x7
  v5: i32 = mul v3 v4
",
    );
    for i in 0..3 {
        let v = 6 + 4 * i;
        let last = if i == 0 { 0 } else { v - 1 };
        text += &format!("  v{v}: i32 = con {:#x}\n  v{}: i32 = add v5 v{v}\n", 0xffff_ffffu32 - 8 * i, v + 1);
        text += &format!("  v{}: i1 = eq v2 v{}\n  v{}: i32 = select v{} v1 v{last}\n", v + 2, v + 1, v + 3, v + 2)
    }
    let before = text::parse(&(text + "  ret v17\n")).unwrap();
    let with = |mut rest: u64| {
        let mut f = before.clone();
        // as at the start of a function
        trees::forget();
        let n = prove::last(&mut f, &Settings::default(), &mut rest);
        assert_eq!(check(&f), Vec::<String>::new());
        (n, rest, f.notes.len())
    };
    assert_eq!(prove::run(&mut before.clone(), &Settings::default()), 0);
    let (n, rest, notes) = with(prove::WORK_IN_ALL);
    assert!(n >= 3 && rest < prove::WORK_IN_ALL && notes == 0, "{n} {rest} {notes}");
    assert_eq!(with(prove::WORK_IN_ALL), (n, rest, notes));
    assert_eq!(with(prove::WORK - 1), (0, prove::WORK - 1, 1));
    // questions are asked as long as there is work for a whole one
    let (some, _, notes) = with(prove::WORK + (prove::WORK_IN_ALL - rest) * 2 / 3);
    assert!((1..n).contains(&some) && notes == 1, "{some} {notes}")
}
