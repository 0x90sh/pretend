//! Divisions that only run behind a test of their divisor. None of them may move in front of it.

mod hide;

use hide::Dice;
use pretend_simplify::{simplify, Settings};
use pretend_ssa::check::check;
use pretend_ssa::random::same;
use pretend_ssa::text;

const OPS: [&str; 4] = ["divu", "remu", "divs", "rems"];

/// Divisors are often 0, and the dividend is one of a few numbers as well.
const HEAD: &str = "func 0x1000 64 ?
abi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64)
  v2: i64 = con 0x3
  v3: i64 = and v1 v2
  v4: i64 = con 0xf
  v5: i64 = and v0 v4
  v6: i64 = con 0x0
  v7: i64 = con 0x1
";

fn shapes(d: &mut Dice) -> Vec<(&'static str, String)> {
    let (p, q) = (d.of(&OPS), d.of(&OPS));
    // both are 0 for a variable that is 0, and the second one has the division as its own value
    let (inner, last) = match d.below(2) {
        0 => (format!("{p} v0 v3"), "and v14 v15"),
        _ => ("mul v14 v0".to_string(), if d.below(2) == 0 { "remu v15 v3" } else { "divu v15 v3" }),
    };
    let (x, start, less) = (d.of(&["v0", "v5"]), d.of(&["v6", "v7", "v5"]), d.of(&["ult", "slt", "ne"]));
    vec![
        (
            "a branch",
            format!(
                "  v8: i1 = eq v3 v6
  if v8 b2(v5) b1()
b1()
  v9: i64 = {p} {x} v3
  v10: i64 = {q} v9 v3
  jump b2(v10)
b2(v11: i64)
  ret v11
"
            ),
        ),
        (
            "a choice of the divisor",
            format!(
                "  v8: i1 = eq v3 v6
  v9: i64 = select v8 v7 v3
  v10: i64 = {p} {x} v9
  v11: i64 = select v8 {x} v10
  ret v11
"
            ),
        ),
        (
            "a loop with the test at its top",
            format!(
                "  jump b1(v5, v3)
b1(v8: i64, v9: i64)
  v10: i1 = eq v9 v6
  if v10 b3() b2()
b2()
  v11: i64 = remu v8 v9
  jump b1(v9, v11)
b3()
  ret v8
"
            ),
        ),
        (
            "a loop with the test at its end and one in front",
            format!(
                "  v8: i1 = eq v3 v6
  if v8 b2(v5) b1({start}, v3)
b1(v9: i64, v10: i64)
  v11: i64 = {p} {x} v10
  v12: i64 = add v9 v11
  v13: i64 = sub v10 v7
  v14: i1 = eq v13 v6
  if v14 b2(v12) b1(v12, v13)
b2(v15: i64)
  ret v15
"
            ),
        ),
        (
            "an exit in the middle, and a division in the condition of the loop",
            format!(
                "  jump b1({start}, v3)
b1(v8: i64, v9: i64)
  v10: i1 = eq v9 v6
  if v10 b3(v8) b2()
b2()
  v11: i64 = sub v9 v7
  v12: i64 = {p} {x} v9
  v13: i64 = add v8 v12
  v14: i64 = {q} v12 v9
  v15: i1 = {less} v14 v9
  if v15 b1(v13, v11) b3(v13)
b3(v16: i64)
  ret v16
"
            ),
        ),
        (
            "a first round that needs no division",
            format!(
                "  jump b1(v6, v6)
b1(v8: i64, v9: i64)
  v10: i64 = add v8 v9
  v11: i64 = add v9 v7
  v12: i1 = eq v3 v6
  if v12 b3(v10) b2()
b2()
  v13: i64 = {p} v11 v3
  v14: i64 = con 0x4
  v15: i1 = ult v11 v14
  if v15 b1(v13, v11) b3(v13)
b3(v16: i64)
  ret v16
"
            ),
        ),
        (
            "a loop whose condition is known for the first values",
            format!(
                "  jump b1(v6)
b1(v8: i64)
  v9: i1 = eq v3 v6
  if v9 b3(v8) b2()
b2()
  v10: i64 = add v8 v7
  v11: i64 = {p} {x} v3
  v12: i64 = mul v10 v11
  v13: i64 = con 0x9
  v14: i1 = ult v12 v13
  v15: i1 = ult v10 v4
  v16: i1 = and v14 v15
  if v16 b1(v10) b3(v10)
b3(v17: i64)
  ret v17
"
            ),
        ),
        (
            "a test in front that needs no division",
            format!(
                "  v8: i64 = con 0x3e9
  v9: i64 = con 0x7ff
  v10: i64 = and v0 v9
  v11: i1 = ult v10 v8
  if v11 b1(v6) b3(v6)
b1(v12: i64)
  v13: i1 = eq v3 v6
  if v13 b3(v12) b2()
b2()
  v14: i64 = add v12 v7
  v15: i64 = {inner}
  v16: i64 = {last}
  v17: i64 = xor v16 v10
  v18: i1 = ult v17 v8
  v19: i1 = ult v14 v4
  v20: i1 = and v18 v19
  if v20 b1(v14) b3(v14)
b3(v21: i64)
  ret v21
"
            ),
        ),
        (
            "a first round in front that needs no division",
            format!(
                "  v8: i64 = store v0 v6
  v9: i64 = and v1 v4
  v10: i64 = shr v9 v7
  v11: i64 = or v10 v7
  v12: i64 = sub v11 v7
  v13: i1 = eq v12 v6
  if v13 b2(v6) b1(v11, v12)
b1(v14: i64, v15: i64)
  v16: i64 = store v0 v14
  v17: i64 = {p} v14 v3
  v18: i64 = add v17 v15
  v19: i64 = sub v15 v7
  v20: i1 = eq v19 v6
  if v20 b2(v14) b1(v18, v19)
b2(v21: i64)
  ret v21
"
            ),
        ),
    ]
}

#[test]
fn divisions_stay_behind_their_tests() {
    let mut d = Dice(3);
    let mut compared = 0;
    for _ in 0..40 {
        for (what, body) in shapes(&mut d) {
            let s = format!("{HEAD}{body}");
            let f = text::parse(&s).unwrap_or_else(|e| panic!("{what}: {e}\n{s}"));
            let mut g = f.clone();
            simplify(&mut g, &Settings::default()).unwrap();
            assert_eq!(check(&g), Vec::<String>::new());
            for i in 0..24 {
                match same(&f, &g, i) {
                    Ok(done) => compared += done as usize,
                    Err(e) => panic!("{what}: {e}\n{s}\n{}", text::print(&g)),
                }
            }
        }
    }
    assert!(compared > 4000, "{compared}")
}
