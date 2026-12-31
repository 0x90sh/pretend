//! What the result says if there is no solver. The variable counts for the whole process, so this test is alone.

use pretend_form::smt::GET;
use pretend_simplify::{simplify, Settings};
use pretend_ssa::check::check;
use pretend_ssa::random::same;
use pretend_ssa::text;

#[test]
fn a_missing_solver_is_named() {
    std::env::set_var("PRETEND_SOLVER", "there is no such file");
    let head = "func 0x1000 64 ?\nabi (rcx: i32, rdx: i32) -> (rax: i32) keeps f0e8 ffc0\nb0(v0: i32, v1: i32)\n";
    // the squares of two numbers, one times 7 and less 1, are never the same
    let hard = "  v2: i32 = mul v0 v0
  v3: i32 = mul v1 v1
  v4: i32 = con 0x7
  v5: i32 = mul v3 v4
  v6: i32 = con 0xffffffff
  v7: i32 = add v5 v6
  v8: i1 = eq v2 v7
  v9: i32 = select v8 v0 v1
  ret v9
";
    for (body, named) in [(hard, true), ("  v2: i32 = add v0 v1\n  ret v2\n", false)] {
        let before = text::parse(&format!("{head}{body}")).unwrap();
        let mut f = before.clone();
        simplify(&mut f, &Settings::default()).unwrap();
        assert_eq!(check(&f), Vec::<String>::new());
        assert_eq!(f.notes.iter().filter(|n| n.contains(GET)).count(), named as usize, "{:?}", f.notes);
        (0..6).for_each(|i| assert_eq!(same(&before, &f, i), Ok(true)))
    }
}
