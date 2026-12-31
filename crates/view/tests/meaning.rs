//! Small functions whose text has to do the same as they do.

mod pseudo;

use pretend_image::types::{Type, Types};
use pretend_image::{Data, Names};
use pretend_ssa::eval::{self, word, W};
use pretend_ssa::random::Around;
use pretend_view::{view, Options};

const STEPS: u64 = 10_000;
/// Memory that called functions write to.
const DATA: u64 = 0x1_4001_0000;

/// The text of a function, after both did the same with every list of arguments.
fn compared(f: &str, all: &[&[u64]]) -> String {
    let f = pseudo::told_apart(&pretend_ssa::text::parse(f).unwrap());
    let bad = pretend_ssa::check::check(&f);
    assert!(bad.is_empty(), "{bad:?}");
    let text = view(&f, &Names::default(), &Options::default());
    for args in all {
        let list: Vec<W> = args.iter().map(|n| word(*n)).collect();
        let around = || pseudo::Recorded::new(Around::new(1, f.bits));
        let (mut a, mut b) = (around(), around());
        let old = eval::run(&f, &list, &mut a, STEPS);
        let new = pseudo::run(&text, &f, &list, &a.areas, &mut b, STEPS);
        assert!(old.is_ok(), "{old:?}");
        assert_eq!(old, new, "{args:x?}\n{text}");
        assert_eq!(a.stores, b.stores, "{args:x?}\n{text}");
        assert_eq!((&a.inner.log, &a.areas), (&b.inner.log, &b.areas), "{args:x?}\n{text}")
    }
    text
}

#[test]
fn what_a_pointer_points_to_is_counted() {
    let f = "func 0x140001000 64 ?
abi (rcx: i64) -> () keeps f0e8 ffc0
b0(v0: i64) @0x140001000
  v1: i32 = load v0
  v2: i32 = con 0x1
  v3: i32 = add v1 v2
  v4: i32 = store v0 v3
  ret
";
    let text = compared(f, &[&[DATA]]);
    assert!(text.contains(" (*a1)++;"), "{text}");
    let f = "func 0x140001000 64 ?
abi (rcx: i64) -> () keeps f0e8 ffc0
b0(v0: i64) @0x140001000
  v1: i64 = con 0x8
  v2: i64 = add v0 v1
  v3: i32 = load v2
  v4: i32 = con 0x1
  v5: i32 = sub v3 v4
  v6: i32 = store v2 v5
  v7: i64 = store v0 v1
  ret
";
    let text = compared(f, &[&[DATA]]);
    assert!(text.contains(" (*(u32 *)(a1 + 8))--;"), "{text}")
}

#[test]
fn both_ways_lead_to_the_same_block() {
    let f = "func 0x140001000 64 ?
abi (rcx: i64, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i64, v1: i32) @0x140001000
  v2: i32 = con 0x5
  v3: i1 = ult v1 v2
  if v3 b1(v1) b1(v2)
b1(v4: i32) @0x140001010
  v5: i32 = store v0 v1
  ret v2
";
    let text = compared(f, &[&[DATA, 3], &[DATA, 9]]);
    assert!(!text.contains("if ("), "{text}");
    // the test itself can do something
    let f = "func 0x140001000 64 ?
abi (rcx: i64, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i64, v1: i32) @0x140001000
  v2 = call code 0x140002000 sp -0x28 (rcx: v0) -> (rax: i32) keeps f0e8 ffc0 reads writes
  v3: i32 = get 0 v2
  v4: i1 = ult v3 v1
  if v4 b1() b1()
b1() @0x140001010
  v5: i32 = store v0 v1
  ret v1
";
    let text = compared(f, &[&[DATA, 3]]);
    assert!(text.contains("sub_140002000(") && !text.contains("if ("), "{text}")
}

#[test]
fn a_call_stays_if_its_pointer_is_not_needed() {
    let f = "func 0x140001000 64 ?
abi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64) @0x140001000
  v1 = call code 0x140002000 sp -0x28 (rcx: v0) -> (rax: i64) keeps f0e8 ffc0 reads writes
  v2: i64 = get 0 v1
  v3: i32 = load v2
  v4: i64 = con 0x4
  v5: i64 = add v2 v4
  v6: i32 = load v5
  v7: i1 = ult v3 v6
  if v7 b1() b2()
b1() @0x140001010
  jump b3()
b2() @0x140001020
  jump b3()
b3() @0x140001030
  ret v0
";
    let text = compared(f, &[&[DATA]]);
    assert!(text.contains("sub_140002000(a1);"), "{text}")
}

#[test]
fn a_read_stays_before_a_call() {
    let f = "func 0x140001000 64 ?
abi (rcx: i64) -> (rax: i32, rdx: i32) keeps f0e8 ffc0
b0(v0: i64) @0x140001000
  v1: i32 = load v0
  v2 = call code 0x140002000 sp -0x28 (rcx: v0) -> (rax: i32) keeps f0e8 ffc0 reads writes
  v3: i32 = get 0 v2
  ret v3 v1
";
    compared(f, &[&[DATA]]);
}

#[test]
fn an_instruction_that_reads_stays_before_a_call() {
    // pcmpistri xmm1, [rcx], 0ch
    let f = "func 0x140001000 64 ?
abi (rcx: i64, xmm1: v128) -> (rax: i32, rdx: i32) keeps f0e8 ffc0
b0(v0: i64, v1: v128) @0x140001000
  v2 = native 660f3a63090c pcmpistri at 0x140001000 (op0: v1, at1: v0) -> (rcx: i32) reads
  v3: i32 = get 0 v2
  v4 = call code 0x140002000 sp -0x28 (rcx: v0) -> (rax: i32) keeps f0e8 ffc0 reads writes
  v5: i32 = get 0 v4
  ret v5 v3
";
    let f = pretend_ssa::text::parse(f).unwrap();
    let bad = pretend_ssa::check::check(&f);
    assert!(bad.is_empty(), "{bad:?}");
    let text = view(&f, &Names::default(), &Options::default());
    let (read, call) = (text.find("_mm_cmpistri("), text.find("sub_140002000("));
    assert!(read.is_some() && read < call, "{text}")
}

#[test]
fn counters_that_are_set_in_their_loop() {
    // from 200 it goes on to 255 and starts again at 0
    let f = "func 0x140001000 64 ?
abi (rcx: i64, rdx: i8) -> () keeps f0e8 ffc0
name v12 i
b0(v0: i64, v1: i8) @0x140001000
  v2: i8 = con 0x0
  jump b1(v2, v1)
b1(v3: i8, v4: i8) @0x140001010
  v5: i8 = store v0 v3
  v6: i1 = eq v3 v4
  v7: i8 = con 0xc8
  v8: i8 = con 0x64
  if v6 b2(v7, v8) b2(v3, v4)
b2(v9: i8, v10: i8) @0x140001020
  v11: i8 = con 0x1
  v12: i8 = add v9 v11
  v13: i8 = con 0x9
  v14: i1 = ne v12 v13
  if v14 b1(v12, v10) b3()
b3() @0x140001030
  ret
";
    compared(f, &[&[DATA, 3], &[DATA, 50]]);
    let f = "func 0x140001000 64 ?
abi (rcx: i64, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
name v15 i
name v17 n
b0(v0: i64, v1: i32) @0x140001000
  v2: i64 = con 0x0
  v3: i32 = con 0x0
  jump b1(v2, v3, v3)
b1(v4: i64, v5: i32, v6: i32) @0x140001010
  v7: i64 = add v0 v4
  v8: i32 = load v7
  v9: i32 = add v5 v8
  v10: i1 = eq v6 v1
  v11: i64 = con 0x10
  if v10 b2(v11) b2(v4)
b2(v12: i64) @0x140001020
  v13: i64 = con 0x4
  v14: i32 = con 0x1
  v15: i64 = add v12 v13
  v16: i64 = con 0x20
  v17: i32 = add v6 v14
  v18: i1 = ult v15 v16
  if v18 b1(v15, v9, v17) b3()
b3() @0x140001030
  ret v9
";
    compared(f, &[&[DATA, 1], &[DATA, 50]]);
}

#[test]
fn a_test_before_a_loop_with_another_sign() {
    let f = "func 0x140001000 64 ?
abi (rcx: i64, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i64, v1: i32) @0x140001000
  v2: i32 = con 0xa
  v3: i1 = slt v1 v2
  if v3 b1(v1) b2()
b1(v4: i32) @0x140001010
  v5: i32 = store v0 v4
  v6: i32 = con 0x1
  v7: i32 = add v4 v6
  v8: i1 = ult v7 v2
  if v8 b1(v7) b2()
b2() @0x140001020
  ret v1
";
    let all: [&[u64]; 3] = [&[DATA, 0xffff_fffb], &[DATA, 3], &[DATA, 50]];
    compared(f, &all);
    let text = compared(&f.replace("ult", "slt"), &all);
    assert!(text.contains("for ("), "{text}")
}

#[test]
fn a_global_is_read_before_a_write() {
    let f = "func 0x140001000 64 ?
abi (rcx: i64, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i64, v1: i32) @0x140001000
  v2: i64 = image 0x140006000
  v3: i32 = load v2
  v4: i32 = con 0x5
  v5: i32 = store v0 v4
  v6: i32 = con 0x1
  jump b1(v3, v6)
b1(v7: i32, v8: i32) @0x140001010
  v9: i1 = slt v7 v1
  if v9 b2() b3()
b2() @0x140001020
  v10: i32 = mul v8 v7
  v11: i32 = con 0x1
  v12: i32 = add v7 v11
  jump b1(v12, v10)
b3() @0x140001030
  ret v8
";
    let f = pretend_ssa::text::parse(f).unwrap();
    let mut names = Names { types: Types::new(8, true), ..Names::default() };
    for name in ["count", "_count"] {
        let ty = Some(Type::Int { bytes: 4, signed: true });
        names.data.insert(0x1_4000_6000, Data { name: name.into(), ty, note: String::new() });
        let text = view(&f, &names, &Options::default());
        let (read, write) = (text.find(&format!(" = {name};")), text.find("*a1 = 5;"));
        assert!(read.is_some() && read < write, "{text}")
    }
}
