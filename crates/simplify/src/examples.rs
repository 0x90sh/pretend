//! Small functions as they are recovered, and what a reader should see instead.

use crate::{simplify, Settings};
use pretend_ssa::{random, text};
use std::collections::BTreeMap;

/// Simplifies a function, checks that it does the same, and numbers its values from 0.
fn shown(s: &str, set: &Settings) -> String {
    let f = text::parse(s).unwrap();
    let mut g = f.clone();
    simplify(&mut g, set).unwrap();
    if set.fixed.is_empty() {
        for input in 0..40 {
            random::same(&f, &g, input).unwrap();
        }
    }
    let all = text::print(&g);
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = String::new();
    for l in all.lines().skip(1) {
        let l = l.split(" @0x").next().unwrap_or(l);
        let mut word = String::new();
        for c in l.chars().chain(['\n']) {
            if c.is_ascii_alphanumeric() {
                word.push(c);
                continue;
            }
            if word.len() > 1 && word.starts_with('v') && word[1..].bytes().all(|b| b.is_ascii_digit()) {
                let n = names.len();
                word = format!("v{}", names.entry(word).or_insert(n))
            }
            out.push_str(&word);
            word.clear();
            out.push(c)
        }
    }
    out
}

const WIN: &str = "keeps f0e8 ffc0";

fn example(before: &str, after: &str) {
    let (before, after) = (before.replace("WIN", WIN), after.replace("WIN", WIN));
    let got = shown(&before, &Settings::default());
    assert_eq!(got.trim(), after.trim(), "\n{got}")
}

/// A sum over an array, cut into parts whose order is decided by a state on the stack.
#[test]
fn flattened_loop() {
    example(
        "func 0x140001000 64 f
abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i64 = stack -0x18
  v3: i32 = con 0x51ab
  v31: i32 = store v2 v3
  v4: i64 = stack -0x20
  v5: i32 = con 0x0
  v32: i32 = store v4 v5
  v6: i64 = stack -0x28
  v33: i32 = store v6 v5
  jump b1()
b1()
  v7: i32 = load v2
  v8: i32 = con 0x7000
  v9: i1 = slt v7 v8
  if v9 b2() b3()
b2()
  v10: i1 = eq v7 v3
  if v10 b5() b4()
b3()
  v11: i32 = con 0x9102
  v12: i1 = eq v7 v11
  if v12 b6() b7()
b4()
  jump b1()
b5()
  v13: i32 = load v4
  v14: i32 = trunc v1
  v15: i1 = slt v13 v14
  v16: i32 = con 0x7f00
  v30: i32 = con 0x9102
  v17: i32 = select v15 v30 v16
  v34: i32 = store v2 v17
  jump b1()
b6()
  v18: i32 = load v4
  v19: i64 = sext v18
  v20: i64 = con 0x4
  v21: i64 = mul v19 v20
  v22: i64 = add v0 v21
  v23: i32 = load v22
  v24: i32 = load v6
  v25: i32 = add v24 v23
  v35: i32 = store v6 v25
  v26: i32 = con 0x1
  v27: i32 = add v18 v26
  v36: i32 = store v4 v27
  v37: i32 = store v2 v3
  jump b1()
b7()
  v28: i32 = load v6
  v29: i64 = zext v28
  ret v29
",
        "abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i32 = con 0x0
  jump b1(v2, v2)
b1(v3: i32, v4: i32)
  v5: i32 = trunc v1
  v6: i1 = slt v4 v5
  if v6 b2() b3()
b2()
  v7: i64 = sext v4
  v8: i64 = con 0x2
  v9: i64 = shl v7 v8
  v10: i64 = add v0 v9
  v11: i32 = load v10
  v12: i32 = add v3 v11
  v13: i32 = con 0x1
  v14: i32 = add v4 v13
  jump b1(v12, v14)
b3()
  v15: i64 = zext v3
  ret v15
",
    )
}

/// Only the low byte of what is put together from two registers is read.
#[test]
fn partial_registers() {
    example(
        "func 0x140001000 64 f
abi (rcx: i64, rdx: i64, rbx: i64) -> (rax: i64, rbx: i64) WIN
b0(v0: i64, v1: i64, v2: i64)
  v3: i64 = stack -0x8
  v19: i64 = store v3 v2
  v4: i64 = con 0xffffffffffffff00
  v5: i64 = and v0 v4
  v6: i8 = trunc v0
  v7: i8 = trunc v1
  v8: i8 = add v6 v7
  v9: i64 = zext v8
  v10: i64 = or v5 v9
  v11: i64 = con 0xffffffffffff00ff
  v12: i64 = and v10 v11
  v13: i64 = con 0xff
  v14: i64 = and v12 v13
  v15: i8 = trunc v14
  v16: i32 = zext v15
  v17: i64 = zext v16
  v18: i64 = load v3
  ret v17 v18
",
        "abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i8 = trunc v0
  v3: i8 = trunc v1
  v4: i8 = add v2 v3
  v5: i64 = zext v4
  ret v5
",
    )
}

/// Divisions as compilers write them.
#[test]
fn divisions() {
    example(
        "func 0x140001000 64 f
abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i32 = trunc v0
  v2: i64 = zext v1
  v3: i64 = con 0xcccccccd
  v4: i64 = mul v2 v3
  v5: i64 = con 0x23
  v6: i64 = shr v4 v5
  v7: i32 = trunc v6
  v8: i32 = con 0x2
  v9: i32 = shl v7 v8
  v10: i32 = add v7 v9
  v11: i32 = add v10 v10
  v12: i32 = sub v1 v11
  v13: i64 = sext v1
  v14: i64 = con 0x92492493
  v15: i64 = sext v1
  v16: i64 = con 0xffffffff92492493
  v17: i64 = mul v15 v16
  v18: i64 = con 0x20
  v19: i64 = shr v17 v18
  v20: i32 = trunc v19
  v21: i32 = add v20 v1
  v22: i32 = con 0x2
  v23: i32 = sar v21 v22
  v24: i32 = con 0x1f
  v25: i32 = shr v23 v24
  v26: i32 = add v23 v25
  v27: i32 = xor v26 v12
  v28: i64 = zext v27
  ret v28
",
        "abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i32 = trunc v0
  v2: i32 = con 0xa
  v3: i32 = remu v1 v2
  v4: i32 = con 0x7
  v5: i32 = divs v1 v4
  v6: i32 = xor v5 v3
  v7: i64 = zext v6
  ret v7
",
    )
}

/// A chain of comparisons on one value.
#[test]
fn comparisons() {
    example(
        "func 0x140001000 64 f
abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i32 = trunc v0
  v2: i32 = con 0x5
  v3: i1 = eq v1 v2
  if v3 b4() b1()
b1()
  v4: i32 = con 0x5
  v5: i1 = slt v4 v1
  if v5 b2() b3()
b2()
  v6: i32 = con 0x9
  v7: i1 = eq v1 v6
  if v7 b5() b7()
b3()
  v8: i32 = con 0x2
  v9: i1 = eq v1 v8
  if v9 b6() b7()
b4()
  v10: i64 = image 0x140005000
  v11: i32 = load v10
  v12: i64 = zext v11
  ret v12
b5()
  v13: i64 = image 0x140005010
  v18: i64 = store v13 v0
  v14: i64 = con 0x1
  ret v14
b6()
  v15: i64 = image 0x140005020
  v16: i64 = load v15
  ret v16
b7()
  v17: i64 = con 0x0
  ret v17
",
        "abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i32 = trunc v0
  switch v1 0x2: b3() 0x5: b1() 0x9: b2() else b4()
b1()
  v2: i64 = image 0x140005000
  v3: i32 = load v2
  v4: i64 = zext v3
  ret v4
b2()
  v5: i64 = image 0x140005010
  v6: i64 = store v5 v0
  v7: i64 = con 0x1
  ret v7
b3()
  v8: i64 = image 0x140005020
  v9: i64 = load v8
  ret v9
b4()
  v10: i64 = con 0x0
  ret v10
",
    )
}

/// The test of a loop was copied in front of it, and four bytes are read one by one.
#[test]
fn bytes_in_a_loop() {
    example(
        "func 0x140001000 64 f
abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i64 = con 0x0
  v3: i64 = load v1
  v4: i1 = ult v2 v3
  if v4 b1(v2, v2) b2(v2)
b1(v5: i64, v6: i64)
  v7: i64 = con 0x2
  v8: i64 = shl v5 v7
  v9: i64 = add v0 v8
  v10: i8 = load v9
  v11: i64 = con 0x1
  v12: i64 = add v9 v11
  v13: i8 = load v12
  v14: i64 = add v9 v7
  v15: i8 = load v14
  v16: i64 = con 0x3
  v17: i64 = add v9 v16
  v18: i8 = load v17
  v19: i32 = zext v10
  v20: i32 = zext v13
  v21: i32 = zext v15
  v22: i32 = zext v18
  v23: i32 = con 0x8
  v24: i32 = con 0x10
  v25: i32 = con 0x18
  v26: i32 = shl v20 v23
  v27: i32 = shl v21 v24
  v28: i32 = shl v22 v25
  v29: i32 = or v19 v26
  v30: i32 = or v27 v28
  v31: i32 = or v29 v30
  v32: i64 = zext v31
  v33: i64 = add v6 v32
  v34: i64 = add v5 v11
  v35: i64 = load v1
  v36: i1 = ult v34 v35
  if v36 b1(v34, v33) b2(v33)
b2(v37: i64)
  ret v37
",
        "abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i64 = con 0x0
  v3: i64 = load v1
  jump b3(v2, v2)
b1()
  v4: i64 = con 0x2
  v5: i64 = shl v6 v4
  v7: i64 = add v0 v5
  v8: i64 = con 0x1
  v9: i32 = load v7
  v10: i64 = zext v9
  v11: i64 = add v12 v10
  v13: i64 = add v6 v8
  jump b3(v13, v11)
b2()
  ret v12
b3(v6: i64, v12: i64)
  v14: i1 = ult v6 v3
  if v14 b1() b2()
",
    )
}

/// The fifth argument is on the stack, the fourth register is only a leftover.
#[test]
fn arguments_of_calls() {
    example(
        "func 0x140001000 64 f
abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i64 = stack -0x38
  v2: i32 = con 0x7
  v3: i64 = add v0 v0
  v4: i64 = undef
  v5: i64 = stack -0x18
  v12: i64 = store v5 v0
  v13: i64 = store v1 v3
  v6 = call code 0x140002000 sp -0x58 (rcx: v0, rdx: v3, r8: v0, r9: v0, stack+40: v4) -> (rax: i64) WIN reads writes
  v7: i64 = get 0 v6
  v8: i64 = load v5
  v9 = call code 0x140003000 sp -0x58 (rcx: v7, rdx: v8, r8: v4, r9: v4) -> (rax: i64) WIN reads writes
  v10: i64 = get 0 v9
  v11: i64 = add v8 v10
  ret v11
",
        "abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i64 = con 0x1
  v2: i64 = shl v0 v1
  v3 = call code 0x140002000 sp -0x58 (rcx: v0, rdx: v2, r8: v0, r9: v0, stack+40: v2) -> (rax: i64) WIN reads writes
  v4: i64 = get 0 v3
  v5 = call code 0x140003000 sp -0x58 (rcx: v4, rdx: v0) -> (rax: i64) WIN reads writes
  v6: i64 = get 0 v5
  v7: i64 = add v0 v6
  ret v7
",
    )
}

/// A rotation, swapped bytes, the absolute value and the larger one of two numbers.
#[test]
fn single_operations() {
    example(
        "func 0x140001000 64 f
abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i32 = trunc v0
  v3: i32 = con 0x5
  v4: i32 = con 0x1b
  v5: i32 = shl v2 v3
  v6: i32 = shr v2 v4
  v7: i32 = or v5 v6
  v8: i32 = trunc v1
  v9: i32 = con 0x1f
  v10: i32 = sar v8 v9
  v11: i32 = xor v8 v10
  v12: i32 = sub v11 v10
  v13: i1 = slt v7 v12
  if v13 b1() b2(v7)
b1()
  jump b2(v12)
b2(v14: i32)
  v15: i32 = con 0x18
  v16: i32 = con 0x8
  v17: i32 = con 0xff00
  v18: i32 = con 0xff0000
  v19: i32 = shl v14 v15
  v20: i32 = shl v14 v16
  v21: i32 = and v20 v18
  v22: i32 = shr v14 v16
  v23: i32 = and v22 v17
  v24: i32 = shr v14 v15
  v25: i32 = or v19 v21
  v26: i32 = or v23 v24
  v27: i32 = or v25 v26
  v28: i64 = zext v27
  ret v28
",
        "abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i32 = trunc v0
  v3: i32 = con 0x5
  v4: i32 = rol v2 v3
  v5: i32 = trunc v1
  v6: i32 = con 0x0
  v7: i1 = slt v5 v6
  v8: i32 = neg v5
  v9: i32 = select v7 v8 v5
  v10: i1 = slt v4 v9
  v11: i32 = select v10 v9 v4
  v12: i32 = bswap v11
  v13: i64 = zext v12
  ret v13
",
    )
}

/// Two branches that end in the same way.
#[test]
fn equal_ends() {
    example(
        "func 0x140001000 64 f
abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i64 = con 0x0
  v3: i1 = eq v1 v2
  if v3 b1() b2()
b1()
  v4: i32 = con 0x7
  v5: i64 = con 0x10
  v6: i64 = add v0 v5
  v7: i32 = store v6 v4
  v8 = call code 0x140002000 sp -0x28 (rcx: v0) -> (rax: i64) WIN reads writes
  v9: i64 = get 0 v8
  ret v9
b2()
  v10: i32 = con 0x9
  v11: i64 = con 0x10
  v12: i64 = add v0 v11
  v13: i32 = store v12 v10
  v14 = call code 0x140002000 sp -0x28 (rcx: v0) -> (rax: i64) WIN reads writes
  v15: i64 = get 0 v14
  ret v15
",
        "abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i64 = con 0x0
  v3: i1 = eq v1 v2
  v4: i32 = con 0x7
  v5: i32 = con 0x9
  v6: i32 = select v3 v4 v5
  v7: i64 = con 0x10
  v8: i64 = add v0 v7
  v9: i32 = store v8 v6
  v10 = call code 0x140002000 sp -0x28 (rcx: v0) -> (rax: i64) WIN reads writes
  v11: i64 = get 0 v10
  ret v11
",
    )
}

/// Constant addresses in the upper half of the numbers, where sums of two of them are none.
#[test]
fn places_far_up() {
    for at in [0x7000_0000_0000_0000u64, 0x7fff_ffff_ffff_fffc, 0xffff_ffff_ffff_fffc] {
        let before = format!(
            "func 0x140001000 64 f
abi (rcx: i64, rdx: i64) -> (rax: i64) {WIN}
b0(v0: i64, v1: i64)
  v2: i64 = con {at:#x}
  v3: i64 = con {:#x}
  v4: i32 = trunc v1
  v5: i64 = store v2 v0
  v6: i32 = store v3 v4
  v7: i64 = load v2
  ret v7
",
            at + 2
        );
        let before = text::parse(&before).unwrap();
        let mut f = before.clone();
        simplify(&mut f, &Settings::default()).unwrap();
        (0..8).for_each(|i| assert_eq!(random::same(&before, &f, i), Ok(true), "{}", text::print(&f)))
    }
}

/// A table that never changes, and an address in it that has to stay a load.
#[test]
fn fixed_memory() {
    let mut table = vec![0; 32];
    table[4..8].copy_from_slice(&77u32.to_le_bytes());
    table[8..16].copy_from_slice(&0x1_4000_3000u64.to_le_bytes());
    let set = Settings { fixed: vec![(0x1_4000_5000, table)], ..Settings::default() };
    let got = shown(
        "func 0x140001000 64 f
abi () -> (rax: i64) keeps f0e8 ffc0
b0()
  v0: i64 = image 0x140005000
  v1: i64 = con 0x4
  v2: i64 = add v0 v1
  v3: i32 = load v2
  v4: i64 = zext v3
  v5: i64 = con 0x8
  v6: i64 = add v0 v5
  v7: i64 = load v6
  v8: i64 = add v7 v4
  ret v8
",
        &set,
    );
    assert!(got.contains("con 0x4d") && got.contains("load"), "{got}")
}

/// New memory with a constant size outside of a loop is a part of the frame, so its content is known.
#[test]
fn memory_with_a_known_size() {
    example(
        "func 0x140001000 64 f
abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i64 = con 0x40
  v2: i64 = alloc v1
  v3: i64 = store v2 v0
  v4: i64 = con 0x8
  v5: i64 = add v2 v4
  v6: i64 = store v5 v4
  v7: i64 = load v2
  v8: i64 = load v5
  v9: i64 = add v7 v8
  v10: i64 = release v2
  ret v9
",
        "abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i64 = con 0x8
  v2: i64 = add v0 v1
  ret v2
",
    )
}

/// Nothing reads the first piece of new memory. The second one is never a place of the frame and never
/// the first one, so what is written to it is still there after other stores and after a call that does
/// not know it.
#[test]
fn memory_with_an_unknown_size() {
    example(
        "func 0x140001000 64 f
abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i64 = alloc v0
  v3: i64 = store v2 v1
  v4: i64 = alloc v1
  v5: i64 = store v4 v0
  v6: i64 = stack -0x28
  v7: i64 = add v6 v1
  v8: i64 = store v7 v1
  v9: i64 = add v2 v1
  v10: i64 = store v9 v1
  v11 = call code 0x140002000 sp -0x68 (rcx: v6) -> () WIN reads writes state
  v12: i64 = load v4
  ret v12
",
        "abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i64 = stack -0x28
  v3: i64 = add v2 v1
  v4: i64 = store v3 v1
  v5 = call code 0x140002000 sp -0x68 (rcx: v2) -> () WIN reads writes state
  ret v0
",
    )
}

/// A function that knows the address can change the memory, and each round of a loop has new memory.
#[test]
fn memory_that_others_know() {
    let kept = "abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i64 = alloc v0
  v2: i64 = store v1 v0
  v3 = call code 0x140002000 sp -0x68 (rcx: v1) -> () WIN reads writes state
  v4: i64 = load v1
  ret v4
";
    example(&format!("func 0x140001000 64 f\n{kept}"), kept);
    let loops = "func 0x140001000 64 f
abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i64 = con 0x0
  jump b1(v0)
b1(v2: i64)
  v3: i64 = con 0x20
  v4: i64 = alloc v3
  v5 = call code 0x140002000 sp -0x68 (rcx: v4) -> () WIN reads writes state
  v6: i64 = con 0x1
  v7: i64 = sub v2 v6
  v8: i1 = eq v7 v1
  if v8 b2() b1(v7)
b2()
  ret v1
";
    let mut f = text::parse(&loops.replace("WIN", WIN)).unwrap();
    simplify(&mut f, &Settings::default()).unwrap();
    assert!(text::print(&f).contains("alloc"), "{}", text::print(&f))
}

/// A call with arguments that are not listed can read all places above its stack pointer: those that
/// follow the last known argument, those behind a gap, and also if the function keeps more registers.
#[test]
fn arguments_that_are_not_listed() {
    for (keeps, at) in [("f0e8 ffc0", [0x28, 0x20]), ("ffea ffff", [0x28, 0x20]), ("ffea ffff", [0x20, 0x10])] {
        let before = format!(
            "func 0x140001000 64 f
abi (rcx: i64, rdx: i64) -> (rax: i64) WIN
b0(v0: i64, v1: i64)
  v2: i64 = stack -{:#x}
  v3: i64 = stack -{:#x}
  v4: i64 = store v2 v0
  v5: i64 = store v3 v1
  v6 = call code 0x140002000 sp -0x48 (rdx: v0) -> (rax: i64) keeps {keeps} more reads writes state
  v7: i64 = store v2 v1
  v8: i64 = store v3 v0
  v9 = call code 0x140002000 sp -0x48 (rdx: v1) -> (rax: i64) keeps {keeps} more reads writes state
  v10: i64 = store v3 v1
  v11: i64 = get 0 v9
  ret v11
",
            at[0], at[1]
        );
        let after = shown(&before.replace("WIN", WIN), &Settings::default());
        assert_eq!(after.matches(" = store ").count(), 4, "{after}")
    }
}

/// The same bits as a number and as an integer, whole and in parts.
#[test]
fn bits_of_numbers() {
    let one = |from: &str, to: &str, put: u32, lane: u32, after: &str| {
        let (first, result) = (if from == "f64" { "xmm1" } else { "rcx" }, if to == "i64" { "rax" } else { "xmm0" });
        example(
            &format!(
                "func 0x140001000 64 f
abi ({first}: {from}) -> ({result}: {to}) WIN
b0(v0: {from})
  v1: v128 = undef
  v2: v128 = put {put} v1 v0
  v3: {to} = lane {lane} v2
  ret v3
"
            ),
            &format!("abi ({first}: {from}) -> ({result}: {to}) WIN\nb0(v0: {from})\n{after}"),
        )
    };
    one("f64", "i64", 0, 0, "  v1: i64 = raw v0\n  ret v1\n");
    one("i64", "f64", 8, 8, "  v1: f64 = raw v0\n  ret v1\n");
    one("f64", "f64", 8, 8, "  ret v0\n");
    let upper = "  v1: i64 = raw v0\n  v2: i64 = con 0x20\n  v3: i64 = shr v1 v2\n  v4: i32 = trunc v3\n";
    one("f64", "f32", 0, 4, &format!("{upper}  v5: f32 = raw v4\n  ret v5\n"))
}

/// Compilers change the sign of a number as a bit.
#[test]
fn signs_of_numbers() {
    for (op, k, after) in [
        ("xor", "00000000000000800000000000000000", "  v1: f64 = fneg v0\n  ret v1\n"),
        ("and", "ffffffffffffff7f0000000000000000", "  v1: f64 = fabs v0\n  ret v1\n"),
        ("or", "00000000000000800000000000000000", "  v1: f64 = fabs v0\n  v2: f64 = fneg v1\n  ret v2\n"),
    ] {
        example(
            &format!(
                "func 0x140001000 64 f
abi (xmm0: f64) -> (xmm0: f64) WIN
b0(v0: f64)
  v1: v128 = undef
  v2: v128 = put 0 v1 v0
  v3: v128 = wide {k}
  v4: v128 = {op} v2 v3
  v5: f64 = lane 0 v4
  ret v5
"
            ),
            &format!("abi (xmm0: f64) -> (xmm0: f64) WIN\nb0(v0: f64)\n{after}"),
        )
    }
}

/// A sum in the lowest lane of a vector is a variable with that number, and the rest of the register
/// is not carried through the loop.
#[test]
fn number_in_a_loop() {
    let before = "func 0x140001000 64 f
abi (rcx: i64, rdx: i64) -> (xmm0: f64) WIN
b0(v0: i64, v1: i64)
  v2: v128 = wide 00000000000000000000000000000000
  v3: i64 = con 0x0
  jump b1(v2, v3)
b1(v4: v128, v5: i64)
  v6: i64 = con 0x8
  v7: i64 = mul v5 v6
  v8: i64 = add v0 v7
  v9: f64 = load v8
  v10: f64 = lane 0 v4
  v11: f64 = fadd v10 v9
  v12: v128 = put 0 v4 v11
  v13: i64 = con 0x1
  v14: i64 = add v5 v13
  v15: i1 = ult v14 v1
  if v15 b1(v12, v14) b2()
b2()
  v16: f64 = lane 0 v12
  ret v16
";
    let after = shown(&before.replace("WIN", WIN), &Settings::default());
    assert!(!after.contains("v128") && !after.contains("lane"), "{after}")
}

/// A function on 64-bit Windows may write to the place that its caller leaves above the return address,
/// whatever registers it keeps.
#[test]
fn place_for_the_called_function() {
    for keeps in ["f0e8 ffc0", "ffea ffff"] {
        let before = format!(
            "func 0x140001000 64 f
abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i64 = stack -0x40
  v2: i64 = store v1 v0
  v3 = call code 0x140002000 sp -0x48 (rcx: v0) -> () keeps {keeps} reads writes state
  v4: i64 = load v1
  ret v4
"
        );
        let mut f = text::parse(&before.replace("WIN", WIN)).unwrap();
        simplify(&mut f, &Settings::default()).unwrap();
        assert!(text::print(&f).contains(" = load "), "{}", text::print(&f))
    }
}

/// Numbers in memory that keeps its value are constants of their own type.
#[test]
fn fixed_numbers() {
    let mut fixed = 1.5f64.to_le_bytes().to_vec();
    fixed.extend(0.25f32.to_le_bytes());
    fixed.extend([0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0x40]);
    let s = Settings { fixed: vec![(0x140003000, fixed)], ..Settings::default() };
    for (ty, at, k) in [
        ("f64", 0x140003000u64, "real 0x3ff8000000000000"),
        ("f32", 0x140003008, "real 0x3e800000"),
        ("f80", 0x14000300c, "wide 00000000000000c00040"),
    ] {
        let head = format!("abi () -> ({}: {ty}) {WIN}\nb0()\n", if ty == "f80" { "st0" } else { "xmm0" });
        let before = format!("func 0x140001000 64 f\n{head}  v0: i64 = con {at:#x}\n  v1: {ty} = load v0\n  ret v1\n");
        let mut f = text::parse(&before).unwrap();
        simplify(&mut f, &s).unwrap();
        assert_eq!(pretend_ssa::check::check(&f), Vec::<String>::new());
        let after = text::print(&f);
        assert!(after.contains(k) && !after.contains("load"), "{after}")
    }
}

/// An address that was rounded down can be below every place that is visible, so new memory goes below
/// everything that the original had.
#[test]
fn memory_below_rounded_addresses() {
    for (low, below) in [("low -0x88\n", -0x88), ("", -0x48)] {
        let before = format!(
            "func 0x140001000 64 f
{low}abi (rcx: i64) -> (rax: i64) WIN
b0(v0: i64)
  v1: i64 = stack -0x48
  v2: i64 = con 0xffffffffffffffc0
  v3: i64 = and v1 v2
  v4: i64 = con 0x40
  v5: i64 = alloc v4
  v6: i64 = store v0 v5
  v7: i64 = store v3 v0
  v8: i64 = load v5
  ret v8
"
        );
        let mut f = text::parse(&before.replace("WIN", WIN)).unwrap();
        simplify(&mut f, &Settings::default()).unwrap();
        let places = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|v| match f.op(*v) {
            pretend_ssa::Op::Stack(n) => Some(n),
            _ => None,
        });
        let lowest = places.min().unwrap();
        assert!(lowest + 0x40 <= below, "{}", text::print(&f));
        assert_eq!(f.low, if low.is_empty() { 0 } else { lowest })
    }
}
