//! Numbers whose types decide what an operator of C does with them. The text has to give the same results
//! as the function where signed and unsigned types meet.

mod pseudo;

use pretend_image::types::{Type, Types};
use pretend_image::{decl, Function, Names};
use pretend_ssa::eval::{self, word, Left, W};
use pretend_ssa::random::Around;
use pretend_ssa::{Func, Ty};
use pretend_view::{single, view, Options};

const STEPS: u64 = 1000;

fn function(abi: &str, body: &str) -> Func {
    let text = format!("func 0x140001000 64 ?\nabi {abi} keeps f0e8 ffc0\n{body}");
    let f = pretend_ssa::text::parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert_eq!(pretend_ssa::check::check(&f), Vec::<String>::new(), "{text}");
    pseudo::told_apart(&f)
}

fn names(windows: bool) -> Names {
    Names { types: Types::new(8, windows), ..Names::default() }
}

/// The result of a function, which is that of its text as well, and the text.
fn both(f: &Func, names: &Names, args: &[W], seed: u64) -> (W, String) {
    let text = view(f, names, &Options::default());
    let around = || pseudo::Recorded::new(Around::new(seed, f.bits));
    let (mut a, mut b) = (around(), around());
    let Ok(Left::Ret(old)) = eval::run(f, args, &mut a, STEPS) else { panic!("no result\n{text}") };
    let new = pseudo::run(&text, f, args, &a.areas, &mut b, STEPS).unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert_eq!(new, Left::Ret(old.clone()), "{args:x?}\n{text}");
    assert_eq!(a.stores, b.stores, "{text}");
    (old[0], text)
}

/// The same for whole numbers.
fn whole(f: &Func, args: &[u64]) -> (u64, String) {
    let args: Vec<W> = args.iter().map(|n| word(*n)).collect();
    let (r, text) = both(f, &names(true), &args, 1);
    (r[0], text)
}

#[test]
fn a_signed_number_equals_no_large_unsigned_one() {
    let body = "b0(v0: i64, v1: i64)
  v2: i32 = trunc v0
  v3: i64 = sext v2
  v4: i32 = trunc v1
  v5: i64 = zext v4
  v6: i1 = eq v3 v5
  v7: i32 = zext v6
  ret v7";
    let f = function("(rcx: i64, rdx: i64) -> (rax: i32)", body);
    assert_eq!(whole(&f, &[0xffff_ffff, 0xffff_ffff]).0, 0);
    assert_eq!(whole(&f, &[7, 7]).0, 1);
}

#[test]
fn single_bits_have_a_sign() {
    let body = "b0(v0: i64, v1: i64)
  v2: i64 = con 0x5
  v3: i1 = ult v0 v2
  v4: i1 = ult v1 v2
  v5: i1 = slt v3 v4
  v6: i32 = zext v5
  ret v6";
    let f = function("(rcx: i64, rdx: i64) -> (rax: i32)", body);
    assert_eq!([(1, 9), (9, 1), (1, 1)].map(|(a, b)| whole(&f, &[a, b]).0), [1, 0, 0]);
}

#[test]
fn the_upper_half_of_a_signed_product_has_a_sign() {
    let body = "b0(v0: i64, v1: i64)
  v2: i32 = trunc v0
  v3: i64 = con 0x7fffffff
  v4: i64 = and v1 v3
  v5: i32 = trunc v4
  v6: i32 = highs v2 v5
  v7: i64 = sext v6
  ret v7";
    let f = function("(rcx: i64, rdx: i64) -> (rax: i64)", body);
    assert_eq!(whole(&f, &[0xffff_fffb, 3]).0, u64::MAX);
    assert_eq!(whole(&f, &[5, 3]).0, 0);
    let body = "b0(v0: i32, v1: i32)
  v2: i16 = trunc v0
  v3: i32 = con 0x7fff
  v4: i32 = and v1 v3
  v5: i16 = trunc v4
  v6: i16 = highs v2 v5
  v7: i32 = sext v6
  ret v7";
    let f = function("(rcx: i32, rdx: i32) -> (rax: i32)", body);
    assert_eq!(whole(&f, &[0xfffb, 3]).0, 0xffff_ffff);
}

#[test]
fn a_quotient_can_need_more_bits_than_the_numbers() {
    let body = "b0(v0: i64, v1: i64)
  v2: i32 = trunc v0
  v3: i64 = sext v2
  v4: i32 = trunc v1
  v5: i64 = sext v4
  v6: i64 = divs v3 v5
  ret v6";
    let f = function("(rcx: i64, rdx: i64) -> (rax: i64)", body);
    assert_eq!(whole(&f, &[0x8000_0000, 0xffff_ffff]).0, 0x8000_0000);
    // no other divisor makes the quotient that large
    let body = "b0(v0: i64)
  v1: i32 = trunc v0
  v2: i64 = sext v1
  v3: i64 = con 0xa
  v4: i64 = divs v2 v3
  ret v4";
    let (r, text) = whole(&function("(rcx: i64) -> (rax: i64)", body), &[0x8000_0000]);
    assert_eq!(r as i64, i32::MIN as i64 / 10);
    assert!(text.contains("return a1 / 10;"), "{text}");
}

#[test]
fn an_absolute_number_is_as_wide_as_its_argument() {
    let body = "b0(v0: i64)
  v1: i32 = trunc v0
  v2: i64 = sext v1
  v3: i64 = con 0x0
  v4: i1 = slt v2 v3
  v5: i64 = neg v2
  v6: i64 = select v4 v5 v2
  v7: i64 = con 0x8
  v8: i64 = mul v6 v7
  ret v8";
    let (r, text) = whole(&function("(rcx: i64) -> (rax: i64)", body), &[0x8000_0000]);
    assert_eq!((r, text.contains("abs(a1)")), (0x4_0000_0000, true), "{text}");
}

#[test]
fn an_absolute_number_can_have_an_argument_without_a_sign() {
    let body = "b0(v0: i64)
  v1: i8 = trunc v0
  v2: i32 = zext v1
  v3: i32 = con 0x0
  v4: i1 = slt v2 v3
  v5: i32 = neg v2
  v6: i32 = select v4 v5 v2
  v7: i32 = con 0x7f
  v8: i32 = add v6 v7
  v9: i8 = trunc v8
  v10: i32 = zext v9
  v11: i32 = con 0x64
  v12: i32 = add v10 v11
  ret v12";
    let (r, text) = whole(&function("(rcx: i64) -> (rax: i32)", body), &[0xff]);
    assert_eq!((r, text.contains("abs(a1)")), (0xe2, true), "{text}");
}

#[test]
fn a_choice_of_pointers_is_as_large_as_both() {
    let body = "name v4 start
b0(v0: i64, v1: i64, v2: i64)
  v3: i64 = con 0x7ffffff0
  v4: i64 = and v0 v3
  v5: i32 = load v4
  v6: i32 = load v1
  v7: i64 = con 0x0
  v8: i1 = eq v2 v7
  v9: i64 = select v8 v4 v1
  v10: i64 = con 0x1
  v11: i64 = or v9 v10
  v12: i1 = slt v11 v7
  v13: i32 = zext v12
  v14: i32 = add v5 v6
  v15: i32 = sub v14 v14
  v16: i32 = add v15 v13
  ret v16";
    let f = function("(rcx: i64, rdx: i64, r8: i64) -> (rax: i32)", body);
    assert_eq!(whole(&f, &[0x1000, 0x8000_0000_0000_0010, 1]).0, 1);
    assert_eq!(whole(&f, &[0x1000, 0x8000_0000_0000_0010, 0]).0, 0);
}

#[test]
fn a_negative_result_of_a_call_is_a_large_unsigned_number() {
    let mut names = names(true);
    let (_, ty) = decl::read("int count(void);", &mut names.types).unwrap().remove(0);
    let Type::Function(p) = ty else { panic!("{ty:?}") };
    names.functions.insert(0x140002000, Function { proto: Some(*p), ..Function::default() });
    let body = "b0(v0: i64)
  v1 = call code 0x140002000 sp -0x28 () -> (rax: i64) keeps f0e8 ffc0 reads writes
  v2: i64 = get 0 v1
  v3: i64 = divu v2 v0
  v4: i64 = con 0x0
  v5: i1 = slt v3 v4
  v6: i32 = zext v5
  ret v6";
    let f = function("(rcx: i64) -> (rax: i32)", body);
    let mut seen = [false; 2];
    for seed in 0..32 {
        seen[both(&f, &names, &[word(1)], seed).0[0] as usize] = true
    }
    assert_eq!(seen, [true; 2]);
}

#[test]
fn signs_of_lanes_are_a_number_without_a_sign() {
    let signs = |vector: &str, lane: &str, mask: &str, rest: &str| {
        let body = format!("b0(v0: {vector})\n  v1: {mask} = signs.{lane} v0\n{rest}");
        function(&format!("(xmm0: {vector}) -> (rax: i32)"), &body)
    };
    let run = |f: &Func, args: W| {
        let (r, text) = both(f, &names(false), &[args], 1);
        (r[0], text)
    };
    let top = |i: usize| -> W { std::array::from_fn(|n| if n == i { 1 << 63 } else { 0 }) };
    let below = |mask: &str| format!("  v2: {mask} = con 0x0\n  v3: i1 = slt v1 v2\n  v4: i32 = zext v3\n  ret v4");
    assert_eq!(run(&signs("v128", "i8", "i16", &below("i16")), top(1)).0, 1);
    assert_eq!(run(&signs("v256", "f32", "i8", &below("i8")), top(3)).0, 1);
    // all bits of the result are lanes, so there the highest one is the sign
    let (r, text) = run(&signs("v256", "i8", "i32", &below("i32")), top(3));
    assert_eq!((r, text.contains("_mm256_movemask_epi8(a1) < 0")), (1, true), "{text}");
    let all = "  v2: i16 = con 0xffff\n  v3: i1 = eq v1 v2\n  v4: i32 = zext v3\n  ret v4";
    assert_eq!(run(&signs("v128", "i8", "i16", all), [u64::MAX, u64::MAX, 0, 0, 0, 0, 0, 0]).0, 1);
    let (r, text) = run(&signs("v128", "i8", "i16", "  v2: i32 = zext v1\n  ret v2"), top(1));
    assert_eq!((r, text.contains("return _mm_movemask_epi8(a1);")), (0x8000, true), "{text}");
}

/// Changes a vector with a constant, as compilers do it for the sign of one number and for all lanes.
fn with_constant(op: &str, constant: &str) -> Func {
    let body = format!("b0(v0: v128)\n  v1: v128 = wide {constant}\n  v2: v128 = {op} v0 v1\n  ret v2");
    function("(xmm0: v128) -> (xmm0: v128)", &body)
}

const LANES: W = [0x3f80_0000_c000_0000, 0x4040_0000_c080_0000, 0, 0, 0, 0, 0, 0];

#[test]
fn signs_of_all_lanes_stay_a_vector() {
    let (minus, rest) = ("00000080".repeat(4), "ffffff7f".repeat(4));
    let (long_minus, long_rest) = ("0000000000000080".repeat(2), "ffffffffffffff7f".repeat(2));
    for (op, constant) in [("xor", &minus), ("and", &rest), ("xor", &long_minus), ("and", &long_rest)] {
        let f = with_constant(op, constant);
        assert!(single(&f, &names(false)).is_none(), "{op} {constant}");
        both(&f, &names(false), &[LANES], 1);
        // here a register has only one number
        assert!(single(&f, &names(true)).is_some(), "{op} {constant}");
    }
}

#[test]
fn a_constant_for_one_number_makes_a_number() {
    let alone = format!("00000080{}", "0".repeat(24));
    for (constant, windows) in [(alone, false), ("00000080".repeat(4), true)] {
        let f = with_constant("xor", &constant);
        let new = single(&f, &names(windows)).unwrap();
        assert_eq!((new.abi.params[0].ty, new.abi.rets[0].ty), (Ty::F32, Ty::F32), "{constant}");
        let text = view(&f, &names(windows), &Options::default());
        assert!(text.contains("return -a1;"), "{text}")
    }
}

#[test]
fn a_constant_with_other_lanes_stays_a_vector() {
    for constant in ["0000008000000080".to_string() + &"0".repeat(16), "0000008000000000".repeat(2)] {
        let f = with_constant("xor", &constant);
        assert!(single(&f, &names(true)).is_none(), "{constant}");
        both(&f, &names(true), &[LANES], 1);
    }
}

#[test]
fn vectors_are_no_arguments_in_registers_on_windows() {
    let body = "b0()
  v0 = call code 0x140002000 sp -0x28 () -> (xmm0: v128) keeps f0e8 ffc0 reads writes
  v1: v128 = get 0 v0
  v2: v128 = wide 00000080000000800000008000000080
  v3: v128 = xor v1 v2
  v4 = call code 0x140002010 sp -0x28 (xmm0: v3) -> (xmm0: v128) keeps f0e8 ffc0 reads writes
  v5: v128 = get 0 v4
  ret v5";
    let f = function("() -> (xmm0: v128)", body);
    let new = single(&f, &names(true)).unwrap();
    let types = (new.calls[0].abi.rets[0].ty, new.calls[1].abi.params[0].ty, new.abi.rets[0].ty);
    assert_eq!(types, (Ty::F32, Ty::F32, Ty::V128));
    assert!(single(&f, &names(false)).is_none());
}
