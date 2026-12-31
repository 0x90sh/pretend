//! The choice of instructions where the order, the processor or the surroundings limit it.

#[allow(dead_code)]
mod common;

use common::{listing, Bench, Map};
use pretend_emit::{emit, Emitted, Kind, Options, Target};
use pretend_ssa::{check::check, text::parse, Func};

const SYSTEMS: [(u32, bool); 4] = [(64, true), (64, false), (32, true), (32, false)];

/// A function with two parameters. `WORD` is replaced by the type of an address.
fn function(map: Map, types: [&str; 2], rets: &str, body: &str) -> Func {
    let (places, keeps) = match (map.bits, map.windows) {
        (64, true) => (["rcx", "rdx"], "f0e8 ffc0"),
        (64, false) => (["rdi", "rsi"], "f028 0"),
        _ => (["stack+4", "stack+8"], "e8 0"),
    };
    let ([p, q], [t, u], code) = (places, types, map.code());
    let text = format!("func {code:#x} {} f\nabi ({p}: {t}, {q}: {u}) -> ({rets}) keeps {keeps}\n{body}", map.bits);
    let text = text.replace("KEEPS", keeps).replace("ENTRY", &format!("b0(v0: {t}, v1: {u}) @{code:#x}"));
    let f = parse(&text.replace("WORD", if map.bits == 64 { "i64" } else { "i32" })).unwrap();
    assert_eq!(check(&f), Vec::<String>::new(), "{text}");
    f
}

fn made(f: &Func, map: Map) -> (Emitted, String) {
    let e = emit(f, &Options { windows: map.windows, base: map.image }).unwrap();
    let s = listing(&e, map.code(), map);
    (e, s)
}

fn runs(bench: &mut Bench, f: &Func, what: &str) {
    for seed in 0..12 {
        let r = bench.compare(f, seed, &[]);
        assert!(matches!(r, Ok(true)), "{what} {seed} {r:?}")
    }
}

/// Two instructions whose flags are used behind both of them, with a value in between that changes
/// the flags.
const WAITING: &str = "ENTRY
  v2 = native 39c8 cmp at 0x1000 (op0: v0, op1: v1) -> (flags: i32)
  v3: i32 = get 0 v2
  v4 = native 39c8 cmp at 0x1002 (op0: v1, op1: v0) -> (flags: i32)
  v5: i32 = get 0 v4
  v6: i32 = xor v0 v1
  v7: i32 = con 0x1
  v8: i32 = con 0x0
  v9: i32 = and v3 v7
  v10: i1 = ne v9 v8
  v11: i32 = select v10 v0 v1
  v12: i32 = and v5 v7
  v13: i1 = ne v12 v8
  v14: i32 = select v13 v6 v11
  ret v14
";

/// The same with a value that needs the result of the first instruction, so that it cannot come before it.
const BEHIND: &str = "ENTRY
  v2 = native 29c8 sub at 0x1000 (op0: v0, op1: v1) -> (op0: i32, flags: i32)
  v3: i32 = get 0 v2
  v4: i32 = get 1 v2
  v5 = native 39c8 cmp at 0x1002 (op0: v1, op1: v0) -> (flags: i32)
  v6: i32 = get 0 v5
  v7: i32 = con 0x1
  v8: i32 = con 0x0
  v9: i32 = xor v3 v1
  v10: i32 = and v4 v7
  v11: i1 = ne v10 v8
  v12: i32 = select v11 v0 v1
  v13: i32 = and v6 v7
  v14: i1 = ne v13 v8
  v15: i32 = select v14 v9 v12
  ret v15
";

#[test]
fn delayed_values_leave_the_flags_alone() {
    for (bits, windows) in SYSTEMS {
        let mut bench = Bench::new(bits, windows);
        for body in [WAITING, BEHIND] {
            let f = function(bench.map, ["i32"; 2], "rax: i32", body);
            runs(&mut bench, &f, &format!("{bits} {windows}\n{body}"))
        }
        let (_, s) = made(&function(bench.map, ["i32"; 2], "rax: i32", WAITING), bench.map);
        assert!(s.matches("cmp ").count() == 2 && !s.contains("pushf"), "{s}")
    }
}

/// The callee writes above its arguments, also what nothing uses.
#[test]
fn results_on_the_stack_have_room() {
    for (bits, windows) in SYSTEMS {
        let mut bench = Bench::new(bits, windows);
        let word = bits / 8;
        let first = if bits == 64 && windows { 0x28 } else { word };
        let (callee, sp) = (bench.map.callee(1), if bits == 64 { 0x108 } else { 0x10c });
        for used in [0, 1] {
            let body = format!(
                "ENTRY
  v2 = call code {callee:#x} sp -{sp:#x} (stack+{first}: v0) -> (stack+{}: WORD, stack+{}: WORD) keeps KEEPS reads writes state
  v3: WORD = get {used} v2
  v4: WORD = xor v3 v1
  ret v4
",
                first + word,
                first + 2 * word
            );
            let f = function(bench.map, ["WORD"; 2], "rax: WORD", &body);
            runs(&mut bench, &f, &format!("{bits} {windows} {used}"))
        }
    }
}

/// Only without a register for the target does the original code get control through a return.
#[test]
fn the_original_code_is_entered_with_a_jump() {
    let names = ["rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    for (bits, windows) in SYSTEMS {
        let mut bench = Bench::new(bits, windows);
        let count = if bits == 64 { 15 } else { 7 };
        let all: Vec<String> = names[..count].iter().enumerate().map(|(i, n)| format!("{n}: v{}", i % 2)).collect();
        let (all, slot) = (all.join(", "), bench.map.slot(12));
        let ways = [("rdx: v3, rcx: v0", "dx"), ("rcx: v0, rdx: v1", "ax"), (all.as_str(), "")];
        for (list, to) in ways {
            let body = format!(
                "ENTRY
  v2: WORD = image {slot:#x}
  v3: WORD = load v2
  v4: WORD = stack -0x28
  lost v3 (rsp: v4, {list})
"
            );
            let f = function(bench.map, ["WORD"; 2], "", &body);
            let (e, s) = made(&f, bench.map);
            let last = s.lines().last().unwrap_or_default();
            let jump = format!("jmp {}{to}", if bits == 64 { 'r' } else { 'e' });
            assert!(last.ends_with(if to.is_empty() { "ret" } else { jump.as_str() }), "{bits} {windows} {list}\n{s}");
            assert_eq!(e.notes.iter().any(|n| n.contains("shadow stack")), to.is_empty(), "{:?}", e.notes);
            runs(&mut bench, &f, &format!("{bits} {windows} {list}"))
        }
    }
}

const COUNTS: &str = "ENTRY
  v2: i32 = popcnt v0
  v3: i64 = popcnt v1
  v4: i32 = trunc v3
  v5: i8 = trunc v0
  v6: i8 = popcnt v5
  v7: i32 = zext v6
  v8: i16 = trunc v0
  v9: i16 = popcnt v8
  v10: i32 = zext v9
  v11: i32 = con 0x80
  v12: i32 = mul v2 v11
  v13: i32 = add v12 v4
  v14: i32 = mul v13 v11
  v15: i32 = add v14 v7
  v16: i32 = mul v15 v11
  v17: i32 = add v16 v10
  v18: i1 = trunc v6
  v19: i32 = zext v18
  v20: i1 = trunc v3
  v21: i32 = select v20 v0 v11
  v22: i16 = con 0x1
  v23: i16 = and v9 v22
  v24: i16 = con 0x0
  v25: i1 = eq v23 v24
  v26: i32 = zext v25
  v27: i32 = add v21 v26
  ret v17 v19 v27
";

/// The first processors with 64 bits have no instruction that counts bits.
#[test]
fn bits_are_counted_with_what_the_level_has() {
    for (bits, windows) in SYSTEMS {
        let mut bench = Bench::new(bits, windows);
        for level in ["sse2", "sse4"] {
            let body = format!("level {level}\n{COUNTS}");
            let f = function(bench.map, ["i32", "i64"], "rax: i32, rdx: i32, rcx: i32", &body);
            let (_, s) = made(&f, bench.map);
            assert_eq!((s.contains("popcnt"), s.contains("setnp")), (level == "sse4", level == "sse2"), "{level}\n{s}");
            runs(&mut bench, &f, &format!("{bits} {windows} {level}"))
        }
    }
}

/// The parameters get their values in the first block, which therefore has to run once.
#[test]
fn a_way_back_to_the_first_block_is_refused() {
    let text = "func 0x401000 32 f
abi (stack+4: i32) -> (rax: i32) keeps e8 0
b0(v0: i32) @0x401000
  v1: i32 = con 0x0
  v2: i1 = eq v0 v1
  if v2 b1() b0(v0)
b1() @0x401000
  ret v0
";
    let f = parse(text).unwrap();
    assert!(!check(&f).is_empty());
    assert!(emit(&f, &Options::default()).unwrap_err().contains("first one"))
}

/// The address in a kept instruction moves with the program.
#[test]
fn a_kept_instruction_names_its_address_for_the_loader() {
    let body = "ENTRY
  v2: i32 = image 0x408000
  v3 = native 390d00804000 cmp at 0x401000 (at0: v2, op1: v0) -> (flags: i32) reads
  v4: i32 = get 0 v3
  ret v4
";
    let map = Map::new(32, true);
    let (e, s) = made(&function(map, ["i32"; 2], "rax: i32", body), map);
    let fixes: Vec<(Kind, Target)> = e.fixes.iter().map(|x| (x.kind, x.to)).collect();
    assert_eq!(fixes, [(Kind::Absolute32, Target::At(0x408000))], "{s}")
}

/// The same where the callee needs the exact stack pointer, because the function stored an argument itself.
#[test]
fn results_have_room_next_to_a_stored_argument() {
    for (bits, windows) in SYSTEMS {
        let mut bench = Bench::new(bits, windows);
        let word = bits / 8;
        let first = if bits == 64 && windows { 0x28 } else { word };
        let (callee, sp) = (bench.map.callee(1), if bits == 64 { 0x108 } else { 0x10c });
        for used in [0, 1] {
            let body = format!(
                "ENTRY
  v2: WORD = stack -{:#x}
  v3: WORD = store v2 v0
  v4 = call code {callee:#x} sp -{sp:#x} () -> (stack+{}: WORD, stack+{}: WORD) keeps KEEPS reads writes state
  v5: WORD = get {used} v4
  v6: WORD = xor v5 v1
  ret v6
",
                sp + word - first,
                first + word,
                first + 2 * word
            );
            let f = function(bench.map, ["WORD"; 2], "rax: WORD", &body);
            runs(&mut bench, &f, &format!("{bits} {windows} {used}"))
        }
    }
}

/// Vectors with 256 bits among the arguments of a call need a stack that is a multiple of 32.
#[test]
fn new_memory_keeps_the_stack_even_for_vectors() {
    let map = Map::new(64, false);
    let body = format!(
        "level avx
ENTRY
  v2: i64 = alloc v1
  v3: i64 = store v2 v0
  v4 = call code {:#x} sp 0x0 (rdi: v2, stack+8: v0) -> (rax: i64) keeps KEEPS reads writes state
  v5: i64 = get 0 v4
  ret v5
",
        map.callee(1)
    );
    let (_, s) = made(&function(map, ["i64"; 2], "rax: i64", &body), map);
    assert_eq!(s.matches("0xffffffffffffffe0").count(), 2, "{s}")
}
