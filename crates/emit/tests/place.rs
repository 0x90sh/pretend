//! Distances between addresses of the frame and those above it, which the code can calculate.

#[allow(dead_code)]
mod common;

use common::Bench;
use pretend_ssa::{check::check, text::parse, Func};

/// A stack pointer that is aligned for a call.
fn lowest(bits: u32) -> u32 {
    if bits == 64 {
        0x28
    } else {
        0x2c
    }
}

/// The own stack of the function reaches up to the return address, and more values live at the same
/// time than there are registers that nobody wants back. `body` uses v0 and v1 and makes v90.
fn function(bench: &Bench, body: &str) -> Func {
    let map = bench.map;
    let (params, keeps) = match (map.bits, map.windows) {
        (64, true) => ("rcx: WORD, rdx: WORD", "f0e8 ffc0"),
        (64, false) => ("rdi: WORD, rsi: WORD", "f028 0"),
        _ => ("stack+4: WORD, stack+8: WORD", "e8 0"),
    };
    let many: String = (0..12)
        .map(|i| format!("  v{}: WORD = con {:#x}\n  v{}: WORD = mul v1 v{}\n", 100 + i, 2 * i + 3, 120 + i, 100 + i))
        .collect();
    let sum: String = (0..12)
        .map(|i| format!("  v{}: WORD = xor v{} v{}\n", 140 + i, if i == 0 { 90 } else { 139 + i }, 120 + i))
        .collect();
    let code = map.code();
    let text = format!(
        "func {code:#x} {} place
abi ({params}) -> (rax: WORD) keeps {keeps}
low -{:#x}
b0(v0: WORD, v1: WORD) @{code:#x}
{many}{body}
{sum}  ret v151
",
        map.bits,
        lowest(map.bits)
    );
    let (word, even) = if map.bits == 64 { ("i64", "0xfffffffffffffff0") } else { ("i32", "0xfffffff0") };
    let f = parse(&text.replace("WORD", word).replace("EVEN", even)).unwrap();
    assert_eq!(check(&f), Vec::<String>::new(), "{text}");
    f
}

/// Writes bytes from v2 on until v20 minus the next address is 13, and reads two words of them.
const FILL: &str = "
  v3: WORD = con 0x1
  v4: i8 = con 0x5a
  v5: WORD = con 0xd
  v6: WORD = stack -0x28
  v7: WORD = store v6 v0
  v8: WORD = stack -0x18
  v9: WORD = store v8 v1
  jump b1(v2)
b1(v10: WORD) @0x1000
  v11: i8 = store v10 v4
  v12: WORD = add v10 v3
  v13: WORD = sub v20 v12
  v14: i1 = ne v13 v5
  if v14 b1(v12) b2()
b2() @0x1000
  v15: WORD = load v6
  v16: WORD = load v8
  v90: WORD = add v15 v16";

const BODIES: [&str; 2] = [
    // the end is calculated from the place of the return address
    "  v2: WORD = stack -0x27\n  v21: WORD = stack 0x0\n  v22: WORD = con EVEN\n  v20: WORD = and v21 v22",
    // and from that of a word above it, which is the home of the first argument on 64-bit Windows
    "  v2: WORD = stack -0x20\n  v20: WORD = stack 0x8",
];

/// Reads the own stack from above.
const ABOVE: &str = "
  v2: WORD = stack -0x8
  v3: WORD = store v2 v0
  v4: WORD = stack -0x10
  v5: WORD = store v4 v1
  v6: WORD = stack -0x18
  v7: WORD = store v6 v0
  v8: WORD = stack 0x8
  v9: WORD = con 0x8
  v10: WORD = con 0x0
  v11: WORD = con 0x18
  jump b1(v9, v10)
b1(v12: WORD, v13: WORD) @0x1000
  v14: WORD = add v12 v9
  v15: WORD = sub v8 v14
  v16: WORD = load v15
  v17: WORD = add v13 v16
  v18: i1 = ule v12 v11
  if v18 b1(v14, v17) b2()
b2() @0x1000
  v90: WORD = add v17 v1";

/// The same from an address that comes from one of two ways.
const EITHER: &str = "
  v2: WORD = stack -0x8
  v3: WORD = store v2 v0
  v4: WORD = stack 0x8
  v5: WORD = store v4 v1
  v6: WORD = stack -0x10
  v7: WORD = store v6 v1
  v8: WORD = con 0x1
  v9: WORD = and v0 v8
  v10: WORD = con 0x0
  v11: i1 = eq v9 v10
  v14: WORD = con 0x18
  v18: WORD = mul v9 v14
  if v11 b1(v2) b1(v6)
b1(v12: WORD) @0x1000
  v13: WORD = add v12 v18
  v15: WORD = load v13
  v16: WORD = load v4
  v90: WORD = add v15 v16";

/// Loads the first argument, or its home, with an index from the place of an old frame register.
const FRAME: &str = "
  v2: WORD = stack -0x8
  v3: WORD = store v2 v0
  v4: WORD = stack 0x8
  v5: WORD = store v4 v1
  v6: WORD = con 0x8
  v7: WORD = con 0x0
  jump b1(v7)
b1(v10: WORD) @0x1000
  v11: WORD = add v2 v10
  v12: WORD = add v10 v6
  v13: WORD = con 0x10
  v14: i1 = ult v10 v13
  if v14 b1(v12) b2()
b2() @0x1000
  v15: WORD = load v11
  v16: WORD = load v2
  v90: WORD = add v15 v16";

#[test]
fn own_and_other_addresses_stay_as_far_apart() {
    let mut wrong = vec![];
    for (bits, windows) in [(64, true), (64, false), (32, true), (32, false)] {
        let mut bench = Bench::new(bits, windows);
        let ends = BODIES.map(|b| format!("{b}{FILL}"));
        for (i, body) in ends.iter().map(|b| b.as_str()).chain([ABOVE, FRAME, EITHER]).enumerate() {
            let f = function(&bench, body);
            for seed in 0..4 {
                let r = bench.compare(&f, seed, &[]);
                if !matches!(r, Ok(true)) {
                    wrong.push(format!("{bits} {windows} {i} {r:?}"));
                    break;
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}")
}

/// An address or zero, which another function gets, is not calculated with.
#[test]
fn a_choice_of_addresses_leaves_the_frame_as_it_is() {
    for (bits, windows) in [(64, true), (64, false), (32, true), (32, false)] {
        let mut bench = Bench::new(bits, windows);
        let keeps = if bits == 64 { "f0e8 ffc0" } else { "e8 0" };
        let body = format!(
            "  v2: WORD = stack -0x18
  v3: WORD = store v2 v0
  v13: WORD = stack -0x10
  v14: WORD = store v13 v1
  v15: WORD = stack -0x14
  v16: WORD = store v15 v1
  v17: WORD = stack -0xc
  v18: WORD = store v17 v1
  v4: WORD = con 0x0
  v5: i1 = eq v0 v4
  if v5 b1(v4) b1(v2)
b1(v6: WORD) @0x1000
  v7: i1 = ne v6 v4
  v8: WORD = select v7 v6 v2
  v9: WORD = stack -LOW
  v10: WORD = store v9 v8
  v11: WORD = stack 0x10
  v12 = call code {:#x} sp -{:#x} (rcx: v8, rdx: v11) -> () keeps {keeps} reads writes state @0x1000
  v90: WORD = load v2",
            bench.map.callee(1),
            lowest(bits)
        );
        let f = function(&bench, &body.replace("LOW", &format!("{:#x}", lowest(bits))));
        let e = pretend_emit::emit(&f, &pretend_emit::Options { windows, base: bench.map.image }).unwrap();
        assert_eq!(e.bytes[0], 0x53, "{bits} {windows}");
        for seed in 0..4 {
            let r = bench.compare(&f, seed, &[]);
            assert!(matches!(r, Ok(true)), "{bits} {windows} {r:?}")
        }
    }
}

/// A function that gets the frame register of its caller finds the arguments of the caller through it.
/// The addresses of a local variable and of the home of an argument are only those of two objects.
#[test]
fn a_passed_frame_register_stays_at_its_place() {
    for (bits, windows) in [(64, true), (64, false), (32, true), (32, false)] {
        let bench = Bench::new(bits, windows);
        let word = bits as i64 / 8;
        let code = |at: i64| {
            let keeps = if bits == 64 { "f0e8 ffc0" } else { "e8 0" };
            let f = function(
                &bench,
                &format!(
                    "  v2: WORD = stack -{at:#x}
  v3: WORD = store v2 v0
  v5: WORD = stack 0x10
  v4 = call code {:#x} sp -{:#x} (rcx: v2, rdx: v5) -> () keeps {keeps} reads writes state @0x1000
  v90: WORD = load v2",
                    bench.map.callee(1),
                    lowest(bits)
                ),
            );
            pretend_emit::emit(&f, &pretend_emit::Options { windows, base: bench.map.image }).unwrap().bytes
        };
        let push = 0x53;
        assert_ne!(code(word)[0], push, "{bits} {windows}");
        assert_eq!(code(3 * word)[0], push, "{bits} {windows}")
    }
}
