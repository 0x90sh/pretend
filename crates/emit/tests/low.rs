//! Addresses of the stack that are lower than every distance in the function.

#[allow(dead_code)]
mod common;

use common::{Bench, Map};
use pretend_emit::{emit, Options};
use pretend_ssa::{check::check, text::parse, Func};

/// Stores two values at a calculated address, calls a function and loads them again. `way` makes v4
/// from v2, which is `at` bytes below the entry.
fn function(map: Map, at: u64, low: u64, way: &str) -> Func {
    let long = map.bits == 64;
    let (params, keeps) = match (long, map.windows) {
        (true, true) => ("rcx: WORD, rdx: WORD", "f0e8 ffc0"),
        (true, false) => ("rdi: WORD, rsi: WORD", "f028 0"),
        _ => ("stack+4: WORD, stack+8: WORD", "e8 0"),
    };
    let (code, callee) = (map.code(), map.callee(1));
    let text = format!(
        "func {code:#x} {} low
abi ({params}) -> (rax: WORD) keeps {keeps}
low -{low:#x}
b0(v0: WORD, v1: WORD) @{code:#x}
  v2: WORD = stack -{at:#x}
  v3: WORD = con ROUND
  v6: WORD = con 0x38
  v7: WORD = and v1 v6
  {way}
  v5: WORD = store v4 v0
  v8: WORD = add v4 v7
  v9: WORD = store v8 v1
  v10 = call code {callee:#x} sp -{low:#x} () -> () keeps {keeps} reads writes state @{code:#x}
  v11: WORD = load v4
  v12: WORD = load v8
  v13: WORD = add v11 v12
  ret v13
",
        map.bits
    );
    let text = text.replace("WORD", if long { "i64" } else { "i32" });
    let f = parse(&text.replace("ROUND", if long { "0xffffffffffffffc0" } else { "0xffffffc0" })).unwrap();
    assert_eq!(check(&f), Vec::<String>::new(), "{text}");
    f
}

const WAYS: [&str; 6] = [
    "v4: WORD = and v2 v3",
    "v20: WORD = con 0x6\nv21: WORD = shr v2 v20\nv4: WORD = shl v21 v20",
    "v4: WORD = sub v2 v7",
    "v20: WORD = sub v7 v6\nv4: WORD = add v2 v20",
    "jump b1(v2)\nb1(v20: WORD) @0x1000\nv4: WORD = and v20 v3",
    "v20: WORD = stack -0x10\nv21: WORD = store v20 v2\nv22: WORD = load v20\nv4: WORD = and v22 v3",
];

#[test]
fn calculated_addresses_stay_in_the_frame() {
    for (bits, windows) in [(64, true), (64, false), (32, true), (32, false)] {
        let mut bench = Bench::new(bits, windows);
        let home = if bits == 64 && windows { 0x20 } else { 0 };
        for way in WAYS {
            for at in (0x90..0xd0).step_by(bits as usize / 8) {
                let f = function(bench.map, at, at + 0x40 + home, way);
                for seed in 0..4 {
                    let r = bench.compare(&f, seed, &[]);
                    assert!(matches!(r, Ok(true)), "{bits} {windows} {at:#x} {way} {r:?}")
                }
            }
        }
    }
}

/// Code that aligns its stack has no constant distance for its lowest address.
#[test]
fn an_aligned_stack_stays_in_the_frame() {
    for (bits, windows) in [(64, true), (64, false), (32, true), (32, false)] {
        let mut bench = Bench::new(bits, windows);
        for at in (0x90..0xd0).step_by(bits as usize / 8) {
            let mut f = function(bench.map, at, at + 0x60, WAYS[0]);
            f.low = 0;
            for seed in 0..4 {
                let r = bench.compare(&f, seed, &[]);
                assert!(matches!(r, Ok(true)), "{bits} {windows} {at:#x} {r:?}")
            }
        }
    }
}

/// Without a calculation the frame has only what is used.
#[test]
fn constant_distances_need_no_more() {
    for bits in [64, 32] {
        let map = Map::new(bits, true);
        let size = |low| {
            let f = function(map, 0x90, low, "v4: WORD = add v2 v6");
            let mut f = pretend_ssa::text::print(&f);
            f = f.replace(" = add v4 v7", " = add v4 v6");
            emit(&parse(&f).unwrap(), &Options { windows: true, base: map.image }).unwrap().frame
        };
        assert_eq!(size(0xa0), size(0x400))
    }
}
