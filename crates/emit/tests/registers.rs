//! Registers that only AVX-512 has: values in them across calls, and what callers rely on.

#[allow(dead_code)]
mod common;

use common::{get, listing, machine, place, set, Bench, Map};
use iced_x86::{Code, Encoder, Instruction, Register};
use pretend_bare::End;
use pretend_emit::{emit, Emitted, Options};
use pretend_ssa::eval::{word, W};
use pretend_ssa::{check::check, text::parse, Func, RegSet, Spot};

const BITS: u32 = 64;

fn function(text: &str) -> Func {
    let f = parse(text).unwrap();
    assert_eq!(check(&f), Vec::<String>::new(), "{text}");
    f
}

fn made(f: &Func) -> Result<Emitted, String> {
    emit(f, &Options { windows: false, base: Map::new(BITS, false).image })
}

/// Holds a value in zmm17 and one in k3 around a call, which leaves these registers alone.
fn around(keeps: &str) -> Func {
    function(&format!(
        "func 0x140001000 64 around
abi (xmm17: v512, k3: i64) -> (xmm17: v512, k3: i64, rax: i64) keeps f028 0
level avx512
b0(v0: v512, v1: i64) @0x140001000
  v2 = call code 0x140006010 sp -0x8 () -> (rax: i64) keeps f028 {keeps} reads writes
  v3: i64 = get 0 v2
  ret v0 v1 v3
"
    ))
}

/// Runs the code with these bytes as the called function. Returns the results in zmm17, k3 and rax.
fn run(e: &Emitted, callee: &[u8], first: &W) -> [W; 3] {
    let map = Map::new(BITS, false);
    let mut m = machine(map);
    m.cpu().profile.avx512 = true;
    m.write(map.code(), &place(e, map.code(), map.image)).unwrap();
    m.write(map.callee(1), callee).unwrap();
    m.write(map.stack, &map.back().to_le_bytes()).unwrap();
    set(&mut m, BITS, Spot::Reg(4), &word(map.stack));
    set(&mut m, BITS, Spot::Vec(17), first);
    set(&mut m, BITS, Spot::Mask(3), &word(0x1234));
    let end = m.run(map.code(), &[map.back()], 1000);
    assert!(end == End::Address, "{end:?}\n{}", listing(e, map.code(), map));
    [Spot::Vec(17), Spot::Mask(3), Spot::Reg(0)].map(|s| get(&mut m, BITS, s))
}

#[test]
fn values_stay_in_registers_that_a_called_function_leaves_alone() {
    let first: W = std::array::from_fn(|i| 0x1111 * (i as u64 + 1));
    let leaves = [0xb8, 7, 0, 0, 0, 0xc3];
    let mut destroys = vec![];
    for i in [
        Instruction::with3(Code::EVEX_Vpxord_zmm_k1z_zmm_zmmm512b32, Register::ZMM17, Register::ZMM17, Register::ZMM17),
        Instruction::with3(Code::VEX_Kxorq_kr_kr_kr, Register::K3, Register::K3, Register::K3),
    ] {
        let mut e = Encoder::new(BITS);
        e.encode(&i.unwrap(), 0).unwrap();
        destroys.extend(e.take_buffer())
    }
    destroys.extend(leaves);
    for (keeps, callee, stays) in [("ffff0000 masks fe", &leaves[..], true), ("0", &destroys[..], false)] {
        let e = made(&around(keeps)).unwrap();
        let s = listing(&e, Map::new(BITS, false).code(), Map::new(BITS, false));
        let on_stack = s.lines().any(|l| l.contains("zmm") && l.contains("[rsp"));
        assert_eq!(on_stack, !stays, "{keeps}\n{s}");
        assert_eq!(run(&e, callee, &first), [first, word(0x1234), word(7)], "{keeps}\n{s}")
    }
}

/// Twenty vectors that are all needed at the same time.
fn many(keeps: &str) -> Func {
    let mut text = format!("func 0x140001000 64 many\nabi () -> (xmm0: v512) keeps f028 {keeps}\nlevel avx512\n");
    text += "b0() @0x140001000\n  v0: i64 = image 0x140008000\n";
    for i in 1..=20 {
        let v = 10 * i;
        text += &format!("  v{v}: i64 = con {:#x}\n  v{}: i64 = add v0 v{v}\n", 64 * i, v + 1);
        text += &format!("  v{}: v512 = load v{}\n", v + 2, v + 1)
    }
    let mut last = 12;
    for (from, op) in [(300, "xor"), (400, "each.i32.add")] {
        for i in 1..=20 {
            text += &format!("  v{}: v512 = {op} v{last} v{}\n", from + i, 10 * i + 2);
            last = from + i
        }
    }
    function(&(text + &format!("  ret v{last}\n")))
}

#[test]
fn a_function_leaves_registers_alone_that_its_callers_use() {
    let mut bench = Bench::new(BITS, false);
    let high = RegSet::new(0, 0xffff_0000);
    for (keeps, uses) in [("0", true), ("ffff0000 masks fe", false)] {
        let f = many(keeps);
        assert_eq!(!made(&f).unwrap().changes.both(high).is_empty(), uses, "{keeps}");
        for seed in 0..4 {
            let r = bench.compare(&f, seed, &[]);
            assert!(matches!(r, Ok(true)), "{keeps} {r:?}")
        }
    }
}

/// A function that does not know the registers itself passes on what the called one does to them.
#[test]
fn calls_change_registers_that_no_convention_keeps() {
    for level in ["", "level avx512\n"] {
        let of = |keeps: &str, inner: &str| {
            made(&function(&format!(
                "func 0x140001000 64 calls\nabi () -> (rax: i64) keeps f028 {keeps}\n{level}b0() @0x140001000\n  \
                 v0 = call code 0x140006010 sp -0x8 () -> (rax: i64) keeps f028 {inner} reads writes\n  \
                 v1: i64 = get 0 v0\n  ret v1\n"
            )))
        };
        let all = [Spot::Vec(16), Spot::Vec(31), Spot::Mask(0), Spot::Mask(3)];
        let changes = of("0", "0").unwrap().changes;
        assert!(all.iter().all(|s| changes.has(*s)), "{level}{changes:?}");
        let changes = of("0", "ffff0000 masks ff").unwrap().changes;
        assert!(!all.iter().any(|s| changes.has(*s)), "{level}{changes:?}");
        for keeps in ["0 masks 8", "0 masks 1", "10000"] {
            assert!(of(keeps, keeps).is_ok(), "{level}{keeps}");
            let e = of(keeps, "0").unwrap_err();
            assert!(e.contains("has to keep"), "{level}{keeps}: {e}")
        }
    }
}

#[test]
fn results_in_these_registers_count_as_changes() {
    let f = function(
        "func 0x140001000 64 gives
abi (rdi: i64) -> (k0: i64, k2: i64, xmm20: v128) keeps f028 100000 masks 5
level avx512
b0(v0: i64) @0x140001000
  v1: i64 = add v0 v0
  v2: v128 = splat v0
  ret v1 v0 v2
",
    );
    let changes = made(&f).unwrap().changes;
    for s in [Spot::Mask(0), Spot::Mask(2), Spot::Vec(20)] {
        assert!(changes.has(s), "{s} {changes:?}")
    }
    let r = Bench::new(BITS, false).compare(&f, 1, &[]);
    assert!(matches!(r, Ok(true)), "{r:?}")
}
