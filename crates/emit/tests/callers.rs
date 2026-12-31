//! Every instruction of a function for Linux tells where its caller is, also at the ends in the middle
//! of the code and while arguments of a call are on the stack.

#[allow(dead_code)]
mod common;

use common::{get, listing, machine, place, set, Map, FLAGS};
use pretend_bare::{End, Machine};
use pretend_emit::{emit, Emitted, Options};
use pretend_ssa::{check::check, eval::word, text::parse, Func, Spot};

/// Bytes of one step.
const STEP: usize = 10;

fn func(map: Map, text: &str) -> Func {
    let (ty, keeps) = if map.bits == 64 { ("i64", "f028 0") } else { ("i32", "e8 0") };
    let params = if map.bits == 64 { ("rdi", "rsi") } else { ("stack+4", "stack+8") };
    let text = text.replace("WORD", ty).replace("KEEPS", keeps).replace("FIRST", params.0).replace("SECOND", params.1);
    let text = text.replace("BITS", &map.bits.to_string()).replace("CODE", &format!("{:#x}", map.code()));
    let text = text.replace("CALLEE", &format!("{:#x}", map.callee(0)));
    let f = parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert_eq!(check(&f), Vec::<String>::new(), "{text}");
    f
}

fn read(m: &Machine, at: u64, bytes: u64) -> u64 {
    let mut b = [0; 8];
    m.read(at, &mut b[..bytes as usize]).unwrap();
    u64::from_le_bytes(b)
}

fn half(s: &[u8], k: usize) -> u64 {
    u32::from_le_bytes([s[k], s[k + 1], s[k + 2], s[k + 3]]) as u64
}

/// The registers of the caller after the return, and the address that the function returns to.
fn caller(e: &Emitted, m: &Machine, at: u64, mut r: [u64; 16], word: u64) -> ([u64; 16], u64) {
    let (mut base, mut far, mut saved) = (4, word, [0; 16]);
    for s in e.unwind.chunks(STEP).take_while(|s| half(s, 0) <= at) {
        let (reg, n) = (s[5] as usize, half(s, 6));
        match s[4] {
            0 => (base, far) = (reg, n),
            1 => saved[reg] = n,
            2 => saved[reg] = 0,
            kind => panic!("step {kind}"),
        }
    }
    let top = r[base] + far;
    r[4] = top;
    for n in (0..16).filter(|n| saved[*n] != 0) {
        r[n] = read(m, top - saved[n], word)
    }
    (r, read(m, top - word, word))
}

/// Runs a function one instruction at a time and looks for its caller before each one, and in the
/// function that it calls, which removes this many bytes more than its return address.
fn is_found(map: Map, text: &str, given: [u64; 2], pops: u64) -> Emitted {
    let (bits, word_size) = (map.bits, map.word());
    let e = emit(&func(map, text), &Options { windows: false, base: map.image }).unwrap();
    assert!(!e.unwind.is_empty() && e.unwind.len().is_multiple_of(STEP));
    let show = |at: u64| format!("{bits} at {at:#x}\n{}", listing(&e, map.code(), map));
    let (pc, count) = if bits == 64 { ("rip", 16) } else { ("eip", 8) };
    let kept: &[usize] = if bits == 64 { &[3, 5, 12, 13, 14, 15] } else { &[3, 5, 6, 7] };

    let mut m = machine(map);
    m.write(map.code(), &place(&e, map.code(), map.image)).unwrap();
    for (k, v) in [map.back(), given[0], given[1]].into_iter().enumerate() {
        m.write(map.stack + k as u64 * word_size, &v.to_le_bytes()[..word_size as usize]).unwrap()
    }
    let first: [u64; 16] = std::array::from_fn(|n| match n {
        4 => map.stack,
        6 if bits == 64 => given[1],
        7 if bits == 64 => given[0],
        n => 0x101_0101 * (n as u64 + 1),
    });
    (0..count).for_each(|n| set(&mut m, bits, Spot::Reg(n), &word(first[n as usize])));
    set(&mut m, bits, Spot::Flags, &word(FLAGS));
    m.set_reg(pc, map.code()).unwrap();
    for _ in 0..20_000 {
        let at = m.reg(pc).unwrap();
        let mut r: [u64; 16] =
            std::array::from_fn(|n| if n < count as usize { get(&mut m, bits, Spot::Reg(n as u8))[0] } else { 0 });
        if at == map.back() || at == map.callee(9) {
            assert_eq!(r[4], map.stack + word_size * (at == map.back()) as u64);
            return e;
        }
        let returns = (at == map.callee(0)).then(|| read(&m, r[4], word_size));
        // the address behind the call can belong to the next block
        let inside = returns.map_or(at, |a| a - 1) - map.code();
        r[4] += if returns.is_some() { word_size } else { 0 };
        let (old, to) = caller(&e, &m, inside, r, word_size);
        let ok = to == map.back() && old[4] == map.stack + word_size && kept.iter().all(|n| old[*n] == first[*n]);
        assert!(ok, "{to:#x} {old:x?} {}", show(inside));
        match returns {
            Some(to) => {
                set(&mut m, bits, Spot::Reg(4), &word(r[4] + pops));
                set(&mut m, bits, Spot::Reg(0), &word(0x11));
                m.set_reg(pc, to).unwrap()
            }
            None => assert_eq!(m.step(), End::Count, "{}", show(inside)),
        }
    }
    panic!("the function does not end")
}

fn systems() -> [Map; 2] {
    [64, 32].map(|bits| Map::new(bits, false))
}

/// Ends in the middle and at the end, with code behind them that has the whole frame.
const ENDS: &str = "func CODE BITS ends
abi (FIRST: WORD, SECOND: WORD) -> (rax: WORD) keeps KEEPS
b0(v0: WORD, v1: WORD) @CODE
  v2: WORD = con 0x0
  v3: i1 = eq v0 v2
  if v3 b1() b2()
b1() @CODE
  v4: WORD = add v1 v1
  ret v4
b2() @CODE
  v5 = call code CALLEE sp -0x18 (FIRST: v1) -> (rax: WORD) keeps KEEPS reads writes state @CODE
  v6: WORD = get 0 v5
  v7: WORD = add v6 v0
  v8: i1 = ult v7 v1
  if v8 b3() b4()
b3() @CODE
  v9 = call code CALLEE sp -0x18 (FIRST: v7) -> (rax: WORD) keeps KEEPS reads writes state @CODE
  v10: WORD = get 0 v9
  v11: WORD = add v10 v1
  ret v11
b4() @CODE
  v12: WORD = sub v7 v1
  ret v12
";

#[test]
fn ends_in_the_middle_do_not_change_the_code_behind_them() {
    for map in systems() {
        for given in [[0, 5], [3, 5], [3, 0x100]] {
            let e = is_found(map, ENDS, given, 0);
            // a frame that two ends remove is there again behind the first one
            let bases = e.unwind.chunks(STEP).filter(|s| s[4] == 0).count();
            assert!(bases > 4, "{:x?}", e.unwind)
        }
    }
}

/// Memory whose size is only known at run time, with registers that are pushed, or saved with moves
/// because the original stack has to stay where it is. The flags are a result in one of them.
#[test]
fn a_frame_that_grows_is_found_through_its_register() {
    let pushed = "func CODE BITS grown
abi (FIRST: WORD, SECOND: WORD) -> (rax: WORD) keeps KEEPS
b0(v0: WORD, v1: WORD) @CODE
  v2: WORD = alloc v1
  v3: WORD = store v2 v0
  v4 = call code CALLEE sp -0x18 (FIRST: v2) -> (rax: WORD) keeps KEEPS reads writes state @CODE
  v5: WORD = get 0 v4
  v6: WORD = add v5 v1
  ret v6
";
    let moved = "func CODE BITS moved
abi (FIRST: WORD, SECOND: WORD) -> (rax: WORDMORE) keeps KEEPS
b0(v0: WORD, v1: WORD) @CODE
  v2: WORD = alloc v1
  v3: WORD = store v2 v0
  v4: WORD = stack -0x40
  v5: WORD = con 0x7
  v6: WORD = and v1 v5
  v7: WORD = add v4 v6
  v8: WORD = store v7 v0
  v9: WORD = load v7
  v10: WORD = add v9 v1
  v11: i32 = con 0x1
  ret v10VALUE
";
    for map in systems() {
        is_found(map, pushed, [0x1234, 0x40], 0);
        for (more, value) in [("", ""), (", flags: i32", " v11")] {
            is_found(map, &moved.replace("MORE", more).replace("VALUE", value), [0x1234, 0x40], 0);
        }
    }
}

#[test]
fn a_jump_at_the_end_has_the_stack_of_the_caller() {
    let map = Map::new(64, false);
    let text = "func CODE BITS leaves
abi (FIRST: WORD) -> (rax: WORD) keeps KEEPS
b0(v0: WORD) @CODE
  v1 = call code CALLEE sp -0x18 (FIRST: v0) -> () keeps KEEPS reads writes state @CODE
  tail code TARGET sp 0x0 (FIRST: v0) -> (rax: WORD) keeps KEEPS reads writes state
";
    is_found(map, &text.replace("TARGET", &format!("{:#x}", map.callee(9))), [3, 5], 0);
}

/// Pushed arguments that the callee removes, a callee that leaves the stack pointer anywhere, and a
/// division that saves registers for a moment.
#[test]
fn arguments_and_registers_that_are_pushed_for_a_moment_count() {
    let call = "func CODE BITS pushes
abi (FIRST: WORD, SECOND: WORD) -> (rax: WORD) keeps KEEPS
b0(v0: WORD, v1: WORD) @CODE
  v2: WORD = stack AT
  v3: WORD = store v2 v0
  v4 = call code CALLEE sp -0x18 (ARGS) -> (rax: WORD) keeps KEEPS EXTRA reads writes state @CODE
  v5: WORD = get 0 v4
  v6: WORD = add v5 v1
  ret v6
";
    let map = Map::new(32, false);
    // with an address where the callee looks for arguments, the stack pointer has to be the original one
    let both = "stack+4: v0, stack+8: v1";
    for (args, at, extra, pops) in [
        (both, "-0x8", "", 0),
        (both, "-0x8", "pops 8", 8),
        ("stack+4: v0, stack+12: v1", "-0x8", "pops 12", 12),
        (both, "-0x8", "pops 8 more", 8),
        ("", "-0x8", "loose", 12),
        ("", "-0x18", "loose more", 12),
    ] {
        is_found(map, &call.replace("ARGS", args).replace("AT", at).replace("EXTRA", extra), [3, 5], pops);
    }

    let divide = "func CODE BITS divide
abi (FIRST: WORD, SECOND: WORD) -> (rax: WORD) keeps KEEPS
b0(v0: WORD, v1: WORD) @CODE
  v2: i64 = zext v0
  v3: i64 = zext v1
  v4: i64 = con 0x20
  v5: i64 = shl v2 v4
  v6: i64 = or v5 v3
  v7: i64 = shl v3 v4
  v8: i64 = or v7 v2
  v9: i64 = divu v6 v8
  v10: i32 = trunc v9
  ret v10
";
    for given in [[0x1234, 0x77], [0x8000_0001, 0x7fff_ffff]] {
        let e = is_found(map, divide, given, 0);
        assert!(listing(&e, map.code(), map).contains("rcr"))
    }
}
