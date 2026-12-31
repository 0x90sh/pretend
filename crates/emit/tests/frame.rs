//! How a function takes its stack and gives it back: the pages of Windows, the way to the caller from
//! every instruction, and what calls find below the frame.

#[allow(dead_code)]
mod common;

use common::{get, listing, machine, place, set, Bench, Map, FLAGS};
use iced_x86::{Code, Decoder, DecoderOptions, Register};
use pretend_bare::{End, Machine};
use pretend_emit::{emit, Emitted, Options};
use pretend_ssa::{check::check, eval::word, text::parse, Func, Spot};

const KEPT: [u8; 8] = [3, 5, 6, 7, 12, 13, 14, 15];

fn func(text: &str) -> Func {
    let f = parse(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert_eq!(check(&f), Vec::<String>::new(), "{text}");
    f
}

fn code(f: &Func, map: Map) -> Emitted {
    emit(f, &Options { windows: map.windows, base: map.image }).unwrap()
}

fn read(m: &Machine, at: u64, bytes: usize) -> u64 {
    let mut b = [0; 8];
    m.read(at, &mut b[..bytes]).unwrap();
    u64::from_le_bytes(b)
}

/// Passes the address of a local variable of this size on and does not use it before.
fn large(map: Map, size: u64, flags: bool, args: &str) -> Func {
    let (word, param, keeps) =
        if map.bits == 64 { ("i64", "rcx: i64", "f0e8 ffc0") } else { ("i32", "stack+4: i32", "e8 0") };
    let (more, value, result) = if flags { (", flags: i32", ", v9: i32", " v9") } else { ("", "", "") };
    let (at, callee, sp) = (map.code(), map.callee(0), size + 0x28);
    func(&format!(
        "func {at:#x} {} large
abi ({param}{more}) -> (rax: {word}{more}) keeps {keeps}
b0(v0: {word}{value}) @{at:#x}
  v1: {word} = stack -{size:#x}
  v2: f64 = real 0x3ff0000000000000
  v3 = call code {callee:#x} sp -{sp:#x} ({args}) -> () keeps {keeps} reads writes state @{at:#x}
  v4: {word} = load v1
  v5: {word} = add v4 v0
  ret v5{result}
",
        map.bits
    ))
}

/// Runs such a function with nothing but the page of its return address on the stack. Only the page
/// below the last one may be used, as Windows adds them one after the other.
fn in_order(m: &mut Machine, map: Map, f: &Func, start: u64, flags: u64) {
    let e = code(f, map);
    let (bits, bytes) = (map.bits, map.word() as usize);
    let pc = if bits == 64 { "rip" } else { "eip" };
    let show = |at: u64| format!("{bits} {start:#x} at {:#x}\n{}", at - map.code(), listing(&e, map.code(), map));
    m.write(map.code(), &place(&e, map.code(), map.image)).unwrap();
    let top = (map.stack & !0xfff) + start;
    let count = if bits == 64 { 16 } else { 8 };
    let first: Vec<u64> = (0..count).map(|n| if n == 4 { top } else { 0x101_0101 * (n + 1) }).collect();
    (0..count as u8).for_each(|n| set(m, bits, Spot::Reg(n), &word(first[n as usize])));
    set(m, bits, Spot::Flags, &word(flags));
    let given = first[1];
    m.write(top + bytes as u64, &given.to_le_bytes()[..bytes]).unwrap();
    m.write(top, &map.back().to_le_bytes()[..bytes]).unwrap();
    let mut low = top & !0xfff;
    m.unmap(map.bottom(), low - map.bottom()).unwrap();
    let mut from = map.code();
    loop {
        let end = m.run(from, &[map.back(), map.callee(0)], 100_000);
        from = m.reg(pc).unwrap();
        match end {
            End::Address if from == map.back() => break,
            End::Address => {
                let sp = get(m, bits, Spot::Reg(4))[0];
                let local = if bits == 64 { get(m, 64, Spot::Reg(1))[0] } else { read(m, sp + 4, 4) };
                assert!(local > sp && local < top);
                while local < low {
                    low -= 0x1000;
                    m.map(low, 0x1000, 3).unwrap()
                }
                m.write(local, &0x1111u64.to_le_bytes()[..bytes]).unwrap();
                from = read(m, sp, bytes);
                set(m, bits, Spot::Reg(4), &word(sp + bytes as u64))
            }
            End::Memory { at, .. } => {
                assert_eq!(at & !0xfff, low - 0x1000, "{}", show(from));
                low -= 0x1000;
                m.map(low, 0x1000, 3).unwrap()
            }
            end => panic!("{end:?} {}", show(from)),
        }
    }
    m.map(map.bottom(), low - map.bottom(), 3).unwrap();
    assert_eq!(get(m, bits, Spot::Reg(0))[0], given + 0x1111, "{}", show(from));
    if f.abi.rets.len() > 1 {
        assert_eq!(get(m, bits, Spot::Flags)[0], flags, "{}", show(from))
    }
    for n in (0..count).filter(|n| *n != 4) {
        let same = get(m, bits, Spot::Reg(n as u8))[0] == first[n as usize];
        assert!(same || e.changes.has(Spot::Reg(n as u8)), "register {n} {}", show(from))
    }
}

#[test]
fn a_large_frame_uses_its_pages_in_order() {
    for bits in [64, 32] {
        let map = Map::new(bits, true);
        let mut m = machine(map);
        let (sizes, starts, args) = match bits {
            64 => ((0x8f80..=0x9060).step_by(0x10), [0x8, 0x18, 0x38, 0x808, 0xff8], "rcx: v1"),
            _ => ((0x8ff0..=0x9010).step_by(4), [0, 4, 8, 0x800, 0xffc], "stack+4: v1"),
        };
        for size in sizes.chain([0x1000, 0x3000, 0x4_0000]) {
            let f = [false, true].map(|flags| large(map, size, flags, args));
            for start in starts {
                in_order(&mut m, map, &f[0], start, FLAGS);
                in_order(&mut m, map, &f[1], start, 0);
                in_order(&mut m, map, &f[1], start, FLAGS)
            }
        }
    }
}

/// The frame is less than a page, but not together with the arguments below it.
#[test]
fn arguments_below_the_frame_use_its_pages_in_order() {
    let map = Map::new(32, true);
    let mut m = machine(map);
    for args in ["stack+4: v1, stack+8: v2", "stack+4: v1, stack+12292: v0"] {
        for size in (0xfe0..=0x1008).step_by(4) {
            let f = large(map, size, false, args);
            for start in [0, 4, 8, 0x800, 0xffc] {
                in_order(&mut m, map, &f, start, 0)
            }
        }
    }
}

/// The registers at the entry, if the rest of the function is an end as 64-bit Windows knows it: one
/// `add` to the stack pointer or `lea` from the frame register, then `pop`, then a return or a jump
/// that leaves the function.
fn from_the_end(m: &Machine, e: &Emitted, at: u64, mut r: [u64; 16]) -> Option<[u64; 16]> {
    let from = Map::new(64, true).code();
    let pointer = e.unwind[3] as usize & 15;
    let mut b = vec![0; e.data as usize - at as usize];
    m.read(from + at, &mut b).unwrap();
    let mut d = Decoder::with_ip(64, &b, from + at, DecoderOptions::NONE);
    let mut i = d.decode();
    if i.op0_register() == Register::RSP {
        let is_frame = pointer != 0 && i.memory_base().number() == pointer && i.memory_index() == Register::None;
        r[4] = match i.code() {
            Code::Add_rm64_imm8 | Code::Add_rm64_imm32 => r[4].wrapping_add(i.immediate(1)),
            Code::Lea_r64_m if is_frame => r[pointer].wrapping_add(i.memory_displacement64()),
            _ => return None,
        };
        i = d.decode()
    }
    while i.code() == Code::Pop_r64 {
        r[i.op0_register().number()] = read(m, r[4], 8);
        r[4] += 8;
        i = d.decode()
    }
    let ends = match i.code() {
        Code::Retnq => true,
        Code::Jmp_rel8_64 | Code::Jmp_rel32_64 => !(from..from + e.data as u64).contains(&i.near_branch_target()),
        // through a register only with the prefix for 64 bits
        Code::Jmp_rm64 => i.is_ip_rel_memory_operand() || b[(i.ip() - from - at) as usize] & 0xf8 == 0x48,
        _ => false,
    };
    ends.then_some(r)
}

/// The registers at the entry by the steps of the prologue that are done.
fn from_the_steps(m: &Machine, e: &Emitted, at: u64, mut r: [u64; 16]) -> [u64; 16] {
    let codes: Vec<u16> = e.unwind[4..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let (mut steps, mut i) = (vec![], 0);
    while i < e.unwind[2] as usize {
        let (op, n) = (codes[i] >> 8 & 15, codes[i] >> 12);
        let next = |k: usize| codes[i + k] as u64;
        let (len, value) = match (op, n) {
            (0 | 2 | 3, _) => (1, 0),
            (1, 0) | (4, _) => (2, next(1) * 8),
            (8, _) => (2, 0),
            (1 | 5 | 9, _) => (3, next(1) | next(2) << 16),
            _ => panic!("unwind code {op}"),
        };
        if (codes[i] & 0xff) as u64 <= at {
            steps.push((op, n as usize, value))
        }
        i += len
    }
    let frame = if steps.iter().any(|s| s.0 == 3) { r[e.unwind[3] as usize & 15] } else { r[4] };
    for (op, n, value) in steps {
        match op {
            0 => {
                r[n] = read(m, r[4], 8);
                r[4] += 8
            }
            1 => r[4] += value,
            2 => r[4] += 8 * n as u64 + 8,
            3 => r[4] = frame,
            4 | 5 => r[n] = read(m, frame + value, 8),
            _ => {}
        }
    }
    r
}

/// A machine at the start of a function, with these registers and other numbers in the rest.
fn ready(map: Map, e: &Emitted, given: &[(u8, u64)]) -> Machine {
    let mut m = machine(map);
    m.write(map.code(), &place(e, map.code(), map.image)).unwrap();
    m.write(map.stack, &map.back().to_le_bytes()).unwrap();
    m.write(map.data(), &map.callee(9).to_le_bytes()).unwrap();
    (0..16).for_each(|n| set(&mut m, 64, Spot::Reg(n), &word(0x101_0101 * (n as u64 + 1))));
    given.iter().for_each(|(n, v)| set(&mut m, 64, Spot::Reg(*n), &word(*v)));
    set(&mut m, 64, Spot::Reg(4), &word(map.stack));
    m
}

fn all(m: &mut Machine) -> [u64; 16] {
    std::array::from_fn(|n| get(m, 64, Spot::Reg(n as u8))[0])
}

/// Runs a function one instruction at a time and looks for its caller before each one.
fn is_found(f: &Func, given: &[(u8, u64)]) {
    let map = Map::new(64, true);
    let e = code(f, map);
    let mut m = ready(map, &e, given);
    let first = all(&mut m);
    m.set_reg("rip", map.code()).unwrap();
    let mut pushed = false;
    for _ in 0..10_000 {
        let pc = m.reg("rip").unwrap();
        let r = all(&mut m);
        let is_same = |r: &[u64; 16]| KEPT.iter().all(|n| r[*n as usize] == first[*n as usize]);
        if pc == map.back() || pc == map.callee(9) {
            assert!(is_same(&r) && r[4] == map.stack + 8 * (pc == map.back()) as u64);
            return;
        }
        if pc == map.callee(0) {
            set(&mut m, 64, Spot::Reg(4), &word(r[4] + 8));
            m.set_reg("rip", read(&m, r[4], 8)).unwrap();
            continue;
        }
        let at = pc - map.code();
        // between `pushfq` and `pop` the stack pointer is another one for a moment
        if !pushed {
            let end = if at >= e.unwind[1] as u64 { from_the_end(&m, &e, at, r) } else { None };
            let old = end.unwrap_or_else(|| from_the_steps(&m, &e, at, r));
            let ok = old[4] == map.stack && is_same(&old);
            assert!(ok, "no caller at {at:#x}, stack {:#x}\n{}", old[4], listing(&e, map.code(), map))
        }
        pushed = read(&m, pc, 1) == 0x9c;
        assert_eq!(m.step(), End::Count)
    }
    panic!("the function does not end")
}

/// New memory below a stack that has to stay as it is, so that all registers are saved with moves.
fn grown(size: u64, flags: bool) -> Func {
    let (more, value) = if flags { (", flags: i32", " v11") } else { ("", "") };
    func(&format!(
        "func 0x140001000 64 grown
abi (rcx: i64, rdx: i64) -> (rax: i64{more}) keeps f0e8 ffc0
b0(v0: i64, v1: i64) @0x140001000
  v2: i64 = alloc v1
  v3: i64 = store v2 v0
  v4: i64 = stack -{size:#x}
  v5: i64 = con 0x7
  v6: i64 = and v1 v5
  v7: i64 = add v4 v6
  v8: i64 = store v7 v0
  v9: i64 = load v7
  v10: i64 = add v9 v1
  v11: i32 = trunc v0
  ret v10{value}
"
    ))
}

const LEAVES: &str = "func 0x140001000 64 leaves
abi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64) @0x140001000
  v1: i64 = load v0
  v2 = call code 0x140006000 sp -0x28 (rcx: v1) -> () keeps f0e8 ffc0 reads writes state @0x140001000
  tail value v1 sp 0x0 (rcx: v0) -> (rax: i64) keeps f0e8 ffc0 reads writes state
";

#[test]
fn every_instruction_leads_to_the_caller() {
    let map = Map::new(64, true);
    for flags in [false, true] {
        for size in (0x40..=0x60).step_by(0x10).chain([0x2000, 0x8fd0]) {
            is_found(&large(map, size, flags, "rcx: v1"), &[])
        }
        for size in (0x10..=0xa0).step_by(0x10) {
            is_found(&grown(size, flags), &[(1, 0x1234), (2, 0x2340)])
        }
    }
    is_found(&func(LEAVES), &[(1, map.data())])
}

/// Runs a function that changes this register for its frame and gives the result.
fn is_listed(f: &Func, given: &[(u8, u64)], own: u8) -> u64 {
    let map = Map::new(64, true);
    let e = code(f, map);
    let mut m = ready(map, &e, given);
    let first = all(&mut m);
    assert_eq!(m.run(map.code(), &[map.back()], 10_000), End::Address);
    let last = all(&mut m);
    let changed: Vec<u8> = (0..16).filter(|n| *n != 4 && last[*n as usize] != first[*n as usize]).collect();
    assert!(changed.contains(&own), "{changed:?}\n{}", listing(&e, map.code(), map));
    assert!(changed.iter().all(|n| e.changes.has(Spot::Reg(*n))), "{changed:?} {:?}", e.changes);
    last[0]
}

/// Every register that an ordinary call does not keep, but the arguments, is free for the pages.
#[test]
fn the_register_for_the_pages_is_listed() {
    for flags in ["", ", flags: i32"] {
        let f = func(&format!(
            "func 0x140001000 64 leaf
abi (rax: i64, rcx: i64{flags}) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64{}) @0x140001000
  v2: i64 = stack -0x9000
  v3: i64 = con 0xff8
  v4: i64 = and v1 v3
  v5: i64 = add v2 v4
  v6: i64 = store v5 v0
  v7: i64 = load v5
  v8: i64 = add v7 v0
  ret v8
",
            flags.replace("flags", "v9")
        ));
        assert_eq!(is_listed(&f, &[(0, 0x1234)], 10), 0x2468)
    }
}

/// A convention that keeps nothing lets the frame have its register without saving it.
#[test]
fn the_register_of_the_frame_is_listed() {
    let mut f = grown(0x20, false);
    f.abi.keeps = Default::default();
    assert_eq!(is_listed(&f, &[(1, 0x1234), (2, 0x2340)], 5), 0x1234 + 0x2340)
}

/// Shifts of 64 bits by halves end where two ways meet, and only one of them sets the flags for the
/// half that is compared.
#[test]
fn a_half_of_a_shift_is_compared_with_zero() {
    let mut bench = Bench::new(32, true);
    let high = "v12: i64 = shr v11 v5\n  v13: i32 = trunc v12";
    for (op, half) in [("shl", "v13: i32 = trunc v11"), ("shr", high), ("sar", high), ("shl", high)] {
        let f = func(&format!(
            "func 0x401000 32 half
abi (stack+4: i32, stack+8: i32, stack+12: i32) -> (rax: i32) keeps e8 0
b0(v0: i32, v1: i32, v2: i32) @0x401000
  v3: i64 = zext v0
  v4: i64 = zext v1
  v5: i64 = con 0x20
  v6: i64 = shl v4 v5
  v7: i64 = or v3 v6
  v8: i32 = con 0x3f
  v9: i32 = and v2 v8
  v10: i64 = zext v9
  v11: i64 = {op} v7 v10
  {half}
  v14: i32 = con 0x0
  v15: i1 = eq v13 v14
  if v15 b1() b2()
b1() @0x401010
  v16: i32 = con 0x1
  ret v16
b2() @0x401020
  v17: i32 = con 0x2
  ret v17
"
        ));
        for seed in 0..16 {
            let r = bench.compare(&f, seed, &[]);
            assert!(matches!(r, Ok(true)), "{op} {seed} {r:?}")
        }
    }
}
