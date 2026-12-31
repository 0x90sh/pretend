//! Vector instructions that stay as they are, between values that take all registers.

mod common;

use common::{Bench, Random};
use iced_x86::{Code, Decoder, Encoder, EncodingKind, Instruction, MemoryOperand, OpKind, Register};
use pretend_emit::{emit, Options};
use pretend_recover::world::Plain;
use pretend_recover::{recover, Area};
use pretend_ssa::{Func, Level};
use std::collections::{BTreeMap, BTreeSet};

fn zmm(n: u32) -> Register {
    Register::ZMM0 + n
}

fn assemble(all: &[Instruction]) -> Vec<u8> {
    let mut e = Encoder::new(64);
    for i in all {
        e.encode(i, 0).unwrap();
    }
    e.take_buffer()
}

/// An instruction with registers of any number, and with memory at rdi. The bits of `form` leave the
/// register in the prefix out, take a vector as index and count through what the opcode has more.
fn bytes(r: &mut Random, kind: EncodingKind, code: [u8; 4], memory: bool, form: u8) -> Vec<u8> {
    let [map, prefix, wide, op] = code;
    let mut number = || r.pick(&[1u8, 2, 6, 8, 9, 10, 11]) | (r.below(2) as u8) << 4;
    let (mut a, mut b, c) = (number(), number(), number());
    let indexed = memory && form & 2 != 0;
    if form & 1 != 0 {
        b = if indexed { c & 16 } else { 0 }
    }
    if form & 4 != 0 {
        a = r.below(8) as u8
    }
    let away = |n: u8, bit: u8| (n >> bit & 1) ^ 1;
    let (index, base) = (if memory { c >> 3 } else { c >> 4 }, if memory { 0 } else { c });
    let rest = [(wide & 1) << 7 | (!b & 15) << 3 | prefix, away(b, 4) << 3 | (wide >> 1) << 5 | r.chance(50) as u8];
    let first = away(a, 3) << 7 | away(index, 0) << 6 | away(base, 3) << 5 | map;
    let mut all = match kind {
        EncodingKind::VEX => vec![0xc4, first, rest[0] | (wide & 2) << 1],
        EncodingKind::EVEX => vec![0x62, first | away(a, 4) << 4, rest[0] | 4, rest[1]],
        _ => {
            let mut all = [&[][..], &[0x66], &[0xf3], &[0xf2]][prefix as usize].to_vec();
            all.extend([0x40 | (wide & 1) << 3 | (a >> 3 & 1) << 2 | base >> 3 & 1, 0x0f]);
            all.extend([&[][..], &[0x38], &[0x3a]][map as usize - 1]);
            all
        }
    };
    all.extend(match (memory, indexed) {
        (false, _) => vec![op, 0xc0 | (a & 7) << 3 | c & 7],
        (_, false) => vec![op, (a & 7) << 3 | 7],
        _ => vec![op, (a & 7) << 3 | 4, (c & 7) << 3 | 7],
    });
    all.extend([r.next() as u8, 0, 0, 0, 0]);
    all
}

/// The instruction between loads of all vector registers and stores of all of them. What its
/// operands held is used afterwards too, from other registers.
fn between(i: &Instruction, code: &[u8], data: u64) -> Vec<u8> {
    let at = |n: u64| MemoryOperand::with_base_displ(Register::RAX, n as i64);
    let start = Instruction::with2(Code::Mov_r64_imm64, Register::RAX, data).unwrap();
    let mut before = vec![start];
    before.push(Instruction::with2(Code::Lea_r64_m, Register::RDI, at(0x400)).unwrap());
    before.push(Instruction::with2(Code::VEX_Kmovq_kr_km64, Register::K1, at(0x18)).unwrap());
    let load = Code::EVEX_Vmovdqu64_zmm_k1z_zmmm512;
    before.extend((0..32).map(|n| Instruction::with2(load, zmm(n), at(64 * n as u64)).unwrap()));
    if i.is_vsib() {
        let index = zmm(i.memory_index().number() as u32);
        let (shift, count) = if i.is_vsib64() {
            (Code::EVEX_Vpsrlq_zmm_k1z_zmmm512b64_imm8, 58)
        } else {
            (Code::EVEX_Vpsrld_zmm_k1z_zmmm512b32_imm8, 26)
        };
        before.push(Instruction::with3(shift, index, index, count).unwrap())
    }
    let named: Vec<u32> = (0..i.op_count())
        .filter(|k| is_vector(i, *k))
        .map(|k| i.op_register(k))
        .chain(i.is_vsib().then(|| i.memory_index()))
        .map(|r| r.number() as u32)
        .collect();
    let free = (0..32).rev().filter(|n| !named.contains(n));
    let copy = |(from, to): (&u32, u32)| Instruction::with2(load, zmm(to), zmm(*from)).unwrap();
    before.extend(named.iter().zip(free).map(copy));
    let store = Code::EVEX_Vmovdqu64_zmmm512_k1z_zmm;
    let mut after = vec![start];
    after.extend((0..32).map(|n| Instruction::with2(store, at(0x700 + 64 * n as u64), zmm(n)).unwrap()));
    after.push(Instruction::with(Code::Retnq));
    [assemble(&before), code.to_vec(), assemble(&after)].concat()
}

fn is_vector(i: &Instruction, k: u32) -> bool {
    i.op_kind(k) == OpKind::Register && i.op_register(k).is_vector_register()
}

fn read(at: u64, code: Vec<u8>) -> Option<Func> {
    let w = Plain { bits: 64, windows: false, parts: vec![(at, code, Area::Program, true)] };
    recover(&w, at, &Default::default()).ok().filter(|r| r.open.is_empty()).map(|r| r.f)
}

#[test]
fn every_vector_instruction_gets_registers_that_it_can_name() {
    let mut r = Random(77);
    let mut bench = Bench::new(64, false);
    bench.strict = false;
    let at = bench.map.code();
    let mut seen: BTreeMap<(Code, bool), usize> = BTreeMap::new();
    let (mut kept, mut ran, mut high, mut wrong) = (BTreeSet::new(), 0, 0, vec![]);
    for n in 0..3 * 3 * 4 * 6 * 256 * 2u32 {
        let memory = n & 1 != 0;
        let (op, n) = ((n >> 1) as u8, n >> 9);
        let (wide, n) = ((n % 6) as u8, n / 6);
        let (prefix, n) = ((n % 4) as u8, n / 4);
        let kind = [EncodingKind::VEX, EncodingKind::EVEX, EncodingKind::Legacy][n as usize / 3];
        for form in 0..8 {
            let mut b = bytes(&mut r, kind, [n as u8 % 3 + 1, prefix, wide, op], memory, form);
            let i = Decoder::with_ip(64, &b, at, 0).decode();
            b.truncate(i.len());
            let indexed = memory && form & 2 != 0;
            if i.is_invalid()
                || !(0..i.op_count()).any(|k| is_vector(&i, k))
                || (0..i.op_count()).any(|k| i.op_register(k).is_mm())
                || indexed != i.is_vsib()
            {
                continue;
            }
            let count = seen.entry((i.code(), memory)).or_default();
            if *count >= 2 {
                continue;
            }
            *count += 1;
            let Some(f) = read(at, between(&i, &b, bench.map.data())) else { continue };
            assert_eq!(f.level, Level::Avx512);
            if f.natives.is_empty() {
                *count = 2;
                continue;
            }
            kept.insert(i.code());
            let e = match emit(&f, &Options { windows: false, base: bench.map.image }) {
                Ok(e) => e,
                Err(e) => {
                    wrong.push(format!("{i}: {e}"));
                    continue;
                }
            };
            let made = Decoder::new(64, &e.bytes[..e.data as usize], 0).into_iter().find(|m| m.code() == i.code());
            let upper = |m: Instruction| (0..m.op_count()).any(|k| is_vector(&m, k) && m.op_register(k).number() >= 16);
            high += made.is_some_and(upper) as u32;
            match bench.compare(&f, r.next(), &[]) {
                Ok(true) => ran += 1,
                Ok(false) => {}
                // the engine does not know the instruction
                Err(e) if e.starts_with("the function itself") => {}
                Err(e) => wrong.push(format!("{i}: {}", e.lines().next().unwrap_or(""))),
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(kept.len() > 400 && ran > 800 && high > 200, "{} {ran} {high}", kept.len())
}
