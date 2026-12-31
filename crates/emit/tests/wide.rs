//! Random functions with floating-point numbers and vectors at every level of the processor.

mod common;

use common::{Bench, Random};
use iced_x86::{Code, Decoder, Encoder, Instruction, OpKind, Register};
use pretend_emit::{emit, Options};
use pretend_ssa::check::check;
use pretend_ssa::random::{func, paste, smaller, Wish};
use pretend_ssa::real::{Control, Float, Round, Turn};
use pretend_ssa::text::parse;
use pretend_ssa::{
    Abi, Build, Call, Effects, End, Func, Level, Mem, Native, Op, Part, Place, RegSet, Spot, To, Ty, Val, ENTRY,
};

const LEVELS: [Level; 5] = [Level::Sse2, Level::Sse4, Level::Avx, Level::Avx2, Level::Avx512];

/// Places for numbers and vectors at the border of a function, each used once.
fn places(r: &mut Random, f: &Func, count: usize, from: i32, stack: bool) -> Vec<Part> {
    let narrow = f.bits == 32;
    let vectors = match f.level {
        Level::Sse2 | Level::Sse4 => vec![Ty::V128],
        Level::Avx512 => vec![Ty::V128, Ty::V256, Ty::V512],
        _ => vec![Ty::V128, Ty::V256],
    };
    let (mut at, mut st) = (from, 0);
    let mut vec: Vec<u8> = (0..if narrow { 8 } else { 6 }).collect();
    if f.level == Level::Avx512 && !narrow {
        vec.extend([17, 24, 31])
    }
    let mut masks: Vec<u8> = if f.level == Level::Avx512 { vec![0, 1, 3, 7] } else { vec![] };
    let mut all = vec![];
    for _ in 0..count {
        let ty = match r.below(5) {
            0 => Ty::F32,
            1 => Ty::F64,
            2 => Ty::F80,
            _ => r.pick(&vectors),
        };
        let part = match r.below(10) {
            0..=2 if stack => {
                let p = Part { at: Spot::Stack(at), ty };
                at += (ty.bytes() as i32 + 7) & !7;
                p
            }
            3 if !masks.is_empty() => {
                Part { at: Spot::Mask(masks.remove(r.below(masks.len() as u64) as usize)), ty: Ty::I64 }
            }
            4..=5 if ty.is_float() && st < 2 => {
                st += 1;
                Part { at: Spot::St(st - 1), ty }
            }
            _ if ty != Ty::F80 => Part { at: Spot::Vec(vec.remove(r.below(vec.len() as u64) as usize)), ty },
            _ => continue,
        };
        all.push(part)
    }
    all
}

/// A value of this type that depends on one of any other type.
fn turned(b: &mut Build, v: Val, ty: Ty) -> Val {
    let from = b.f.ty(v);
    if from == ty {
        return v;
    }
    match (from, ty) {
        (_, _) if from.is_float() && ty.is_float() => b.pure(Op::Turn(Turn::Real), ty, &[v]),
        (_, _) if from.is_int() && ty.is_int() => b.fit(v, ty),
        (_, _) if from.is_int() && ty.is_float() => {
            let v = b.fit(v, Ty::I32);
            b.pure(Op::Turn(Turn::FromS), ty, &[v])
        }
        (Ty::F80, _) => {
            let v = turned(b, v, Ty::F64);
            turned(b, v, ty)
        }
        (_, _) if from.is_float() => {
            let int = if from == Ty::F32 { Ty::I32 } else { Ty::I64 };
            let v = b.pure(Op::Raw, int, &[v]);
            turned(b, v, ty)
        }
        (_, _) if ty.is_vector() && !from.is_vector() => {
            let v = b.fit(v, Ty::I32);
            b.pure(Op::Splat, ty, &[v])
        }
        (_, _) if ty.is_vector() && from.bytes() > ty.bytes() => {
            b.pure(Op::Lane((from.bytes() - ty.bytes()) as u8), ty, &[v])
        }
        (_, _) if ty.is_vector() => {
            let none = b.undef(ty);
            let zero = b.wide(ty, [0; 64]);
            let low = b.pure(Op::Put(0), ty, &[zero, v]);
            let high = b.pure(Op::Put((ty.bytes() - from.bytes()) as u8), ty, &[low, v]);
            let _ = none;
            high
        }
        _ => {
            let v = b.pure(Op::Lane(4), Ty::I32, &[v]);
            turned(b, v, ty)
        }
    }
}

/// Gives the frame a content, as reading it before that is not defined.
fn clear(f: &mut Func) {
    let old = std::mem::take(&mut f.block_mut(ENTRY).insts);
    let mut b = Build::new(f, ENTRY);
    for n in 1..=14 {
        let (at, zero) = (b.stack(-8 * n), b.wide(Ty::V128, [0; 64]));
        let zero = b.pure(Op::Lane(0), Ty::I64, &[zero]);
        b.store(Mem::FLAT, at, zero);
    }
    f.block_mut(ENTRY).insts.extend(old)
}

/// A value for the control word of x87 or the control register of the vector unit.
fn control(b: &mut Build, r: &mut Random, vector: bool) -> Val {
    let mode = r.below(4);
    if vector {
        b.con(Ty::I32, 0x1f80 | mode << 13 | r.below(2) * 0x8040)
    } else {
        b.con(Ty::I16, 0x7f | r.pick(&[0, 2, 3]) << 8 | mode << 10)
    }
}

fn keep(b: &mut Build, n: Native) -> Val {
    b.f.natives.push(n);
    b.effect(Op::Native(b.f.natives.len() as u32 - 1))
}

fn encode(i: &Instruction, bits: u32) -> Vec<u8> {
    let mut e = Encoder::new(bits);
    e.encode(i, 0x1000).unwrap();
    e.take_buffer()
}

/// An instruction that stays as it is and uses registers that only a few know.
fn special(b: &mut Build, r: &mut Random, known: &[Val], data: u64) -> Val {
    let (bits, full) = (b.f.bits, b.f.level == Level::Avx512);
    let st = |n: u8| Place::Fixed(Spot::St(n));
    let mask = |n: u8| Place::Fixed(Spot::Mask(n));
    let mut of = |b: &mut Build, ty: Ty| turned(b, r.pick(known), ty);
    let native = |code: Vec<u8>, ins: Vec<(Place, Val)>, outs: Vec<(Place, Ty)>, effects: Effects| Native {
        code,
        at: 0x1000,
        ins: ins.iter().map(|x| x.0).collect(),
        args: ins.iter().map(|x| x.1).collect(),
        outs,
        effects,
    };
    let memory = Effects { reads: true, writes: true, ..Effects::NONE };
    let kinds = if full { 9 } else { 6 };
    let kind = of(b, Ty::I32).0 as u64 ^ b.f.insts.len() as u64;
    match kind % kinds {
        0 | 1 => {
            let code = vec![0xd9, if kind % kinds == 0 { 0xf8 } else { 0xf5 }];
            let (x, y) = (of(b, Ty::F80), of(b, Ty::F80));
            let outs = vec![(st(0), Ty::F80), (Place::Fixed(Spot::Status), Ty::I16)];
            let n = keep(b, native(code, vec![(st(0), x), (st(1), y)], outs, Effects::NONE));
            let (v, status) = (b.get(n, 0, Ty::F80), b.get(n, 1, Ty::I16));
            // the number of the top depends on what else is there
            let status = b.with(Op::And, status, 0x4700);
            let status = turned(b, status, Ty::F80);
            b.pure(Op::Float(Float::Add), Ty::F80, &[v, status])
        }
        2 | 3 => {
            let at = b.image(data + 0x40);
            if kind % kinds == 2 {
                let x = of(b, Ty::F80);
                let n = native(vec![0xdf, 0x30], vec![(Place::Address(0), at), (st(0), x)], vec![], memory);
                keep(b, n);
                b.load(Mem::FLAT, Ty::I64, at)
            } else {
                let n = native(vec![0xdf, 0x20], vec![(Place::Address(0), at)], vec![(st(0), Ty::F80)], memory);
                let n = keep(b, n);
                b.get(n, 0, Ty::F80)
            }
        }
        4 | 5 => {
            // aesenc with any two registers, or a compare with a result in xmm0
            let (x, y) = (of(b, Ty::V128), of(b, Ty::V128));
            let ins = vec![(Place::Operand(0), x), (Place::Operand(1), y)];
            let code = if b.f.level >= Level::Avx {
                let mut i = Instruction::with3(
                    Code::VEX_Vaesenc_xmm_xmm_xmmm128,
                    Register::XMM3,
                    Register::XMM1,
                    Register::XMM2,
                )
                .unwrap();
                i.set_ip(0x1000);
                let n = native(
                    encode(&i, bits),
                    vec![(Place::Operand(1), x), (Place::Operand(2), y)],
                    vec![(Place::Operand(0), Ty::V128)],
                    Effects::NONE,
                );
                let n = keep(b, n);
                return b.get(n, 0, Ty::V128);
            } else {
                vec![0x66, 0x0f, 0x38, 0xdc, 0xca]
            };
            let n = keep(b, native(code, ins, vec![(Place::Operand(0), Ty::V128)], Effects::NONE));
            b.get(n, 0, Ty::V128)
        }
        6 => {
            let k = [1, 3, 7][kind as usize / 9 % 3];
            let mut i =
                Instruction::with2(Code::EVEX_Vpconflictd_zmm_k1z_zmmm512b32, Register::ZMM1, Register::ZMM2).unwrap();
            i.set_op_mask(Register::K0 + k as u32);
            let (x, y, m) = (of(b, Ty::V512), of(b, Ty::V512), of(b, Ty::I64));
            let ins = vec![(Place::Operand(0), x), (Place::Operand(1), y), (mask(k), m)];
            let n = keep(b, native(encode(&i, bits), ins, vec![(Place::Operand(0), Ty::V512)], Effects::NONE));
            b.get(n, 0, Ty::V512)
        }
        7 => {
            let i = Instruction::with3(Code::VEX_Kaddq_kr_kr_kr, Register::K2, Register::K0, Register::K5).unwrap();
            let (x, y) = (of(b, Ty::I64), of(b, Ty::I64));
            let n = native(encode(&i, bits), vec![(mask(0), x), (mask(5), y)], vec![(mask(2), Ty::I64)], Effects::NONE);
            let n = keep(b, n);
            b.get(n, 0, Ty::I64)
        }
        _ => {
            let i = Instruction::with2(Code::EVEX_Vpmovb2m_kr_zmm, Register::K0, Register::ZMM1).unwrap();
            let x = of(b, Ty::V512);
            let n = native(encode(&i, bits), vec![(Place::Operand(1), x)], vec![(mask(0), Ty::I64)], Effects::NONE);
            let n = keep(b, n);
            b.get(n, 0, Ty::I64)
        }
    }
}

/// Changes of the control registers with operations around them that depend on it.
fn change(f: &mut Func, r: &mut Random) {
    f.modes = true;
    let spots = [Part { at: Spot::Control, ty: Ty::I16 }, Part { at: Spot::Mxcsr, ty: Ty::I32 }];
    let old: Vec<Val> = spots.iter().map(|p| f.new_param(ENTRY, p.ty)).collect();
    f.abi.params.extend(spots);
    if let Some(n) = f.blocks.iter().position(|b| matches!(b.end, End::Ret(_))).filter(|_| r.chance(60)) {
        // the value of the register comes back like any other result, here the one from the start
        for (p, v) in spots.iter().zip(&old).filter(|_| r.chance(70)) {
            let End::Ret(all) = &mut f.blocks[n].end else { return };
            all.push(*v);
            f.abi.rets.push(*p)
        }
    }
    for n in 0..f.blocks.len() {
        if !r.chance(50) {
            continue;
        }
        let mut b = Build::new(f, pretend_ssa::Bb(n as u32));
        for _ in 0..1 + r.below(3) {
            let vector = r.chance(50);
            let v = if r.chance(25) { old[vector as usize] } else { control(&mut b, r, vector) };
            keep(&mut b, if vector { Native::mxcsr(0x1000, v) } else { Native::control(0x1000, v) });
            for _ in 0..r.below(3) {
                let (from, to) = (-8 * (2 + r.below(12) as i64), -8 * (2 + r.below(12) as i64));
                let (from, to) = (b.stack(from), b.stack(to));
                let ty = r.pick(&[Ty::F32, Ty::F64, Ty::F80]);
                let x = b.load(Mem::FLAT, Ty::I64, from);
                let x = b.pure(Op::Turn(Turn::FromS), ty, &[x]);
                let three = b.con(Ty::I32, 3);
                let y = b.pure(Op::Turn(Turn::FromS), ty, &[three]);
                let x = b.pure(Op::Float(Float::Div), ty, &[x, y]);
                let x = b.pure(Op::Turn(Turn::ToS(r.pick(&[Round::Now, Round::Up]))), Ty::I32, &[x]);
                b.store(Mem::FLAT, to, x);
            }
        }
    }
}

/// Parameters, results and a call with numbers and vectors around the middle of a function.
fn dress(f: &mut Func, seed: u64, bench: &Bench) {
    let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let n = r.below(5) as usize;
    let params = places(&mut r, f, n, 0x38, true);
    let mut known: Vec<Val> = params.iter().map(|p| f.new_param(ENTRY, p.ty)).collect();
    f.abi.params.extend(params);
    let Some(last) = f.blocks.iter().position(|b| matches!(b.end, End::Ret(_) | End::Lost(..))) else { return };
    let mut list = match std::mem::take(&mut f.blocks[last].end) {
        End::Ret(all) => all,
        End::Lost(_, all) => all.into_iter().map(|x| x.1).collect(),
        _ => return,
    };
    known.extend(&list);
    let mut parts: Vec<Vec<Part>> = vec![];
    for k in 0..3 {
        let n = r.below(4) as usize;
        let from = if f.bits == 64 {
            if bench.map.windows {
                0x28
            } else {
                8
            }
        } else {
            4
        };
        parts.push(places(&mut r, f, n, from, k == 0))
    }
    let mut b = Build::new(f, pretend_ssa::Bb(last as u32));
    for _ in 0..r.below(3) {
        let v = special(&mut b, &mut r, &known, bench.map.data());
        known.push(v)
    }
    if r.chance(60) {
        let args: Vec<Val> = parts[0].iter().map(|p| turned(&mut b, r.pick(&known), p.ty)).collect();
        let keeps = match (b.f.bits, bench.map.windows) {
            (32, _) => RegSet::new(0xe8, 0),
            (_, true) => RegSet::new(0xf0e8, 0xffc0),
            _ => RegSet::new(0xf028, 0),
        };
        // a function that is known can leave registers alone that no convention keeps
        let mut own = Random(seed.wrapping_mul(0x517c_c1b7) | 1);
        let some: RegSet = RegSet::RARE.spots().filter(|_| own.chance(50)).collect();
        let given = parts[1].iter().map(|p| p.at).collect();
        let keeps = if b.f.level == Level::Avx512 { keeps.either(some.without(given)) } else { keeps };
        let abi = Abi { params: parts[0].clone(), rets: parts[1].clone(), keeps, ..Abi::default() };
        let sp = if b.f.bits == 64 { -0x308 } else { -0x30c };
        b.f.calls.push(Call { to: To::Code(bench.map.callee(1)), abi, args, sp, effects: Effects::ALL });
        let c = b.effect(Op::Call(b.f.calls.len() as u32 - 1));
        for (k, p) in parts[1].clone().iter().enumerate() {
            known.push(b.get(c, k as u32, p.ty))
        }
    }
    for p in &parts[2] {
        let (x, y) = (turned(&mut b, r.pick(&known), p.ty), turned(&mut b, r.pick(&known), p.ty));
        let v = match p.ty {
            Ty::I64 => b.bin(Op::Add, x, y),
            t if t.is_float() => b.pure(Op::Float(r.pick(&[Float::Add, Float::Sub, Float::Mul])), t, &[x, y]),
            t => b.pure(Op::Xor, t, &[x, y]),
        };
        list.push(v)
    }
    let at = b.at;
    b.f.block_mut(at).end = End::Ret(list);
    b.f.abi.rets.extend(parts[2].iter().copied())
}

fn all(bits: u32, windows: bool) {
    let set = |n: &str| std::env::var(n).ok().and_then(|s| s.parse::<u64>().ok());
    let (from, count) = (set("EMIT_FROM").unwrap_or(0), set("EMIT_COUNT").unwrap_or(100));
    let mut bad: Vec<(String, Func, u64, Control)> = vec![];
    let mut bench = Bench::new(bits, windows);
    bench.strict = true;
    let mut ran = 0;
    let levels = match set("EMIT_LEVEL") {
        Some(n) => &LEVELS[n as usize..n as usize + 1],
        None => &LEVELS,
    };
    for level in levels {
        for seed in from..from + count {
            let wide = Wish::wide(bits, 8 + seed as usize % 40, *level);
            let wish = Wish { memory: false, calls: false, alloc: seed % 5 == 2, ..wide };
            let mut f = func(seed, &wish);
            f.at = bench.map.code();
            clear(&mut f);
            if seed % 4 == 1 {
                change(&mut f, &mut Random(seed * 77 + 1))
            }
            dress(&mut f, seed, &bench);
            let wrong = check(&f);
            assert!(wrong.is_empty(), "seed {seed}: {wrong:?}");
            let mut r = Random(seed | 1);
            bench.control = Default::default();
            if seed % 3 == 0 {
                bench.control.mxcsr = 0x1f80 | (r.below(4) as u32) << 13 | (r.below(4) as u32 & 1) * 0x8040;
                bench.control.cw = 0x7f | r.pick(&[0, 2, 3]) << 8 | (r.below(4) as u16) << 10
            }
            match bench.compare(&f, seed, &[]) {
                Ok(yes) => ran += yes as u64,
                Err(e) => bad.push((e, f, seed, bench.control)),
            }
        }
    }
    bad.sort_by_key(|b| b.1.insts.len());
    for (e, f, seed, _) in bad.iter().take(25) {
        println!("{:?} seed {seed}: {}", f.level, e.lines().next().unwrap_or_default())
    }
    let total = count * levels.len() as u64;
    if let Some((e, f, seed, control)) = bad.first() {
        bench.control = *control;
        let is_other = |e: &str| e.starts_with("the function itself");
        let small = smaller(f, |f| bench.compare(f, *seed, &[]).is_err_and(|e| !is_other(&e)));
        let now = bench.compare(&small, *seed, &[]).err().unwrap_or_default();
        let (count, level) = (bad.len(), f.level);
        panic!("{count} of {total} fail, {level:?} seed {seed}: {e}\nThe same with less: {now}\n{}", paste(&small))
    }
    println!("{ran} of {total} ran");
    assert!(ran * 4 > total * 3)
}

#[test]
fn windows_64() {
    all(64, true)
}

#[test]
fn linux_64() {
    all(64, false)
}

#[test]
fn windows_32() {
    all(32, true)
}

#[test]
fn linux_32() {
    all(32, false)
}

/// The oldest vector instructions only double the width, so two or three of them follow each other.
#[test]
fn small_numbers_become_wide_ones() {
    let mut bench = Bench::new(64, true);
    let at = bench.map.code();
    for (size, times) in [(1, 4), (1, 8), (2, 4)] {
        for from in (0..16).step_by(16 / times) {
            let byte = |i: usize| match i % (size * times) {
                k if k < size => format!("{:02x}", from + i / (size * times) * size + k),
                _ => "ff".into(),
            };
            let list: String = (0..16).map(byte).collect();
            let f = parse(&format!(
                "func {at:#x} 64 wide\nabi (xmm0: v128) -> (xmm0: v128) keeps f0e8 ffc0\nb0(v0: v128) @{at:#x}\n  \
                 v1: v128 = shuffle {list} v0 v0\n  ret v1\n"
            ))
            .unwrap();
            for seed in 0..4 {
                let r = bench.compare(&f, seed, &[]);
                assert!(matches!(r, Ok(true)), "{list} {r:?}")
            }
            let e = emit(&f, &Options { windows: true, base: bench.map.image }).unwrap();
            assert!(e.data < 24, "{list} takes {} bytes", e.data)
        }
    }
}

/// The same in the other direction, and words that change their order in pairs.
#[test]
fn wide_numbers_become_small_ones() {
    let mut bench = Bench::new(64, true);
    let at = bench.map.code();
    for list in [
        "00020406080a0c0e10121416181a1c1e",
        "01030507090b0d0f11131517191b1d1f",
        "0001040508090c0d1011141518191c1d",
        "020306070a0b0e0f121316171a1b1e1f",
        "0a0b0e0f000102031e1f1c1d10111011",
    ] {
        let f = parse(&format!(
            "func {at:#x} 64 narrow\nabi (xmm0: v128, xmm1: v128) -> (xmm0: v128) keeps f0e8 ffc0\n\
             b0(v0: v128, v1: v128) @{at:#x}\n  v2: v128 = shuffle {list} v0 v1\n  ret v2\n"
        ))
        .unwrap();
        for seed in 0..4 {
            let r = bench.compare(&f, seed, &[]);
            assert!(matches!(r, Ok(true)), "{list} {r:?}")
        }
        let e = emit(&f, &Options { windows: true, base: bench.map.image }).unwrap();
        assert!(e.data < 36, "{list} takes {} bytes", e.data)
    }
}

/// The processor refuses a gather with one register for two of its vectors, also if they are equal.
#[test]
fn gathers_use_separate_registers() {
    // vpgatherdd ymm0, [rcx+ymm2*4+20h], ymm1
    let gather = "c4e27590449120 at CODE (op0: DEST, at1: v7, op2: MASK, xmm2: v5) -> (op0: v256, op2: v256) reads";
    // vpgatherdd zmm0{k1}, [rcx+zmm18*4+40h]
    let masked = "62f27d4190449110 at CODE (op0: DEST, at1: v7, k1: v2, xmm18: v5) -> (op0: v512, k1: i64) reads";
    // vpscatterdd [rcx+zmm18*4+40h]{k1}, zmm3
    let scatter = "62f27d41a05c9110 at CODE (at0: v7, op1: DEST, k1: v2, xmm18: v5) -> (k1: i64) writes";
    let runs = [
        (64, "avx2", gather, "v256", "v10: VEC = xor v9 LAST"),
        (32, "avx2", gather, "v256", "v10: VEC = xor v9 LAST"),
        (64, "avx512", masked, "v512", "v10: VEC = xor v9 LAST"),
        (64, "avx512", scatter, "v512", "v10: VEC = splat v9"),
    ];
    for (bits, level, native, ty, last) in runs {
        let (code, data) = if bits == 64 { ("0x140001000", "0x140008000") } else { ("0x401000", "0x408000") };
        let indices = "3f000000".repeat(if ty == "v512" { 16 } else { 8 });
        let values = [("v1", "v3"), ("v1", "v1"), ("v5", "v1"), ("v1", "v5"), ("v5", "v5")];
        // the index is used after the instruction or not
        for ((dest, mask), last_use) in values.into_iter().flat_map(|v| [(v, "v5"), (v, "v4")]) {
            let first = if native == scatter { "i64" } else { "VEC" };
            let text = format!(
                "func {code} {bits} gather
abi (WHERE: WORD, xmm0: VEC, k3: i64, xmm1: VEC) -> (xmm0: VEC) keeps KEEPS
level {level}
b0(v0: WORD, v1: VEC, v2: i64, v3: VEC) @{code}
  v4: VEC = wide {indices}
  v5: VEC = and v1 v4
  v11: WORD = con 0x38
  v12: WORD = and v0 v11
  v13: WORD = image {data}
  v6: WORD = add v13 v12
  v14: WORD = con FAR
  v7: WORD = add v6 v14
  v8 = native {native}
  v9: {first} = get 0 v8
  {last}
  ret v10
"
            );
            let text = text.replace("CODE", code).replace("DEST", dest).replace("MASK", mask).replace("VEC", ty);
            let text = text.replace("LAST", last_use);
            let text = text.replace("WORD", if bits == 64 { "i64" } else { "i32" });
            let text = text.replace("WHERE", if bits == 64 { "rcx" } else { "stack+4" });
            let text = text.replace("KEEPS", if bits == 64 { "f0e8 ffc0" } else { "e8 0" });
            let text = text.replace("FAR", if ty == "v512" { "0x40" } else { "0x20" });
            let text = if level == "avx512" { text } else { text.replace("k3: i64, ", "").replace("v2: i64, ", "") };
            let f = pretend_ssa::text::parse(&text).unwrap();
            assert_eq!(check(&f), Vec::<String>::new(), "{text}");
            for windows in [true, false] {
                let mut bench = Bench::new(bits, windows);
                let e = emit(&f, &Options { windows, base: bench.map.image }).unwrap();
                let i = Decoder::new(bits, &e.bytes, 0).into_iter().find(|i| i.is_vsib()).unwrap();
                let ops = (0..i.op_count()).filter(|k| i.op_kind(*k) == OpKind::Register).map(|k| i.op_register(k));
                let mut used: Vec<_> = ops.chain([i.memory_index()]).map(|r| r.number()).collect();
                let count = used.len();
                used.sort();
                used.dedup();
                assert!(native == scatter || used.len() == count, "{text}\n{i:?}");
                assert_ne!(i.memory_displacement64(), 0);
                for seed in 0..8 {
                    let r = bench.compare(&f, seed, &[]);
                    assert!(matches!(r, Ok(true)), "{text}\n{windows} {r:?}")
                }
            }
        }
    }
}
