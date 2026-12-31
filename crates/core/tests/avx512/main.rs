//! AVX-512 without a processor that has it. The forms that AVX2 also has must give the same as those
//! with a VEX prefix, 512 bits the same as two halves, and everything else the same as a plain
//! calculation. `ROUNDS` multiplies the number of random inputs, `SEED` changes them.

mod float;
mod machine;
mod plain;

use float::{shape, Num, Unit};
use iced_x86::{Code, EncodingKind, Instruction, OpKind, Register};
use machine::*;
use plain::{get, put, widths, In, Out};
use pretend_core::cpu::{reg, Fault, Regs, V};

fn env(name: &str, or: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(or)
}

fn rounds(n: u64) -> u64 {
    n * env("ROUNDS", 1)
}

fn dice(n: u64) -> Rng {
    Rng(env("SEED", 0) << 32 | n)
}

fn name(i: &Instruction) -> String {
    format!("{:?}", i.mnemonic()).to_lowercase()
}

fn bytes(code: Code) -> usize {
    [16, 32, 64][code.op_code().l() as usize % 3]
}

fn is_scalar(name: &str) -> bool {
    let end = ["ss", "sd", "sh"].iter().any(|e| name.ends_with(e));
    end && !name.starts_with("vp") && !name.starts_with("vbroadcast")
}

fn sources(i: &Instruction) -> u32 {
    let n = i.op_count();
    n - matches!(i.op_kind(n - 1), OpKind::Immediate8) as u32 - 1
}

fn any_fields(r: &mut Rng, most: u64) -> Fields {
    Fields {
        reg: r.below(most) as u8,
        v: r.below(most) as u8,
        rm: Rm::Reg(r.below(most) as u8),
        imm: r.next() as u8,
        ..Fields::default()
    }
}

/// The VEX instruction with the same meaning as the unmasked form.
fn twin(code: Code, f: Fields) -> Option<(Instruction, Vec<u8>)> {
    let (i, _) = form(code, f).filter(|_| bytes(code) < 64)?;
    let same = |n: String| match n.as_str() {
        "vpandd" | "vpandq" => "vpand".into(),
        "vpandnd" | "vpandnq" => "vpandn".into(),
        "vpord" | "vporq" => "vpor".into(),
        "vpxord" | "vpxorq" => "vpxor".into(),
        "vmovdqa32" | "vmovdqa64" => "vmovdqa".into(),
        "vmovdqu8" | "vmovdqu16" | "vmovdqu32" | "vmovdqu64" => "vmovdqu".into(),
        "vextractf32x4" | "vextractf64x2" => "vextractf128".into(),
        "vextracti32x4" | "vextracti64x2" => "vextracti128".into(),
        "vinsertf32x4" | "vinsertf64x2" => "vinsertf128".into(),
        "vinserti32x4" | "vinserti64x2" => "vinserti128".into(),
        "vbroadcastf32x4" | "vbroadcastf64x2" => "vbroadcastf128".into(),
        "vbroadcasti32x4" | "vbroadcasti64x2" => "vbroadcasti128".into(),
        _ => n.strip_prefix("vrndscale").map(|e| format!("vround{e}")).unwrap_or(n),
    };
    let want = same(name(&i));
    let like = |j: &Instruction| {
        j.code().encoding() == EncodingKind::VEX
            && name(j) == want
            // the VEX form is of AVX-NE-CONVERT
            && want != "vcvtneps2bf16"
            && j.op_count() == i.op_count()
            && (1..i.op_count()).all(|n| i.op_kind(n) == j.op_kind(n) && i.op_register(n) == j.op_register(n))
    };
    let w = code.op_code().w() == 1;
    let all = [(w, f.v), (!w, f.v), (w, 0), (!w, 0)];
    all.into_iter().find_map(|(w, v)| vex(code, w, Fields { v, ..f }).filter(|(j, _)| like(j)))
}

fn set_imm(name: &str, imm: u8) -> u8 {
    match name {
        // a scale of 0 is ROUNDPS
        _ if name.starts_with("vrndscale") => imm & 15,
        _ if name.starts_with("vcmp") => imm & 31,
        _ => imm,
    }
}

fn modes(r: &mut Rng) -> u32 {
    0x1f80 | (r.below(4) as u32) << 13 | r.of(&[0, 0, 0x40, 0x8000, 0x8040])
}

/// The result of a comparison as the sign bits of the lanes of a vector.
fn signs(v: &[u8; 64], n: usize, size: usize) -> u64 {
    (0..size / n).fold(0, |m, i| m | (get(v, n, i) >> (8 * n - 1)) << i)
}

#[test]
fn short_forms_are_like_those_of_avx() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(1), 0);
    for code in codes() {
        for round in 0..rounds(12) {
            let mut f = any_fields(&mut r, 16);
            let Some((i, _)) = form(code, f).or_else(|| {
                f.rm = Rm::Mem;
                form(code, f)
            }) else {
                break;
            };
            let name = name(&i);
            f.imm = set_imm(&name, f.imm);
            if round % 3 == 0 && form(code, Fields { rm: Rm::Mem, ..f }).is_some() {
                f.rm = Rm::Mem
            }
            let Some((j, old)) = twin(code, f) else { break };
            seen += (round == 0) as u32;
            let mut g = regs(&mut r);
            g.mxcsr = modes(&mut r);
            set_k(&mut g, 1, u64::MAX);
            m.c.poke(DATA + 0x400, &r.vector());
            let before = m.data(DATA + 0x400);
            let want = m.run(&old, &g).unwrap_or_else(|e| panic!("{j}: {e:?}"));
            let wrote = m.data(DATA + 0x400);
            for k in [0, 1] {
                let Some((i, new)) = form(code, Fields { k, ..f }) else { continue };
                m.c.poke(DATA + 0x400, &before);
                let got = m.run(&new, &g).unwrap_or_else(|e| panic!("{i}: {e:?} {new:02x?}"));
                assert_eq!(m.data(DATA + 0x400), wrote, "{i}");
                if i.op0_register().is_k() {
                    let d = i.op0_register().number() as u8;
                    let v = zmm(&want, j.op0_register().number() as u8);
                    assert_eq!(
                        k_of(&got, d),
                        signs(
                            &v,
                            widths(&name).0,
                            bytes(code).min(if is_scalar(&name) { widths(&name).0 } else { 64 })
                        ),
                        "{i}"
                    );
                    assert_eq!(got.mxcsr, want.mxcsr, "{i}");
                    continue;
                }
                assert!(got == want, "{i} is not {j}, mxcsr {:x} {:x}\n{}", got.mxcsr, want.mxcsr, differ(&got, &want));
            }
        }
    }
    assert!(seen > 500, "{seen}")
}

fn k_of(r: &Regs, n: u8) -> u64 {
    machine::k(r, n)
}

fn of_number(v: u64) -> [u8; 64] {
    let mut b = [0; 64];
    put(&mut b, 8, 0, v);
    b
}

fn differ(a: &Regs, b: &Regs) -> String {
    let v = (0..32).filter(|n| zmm(a, *n) != zmm(b, *n));
    let v = v.map(|n| format!("zmm{n}\n  {:02x?}\n  {:02x?}\n", zmm(a, n), zmm(b, n)));
    let r = (0..reg::COUNT).filter(|i| a.r[*i] != b.r[*i]).map(|i| format!("r{i} {:x} {:x}\n", a.r[i], b.r[i]));
    v.chain(r).collect()
}

/// Whether a lane of the result only depends on the same place in the sources.
fn stays_in_lane(name: &str) -> bool {
    let not = [
        "vpermb",
        "vpermw",
        "vpermd",
        "vpermq",
        "vpermp",
        "vpermi2",
        "vpermt2",
        "valign",
        "vbroadcast",
        "vinsert",
        "vextract",
        "vpcompress",
        "vcompress",
        "vpexpand",
        "vexpand",
        "vpconflict",
        "vpbroadcast",
        "vp2intersect",
        "vpmovm2",
        "vpgather",
        "vgather",
        "vpscatter",
        "vscatter",
        "vcvtne2ps2bf16",
        "vmovnt",
    ];
    !not.iter().any(|n| name.starts_with(n)) && !(name.starts_with("vshuf") && name.contains('x'))
}

fn half_of(v: &[u8; 64], part: usize, len: usize) -> [u8; 64] {
    let mut r = [0; 64];
    r[..len].copy_from_slice(&v[part * len..][..len]);
    r
}

#[test]
fn long_forms_are_two_halves() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(2), 0);
    let f = Fields::default();
    for code in codes().filter(|c| bytes(*c) == 64) {
        let Some((i, new)) = form(code, f) else { continue };
        let w = code.op_code().w() == 1;
        let short = [f, Fields { v: 0, ..f }].into_iter().find_map(|f| evex(code, w, Fields { l: Some(1), ..f }));
        let name = name(&i);
        let Some((j, short)) = short.filter(|(j, _)| j.mnemonic() == i.mnemonic() && stays_in_lane(&name)) else {
            continue;
        };
        seen += 1;
        let (n, s) = widths(&name);
        let widest = n.max(s);
        let count = i.op_register(sources(&i)).is_xmm() && i.op_register(sources(&i) - 1).is_zmm() && n == s;
        for _ in 0..rounds(12) {
            let mut g = regs(&mut r);
            g.mxcsr = modes(&mut r);
            let imm = r.next() as u8;
            let with = |mut b: Vec<u8>, imm: u8| {
                if sources(&i) + 1 < i.op_count() {
                    *b.last_mut().unwrap() = imm
                }
                b
            };
            let got = m.run(&with(new.clone(), imm), &g).unwrap_or_else(|e| panic!("{i}: {e:?}"));
            let (mut want, mut k, mut mxcsr) = ([0u8; 64], 0, g.mxcsr);
            for part in 0..2 {
                let mut h = g.clone();
                for at in 0..sources(&i) + 1 {
                    let (r, w) = (i.op_register(at), if at == sources(&i) { s } else { n });
                    if r.is_vector_register() && !(count && at == sources(&i)) {
                        let r = r.number() as u8;
                        set_zmm(&mut h, r, &half_of(&zmm(&g, r), part, 32 * w / widest))
                    }
                }
                let imm = if part == 1 && ["vshufpd", "vpermilpd"].contains(&&name[..]) { imm >> 4 } else { imm };
                let one = m.run(&with(short.clone(), imm), &h).unwrap_or_else(|e| panic!("{j}: {e:?}"));
                let len = 32 * n / widest;
                want[part * len..][..len].copy_from_slice(&zmm(&one, i.op0_register().number() as u8)[..len]);
                k |= k_of(&one, 1) << (part * 32 / widest);
                mxcsr |= one.mxcsr
            }
            if i.op0_register().is_k() {
                assert_eq!(k_of(&got, 1), k, "{i} {:x?} {:x?}", zmm(&g, 2), zmm(&g, 3))
            } else {
                assert_eq!(zmm(&got, i.op0_register().number() as u8), want, "{i} {imm:x}")
            }
            assert_eq!(got.mxcsr, mxcsr, "{i}")
        }
    }
    assert!(seen > 200, "{seen}")
}

/// The calculation of `plain` for the sources of an instruction.
fn plainly(i: &Instruction, g: &Regs, memory: &[u8; 64], imm: u8) -> Option<(Out, u32)> {
    let name = name(i);
    let read = |n: u32| {
        let r = i.op_register(n);
        let mut b = [0; 64];
        if i.op_kind(n) == OpKind::Memory {
            let size = i.memory_size().size();
            b[..size].copy_from_slice(&memory[..size])
        } else if r.is_k() {
            put(&mut b, 8, 0, k_of(g, r.number() as u8))
        } else if r.is_gpr() {
            put(&mut b, 8, 0, g.r[r.number()])
        } else {
            b = zmm(g, r.number() as u8)
        }
        b
    };
    let last = sources(i);
    let (b, a) = (read(last), read(if last > 1 { last - 1 } else { last }));
    let scalar = is_scalar(&name);
    let old = if i.op0_register().is_k() { [0; 64] } else { read(0) };
    let size = if scalar { 16 } else { bytes(i.code()) };
    plain::run(&name, &In { imm, size, scalar, mode: (g.mxcsr >> 13 & 3) as u8, a: &a, b: &b, old: &old })
}

fn is_plain(i: &Instruction) -> bool {
    let last = i.op_register(sources(i));
    i.op0_kind() == OpKind::Register && !i.op0_register().is_gpr() && !(last.is_gpr() && name(i).starts_with("vcvt"))
}

#[test]
fn new_operations_are_as_published() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(3), 0);
    for code in codes() {
        for round in 0..rounds(60) {
            let f = any_fields(&mut r, 32);
            let there = form(code, f).or_else(|| form(code, Fields { rm: Rm::Mem, ..f }));
            let Some((i, new)) = there.filter(|(i, _)| is_plain(i)) else { break };
            let last = sources(&i);
            let same = last > 1
                && i.op_kind(last) == OpKind::Register
                && i.op_register(last).number() == i.op_register(last - 1).number();
            let must_differ = name(&i).starts_with('v') && name(&i).contains("mulc") || name(&i).contains("maddc");
            if same || must_differ && (1..=last).any(|n| i.op_register(n) == i.op0_register()) {
                continue;
            }
            let mut g = regs(&mut r);
            g.mxcsr = 0x1f80 | (r.below(4) as u32) << 13;
            let memory = r.vector();
            m.c.poke(DATA + 0x400, &memory);
            let Some((want, flags)) = plainly(&i, &g, &memory, f.imm) else { break };
            seen += (round == 0) as u32;
            let got = m.run(&new, &g).unwrap_or_else(|e| panic!("{i}: {e:?}"));
            let d = i.op0_register().number() as u8;
            let have = match want {
                Out::Mask(_) => Out::Mask(k_of(&got, d)),
                Out::Vector(_) => Out::Vector(zmm(&got, d)),
            };
            let from: Vec<_> = (0..=last).map(|n| i.op_register(n)).filter(|r| r.is_vector_register()).collect();
            assert!(
                have == want,
                "{i} mxcsr {:x}\n{have:02x?}\n{want:02x?}\nfrom {:02x?}",
                g.mxcsr,
                from.iter().map(|r| zmm(&g, r.number() as u8)).collect::<Vec<_>>()
            );
            assert_eq!(
                got.mxcsr & 63,
                flags,
                "{i} mxcsr {:x} from {:02x?}",
                g.mxcsr,
                from.iter().map(|r| zmm(&g, r.number() as u8)).collect::<Vec<_>>()
            );
        }
    }
    assert!(seen > 700, "{seen}")
}

fn has_own_test(name: &str) -> bool {
    let starts = [
        "vpgather",
        "vgather",
        "vpscatter",
        "vscatter",
        "vpcompress",
        "vcompress",
        "vpexpand",
        "vexpand",
        "vp2intersect",
        "vcvtsi2sh",
        "vcvtusi2",
        "vrcp",
        "vrsqrt",
        "vcomish",
        "vucomish",
        "vmovw",
        "vmovnt",
        "vmovsh",
    ];
    starts.iter().any(|s| name.starts_with(s))
        || name.starts_with("vcvt") && name.ends_with("usi")
        || name == "vcvtsh2si"
        || name == "vcvttsh2si"
}

#[test]
fn every_form_is_compared_with_something() {
    let mut r = dice(4);
    let g = regs(&mut r);
    let f = Fields { imm: 1, ..Fields::default() };
    let mut lack = vec![];
    for code in codes() {
        let memory = Fields { rm: Rm::Mem, ..f };
        let Some((i, _)) = form(code, f).or_else(|| form(code, memory)) else {
            if !format!("{code:?}").contains("gather") && !format!("{code:?}").contains("scatter") {
                lack.push(format!("{code:?}"))
            }
            continue;
        };
        let name = name(&i);
        let w = code.op_code().w() == 1;
        let short = [2, 0].into_iter().find_map(|v| evex(code, w, Fields { l: Some(1), v, ..f }));
        let half = bytes(code) == 64
            && stays_in_lane(&name)
            && short.is_some_and(|(j, _)| twin(j.code(), f).is_some() || twin(j.code(), memory).is_some());
        let twin = twin(code, f).is_some() || twin(code, memory).is_some();
        if !half && !twin && !has_own_test(&name) && (!is_plain(&i) || plainly(&i, &g, &[0; 64], 1).is_none()) {
            lack.push(format!("{code:?}"))
        }
    }
    assert!(lack.is_empty(), "{} {lack:#?}", lack.len())
}

/// Lanes that one mask bit each stands for, and their size.
fn lanes_of(i: &Instruction) -> (usize, usize) {
    let name = name(i);
    let (n, s) = widths(&name);
    let lanes = match i.op0_register().size() {
        _ if is_scalar(&name) => 1,
        size if name.starts_with("vextract") && size > 0 => size / n,
        _ if name.starts_with("vextract") => i.memory_size().size() / n,
        _ => bytes(i.code()) / n.max(s),
    };
    (lanes, n)
}

fn blended(plain: &[u8; 64], old: &[u8; 64], mask: u64, lanes: usize, n: usize) -> [u8; 64] {
    let mut r = *plain;
    (0..lanes).filter(|i| mask >> i & 1 == 0).for_each(|i| r[i * n..][..n].copy_from_slice(&old[i * n..][..n]));
    r
}

#[test]
fn masks_keep_or_clear_lanes() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(5), 0);
    for code in codes().filter(|c| c.op_code().can_use_op_mask_register() && !c.op_code().require_op_mask_register()) {
        for round in 0..rounds(8) {
            let mut f = any_fields(&mut r, 32);
            if round % 2 != 0 || form(code, f).is_none() {
                f.rm = Rm::Mem;
                f.b = code.op_code().can_broadcast() && round % 4 == 1
            }
            let Some((i, new)) = form(code, f) else { continue };
            let name = name(&i);
            let must_differ = name.contains("mulc") || name.contains("maddc");
            let clash = |i: &Instruction| (1..=sources(i)).any(|n| i.op_register(n) == i.op0_register());
            if ["compress", "expand"].iter().any(|n| name.contains(n)) || must_differ && clash(&i) {
                continue;
            }
            seen += (round == 0) as u32;
            let mut g = regs(&mut r);
            let k = 1 + r.below(7) as u8;
            let on = r.of(&[0, u64::MAX, r.0, r.0 >> 9]);
            set_k(&mut g, k, on);
            let memory = r.vector();
            let at = DATA + 0x400;
            m.c.poke(at, &memory);
            let all = m.run(&new, &g).unwrap_or_else(|e| panic!("{i}: {e:?} {new:02x?}"));
            let wrote = m.data(at);
            let (lanes, n) = lanes_of(&i);
            for z in [false, true] {
                let Some((i, new)) = form(code, Fields { k, z, ..f }) else { continue };
                m.c.poke(at, &memory);
                let got = m.run(&new, &g).unwrap_or_else(|e| panic!("{i}: {e:?} {new:02x?}"));
                if i.op0_kind() == OpKind::Memory {
                    assert_eq!(m.data(at), blended(&wrote, &memory, on, lanes, n), "{i} {on:x}");
                    continue;
                }
                let d = i.op0_register().number() as u8;
                if i.op0_register().is_k() {
                    assert_eq!(k_of(&got, d), k_of(&all, d) & on, "{i} {on:x}");
                    continue;
                }
                let old = match z {
                    true => [0; 64],
                    false if name.contains("blendm") => zmm(&g, i.op1_register().number() as u8),
                    false => zmm(&g, d),
                };
                let want = blended(&zmm(&all, d), &old, on, lanes, n);
                assert_eq!(zmm(&got, d), want, "{i} {on:x}");
                assert_eq!(got.mxcsr & !all.mxcsr, 0, "{i}");
                if on & (u64::MAX >> (64 - lanes)) == 0 {
                    assert_eq!(got.mxcsr, g.mxcsr, "{i}")
                }
            }
        }
    }
    assert!(seen > 900, "{seen}")
}

#[test]
fn memory_is_like_a_register() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(6), 0);
    for code in codes() {
        for round in 0..rounds(6) {
            let b = round % 2 == 1;
            let f = Fields { k: (round / 2 % 2) as u8, ..Fields::default() };
            let Some((i, new)) = form(code, f) else { break };
            let Some((j, from)) = form(code, Fields { rm: Rm::Mem, b, ..f }) else { continue };
            let last = sources(&i);
            if j.op0_kind() == OpKind::Memory && f.k == 0 {
                let (g, size) = (regs(&mut r), j.memory_size().size());
                let mut want = r.vector();
                m.c.poke(DATA + 0x400, &want);
                let there = m.run(&new, &g).unwrap();
                let v = if i.op0_register().is_gpr() { of_number(there.r[3]) } else { zmm(&there, 3) };
                want[..size].copy_from_slice(&v[..size]);
                m.run(&from, &g).unwrap();
                assert_eq!(m.data(DATA + 0x400), want, "{j}");
                continue;
            }
            if !i.op_register(last).is_vector_register() || j.op_kind(last) != OpKind::Memory {
                continue;
            }
            seen += (round == 0) as u32;
            let mut g = regs(&mut r);
            let mut v = zmm(&g, 3);
            let size = j.memory_size().size();
            if b {
                (size..64).for_each(|i| v[i] = v[i - size])
            }
            set_zmm(&mut g, 3, &v);
            let mut part = r.vector();
            part[..size].copy_from_slice(&v[..size]);
            m.c.poke(DATA + 0x400, &part);
            let mut want = m.run(&new, &g).unwrap_or_else(|e| panic!("{i}: {e:?}"));
            if ["vmovss", "vmovsd", "vmovsh"].contains(&&name(&i)[..]) {
                let mut low = zmm(&want, 1);
                low[size..].fill(0);
                set_zmm(&mut want, 1, &low)
            }
            let got = m.run(&from, &g).unwrap_or_else(|e| panic!("{j}: {e:?}"));
            assert!(got == want, "{j} is not {i}\n{}", differ(&got, &want));
        }
    }
    assert!(seen > 700, "{seen}");
    // this one has no form with a register for memory
    let (_, store) = form(Code::EVEX_Vmovsh_m16_k1_xmm, Fields { rm: Rm::Mem, ..Fields::default() }).unwrap();
    let g = regs(&mut r);
    let mut want = m.data(DATA + 0x400);
    m.run(&store, &g).unwrap();
    want[..2].copy_from_slice(&zmm(&g, 1)[..2]);
    assert_eq!(m.data(DATA + 0x400), want)
}

#[test]
fn rounding_in_the_instruction_is_that_of_mxcsr() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(7), 0);
    for code in codes() {
        let o = code.op_code();
        for round in 0..rounds(8) {
            let f = any_fields(&mut r, 32);
            let Some((i, new)) = form(code, f) else { break };
            let rc = (round % 4) as u8;
            let l = if o.can_use_rounding_control() { Some(rc) } else { None };
            if l.is_none() && !o.can_suppress_all_exceptions() {
                break;
            }
            let Some((j, own)) = form(code, Fields { b: true, l, ..f }) else { break };
            let mut g = regs(&mut r);
            g.mxcsr = 0x1f80 | r.of(&[0, 0x8040]);
            let mut h = g.clone();
            if l.is_some() {
                h.mxcsr |= (rc as u32) << 13
            }
            // an instruction with its own rounding does not raise anything, even if it is unmasked
            g.mxcsr &= !0x1f80;
            let Ok(mut want) = m.run(&new, &h) else { break };
            seen += (round == 0) as u32;
            let got = m.run(&own, &g).unwrap_or_else(|e| panic!("{j}: {e:?} {own:02x?}"));
            want.mxcsr = g.mxcsr;
            assert!(got == want, "{j} is not {i} rounding {rc}\n{}", differ(&got, &want));
        }
    }
    assert!(seen > 250, "{seen}")
}

#[test]
fn compressed_and_expanded() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(8), 0);
    let at = DATA + 0x400;
    for code in codes() {
        for round in 0..rounds(24) {
            let rm = if round % 2 == 0 { Rm::Reg(3) } else { Rm::Mem };
            let f = Fields { k: 1, z: round % 3 == 0, rm, ..Fields::default() };
            let Some((i, new)) = form(code, f).or_else(|| form(code, Fields { z: false, ..f })) else { continue };
            let (name, n) = (name(&i), widths(&name(&i)).0);
            let (expand, compress) = (name.contains("expand"), name.contains("compress"));
            if !expand && !compress {
                break;
            }
            seen += (round == 0) as u32;
            let mut g = regs(&mut r);
            let memory = r.vector();
            m.c.poke(at, &memory);
            let lanes = bytes(code) / n;
            let mask = r.of(&[0, u64::MAX, r.0, r.0 >> 9]);
            set_k(&mut g, 1, mask);
            let on: Vec<usize> = (0..lanes).filter(|i| mask >> i & 1 != 0).collect();
            let to_memory = i.op0_kind() == OpKind::Memory;
            let from = if i.op1_kind() == OpKind::Memory { memory } else { zmm(&g, i.op1_register().number() as u8) };
            let mut want = match i.zeroing_masking() {
                _ if to_memory => memory,
                true => [0; 64],
                false => zmm(&g, i.op0_register().number() as u8),
            };
            want[if to_memory { 64 } else { bytes(code) }..].fill(0);
            for (few, many) in on.iter().enumerate() {
                let (p, q) = if expand { (few, *many) } else { (*many, few) };
                put(&mut want, n, q, get(&from, n, p))
            }
            let got = m.run(&new, &g).unwrap_or_else(|e| panic!("{i}: {e:?}"));
            let have = if to_memory { m.data(at) } else { zmm(&got, i.op0_register().number() as u8) };
            assert_eq!(have, want, "{i} {mask:x}");
        }
    }
    assert!(seen >= 36, "{seen}");
    // only as many elements as there are active lanes have to be there
    let (_, load) =
        form(Code::EVEX_Vpexpandb_zmm_k1z_zmmm512, Fields { k: 1, rm: Rm::Mem, ..Fields::default() }).unwrap();
    let (_, store) =
        form(Code::EVEX_Vpcompressb_zmmm512_k1z_zmm, Fields { k: 1, rm: Rm::Mem, ..Fields::default() }).unwrap();
    for bytes in [load, store] {
        let mut g = regs(&mut r);
        g.r[reg::RDI as usize] = END - 5;
        set_k(&mut g, 1, 0x8000_0000_0001_0111);
        assert!(m.run(&bytes, &g).is_ok());
        g.r[reg::RDI as usize] = END - 4;
        assert!(matches!(m.run(&bytes, &g), Err(Fault::Page { at: END, .. })));
        assert_eq!(k_of(&m.c.regs, 1), k_of(&g, 1))
    }
}

#[test]
fn masked_lanes_do_not_fault() {
    let (mut m, mut r) = (Machine::new(), dice(9));
    let mut check = |code: Code, b: bool, elements: usize, n: usize, quiet: bool| {
        let f = Fields { k: 1, rm: Rm::Mem, b, ..Fields::default() };
        let (i, bytes) = form(code, f).unwrap();
        for have in [0, 1, elements - 1] {
            let mut g = regs(&mut r);
            g.r[reg::RDI as usize] = END - (have * n) as u64;
            set_k(&mut g, 1, (1 << have) - 1);
            let got = m.run(&bytes, &g);
            assert_eq!(got.is_ok(), quiet, "{i} {have}");
            set_k(&mut g, 1, 1 << have);
            let got = m.run(&bytes, &g);
            assert!(matches!(got, Err(Fault::Page { .. })), "{i} {have}");
            assert!(m.c.regs.normal().zmm(1) == g.zmm(1), "{i}")
        }
    };
    check(Code::EVEX_Vaddps_zmm_k1z_zmm_zmmm512b32_er, false, 16, 4, true);
    check(Code::EVEX_Vaddpd_xmm_k1z_xmm_xmmm128b64, false, 2, 8, true);
    check(Code::EVEX_Vpaddb_zmm_k1z_zmm_zmmm512, false, 64, 1, true);
    check(Code::EVEX_Vmovdqu16_zmm_k1z_zmmm512, false, 32, 2, true);
    check(Code::EVEX_Vmovdqu8_zmmm512_k1z_zmm, false, 64, 1, true);
    check(Code::EVEX_Vmovups_ymmm256_k1z_ymm, false, 8, 4, true);
    check(Code::EVEX_Vcvtps2pd_zmm_k1z_ymmm256b32_sae, false, 8, 4, true);
    check(Code::EVEX_Vpmovzxbq_zmm_k1z_xmmm64, false, 8, 1, true);
    check(Code::EVEX_Vpmovqb_xmmm64_k1z_zmm, false, 8, 1, true);
    check(Code::EVEX_Vpcmpd_kr_k1_zmm_zmmm512b32_imm8, false, 16, 4, true);
    check(Code::EVEX_Vbroadcasti32x8_zmm_k1z_m256, false, 8, 4, true);
    check(Code::EVEX_Vpermb_zmm_k1z_zmm_zmmm512, false, 64, 1, false);
    check(Code::EVEX_Vpunpcklbw_zmm_k1z_zmm_zmmm512, false, 64, 1, false);
    let mut one = |code: Code, b: bool, quiet: bool| {
        let (i, bytes) = form(code, Fields { k: 1, rm: Rm::Mem, b, ..Fields::default() }).unwrap();
        let mut g = regs(&mut r);
        g.r[reg::RDI as usize] = END;
        // the lowest bit counts for scalars, all of them for a broadcast
        set_k(&mut g, 1, if b { 0xffff << 16 } else { 0xfe });
        assert_eq!(m.run(&bytes, &g).is_ok(), quiet, "{i}");
        set_k(&mut g, 1, if b { 0x8000 } else { 1 });
        assert!(m.run(&bytes, &g).is_err(), "{i}")
    };
    one(Code::EVEX_Vaddss_xmm_k1z_xmm_xmmm32_er, false, true);
    one(Code::EVEX_Vmovsd_xmm_k1z_m64, false, true);
    one(Code::EVEX_Vmovss_m32_k1_xmm, false, true);
    one(Code::EVEX_Vaddps_zmm_k1z_zmm_zmmm512b32_er, true, true);
}

fn gathers(name: &str) -> Option<(usize, usize, bool)> {
    let scatter = name.contains("scatter");
    let tail = name.strip_prefix("vp").or(name.strip_prefix('v'))?;
    let tail = tail.strip_prefix("gather").or(tail.strip_prefix("scatter"))?;
    let index = if tail.starts_with('d') { 4 } else { 8 };
    Some((if tail.ends_with(['d', 's']) && tail != "dpd" && tail != "qpd" { 4 } else { 8 }, index, scatter))
}

#[test]
fn gathered_and_scattered() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(10), 0);
    for code in codes() {
        let f = Fields { reg: 17, k: 2, rm: Rm::Index(29), ..Fields::default() };
        for round in 0..rounds(20) {
            let Some((i, bytes)) = form(code, f) else { break };
            let Some((n, s, scatter)) = gathers(&name(&i)) else { break };
            seen += (round == 0) as u32;
            let size = 16 << code.op_code().l();
            let lanes = size / n.max(s);
            let mut g = regs(&mut r);
            let mut index = [0u8; 64];
            let base = DATA + 0x800;
            // the last lanes are behind the end in every fourth round
            let bad = if round % 4 == 3 { r.below(lanes as u64) as usize } else { lanes };
            for i in 0..lanes {
                let at = if i >= bad { 0x4000 + 8 * i as i64 } else { r.below(0x1000) as i64 - 0x800 };
                put(&mut index, s, i, at as u64)
            }
            g.r[reg::RDI as usize] = base;
            set_zmm(&mut g, 29, &index);
            let on = r.next();
            set_k(&mut g, 2, on);
            let mut memory: Vec<u8> = (0..END - DATA).map(|_| r.next() as u8).collect();
            m.c.poke(DATA, &memory);
            let (mut v, mut left) = (zmm(&g, 17), on & (u64::MAX >> (64 - lanes)));
            let mut fault = false;
            for i in (0..lanes).filter(|i| on >> i & 1 != 0) {
                if i >= bad {
                    fault = true;
                    break;
                }
                let away = (get(&index, s, i) << (64 - 8 * s)) as i64 >> (64 - 8 * s);
                let at = (0x800 + away) as usize;
                if scatter {
                    memory[at..at + n].copy_from_slice(&v[i * n..][..n])
                } else {
                    v[i * n..][..n].copy_from_slice(&memory[at..at + n])
                }
                left &= !(1 << i)
            }
            if !scatter && !fault {
                v[lanes * n..].fill(0)
            }
            if fault {
                left |= on & !(u64::MAX >> (64 - lanes))
            }
            let e = m.run(&bytes, &g);
            assert_eq!(e.is_err(), fault, "{i} {on:x}");
            let got = m.c.regs.normal();
            assert_eq!(zmm(&got, 17), v, "{i} {on:x}");
            assert_eq!(k_of(&got, 2), left, "{i} {on:x}");
            let mut have = vec![0; memory.len()];
            m.c.peek(DATA, &mut have);
            assert!(have == memory, "{i}");
            if fault {
                // the rest of the lanes after the page is there
                let mut g = got;
                put(&mut index, s, 0, 0);
                (0..lanes).for_each(|i| put(&mut index, s, i, 8 * i as u64));
                set_zmm(&mut g, 29, &index);
                assert!(m.run(&bytes, &g).is_ok());
                assert_eq!(k_of(&m.c.regs, 2), 0)
            }
        }
    }
    assert_eq!(seen, 48)
}

#[test]
fn numbers_in_general_registers() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(11), 0);
    for code in codes() {
        for round in 0..rounds(200) {
            let f = Fields { reg: r.of(&[1, 5, 9, 14]), ..any_fields(&mut r, 16) };
            let Some((i, bytes)) = form(code, f) else { break };
            let name = name(&i);
            let gpr = |r: Register| (r.number(), r.size() * 8);
            let Some((from, to)) = name.strip_prefix("vcvt").and_then(|n| n.trim_start_matches('t').split_once('2'))
            else {
                break;
            };
            let float = |t: &str| [("sh", 2), ("ss", 4), ("sd", 8)].iter().find(|k| k.0 == t).map(|k| shape(k.1));
            let mut g = regs(&mut r);
            g.mxcsr = 0x1f80 | (r.below(4) as u32) << 13;
            let mut u = Unit { mode: (g.mxcsr >> 13 & 3) as u8, seen: 0 };
            if let (Some(s), "si" | "usi") = (float(from), to) {
                let (d, bits) = gpr(i.op0_register());
                if name.starts_with("vcvtt") {
                    u.mode = 3
                }
                let v = get(&zmm(&g, i.op1_register().number() as u8), s.bits as usize / 8, 0);
                let want = s.to_int(&mut u, v, bits as u32, to == "si");
                let got = m.run(&bytes, &g).unwrap();
                assert_eq!((got.r[d], got.mxcsr & 63), (want, u.seen), "{i} {v:x}");
            } else if let ("si" | "usi", Some(s)) = (from, float(to)) {
                let (b, bits) = gpr(i.op2_register());
                g.r[b] = r.next() >> r.below(64);
                let v = g.r[b] << (64 - bits) >> (64 - bits);
                let v = if from == "usi" { v as i128 } else { ((v << (64 - bits)) as i64 >> (64 - bits)) as i128 };
                let want = s.pack(&mut u, v < 0, v.unsigned_abs(), 0, false);
                let mut all = zmm(&g, i.op1_register().number() as u8);
                all[16..].fill(0);
                put(&mut all, s.bits as usize / 8, 0, want);
                let got = m.run(&bytes, &g).unwrap();
                assert_eq!(zmm(&got, i.op0_register().number() as u8), all, "{i} {v:x}");
                assert_eq!(got.mxcsr & 63, u.seen, "{i} {v:x}");
            } else {
                break;
            }
            seen += (round == 0) as u32
        }
    }
    assert!(seen >= 30, "{seen}")
}

#[test]
fn estimates_are_close() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(12), 0);
    for code in codes() {
        for round in 0..rounds(40) {
            let Some((i, bytes)) = form(code, Fields::default()) else { break };
            let name = name(&i);
            let root = name.starts_with("vrsqrt");
            if !root && !name.starts_with("vrcp") {
                break;
            }
            seen += (round == 0) as u32;
            let g = regs(&mut r);
            let got = zmm(&m.run(&bytes, &g).unwrap(), 1);
            let (lanes, n) = lanes_of(&i);
            let (f, from) = (shape(n), zmm(&g, i.op_register(sources(&i)).number() as u8));
            for lane in 0..lanes {
                let (v, have) = (get(&from, n, lane), get(&got, n, lane));
                let neg = v & f.sign() != 0;
                let (m, e) = match f.num(v) {
                    Num::Fin(_, 0, _) => {
                        assert_eq!(have, f.signed(neg, f.inf()), "{i}");
                        continue;
                    }
                    Num::Fin(_, m, e) if !(root && neg) => (m as f64, e),
                    Num::Inf(false) => {
                        assert_eq!(have, 0);
                        continue;
                    }
                    Num::Inf(true) if !root => {
                        assert_eq!(have, f.sign());
                        continue;
                    }
                    Num::Quiet | Num::Signaling => {
                        assert_eq!(have, v | f.quiet());
                        continue;
                    }
                    _ => {
                        assert_eq!(have, f.nan(), "{i} {v:x}");
                        continue;
                    }
                };
                // the estimate times the number, or its square, is close to 1
                let error = match f.num(have) {
                    Num::Fin(s, p, q) if root => {
                        assert!(!s);
                        ((p as f64).powi(2) * m * 2f64.powi(e / 2 + q) * 2f64.powi(e - e / 2 + q)).sqrt() - 1.0
                    }
                    Num::Fin(s, p, q) => {
                        assert_eq!(s, neg);
                        p as f64 * m * 2f64.powi(e / 2) * 2f64.powi(e - e / 2 + q) - 1.0
                    }
                    Num::Inf(s) => {
                        assert!(s == neg && f.is_denormal(v), "{i} {v:x}");
                        continue;
                    }
                    _ => panic!("{i} {v:x}"),
                };
                let bound = if n == 2 { 2f64.powi(-11) + 2f64.powi(-14) } else { 2f64.powi(-14) };
                // results that are denormal have fewer digits
                assert!(
                    error.abs() < bound || f.is_denormal(have) || have & !f.sign() == 0,
                    "{i} {v:x} {have:x} {error}"
                )
            }
        }
    }
    assert!(seen >= 24, "{seen}")
}

#[test]
fn intersections_and_comparisons() {
    let (mut m, mut r) = (Machine::new(), dice(13));
    for code in codes() {
        for _ in 0..rounds(20) {
            let Some((i, bytes)) = form(code, Fields { reg: 5, ..Fields::default() }) else { break };
            let name = name(&i);
            let mut g = regs(&mut r);
            if name.starts_with("vp2intersect") {
                let (lanes, n) = lanes_of(&i);
                let few: Vec<u8> = (0..16).map(|_| r.below(20) as u8).collect();
                for v in [2, 3] {
                    let mut b = [0; 64];
                    (0..lanes).for_each(|i| put(&mut b, n, i, few[r.below(16) as usize] as u64));
                    set_zmm(&mut g, v, &b)
                }
                let (a, b) = (zmm(&g, 2), zmm(&g, 3));
                let both = |x: &[u8; 64], y: &[u8; 64]| {
                    (0..lanes).filter(|i| (0..lanes).any(|j| get(x, n, *i) == get(y, n, j))).fold(0, |m, i| m | 1 << i)
                };
                let got = m.run(&bytes, &g).unwrap();
                assert_eq!((k_of(&got, 4), k_of(&got, 5)), (both(&a, &b), both(&b, &a)), "{i}")
            } else if name.ends_with("comish") {
                let f = shape(2);
                let (a, b) = (get(&zmm(&g, 5), 2, 0), get(&zmm(&g, 3), 2, 0));
                let mut u = Unit::default();
                let nan = f.nans(&mut u, &[a, b]).is_some();
                if nan && name == "vcomish" {
                    u.seen |= float::IE
                }
                let value = |v: u64| match f.num(v) {
                    Num::Fin(s, m, e) => plain::times_power(m as f64, e) * if s { -1.0 } else { 1.0 },
                    Num::Inf(s) => f64::INFINITY * if s { -1.0 } else { 1.0 },
                    _ => f64::NAN,
                };
                let (a, b) = (value(a), value(b));
                let flags = if nan { 0x45 } else { (a == b) as u64 * 0x40 | (a < b) as u64 };
                let got = m.run(&bytes, &g).unwrap();
                assert_eq!((got.eflags() & 0x8d5, got.mxcsr & 63), (flags, u.seen), "{i}")
            } else {
                break;
            }
        }
    }
}

#[test]
fn mask_registers() {
    let (mut m, mut r, mut seen) = (Machine::new(), dice(14), std::collections::BTreeSet::new());
    let codes = Code::values().filter(|c| c.op_code().encoding() == EncodingKind::VEX);
    for code in codes.filter(|c| format!("{c:?}").starts_with("VEX_K") && !format!("{c:?}").contains("KNC")) {
        for round in 0..rounds(40) {
            let mut f = Fields { reg: 1, v: 2, rm: Rm::Reg(3), imm: r.below(70) as u8, ..Fields::default() };
            let w = code.op_code().w() == 1;
            let Some((i, bytes)) =
                [f, Fields { v: 0, ..f }, Fields { rm: Rm::Mem, v: 0, ..f }].into_iter().find_map(|g| {
                    f = g;
                    vex(code, w, g).filter(|(i, _)| i.code() == code)
                })
            else {
                panic!("{code:?}")
            };
            let name = name(&i);
            seen.insert(name.clone());
            let bits = [("b", 8), ("w", 16), ("d", 32), ("q", 64)].iter().find(|e| name.ends_with(e.0)).unwrap().1;
            let bits = if name.starts_with("kunpck") {
                [("bw", 16), ("wd", 32), ("dq", 64)].iter().find(|e| name.ends_with(e.0)).unwrap().1
            } else {
                bits
            };
            let all = u64::MAX >> (64 - bits);
            let mut g = regs(&mut r);
            if round % 4 == 0 {
                let v = r.of(&[0, all]);
                (1..4).for_each(|n| set_k(&mut g, n, v))
            }
            m.c.poke(DATA + 0x400, &r.vector());
            let read = |n: u32| match i.op_kind(n) {
                OpKind::Memory => get(&m.data(DATA + 0x400), 8, 0),
                _ if i.op_register(n).is_k() => k_of(&g, i.op_register(n).number() as u8),
                _ => g.r[i.op_register(n).number()],
            };
            let (a, b) = (read(1) & all, if i.op_count() > 2 { read(2) } else { 0 } & all);
            let low = |v: u64| v & (all >> (bits / 2));
            let imm = i.immediate8() as u32;
            let mut flags = None;
            let want = match &name[..name.len() - 1] {
                "kmov" => a,
                "kadd" => a.wrapping_add(b),
                "kand" => a & b,
                "kandn" => !a & b,
                "kor" => a | b,
                "kxor" => a ^ b,
                "kxnor" => !(a ^ b),
                "knot" => !a,
                "kshiftl" => a.checked_shl(imm).unwrap_or(0),
                "kshiftr" => a.checked_shr(imm).unwrap_or(0),
                "kunpckb" | "kunpckw" | "kunpckd" => low(a) << (bits / 2) | low(b),
                "kortest" => {
                    let v = (read(0) | read(1)) & all;
                    flags = Some(((v == 0) as u64) << 6 | (v == all) as u64);
                    0
                }
                "ktest" => {
                    let (x, y) = (read(0) & all, read(1) & all);
                    flags = Some(((x & y == 0) as u64) << 6 | (!x & y == 0) as u64);
                    0
                }
                other => panic!("{other}"),
            } & all;
            let got = m.run(&bytes, &g).unwrap_or_else(|e| panic!("{i}: {e:?}"));
            if let Some(f) = flags {
                assert_eq!(got.eflags() & 0x8d5, f, "{i}")
            } else if i.op0_kind() == OpKind::Memory {
                assert_eq!(get(&m.data(DATA + 0x400), 8, 0) & all, want, "{i}")
            } else if i.op0_register().is_k() {
                assert_eq!(k_of(&got, i.op0_register().number() as u8), want, "{i}")
            } else {
                assert_eq!(got.r[i.op0_register().number()], want, "{i}")
            }
        }
    }
    assert_eq!(seen.len(), 51)
}

#[test]
fn only_with_the_option() {
    let f = Fields { k: 0, ..Fields::default() };
    let (_, add) = form(Code::EVEX_Vaddps_xmm_k1z_xmm_xmmm128b32, f).unwrap();
    let mut m = Machine::new();
    let g = regs(&mut dice(15));
    assert!(m.run(&add, &g).is_ok());
    let leaf = |m: &Machine, n: u32, sub: u32| pretend_core::model::cpuid(&m.c, n, sub);
    assert_eq!(leaf(&m, 7, 0)[1] >> 16 & 1, 1);
    assert_eq!(leaf(&m, 0xd, 0)[..3], [0xe7, 2688, 2688]);
    assert_eq!(leaf(&m, 0xd, 7)[..2], [1024, 1664]);
    let mut m = Machine::new();
    m.c.profile.avx512 = false;
    assert_eq!(m.run(&add, &g), Err(Fault::Invalid));
    assert_eq!(m.run(&[0xc5, 0xf8, 0x90, 0xca], &g), Err(Fault::Invalid));
    assert_eq!(leaf(&m, 7, 0)[1] >> 16 & 1, 0);
    assert_eq!(leaf(&m, 0xd, 0)[..3], [7, 832, 832])
}

#[test]
fn old_instructions_and_the_upper_parts() {
    let mut m = Machine::new();
    let g = regs(&mut dice(16));
    // addps xmm1, xmm3; vaddps xmm1, xmm2, xmm3; vaddps ymm1, ymm2, ymm3; vzeroupper; vzeroall
    let sse = m.run(&[0x0f, 0x58, 0xcb], &g).unwrap();
    assert_eq!(zmm(&sse, 1)[16..], zmm(&g, 1)[16..]);
    let avx = m.run(&[0xc5, 0xe8, 0x58, 0xcb], &g).unwrap();
    assert_eq!(zmm(&avx, 1)[16..], [0; 48]);
    let avx = m.run(&[0xc5, 0xec, 0x58, 0xcb], &g).unwrap();
    assert_eq!(zmm(&avx, 1)[32..], [0; 32]);
    assert_ne!(zmm(&avx, 1)[16..32], [0; 16]);
    for (code, from) in [(0xf8, 16), (0xfc, 0)] {
        let r = m.run(&[0xc5, code, 0x77], &g).unwrap();
        for n in 0..32 {
            let mut want = zmm(&g, n);
            if n < 16 {
                want[from..].fill(0)
            }
            assert_eq!(zmm(&r, n), want, "{n}")
        }
    }
}

#[test]
fn state_goes_to_memory_and_back() {
    let mut m = Machine::new();
    let at = DATA + 0x400;
    // xsave64, xsavec64 [rdi]; xrstor64 [rdi]
    for save in [[0x48, 0x0f, 0xae, 0x27], [0x48, 0x0f, 0xc7, 0x27]] {
        for want in [0xe7u64, 0x67, 0xa4, 0x02] {
            let mut g = regs(&mut dice(17 + want));
            (g.r[0], g.r[2], g.r[reg::RDI as usize]) = (want, 0, at);
            m.c.poke(at, &[0; 0xb00]);
            m.run(&save, &g).unwrap();
            let compact = save[2] == 0xc7;
            let word = |at: u64| get(&m.data(at), 8, 0);
            assert_eq!(word(at + 512), want);
            assert_eq!(word(at + 520), if compact { 1 << 63 | want } else { 0 });
            if want == 0xe7 {
                let places = if compact { [576, 832, 896, 1408] } else { [576, 1088, 1152, 1664] };
                assert_eq!(m.data(at + places[0])[..16], zmm(&g, 0)[16..32]);
                assert_eq!(word(at + places[1] + 8), k_of(&g, 1));
                assert_eq!(m.data(at + places[2] + 32)[..32], zmm(&g, 1)[32..]);
                assert_eq!(m.data(at + places[3] + 64), zmm(&g, 17))
            }
            let mut other = regs(&mut dice(99));
            (other.r[0], other.r[2], other.r[reg::RDI as usize]) = (want, 0, at);
            let got = m.run(&[0x48, 0x0f, 0xae, 0x2f], &other).unwrap();
            for n in 0..32 {
                let (new, old) = (zmm(&g, n), zmm(&other, n));
                let from = |bit: u64| if want >> bit & 1 != 0 { new } else { old };
                let mut all = from(7);
                if n < 16 {
                    all[..16].copy_from_slice(&from(1)[..16]);
                    all[16..32].copy_from_slice(&from(2)[16..32]);
                    all[32..].copy_from_slice(&from(6)[32..])
                }
                assert_eq!(zmm(&got, n), all, "{want:x} {n}")
            }
            (0..8).for_each(|n| assert_eq!(k_of(&got, n), k_of(if want >> 5 & 1 != 0 { &g } else { &other }, n)))
        }
    }
    let _ = V::default();
}
