//! Hand-assembled programs for behavior that the differential tests cannot cover.

use super::*;
use crate::cpu::{Cpu, Exit, Fault, Regs, Sys};
use crate::jit::Jit;
use crate::mem::{Mem, R, W, X};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const A: usize = a(0) as usize;

fn bytes(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// Runs `code` interpreted and compiled. 3600 is not a valid instruction and ends the run.
fn run(feat: u64, code: &str, set: impl Fn(&mut Cpu)) -> (Exit, Box<Cpu>) {
    let one = |fast: bool| {
        let mut m = Mem::new();
        m.map_zero(CODE, 0x1000, R | W | X);
        m.map_zero(DATA, 0x1000, R | W);
        let mut c = Cpu::new(m);
        c.regs = Regs { arch: Arch::Tricore, bits: 32, mode: mode::KERNEL, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        c.profile.feat = feat;
        for i in 0..4 {
            c.poke(DATA + 64 * i, &(0x800 + (i as u32 + 1) % 4).to_le_bytes());
        }
        (c.regs.sys[FCX], c.regs.sys[LCX], c.regs.r[A + 10]) = (0x800, 0x803, DATA + 0x800);
        c.poke(CODE, &bytes(&format!("{code} 3600")));
        set(&mut c);
        (FAMILY.enter)(&mut c.regs, CODE);
        if fast {
            c.code.jit = Some(Jit::new().unwrap());
            (c.code.sync, c.code.hot) = (true, 0)
        }
        (c.run(1000), c)
    };
    let ((e, c), (e2, c2)) = (one(false), one(true));
    assert_eq!((e, c.regs.pc, c.icount, psw(&c.regs)), (e2, c2.regs.pc, c2.icount, psw(&c2.regs)), "{code}");
    assert_eq!((&c.regs.r[..16], &c.regs.r[A..A + 16]), (&c2.regs.r[..16], &c2.regs.r[A..A + 16]), "{code}");
    assert_eq!((at(&c, DATA, 0x1000), &c.regs.sys), (at(&c2, DATA, 0x1000), &c2.regs.sys), "{code}");
    (e, c)
}

fn at(c: &Cpu, a: u64, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    c.peek(a, &mut b);
    b
}

fn word(c: &Cpu, a: u64) -> u32 {
    u32::from_le_bytes(at(c, a, 4).try_into().unwrap())
}

const END: Exit = Exit::Fault(Fault::Invalid);
const fn trap(n: u32) -> Exit {
    Exit::Fault(Fault::Trap(n))
}

#[test]
fn calls_in_a_loop() {
    let code = "8254 8208 a032 6d000d00 4228 c214 fc2c 3600 000000000000000000000000 0000 8298 0242 e242 0090";
    for f in [feat::TC1796, feat::TC27X, 0] {
        let (e, c) = run(f, code, |c| (c.regs.r[A + 11], c.regs.sys[ICR]) = (0x1234, 0x8155));
        assert_eq!((e, c.regs.pc, c.regs.r[8], c.regs.r[4]), (END, CODE + 0x10, 174, 9));
        assert_eq!((c.regs.r[A + 11], c.regs.sys[FCX], c.regs.sys[PCXI], psw(&c.regs)), (0x1234, 0x800, 0, 0xb80));
        assert_eq!((word(&c, DATA), word(&c, DATA + 4), word(&c, DATA + 16)), (0x801, 0xb81 - 1, 110));
    }
    let (e, c) = run(0, code, |c| c.regs.sys[LCX] = 0x800);
    assert_eq!((e, c.regs.pc, c.regs.sys[FCX], word(&c, DATA + 4)), (trap(0x301), CODE + 6, 0x800, 0));
    for (f, icr, pcxi) in [(feat::TC1797, 0x155, 0x55c0_0800), (feat::TC27X, 0x8055, 0x1570_0800)] {
        let (_, c) = run(f, "5c02 0000 3600", |c| c.regs.sys[ICR] = icr);
        assert_eq!((c.regs.sys[PCXI], c.regs.r[A + 11], psw(&c.regs)), (pcxi, CODE + 2, 0xb81));
    }
}

#[test]
fn products_of_a_ring() {
    let code = "29410405 09620401 83217188 fc7a";
    let ring: [i16; 6] = [0x4000, -0x2000, 0x7fff, 0x1234, -0x8000, 3];
    let list: [i16; 10] = [0x100, -0x200, 0x7fff, 0x7fff, -1, 0x55, 0x1000, 0x2000, 0x3000, -0x4000];
    let (e, c) = run(0, code, |c| {
        c.poke(DATA + 0x400, &ring.map(i16::to_le_bytes).concat());
        c.poke(DATA + 0x500, &list.map(i16::to_le_bytes).concat());
        (c.regs.r[A + 4], c.regs.r[A + 5], c.regs.r[A + 6], c.regs.r[A + 7]) =
            (DATA + 0x400, 12 << 16 | 4, DATA + 0x500, 4)
    });
    let sum: i64 = (0..10).map(|i| (ring[(i + 2) % 6] as i64 * list[i] as i64) << 17).sum();
    assert_eq!((e, c.regs.r[8] | c.regs.r[9] << 32), (END, sum as u64));
    assert_eq!((c.regs.r[A + 5], c.regs.r[A + 6], c.regs.r[A + 7]), (12 << 16, DATA + 0x514, 0xffff_ffff));
    let (_, c) = run(0, "29410005 a9420405", |c| {
        c.regs.r[2] = 0x1111_2222;
        c.poke(DATA + 0x400, &ring.map(i16::to_le_bytes).concat());
        (c.regs.r[A + 4], c.regs.r[A + 5]) = (DATA + 0x400, 6 << 16 | 4)
    });
    assert_eq!((c.regs.r[1], c.regs.r[A + 5]), (0x4000_7fff, 6 << 16 | 2));
    assert_eq!(at(&c, DATA + 0x400, 8), bytes("1111 00e0 2222 3412"));
}

#[test]
fn numbers_with_fractions() {
    let two = |code: &str, a: u32, b: u32, psw: u32| {
        let (_, c) = run(0, code, |c| {
            set_psw(&mut c.regs, psw);
            (c.regs.r[3], c.regs.r[4]) = (a as u64, b as u64)
        });
        (c.regs.r[2] as u32, super::regs::psw(&c.regs) >> 26)
    };
    let one = 1f32.to_bits();
    for (way, up, down) in [
        (0, 0x3eaa_aaab, 0xbeaa_aaab),
        (1, 0x3eaa_aaab, 0xbeaa_aaaa),
        (2, 0x3eaa_aaaa, 0xbeaa_aaab),
        (3, 0x3eaa_aaaa, 0xbeaa_aaaa),
    ] {
        let psw = 0xb80 | way << 24;
        assert_eq!(two("4b435020", one, 3f32.to_bits(), psw), (up, 0b100001));
        assert_eq!(two("4b435020", one | 1 << 31, 3f32.to_bits(), psw), (down, 0b100001));
        let (_, c) = run(0, "4b05c000 4b435020", |c| {
            (c.regs.r[3], c.regs.r[4], c.regs.r[5]) = (one as u64, 3f32.to_bits() as u64, 0x300 | way as u64)
        });
        assert_eq!((c.regs.r[2] as u32, psw_way(&c)), (up, way));
    }
    assert_eq!(two("4b032021", 3e9f32.to_bits(), 0, 0xb80), (3_000_000_000, 0));
    assert_eq!(two("4b032021", 5e9f32.to_bits(), 0, 0xb80), (0xffff_ffff, 0b110000));
    assert_eq!(two("4b032021", (-1f32).to_bits(), 0, 0xb80), (0, 0b110000));
    assert_eq!(two("4b431021", 3f32.to_bits(), 2, 0xb80), (0x6000_0000, 0));
    assert_eq!(two("4b431021", one, 0, 0xb80), (0x7fff_ffff, 0b110000));
    assert_eq!(two("4b435021", 0x6000_0000, 2, 0xb80), (3f32.to_bits(), 0));
    assert_eq!(two("4b435021", 0x8000_0000, 0x1ff, 0xb80), ((-0.5f32).to_bits(), 0));
}

fn psw_way(c: &Cpu) -> u32 {
    psw(&c.regs) >> 24 & 3
}

#[test]
fn traps_and_rights() {
    let nothing = |_: &mut Cpu| ();
    assert_eq!(run(0, "ad708000", nothing).0, trap(0x607));
    assert_eq!(run(0, "73216a30", nothing).0, trap(0x203));
    let mode = |io: u32| move |c: &mut Cpu| set_psw(&mut c.regs, 0x380 | io << 10);
    for (code, can) in [("cd41e00f", 2), ("0d000003", 1)] {
        for io in 0..3 {
            assert_eq!(
                run(0, code, mode(io)).0,
                if io >= can { END } else { Exit::Fault(Fault::Protection) },
                "{code} {io}"
            );
        }
    }
    let place = |n: u64| move |c: &mut Cpu| c.regs.r[A + 4] = DATA + n;
    let align = Exit::Fault(Fault::Align);
    assert_eq!(
        [
            run(0, "5440", place(1)).0,
            run(0, "5440", place(2)).0,
            run(0, "d440", place(2)).0,
            run(0, "d440", place(4)).0
        ],
        [align, END, align, END]
    );
    assert_eq!(run(0, "d440", |c| set_psw(&mut c.regs, 0xa80)).0, trap(0x107));
    assert_eq!(run(0, "0d000005", |c| set_psw(&mut c.regs, 0x4000_0b80)).0, trap(0x501));
    assert_eq!(run(0, "0d004005", |c| set_psw(&mut c.regs, 0x2000_0b80)).0, trap(0x502));
    let (e, c) = run(feat::TC27X, "61000400 3600 0000 0070", |c| c.regs.r[A + 11] = 0x1234);
    assert_eq!(
        (e, c.regs.pc, c.regs.r[A + 10], c.regs.r[A + 11], word(&c, DATA + 0x7fc)),
        (END, CODE + 4, DATA + 0x800, 0x1234, 0x1234)
    );
    assert_eq!(run(feat::TC1797, "61000400 3600 0000 0070", nothing).1.regs.pc, CODE);
}

#[test]
fn addresses_in_the_word() {
    let forms: [(u32, u32, u32, u32); 22] = [
        (0x05, 0, 0x09, 0x20),
        (0x05, 1, 0x09, 0x21),
        (0x05, 2, 0x09, 0x22),
        (0x05, 3, 0x09, 0x23),
        (0x85, 0, 0x09, 0x24),
        (0x85, 1, 0x09, 0x25),
        (0x85, 2, 0x09, 0x26),
        (0x85, 3, 0x09, 0x27),
        (0x45, 0, 0x09, 0x28),
        (0x25, 0, 0x89, 0x20),
        (0x25, 2, 0x89, 0x22),
        (0xa5, 0, 0x89, 0x24),
        (0xa5, 1, 0x89, 0x25),
        (0xa5, 2, 0x89, 0x26),
        (0xa5, 3, 0x89, 0x27),
        (0x65, 0, 0x89, 0x28),
        (0xe5, 0, 0x49, 0x20),
        (0xe5, 1, 0x49, 0x21),
        (0x15, 0, 0x49, 0x26),
        (0x15, 1, 0x49, 0x27),
        (0x15, 2, 0x49, 0x24),
        (0x15, 3, 0x49, 0x25),
    ];
    let place = 0xd000_2540u32;
    let off = place >> 28 << 14 | place & 0x3fff;
    for (op, n, op2, n2) in forms {
        let one = |w: u32| {
            let (e, c) = run(0, &w.to_le_bytes().map(|b| format!("{b:02x}")).concat(), |c| {
                c.mem.map_zero(place as u64 & !0xfff, 0x1000, R | W);
                c.poke(place as u64, &(0..64u32).map(|i| (i * 37 + 0x85) as u8).collect::<Vec<_>>());
                (0..16).for_each(|i| {
                    (c.regs.r[i], c.regs.r[A + i]) =
                        (0x8123_4567 + 0x0f1e_2d3c * i as u64 & 0xffff_ffff, DATA + 0x700 + 8 * i as u64)
                });
                c.regs.r[A + 6] = place as u64
            });
            assert_eq!((e, c.regs.pc), (END, CODE + 4), "{w:x}");
            (
                c.regs.r[..16].to_vec(),
                c.regs.r[A..A + 16].to_vec(),
                (0..Sys::COUNT).map(|i| c.regs.sys[i]).collect::<Vec<_>>(),
                at(&c, place as u64, 64),
            )
        };
        let word = op
            | 4 << 8
            | (off >> 14) << 12
            | (off & 63) << 16
            | (off >> 10 & 15) << 22
            | n << 26
            | (off >> 6 & 15) << 28;
        assert_eq!(one(word), one(op2 | 4 << 8 | 6 << 12 | n2 << 22), "{op:x} {n}");
    }
    for (b, bit, want) in [(1, 3, 0x89), (0, 7, 0x01)] {
        let w = 0xd5
            | bit << 8
            | b << 11
            | (off >> 14) << 12
            | (off & 63) << 16
            | (off >> 10 & 15) << 22
            | (off >> 6 & 15) << 28;
        let (_, c) = run(0, &w.to_le_bytes().map(|b| format!("{b:02x}")).concat(), |c| {
            c.mem.map_zero(place as u64 & !0xfff, 0x1000, R | W);
            c.poke(place as u64, &[0x81]);
        });
        assert_eq!(at(&c, place as u64, 2), [want, 0]);
    }
}
