//! Cases with known results. The decimal examples are from appendix A of the manual.

use super::*;
use crate::cpu::Exit;
use crate::jit::Jit;
use crate::mem::{Mem, R, W, X};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SECOND: u64 = DATA + 0x100;

fn bytes(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn run(own: u16, code: &str, a: &str, b: &str, set: impl Fn(&mut Cpu)) -> (Exit, Box<Cpu>) {
    let one = |fast: bool| {
        let mut m = Mem::new();
        m.map_zero(CODE, 0x1000, R | W | X);
        m.map_zero(DATA, 0x2000, R | W);
        let mut c = Cpu::new(m);
        c.regs = Regs { arch: Arch::S390x, bits: 64, mode: mode::BIG | mode::KERNEL, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        c.regs.mode |= own;
        (c.regs.r[1], c.regs.r[2]) = (DATA, SECOND);
        c.poke(CODE, &bytes(code));
        c.poke(DATA, &bytes(a));
        c.poke(SECOND, &bytes(b));
        set(&mut c);
        (FAMILY.enter)(&mut c.regs, CODE);
        if fast {
            c.code.jit = Some(Jit::new().unwrap());
            (c.code.sync, c.code.hot) = (true, 0)
        }
        (c.run(1000), c)
    };
    let ((e, c), (e2, c2)) = (one(false), one(true));
    assert_eq!((e, c.regs.pc, c.icount, cc(&c)), (e2, c2.regs.pc, c2.icount, cc(&c2)), "{code}");
    assert_eq!((&c.regs.r[..16], c.regs.mode), (&c2.regs.r[..16], c2.regs.mode), "{code}");
    assert_eq!(data(&c, DATA, 0x200), data(&c2, DATA, 0x200), "{code}");
    (e, c)
}

fn cc(c: &Cpu) -> u64 {
    psw(&c.regs) >> 44 & 3
}

fn data(c: &Cpu, at: u64, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    c.peek(at, &mut b);
    b
}

#[test]
fn decimal_numbers() {
    for (code, a, b, want, after) in [
        ("fa23 1000 2000", "38460d", "0112345c", "73885c", 2),
        ("fb23 1000 2000", "73885c", "0112345c", "38460d", 1),
        ("fa11 1000 2000", "999c", "001c", "000c", 3),
        ("fb11 1000 2000", "123c", "123c", "000c", 0),
        ("f842 1000 2000", "1234567890", "38460d", "000038460d", 1),
        ("fc41 1000 2000", "000038460d", "321d", "012345660c", 0),
        ("fd41 1000 2000", "012345678c", "321d", "38460d018c", 0),
        ("f933 1000 2000", "1725356d", "0072142d", "1725356d", 1),
        ("f045 1000 0003", "000123456c", "", "123456000c", 2),
        ("f035 1000 003f", "1239600d", "", "0123960d", 1),
        ("f020 1000 0002", "12345c", "", "34500c", 3),
        ("f025 1000 003e", "01250c", "", "00013c", 2),
        ("de0c 1000 2000", "4020206b2020214b202040c3d9", "0257426c", "4040f26bf5f7f44bf2f6404040", 2),
        ("de0c 1000 2000", "4020206b2020214b202040c3d9", "0000026d", "404040404040404bf2f640c3d9", 1),
        ("4e30 1000", "", "", "000000000003855c", 0),
        ("4f30 2000 5030 1000", "", "000000000025594f", "000063fa", 0),
    ] {
        let (e, c) = run(0, &format!("{code} 0a00"), a, b, |c| c.regs.r[3] = 0xf0f);
        assert_eq!((e, data(&c, DATA, want.len() / 2), cc(&c)), (Exit::Syscall, bytes(want), after), "{code}");
    }
    for (code, a, b, trap) in [
        ("fd41 1000 2000", "912345678c", "321d", 11),
        ("fa11 1000 2000", "0a1c", "001c", 7),
        ("fd41 1000 2000", "012345678c", "000c", 11),
    ] {
        let (e, c) = run(0, code, a, b, |_| {});
        let Exit::Fault(Fault::Trap(n)) = e else { panic!("{code} {e:?}") };
        assert_eq!((n & 0xff, c.regs.pc, data(&c, DATA, a.len() / 2)), (trap, CODE, bytes(a)), "{code}");
    }
}

#[test]
fn addresses_of_24_31_and_64_bits() {
    // BASSM to an address with bit 63 set enters 64-bit mode, the link keeps 31-bit mode, and BSM
    // returns to it
    let (e, c) = run(A31, "0ce3 0a05", "", "", |c| {
        c.poke(CODE + 0x100, &bytes("0bfe"));
        c.regs.r[3] = CODE + 0x101;
        c.regs.r[14] = 0x1234_5678_0000_0000;
        c.regs.r[15] = 6;
    });
    assert_eq!((e, c.regs.pc, c.regs.mode & (A31 | A24)), (Exit::Syscall, CODE + 4, A31));
    assert_eq!((c.regs.r[14], c.regs.r[15]), (0x1234_5678_8000_0000 | CODE + 2, 7));
    let (_, c) = run(0, "010c 4143 0000 010d 4153 0000 010e 4163 0000 0a00", "", "", |c| c.regs.r[3] = !15);
    assert_eq!(&c.regs.r[4..7], &[0xff_fff0, 0x7fff_fff0, !15]);
}

#[test]
fn execute_something_that_leaves() {
    let (e, c) = run(0, "4430 2000 0700 0a01", "", "", |c| (c.regs.r[2], c.regs.r[3]) = (CODE + 6, 0x24));
    assert_eq!((e, c.regs.pc, c.regs.r[X0 as usize]), (Exit::Syscall, CODE + 4, 0x25));
    let (e, c) = run(0, "4430 2000 0700 b2630012", "", "", |c| c.regs.r[2] = CODE + 6);
    assert_eq!((e, c.regs.pc), (Exit::Unknown, CODE));
    assert_eq!(c.regs.mode & (CALL | NONE), 0);
}

#[test]
fn a_fault_leaves_the_state() {
    for code in ["eb4f 1000 0124", "d2ff 1fff 1000", "eb4f 1000 0104", "e340 100c 0104"] {
        let (e, c) = run(0, code, "", "", |c| {
            c.poke(DATA + 0xff0, &[0xaa; 256]);
            c.regs.r[1] = DATA + 0xff0;
            c.regs.r[4..16].fill(0x55);
        });
        assert!(matches!(e, Exit::Fault(Fault::Page { at, .. }) if at == DATA + 0x2000), "{code} {e:?}");
        assert_eq!(
            (c.regs.pc, &c.regs.r[4..16], data(&c, DATA + 0x1f00, 0x100)),
            (CODE, &[0x55; 12][..], vec![0; 0x100]),
            "{code}"
        );
    }
    let (e, c) = run(0, "ba45 1002", "", "", |_| {});
    assert_eq!((e, c.regs.pc), (Exit::Fault(Fault::Align), CODE));
}

#[test]
fn newer_than_the_other_emulator() {
    let set = |c: &mut Cpu| c.regs.r[3..6].copy_from_slice(&[!1, 3, 0x1234_5678_9abc_def0]);
    for (code, want) in [
        ("b9f0 4873", 0xffff_fffe),
        ("b9e3 4773", 3),
        ("b974 4075", 0xffff_ffff),
        ("b966 4075", !0x1234_5678_9abc_def3),
        ("b9f5 4075", 0x9abc_def0),
        ("b965 4075", !3),
        ("b967 4073", 2),
        ("b9ed 4073", !5),
        ("b9fd 4073", 0xffff_fffa),
        ("b9e1 8073", 63),
        ("e370 1000 009d", 0x102_0304),
    ] {
        let (e, c) = run(0, &format!("{code} 0a00"), "01020304", "", set);
        assert_eq!((e, c.regs.r[7]), (Exit::Syscall, want), "{code}");
    }
    for (code, want) in [
        ("e370 1002 0038", 10 + 0x304),
        ("e370 1002 0039", 10u64.wrapping_sub(0x304)),
        ("e370 1002 003c", 10 * 0x304),
        ("e370 1000 0053", 10 * 0x102_0304),
        ("e370 1000 0083", 10 * 0x102_0304_0506_0708),
        ("e360 1000 0084", 10 * 0x102_0304_0506_0708),
        ("ef77 1000 1004", 0x102_0304_0506_0708),
        ("e370 1003 003b", 0x405_0600),
        ("b24e 0053 b24d 0075 b24f 0077", 0xffff_fffe),
    ] {
        let (e, c) = run(0, &format!("{code} 0a00"), "0102030405060708", "", |c| {
            set(c);
            c.regs.r[7] = 10
        });
        assert_eq!((e, c.regs.r[7]), (Exit::Syscall, want), "{code}");
    }
    let (e, c) = run(0, "b9bf 0087 0a00", "", "0102410341", |c| {
        c.poke(DATA + 0x41, &[0x99]);
        (c.regs.r[8], c.regs.r[9]) = (SECOND, 5)
    });
    assert_eq!((e, &c.regs.r[7..10], cc(&c)), (Exit::Syscall, &[0x99, SECOND + 2, 3][..], 1));
    let (_, c) = run(0, "b9ec 4063 0a00", "", "", set);
    assert_eq!(c.regs.r[6..8], [!0, !5]);
}

#[test]
fn vectors() {
    for (code, a, b, want) in [
        (
            "e731 2000 0066",
            "ffffffff000000010000000200000003",
            "00000000000000050000000000000000",
            "000000000000000b0000000000000000",
        ),
        ("e630 1000 3006", "0102030405060708090a0b0c0d0e0f10", "", "0807060504030201100f0e0d0c0b0a09"),
        ("e630 1000 2007", "0102030405060708090a0b0c0d0e0f10", "", "0d0e0f10090a0b0c0506070801020304"),
        (
            "e731 2000 208b",
            "61626364656667680000000000000000",
            "65660000000000020000000000000000",
            "00000000000000040000000000000000",
        ),
        (
            "e731 2000 40f3",
            "0000000000000000ffffffffffffffff",
            "00000000000000000000000000000001",
            "00000000000000010000000000000000",
        ),
        (
            "e731 2000 3067",
            "0000000000000001ffffffffffffffff",
            "00000000000000000000000000000001",
            "00000000000000010000000000000001",
        ),
        ("e603 1000 3035", "0102030405060708", "", "00000000000000000000000001020304"),
        (
            "e731 23c0 40b8",
            "00000000000000020000000000000003",
            "00000000000000050000000000000007",
            "0000000000000000000000000000003e",
        ),
        (
            "e731 2300 409e",
            "40000000000000003ff0000000000000",
            "40080000000000003ff0000000000000",
            "c018000000000000bff0000000000000",
        ),
        (
            "e731 2008 40e3",
            "3fff0000000000000000000000000000",
            "3fff0000000000000000000000000000",
            "40000000000000000000000000000000",
        ),
        ("e731 0008 40ce", "40000000000000000000000000000000", "", "3fff6a09e667f3bcc908b2fb1366ea95"),
        (
            "e731 2000 20e3",
            "3f800000400000004040000040800000",
            "3f8000003f8000003f8000003f800000",
            "40000000404000004080000040a00000",
        ),
        (
            "e731 2000 20ee",
            "00000000800000003f800000c0000000",
            "80000000000000007fc000003f800000",
            "80000000800000003f800000c0000000",
        ),
    ] {
        let (e, c) = run(0, &format!("e710 1000 0006 e720 2000 0006 {code} e730 1000 000e 0a00"), a, b, |_| {});
        assert_eq!((e, data(&c, DATA, 16)), (Exit::Syscall, bytes(want)), "{code}");
    }
    let (e, c) = run(
        0,
        "6800 1000 6820 1008 b316 0040 6040 1000 6060 1008 0a00",
        "40000000000000000000000000000000",
        "",
        |_| {},
    );
    assert_eq!((e, data(&c, DATA, 16)), (Exit::Syscall, bytes("3fff6a09e667f3bcc908b2fb1366ea95")));
}

/// Vector floating point is compared with the scalar instructions.
#[test]
fn vectors_are_like_single_numbers() {
    let mut n = 5u64;
    let mut odd = || {
        n = n.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        n ^ n >> 33
    };
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | W | X);
    m.map_zero(DATA, 0x1000, R | W);
    let mut c = Cpu::new(m);
    c.regs = Regs { arch: Arch::S390x, bits: 64, mode: mode::BIG, ..Default::default() };
    (FAMILY.reset)(&mut c.regs);
    (c.regs.r[1], c.regs.r[2]) = (DATA, SECOND);
    let clear = "b384 0000";
    let load = "e710 1000 0006 e720 2000 0006 e740 2010 0006";
    let short = [
        ("e731 2000 20e3", "0a"),
        ("e731 2000 20e2", "0b"),
        ("e731 2000 20e7", "17"),
        ("e731 2000 20e5", "0d"),
        ("e732 0000 20ce", "14"),
        ("e731 2200 408f", "0e"),
        ("e731 2200 408e", "0f"),
    ];
    let long = [
        ("e731 2000 40e3", "b34a 0004"),
        ("e731 2000 40e2", "b34b 0004"),
        ("e731 2000 40e7", "b34c 0004"),
        ("e731 2000 40e5", "b34d 0004"),
        ("e732 0000 40ce", "b316 0004"),
        ("e732 0000 40c7", "b347 0004"),
    ];
    let mut codes = Vec::new();
    for (vector, op) in short {
        let one: String = (0..4)
            .map(|i| {
                let at = 4 * i;
                match op {
                    "0e" | "0f" => format!("7800 201{at:x} 7820 100{at:x} ed20 200{at:x} 00{op} 7000 103{at:x}"),
                    _ => format!("7800 100{at:x} ed00 200{at:x} 00{op} 7000 103{at:x}"),
                }
            })
            .collect();
        codes.push(format!("{clear} {load} {vector} e730 1020 000e b38c 0050 {clear} {one} b38c 0060 0a00"));
    }
    for (vector, op) in long {
        codes.push(format!("{clear} {load} {vector} e730 1020 000e b38c 0050 {clear} 6800 1000 6820 1008 6840 2000 6860 2008 {op} 6000 1030 6020 1038 b38c 0060 0a00"));
    }
    for (k, code) in codes.iter().enumerate() {
        c.poke(CODE, &bytes(code));
        for _ in 0..3000 {
            for at in [DATA, SECOND, SECOND + 16] {
                let mut b = [0; 16];
                for i in 0..if k < short.len() { 4 } else { 1 } {
                    let r = odd();
                    let top =
                        [0, 0x7f80_0000, 0x7fc0_0000, 0x0080_0000, 0x3f80_0000, 0x7f7f_0000, 0x3fff_0000, 0x7fff_0000]
                            [r as usize % 8];
                    let v = match r >> 8 & 7 {
                        0 => top,
                        1 => top | odd() as u32 & 0xffff,
                        2 => odd() as u32,
                        _ => 0x3f00_0000 + (odd() as u32 >> 7),
                    };
                    b[4 * i..4 * i + 4].copy_from_slice(&(v | (r as u32) << 31).to_be_bytes());
                }
                if k >= short.len() && odd() & 1 == 1 {
                    b[4..12].copy_from_slice(&odd().to_be_bytes());
                }
                c.poke(at, &b);
            }
            (FAMILY.enter)(&mut c.regs, CODE);
            assert_eq!(c.run(c.icount + 100), Exit::Syscall, "{code}");
            let (x, y) = (data(&c, DATA + 0x20, 16), data(&c, DATA + 0x30, 16));
            assert_eq!(x, y, "{code}: {:02x?} {:02x?}", data(&c, DATA, 16), data(&c, SECOND, 32));
            assert_eq!(c.regs.r[5], c.regs.r[6], "{code}: {:02x?} {:02x?}", data(&c, DATA, 16), data(&c, SECOND, 32));
        }
    }
}
