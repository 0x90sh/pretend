//! State that spans several instructions, which the comparison of single instructions does not
//! cover.

use super::*;
use crate::cpu::{Access, Cpu, Exit, Fault};
use crate::mem::{Mem, R, W, X};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x10_0000;

fn both(mode: u16, code: &[u8], thumb: bool, test: impl Fn(&mut Cpu)) {
    for jit in [false, true] {
        let mut m = Mem::new();
        m.map_zero(CODE, 0x1000, R | X);
        m.map_zero(DATA, 0x1000, R | W);
        let mut c = Cpu::new(m);
        c.regs = Regs { arch: Arch::Arm, bits: 32, mode, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        c.poke(CODE, code);
        (FAMILY.enter)(&mut c.regs, CODE | thumb as u64);
        if jit {
            c.code.jit = crate::jit::Jit::new().ok();
            c.code.hot = 0
        }
        test(&mut c)
    }
}

fn a32(code: &[u32]) -> Vec<u8> {
    code.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn t16(code: &[u16]) -> Vec<u8> {
    code.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn get(c: &Cpu, n: &str) -> u64 {
    c.regs.read_slot(FAMILY.slot(n).unwrap()) as u64
}

fn set(c: &mut Cpu, n: &str, v: u64) {
    c.regs.write_slot(FAMILY.slot(n).unwrap(), v as u128)
}

fn run(c: &mut Cpu, n: u64) -> Exit {
    c.run(c.icount + n)
}

/// A fault in the middle of an IT block. The status register holds the position, and the block
/// resumes correctly, even in another machine that only received the registers.
#[test]
fn it_block_goes_on_after_a_fault() {
    // ITTE NE: movne r2, #1; ldrne r0, [r1]; moveq r3, #2; movs r4, #4
    let code = t16(&[0xbf1a, 0x2201, 0x6808, 0x2302, 0x2404]);
    both(mode::KERNEL, &code, true, |c| {
        set(c, "cpsr", 0x1f3);
        set(c, "r1", 0x20_0010);
        set(c, "r3", 77);
        let e = run(c, 5);
        assert!(
            matches!(e, Exit::Fault(Fault::Page { at: 0x20_0010, access: Access::Read, .. })),
            "{e:?} {:x}",
            get(c, "cpsr")
        );
        assert_eq!((get(c, "pc"), get(c, "r2"), get(c, "r0"), c.icount), (CODE + 4, 1, 0, 2));
        let psr = get(c, "cpsr");
        assert_eq!(psr >> 8 & 0xfc | psr >> 25 & 3, 0x14, "{psr:x}");
        let all: Vec<(&str, u64)> = ["r1", "r2", "r3", "cpsr"].iter().map(|n| (*n, get(c, n))).collect();
        let go_on = |c: &mut Cpu| {
            c.map(0x20_0000, 0x1000, R | W, crate::mem::Back::Zero, 0, 0, 0);
            c.poke(0x20_0010, &[0x78, 0x56, 0x34, 0x12]);
            assert_eq!(run(c, 3), Exit::Limit);
            assert_eq!([get(c, "r0"), get(c, "r2"), get(c, "r3"), get(c, "r4")], [0x1234_5678, 1, 77, 4]);
            assert_eq!(get(c, "cpsr") & 0x0600_fc00, 0);
        };
        go_on(c);
        both(mode::KERNEL, &code, true, |c| {
            (FAMILY.enter)(&mut c.regs, CODE + 4 | 1);
            all.iter().for_each(|(n, v)| set(c, n, *v));
            go_on(c)
        })
    })
}

#[test]
fn banks_change_with_the_mode() {
    let code = a32(&[0xe321_f0d2, 0xe3a0_d001, 0xe321_f0d3, 0xe321_f0d2, 0xe1b0_f00e]);
    both(mode::KERNEL, &code, false, |c| {
        set(c, "sp", 0x1111);
        set(c, "lr", 0x2222);
        set(c, "lr_irq", 0x1_0101);
        set(c, "spsr_irq", 0x6000_0030);
        set(c, "sp_usr", 0x3333);
        assert_eq!(run(c, 2), Exit::Limit);
        assert_eq!((get(c, "sp"), get(c, "lr"), get(c, "sp_svc"), get(c, "lr_svc")), (1, 0x1_0101, 0x1111, 0x2222));
        assert_eq!(run(c, 1), Exit::Limit);
        assert_eq!((get(c, "sp"), get(c, "lr"), get(c, "sp_irq")), (0x1111, 0x2222, 1));
        assert_eq!(run(c, 2), Exit::Limit);
        assert_eq!((get(c, "pc"), c.regs.pc & 1, get(c, "sp"), get(c, "cpsr")), (0x1_0100, 1, 0x3333, 0x6000_0030));
        assert_eq!(c.regs.mode & mode::KERNEL, 0)
    })
}

/// Big-endian data with little-endian code (BE8), and SETEND.
#[test]
fn byte_order() {
    let code = a32(&[0xe1c1_20d0, 0xed91_0b00, 0xf421_178f, 0xf101_0000, 0xe591_0000, 0xed81_0a00]);
    both(mode::KERNEL | mode::BIG, &code, false, |c| {
        c.poke(DATA, &[1, 2, 3, 4, 5, 6, 7, 8]);
        set(c, "r1", DATA);
        assert_eq!(run(c, 6), Exit::Limit);
        assert_eq!((get(c, "r2"), get(c, "r3"), get(c, "r0")), (0x0102_0304, 0x0506_0708, 0x0403_0201));
        assert_eq!((get(c, "d0"), get(c, "s0"), get(c, "s1")), (0x0102_0304_0506_0708, 0x0506_0708, 0x0102_0304));
        assert_eq!(get(c, "d1"), 0x0506_0708_0102_0304);
        let mut b = [0; 4];
        c.peek(DATA, &mut b);
        assert_eq!((b, get(c, "cpsr") >> 9 & 1), ([8, 7, 6, 5], 0))
    })
}

#[test]
fn reservation() {
    // ldrex r0, [r1]; strex r2, r3, [r1]; strex r4, r3, [r1]; ldrex r0, [r1]; clrex; strex r5, r3,
    // [r1]; ldrex r0, [r1]; str r6, [r1]; strex r7, r3, [r1]
    let code = a32(&[
        0xe191_0f9f,
        0xe181_2f93,
        0xe181_4f93,
        0xe191_0f9f,
        0xf57f_f01f,
        0xe181_5f93,
        0xe191_0f9f,
        0xe581_6000,
        0xe181_7f93,
    ]);
    both(0, &code, false, |c| {
        set(c, "r1", DATA);
        set(c, "r3", 9);
        set(c, "r6", 5);
        c.poke(DATA, &[3]);
        assert_eq!(run(c, 9), Exit::Limit);
        assert_eq!((get(c, "r2"), get(c, "r4"), get(c, "r5"), get(c, "r7"), get(c, "r0")), (0, 1, 1, 1, 9));
        let mut b = [0; 1];
        c.peek(DATA, &mut b);
        assert_eq!(b, [5])
    })
}

#[test]
fn a_fault_leaves_the_state_alone() {
    for (word, n) in [(0xe8b1_001c, 4), (0xecb1_8b08, 8)] {
        both(0, &a32(&[word]), false, |c| {
            let at = DATA + 0x1000 - n;
            c.poke(at, &[0xff; 8][..n as usize]);
            set(c, "r1", at);
            assert!(matches!(run(c, 1), Exit::Fault(Fault::Page { access: Access::Read, .. })));
            assert_eq!([get(c, "r1"), get(c, "r2"), get(c, "d8"), get(c, "pc"), c.icount], [at, 0, 0, CODE, 0])
        })
    }
    both(0, &a32(&[0xe925_001c]), false, |c| {
        set(c, "r5", DATA + 8);
        set(c, "r4", 7);
        assert!(matches!(run(c, 1), Exit::Fault(Fault::Page { access: Access::Write, .. })));
        let mut b = [0; 8];
        c.peek(DATA, &mut b);
        assert_eq!((b, get(c, "r5")), ([0; 8], DATA + 8))
    })
}

/// Short vectors with a stride of 2 wrap around within their bank, as specified in DDI 0406.
#[test]
fn short_vectors() {
    let code = a32(&[0xeee1_0a10, 0xee78_6a80]);
    both(0, &code, false, |c| {
        set(c, "r0", 2 << 16 | 3 << 20);
        let f = |v: f32| v.to_bits() as u64;
        set(c, "s0", f(1.));
        for i in 16..24 {
            set(c, &format!("s{i}"), f(i as f32))
        }
        assert_eq!(run(c, 2), Exit::Limit);
        let r: Vec<f32> = (8..16).map(|i| f32::from_bits(get(c, &format!("s{i}")) as u32)).collect();
        assert_eq!(r, [0., 22., 0., 0., 0., 18., 0., 20.])
    })
}

#[test]
fn stacks_and_exceptions_of_the_m_profile() {
    let code = t16(&[0xf380, 0x8814, 0x4695, 0x4770]);
    both(kind::M | mode::KERNEL, &code, true, |c| {
        set(c, "msp", 0x1000);
        set(c, "psp", 0x2000);
        set(c, "r0", 2);
        set(c, "r2", 0x2020);
        set(c, "lr", 0xffff_fffd);
        assert_eq!(get(c, "sp"), 0x1000);
        assert_eq!(run(c, 2), Exit::Limit);
        assert_eq!((get(c, "sp"), get(c, "msp"), get(c, "psp"), get(c, "control")), (0x2020, 0x1000, 0x2020, 2));
        let e = run(c, 1);
        assert!(matches!(e, Exit::Fault(Fault::Trap(8))), "{e:?}");
        assert_eq!((get(c, "pc"), get(c, "lr")), (CODE + 6, 0xffff_fffd))
    })
}

#[test]
fn choices_of_the_m_profile() {
    let code = t16(&[0x429a, 0xea52, 0x80b3, 0xea52, 0x94a3, 0xea52, 0xa5a3, 0xea52, 0xb683, 0xea5f, 0x97bf]);
    both(kind::M | mode::KERNEL, &code, true, |c| {
        set(c, "r2", 5);
        set(c, "r3", 9);
        assert_eq!(run(c, 6), Exit::Limit);
        assert_eq!(
            [get(c, "r0"), get(c, "r4"), get(c, "r5"), get(c, "r6"), get(c, "r7")],
            [5, 10, 0xffff_fff6, 0xffff_fff7, 0]
        )
    })
}
