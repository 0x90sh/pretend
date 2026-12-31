//! Sequences and corner cases with known results: reservations, byte order changes, page crossings
//! and exceptions.

use super::*;
use crate::cpu::{Exit, Fault};
use crate::mem::{Mem, R, W, X};

const CODE: u64 = 0x10000;
const DATA: u64 = 0x20000;

fn machine(bits: u32, little: bool, feat: u32, words: &[u32]) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | W | X);
    m.map_zero(DATA, 0x1000, R | W);
    let mut c = Cpu::new(m);
    c.regs = crate::cpu::Regs {
        arch: Arch::Ppc,
        bits,
        mode: if little { 0 } else { mode::BIG } | mode::KERNEL,
        ..Default::default()
    };
    (FAMILY.reset)(&mut c.regs);
    c.profile.feat = feat as _;
    let code: Vec<u8> = words.iter().flat_map(|w| if little { w.to_le_bytes() } else { w.to_be_bytes() }).collect();
    c.poke(CODE, &code);
    (c.regs.pc, c.regs.r[4]) = (CODE, DATA);
    c
}

fn steps(c: &mut Cpu, n: u64) {
    assert_eq!(c.run(c.icount + n), Exit::Limit, "at {:#x}", c.regs.pc)
}

fn point(c: &mut Cpu, i: u8, v: f64) {
    unsafe { put_num(c, vr(i), false, v.to_bits()) }
}

fn bits_of(c: &Cpu, i: u8) -> u64 {
    unsafe { num(c, vr(i), false) }
}

#[test]
fn both_byte_orders() {
    let words = [0x9064_0000, 0x7c60_2d2c, 0xe8c4_0000, 0x7ce0_262c];
    for (little, bytes, long, half) in [
        (false, [1, 2, 3, 4, 4, 3, 2, 1], 0x0102_0304_0403_0201, 0x0201),
        (true, [4, 3, 2, 1, 1, 2, 3, 4], 0x0403_0201_0102_0304, 0x0403),
    ] {
        let c = &mut *machine(64, little, 0, &words);
        (c.regs.r[3], c.regs.r[5]) = (0x0102_0304, DATA + 4);
        steps(c, 4);
        let mut b = [0; 8];
        c.peek(DATA, &mut b);
        assert_eq!((b, c.regs.r[6], c.regs.r[7]), (bytes, long, half), "{little}")
    }
}

#[test]
fn reservations() {
    let c = &mut *machine(32, false, 0, &[0x7c60_2028, 0x7ca0_212d, 0x7cc0_212d]);
    (c.regs.r[5], c.regs.r[6]) = (5, 6);
    steps(c, 3);
    assert_eq!((c.read_u32(DATA).unwrap().swap_bytes(), c.regs.r[cr(0) as usize]), (5, 0));
    c.regs.pc = CODE;
    steps(c, 1);
    c.write(DATA, &[9]).unwrap();
    steps(c, 1);
    assert_eq!((c.read_u32(DATA).unwrap().swap_bytes(), c.regs.r[cr(0) as usize]), (0x0900_0005, 0));
    c.poke(CODE, &0x7c60_2068u32.to_be_bytes());
    c.regs.pc = CODE;
    steps(c, 2);
    assert_eq!((c.read_u32(DATA).unwrap().swap_bytes(), c.regs.r[cr(0) as usize]), (0x0900_0005, 0))
}

#[test]
fn the_order_changes_while_it_runs() {
    let c = &mut *machine(64, false, 0, &[0x4c00_0024]);
    c.poke(CODE + 0x100, &0x3863_0001u32.to_le_bytes());
    c.poke(CODE + 0x104, &0x80a4_0000u32.to_le_bytes());
    c.poke(DATA, &[1, 2, 3, 4]);
    let set = |c: &mut Cpu, n: &str, v: u64| c.regs.write_slot(FAMILY.slot(n).unwrap(), v as u128);
    set(c, "srr0", CODE + 0x100);
    set(c, "srr1", 1 << 63 | LE);
    steps(c, 3);
    assert_eq!((c.regs.r[3], c.regs.r[5], c.regs.mode & mode::BIG), (1, 0x0403_0201, 0));
    c.poke(CODE + 0x108, &0x4c00_0024u32.to_le_bytes());
    set(c, "srr1", 1 << 63 | LE | PR);
    c.regs.pc = CODE + 0x108;
    steps(c, 1);
    c.regs.pc = CODE + 0x108;
    assert!(matches!(c.run(c.icount + 1), Exit::Fault(_)));
    assert_eq!(c.regs.pc, CODE + 0x108)
}

#[test]
fn a_fault_changes_nothing() {
    for w in [0x8464_0ff0u32, 0x9464_0ff0, 0xe864_0ff1, 0xcc24_0ff0, 0xdc24_0ff0] {
        let c = &mut *machine(64, false, 0, &[w]);
        (c.regs.r[3], c.regs.r[4]) = (77, DATA + 0x10);
        point(c, 1, 1.5);
        let all = |c: &Cpu| REGS.iter().map(|(_, s)| c.regs.read_slot(*s)).collect::<Vec<_>>();
        let before = all(c);
        assert!(matches!(c.run(1), Exit::Fault(Fault::Page { at: 0x21000, .. })), "{w:x}");
        assert_eq!((all(c), c.icount), (before, 0), "{w:x}")
    }
    let c = &mut *machine(64, false, 0, &[0x7fe3_1808]);
    assert_eq!((c.run(1), c.regs.pc), (Exit::Fault(Fault::Trap(TRAP_WORD as u32)), CODE))
}

#[test]
fn exceptions_of_floating_point() {
    for (fe, zx) in [(0, 0), (0, 1), (FE, 0), (FE, 1)] {
        let c = &mut *machine(64, false, 0, &[0x7ca0_0164, 0xfc22_1824]);
        c.regs.r[5] = 1 << 63 | 0x2000 | fe;
        c.regs.fcr = zx << 4;
        [(1, 7.0), (2, 1.0), (3, 0.0)].iter().for_each(|(i, v)| point(c, *i, *v));
        let e = c.run(2);
        if fe != 0 && zx != 0 {
            assert_eq!((e, c.regs.pc), (Exit::Fault(Fault::Trap(TRAP_POINT)), CODE + 4))
        } else {
            assert_eq!(e, Exit::Limit)
        }
        assert_eq!(bits_of(c, 1), if zx != 0 { 7f64 } else { f64::INFINITY }.to_bits());
        assert_eq!(c.regs.fcr >> 26, 1 << 5 | zx << 4 | 1, "{fe} {zx}")
    }
}

#[test]
fn numbers_by_hand() {
    let c = &mut *machine(32, false, 2, &[0x1065_31d8, 0x1065_31d8, 0x1065_31d8]);
    (c.regs.r[3], c.regs.r[5], c.regs.r[6]) = (0x4000_0000, 0x7fff, 0x7fff_0000);
    steps(c, 1);
    assert_eq!(c.regs.r[3], 0x7fff_0001);
    steps(c, 2);
    assert_eq!(c.regs.r[3], 0x7fff_ffff);
    let c = &mut *machine(32, false, 1, &[0x1065_3407]);
    (c.regs.r[5], c.regs.r[6]) = (0x8000, 0x8000);
    let high = |c: &mut Cpu, i: u8, v: u32| c.regs.v[vr(i) as usize].bytes_mut()[..4].copy_from_slice(&v.to_le_bytes());
    high(c, 5, 0x4000);
    high(c, 6, 0xc000);
    steps(c, 1);
    let upper = u32::from_le_bytes(c.regs.v[vr(3) as usize].bytes()[..4].try_into().unwrap());
    assert_eq!((c.regs.r[3], upper), (0x7fff_ffff, 0xe000_0000));
    let c = &mut *machine(64, false, 0, &[0xfc34_1688, 0xfc64_2c48]);
    let quad =
        |c: &mut Cpu, i: u8, v: u128| c.regs.v[vr(i) as usize].bytes_mut()[..16].copy_from_slice(&v.to_le_bytes());
    let get = |c: &Cpu, i: u8| u128::from_le_bytes(c.regs.v[vr(i) as usize].bytes()[..16].try_into().unwrap());
    quad(c, 2, 0x3fff << 112 | 1 << 59 | 1);
    quad(c, 4, 0x3fff << 112);
    quad(c, 5, 0x4000 << 112 | 1 << 111);
    steps(c, 2);
    assert_eq!(get(c, 1), 0x3ff0_0000_0000_0001 << 64);
    assert_eq!(get(c, 3), 0x3ffd_5555_5555_5555_5555_5555_5555_5555)
}

#[test]
fn decimal_numbers() {
    let c = &mut *machine(64, false, 0, &[0xec22_1804, 0xec82_1844, 0xeca0_0a84, 0xfcc0_3e44]);
    let put = |c: &mut Cpu, i: u8, v: u64| unsafe { put_num(c, vr(i), false, v) };
    put(c, 2, 0x2230_0000_0000_0000 | to_dpd(0x125) as u64);
    put(c, 3, 0x2228_0000_0000_0000 | (to_dpd(9) << 10 | to_dpd(0x999)) as u64);
    put(c, 7, -1234i64 as u64);
    steps(c, 4);
    assert_eq!(bits_of(c, 1), 0x2228_0000_0000_0000 | (to_dpd(0x22) << 10 | to_dpd(0x499)) as u64);
    assert_eq!(bits_of(c, 4), 0x2220_0000_0000_0000 | (to_dpd(0x1) << 20 | to_dpd(0x249) << 10 | to_dpd(0x875)) as u64);
    assert_eq!(bits_of(c, 5), 0x22499);
    assert_eq!((bits_of(c, 6), bits_of(c, 7)), (0xa208_0000_0000_0000, (to_dpd(1) << 10 | to_dpd(0x234)) as u64))
}
