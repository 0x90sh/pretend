//! Faults leave the state from before the instruction, accesses are neither lost nor repeated, and
//! code may end at the last address.

use crate::cpu::reg::*;
use crate::cpu::{Access, Cpu, Exit, Fault, V};
use crate::mem::{Back, Mem, Why, R, W, X};
use crate::outside::Wish;

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const DEVICE: u64 = 0x3_0000;
const ONES: V = V([1; 4]);

fn machine(bits: u32, code: &[u8]) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | X);
    m.map_zero(DATA, 0x1000, R | W);
    m.map(DEVICE, 0x1000, R | W, Back::Device(1), 0, 0, DEVICE);
    let mut c = Cpu::new(m);
    c.profile.avx512 = true;
    c.poke(CODE, code);
    (c.regs.bits, c.regs.pc) = (bits, CODE);
    c
}

fn data(c: &Cpu) -> Vec<u8> {
    let mut b = vec![0; 0x1000];
    c.peek(DATA, &mut b);
    b
}

fn lanes(v: V) -> [u32; 8] {
    std::array::from_fn(|i| (v.0[i / 2] >> (i % 2 * 32)) as u32)
}

fn faults_without_effect(c: &mut Cpu, f: Fault) {
    let (regs, memory) = (c.regs.normal(), data(c));
    assert_eq!(c.run(1), Exit::Fault(f));
    assert!(c.regs.normal() == regs, "{f:?} changed a register");
    assert!(data(c) == memory, "{f:?} changed memory")
}

fn no_write(at: u64) -> Fault {
    Fault::Page { at, access: Access::Write, why: Why::Unmapped }
}

/// Runs one instruction with hooks for memory. Returns where they were called and whether for a
/// write.
fn told(c: &mut Cpu) -> (Vec<(u64, bool)>, Exit) {
    c.outside.telling = true;
    let mut list = vec![];
    loop {
        match c.run(1) {
            Exit::Fault(Fault::Outside(Wish::Tell { at, len: 4, write, .. })) => {
                list.push((at, write));
                c.outside.told += 1
            }
            e => return (list, e),
        }
    }
}

#[test]
fn a_whole_turn_through_carry_keeps_the_flags() {
    let turns =
        [&[0xc0, 0xd0, 9][..], &[0xc0, 0xd8, 9], &[0xc0, 0xd0, 27], &[0x66, 0xc1, 0xd0, 17], &[0x66, 0xc1, 0xd8, 17]];
    for turn in turns {
        // mov dl, 0x7f; add dl, 1; rol ebx, 5; the rotate; sahf; seto cl
        let code = [&[0xb2, 0x7f, 0x80, 0xc2, 1, 0xc1, 0xc3, 5][..], turn, &[0x9e, 0x0f, 0x90, 0xc1]].concat();
        let mut c = machine(64, &code);
        assert_eq!(c.run(6), Exit::Limit);
        assert_eq!(c.regs.r[RCX as usize], 1, "{turn:x?}")
    }
}

#[test]
fn code_goes_on_at_address_zero() {
    const END: u64 = 1 << 32;
    let mut c = machine(32, &[]);
    c.map(END - 0x1000, 0x1000, R | X, Back::Zero, 0, 0, END - 0x1000);
    c.map(0, 0x1000, R | X, Back::Zero, 0, 0, 0);
    // inc eax; fld1 | inc eax; ud2
    c.poke(END - 3, &[0x40, 0xd9, 0xe8]);
    c.poke(0, &[0x40, 0x0f, 0x0b]);
    c.regs.pc = END - 3;
    assert_eq!(c.run(10), Exit::Fault(Fault::Invalid));
    assert_eq!((c.regs.r[RAX as usize], c.regs.pc, c.icount), (2, 1, 3));
    assert_eq!(c.regs.x87.ip, END - 2);
}

#[test]
fn pusha_writes_all_or_nothing() {
    for (code, n) in [(&[0x60][..], 4), (&[0x66, 0x60], 2)] {
        let mut c = machine(32, code);
        (0..8).for_each(|r| c.regs.r[r] = 0x0101_0101 * (r as u64 + 1));
        c.regs.r[RSP as usize] = DATA + 3 * n;
        faults_without_effect(&mut c, no_write(DATA - n));
        c.regs.r[RSP as usize] = DATA + 8 * n;
        assert_eq!(c.run(1), Exit::Limit);
        assert_eq!(c.regs.r[RSP as usize], DATA);
        for r in 0..8 {
            let v = if r == RSP as u64 { DATA + 8 * n } else { c.regs.r[r as usize] };
            assert_eq!(c.read_n(DATA + (7 - r) * n, n as usize), Ok(v & crate::cpu::mask(n as u8)), "{r}")
        }
    }
}

#[test]
fn a_call_to_an_impossible_address_pushes_nothing() {
    // call rax; call [rbx]
    for code in [[0xff, 0xd0], [0xff, 0x13]] {
        for fast in [false, true] {
            let mut c = machine(64, &code);
            if fast {
                c.code.jit = Some(crate::jit::Jit::new().unwrap());
                (c.code.sync, c.code.hot) = (true, 0)
            }
            let sp = DATA + 0x800;
            c.regs.r[RBX as usize] = DATA;
            for to in [1 << 47, !(1 << 47)] {
                (c.regs.r[RAX as usize], c.regs.r[RSP as usize]) = (to, sp);
                c.write_u64(DATA, to).unwrap();
                faults_without_effect(&mut c, Fault::Page { at: to, access: Access::Run, why: Why::NonCanonical })
            }
            // the push comes before the first instruction there
            let to = (1 << 47) - 0x1000;
            c.regs.r[RAX as usize] = to;
            c.write_u64(DATA, to).unwrap();
            assert!(matches!(c.run(2), Exit::Fault(Fault::Page { at, why: Why::Unmapped, .. }) if at == to));
            assert_eq!((c.regs.pc, c.regs.r[RSP as usize]), (to, sp - 8));
            assert_eq!(c.read_n(sp - 8, 8), Ok(CODE + 2))
        }
    }
}

#[test]
fn enter_writes_all_or_nothing() {
    let mut c = machine(32, &[0xc8, 8, 0, 3]);
    (c.regs.r[RSP as usize], c.regs.r[RBP as usize]) = (DATA + 8, DATA + 0x800);
    faults_without_effect(&mut c, no_write(DATA - 4));
    c.regs.r[RBP as usize] = CODE - 0x100;
    c.regs.r[RSP as usize] = DATA + 0x800;
    faults_without_effect(&mut c, Fault::Page { at: CODE - 0x104, access: Access::Read, why: Why::Unmapped });
    let mut c = machine(64, &[0xc8, 0, 0x20, 0]);
    (c.regs.r[RSP as usize], c.regs.r[RBP as usize]) = (DATA + 0x800, 7);
    faults_without_effect(&mut c, no_write(DATA + 0x7f8 - 0x2000));
}

#[test]
fn enter_copies_what_it_has_pushed() {
    const SP: u64 = DATA + 0x800;
    let old: Vec<u8> = (0..0x1000u32).map(|i| (i * 7 + (i >> 8)) as u8).collect();
    for (bits, prefix, n) in [(32, &[][..], 4usize), (32, &[0x66], 2), (64, &[], 8)] {
        for level in 0..6u8 {
            let mut c = machine(bits, &[prefix, &[0xc8, 16, 0, level]].concat());
            for bp in SP - 48..SP + 48 {
                c.poke(DATA, &old);
                (c.regs.r[RSP as usize], c.regs.r[RBP as usize], c.regs.pc) = (SP, bp, CODE);
                let (mut want, mut sp, frame) = (old.clone(), 0x800, SP - n as u64);
                for i in 0..=level as usize {
                    let mut v = if i == 0 { bp } else { frame }.to_le_bytes();
                    if i > 0 && i < level as usize {
                        let from = (bp - DATA) as usize - i * n;
                        v[..n].copy_from_slice(&want[from..from + n])
                    }
                    sp -= n;
                    want[sp..sp + n].copy_from_slice(&v[..n])
                }
                assert_eq!(c.run(c.icount + 1), Exit::Limit);
                assert!(data(&c) == want, "{bits} {n} {level} {bp:x}");
                assert_eq!(c.regs.r[RSP as usize], DATA + sp as u64 - 16);
                let low = crate::cpu::mask(n as u8);
                assert_eq!(c.regs.r[RBP as usize], if n == 2 { bp & !low | frame & low } else { frame });
            }
        }
    }
}

#[test]
fn every_push_is_told_once() {
    // pusha; enter 8, 3
    const ENTER: [u8; 4] = [0xc8, 8, 0, 3];
    let run = |code: &[u8], sp: u64| {
        let mut c = machine(32, code);
        (c.regs.r[RSP as usize], c.regs.r[RBP as usize]) = (sp, DATA + 0x400);
        let old = data(&c);
        let (list, e) = told(&mut c);
        assert_eq!(e == Exit::Limit, data(&c) != old);
        (list, e)
    };
    let sp = DATA + 0x800;
    let (list, e) = run(&[0x60], sp);
    assert_eq!(e, Exit::Limit);
    assert_eq!(list, [4, 8, 12, 16, 20, 24, 28, 32].map(|n| (sp - n, true)));
    let (list, e) = run(&ENTER, sp);
    assert_eq!(e, Exit::Limit);
    let old = [4, 8].map(|n| (DATA + 0x400 - n, false));
    assert_eq!(list, [(sp - 4, true), old[0], (sp - 8, true), old[1], (sp - 12, true), (sp - 16, true)]);
    // the last one is the one that fails
    let (list, e) = run(&[0x60], DATA + 8);
    assert_eq!(e, Exit::Fault(no_write(DATA - 4)));
    assert_eq!(list, [DATA + 4, DATA, DATA - 4].map(|at| (at, true)));
    let (list, e) = run(&ENTER, DATA + 8);
    assert_eq!(e, Exit::Fault(no_write(DATA - 4)));
    assert_eq!(list, [(DATA + 4, true), old[0], (DATA, true), old[1], (DATA - 4, true)])
}

#[test]
fn a_far_call_checks_everything_before_it_pushes() {
    // call far [rbx] with an offset of 32 and 64 bits, and the return that belongs to it
    for (code, back, n) in [(&[0xff, 0x1b][..], &[0xcb][..], 4u64), (&[0x48, 0xff, 0x1b], &[0x48, 0xcb], 8)] {
        let (len, sp) = (code.len() as u64, DATA + 0x800);
        let mut c = machine(64, code);
        c.poke(CODE + 0x10, back);
        c.regs.seg[1] = 0x33;
        (c.regs.r[RBX as usize], c.regs.r[RSP as usize]) = (DATA + 0x100, sp);
        c.write_n(DATA + 0x100, CODE + 0x10, n as usize).unwrap();
        c.write_n(DATA + 0x100 + n, 0x1234, 2).unwrap();
        faults_without_effect(&mut c, Fault::Protection);
        c.write_n(DATA + 0x100 + n, 0x33, 2).unwrap();
        c.regs.r[RSP as usize] = DATA + n;
        faults_without_effect(&mut c, no_write(DATA - n));
        c.regs.r[RSP as usize] = sp;
        assert_eq!(c.run(1), Exit::Limit);
        assert_eq!((c.regs.pc, c.regs.r[RSP as usize]), (CODE + 0x10, sp - 2 * n));
        assert_eq!(c.read_n(sp - 2 * n, n as usize), Ok(CODE + len));
        assert_eq!(c.read_n(sp - n, n as usize), Ok(0x33));
        assert_eq!(c.run(2), Exit::Limit);
        assert_eq!((c.regs.pc, c.regs.r[RSP as usize]), (CODE + len, sp))
    }
}

/// `vpgatherdd xmm1, [rbx + xmm2 * 4], xmm3`, the same with a mask in k1, and `vpscatterdd`.
const GATHER: [u8; 6] = [0xc4, 0xe2, 0x61, 0x90, 0x0c, 0x93];
const WIDE_GATHER: [u8; 7] = [0x62, 0xf2, 0x7d, 0x09, 0x90, 0x0c, 0x93];
const SCATTER: [u8; 7] = [0x62, 0xf2, 0x7d, 0x09, 0xa0, 0x0c, 0x93];

fn indexed(code: &[u8], base: u64, index: [u32; 4]) -> Box<Cpu> {
    let mut c = machine(64, code);
    let [a, b, x, y] = index.map(|i| i as u64);
    c.regs.r[RBX as usize] = base;
    c.regs.r[K0 as usize + 1] = 0xf;
    c.regs.v[1] = V([0x11 | 0x22 << 32, 0x33 | 0x44 << 32, 0, 0]);
    c.regs.v[2] = V([a | b << 32, x | y << 32, 0, 0]);
    c.regs.v[3] = V([u64::MAX, u64::MAX, 0, 0]);
    c
}

/// Runs one instruction and returns what it asked for.
fn asked(c: &mut Cpu) -> Vec<Wish> {
    let (mut list, old) = (vec![], c.regs.normal());
    let Exit::Fault(Fault::Outside(first)) = c.run(1) else { panic!("nothing was asked") };
    let e = c.finish(first, |c, w| {
        assert!(c.regs.normal() == old, "{w:?} changed a register");
        list.push(w);
        Some(if let Wish::Read { at, .. } = w { 0x100 + at % 0x1000 } else { 0 })
    });
    assert_eq!((e, c.icount), (Exit::Limit, 1));
    list
}

#[test]
fn every_element_gets_its_own_answer() {
    let at = |i: u64| DEVICE + 4 * i;
    for code in [&GATHER[..], &WIDE_GATHER] {
        // the second element is in memory
        let mut c = indexed(code, DEVICE, [3, ((DATA as i64 - DEVICE as i64) / 4) as u32, 1, 2]);
        c.write_u32(DATA, 0x77).unwrap();
        let want: Vec<Wish> = [3, 1, 2].map(|i| Wish::Read { at: at(i), len: 4 }).into();
        assert_eq!(asked(&mut c), want);
        assert_eq!(lanes(c.regs.v[1]), [0x10c, 0x77, 0x104, 0x108, 0, 0, 0, 0]);
        assert_eq!(if code.len() == 6 { c.regs.v[3].0[0] } else { c.regs.r[K0 as usize + 1] }, 0);
    }
    let mut c = indexed(&SCATTER, DEVICE, [3, 0, 1, 2]);
    let want: Vec<Wish> =
        [(3, 0x11), (0, 0x22), (1, 0x33), (2, 0x44)].map(|(i, value)| Wish::Write { at: at(i), len: 4, value }).into();
    assert_eq!(asked(&mut c), want);
}

#[test]
fn every_element_is_told_once() {
    const LATER: u64 = DATA + 0x40_0000;
    for (code, write) in [(&GATHER[..], false), (&WIDE_GATHER, false), (&SCATTER, true)] {
        let mut c = indexed(code, DATA, [3, 0, 0x10_0000, 2]);
        let (first, e) = told(&mut c);
        assert_eq!(first, [DATA + 12, DATA, LATER].map(|at| (at, write)));
        assert!(matches!(e, Exit::Fault(Fault::Page { at: LATER, why: Why::Unmapped, .. })));
        // the finished elements are not repeated, and the one that failed was told
        assert_eq!(c.outside.told, 1);
        c.map(LATER, 0x1000, R | W, Back::Zero, 0, 0, LATER);
        assert_eq!(told(&mut c), (vec![(DATA + 8, write)], Exit::Limit))
    }
}

#[test]
fn a_faulting_gather_clears_the_upper_halves() {
    for (index, some) in [([0, 0x10_0000, 0, 0], true), ([0x10_0000, 0, 0, 0], false)] {
        let mut c = indexed(&GATHER, DATA, index);
        (0..4).for_each(|n| c.regs.high.set(n, ONES));
        assert!(matches!(c.run(1), Exit::Fault(Fault::Page { access: Access::Read, .. })));
        assert_eq!([0, 1, 2, 3].map(|n| c.regs.high.get(n) == ONES), [true, !some, true, false])
    }
}

#[test]
fn a_mask_in_xmm0_clears_what_is_above() {
    // vpcmpistrm and vpcmpestrm xmm1, xmm2, 0; vpcmpistri xmm1, xmm2, 0; vptest xmm1, xmm2
    for (code, clears) in [
        (&[0xc4, 0xe3, 0x79, 0x62, 0xca, 0][..], true),
        (&[0xc4, 0xe3, 0x79, 0x60, 0xca, 0], true),
        (&[0xc4, 0xe3, 0x79, 0x63, 0xca, 0], false),
        (&[0xc4, 0xe2, 0x79, 0x17, 0xca], false),
    ] {
        let mut c = machine(64, code);
        for n in 0..3 {
            c.regs.set_zmm(n, [ONES; 2])
        }
        assert_eq!(c.run(1), Exit::Limit);
        let kept = [0, 1, 2].map(|n| (c.regs.v[n].0[2] == 1, c.regs.high.get(n) == ONES));
        assert_eq!(kept, [(!clears, !clears), (true, true), (true, true)], "{code:x?}")
    }
}

#[test]
fn a_compact_save_leaves_the_reserved_bytes() {
    let mut c = machine(64, &[0x0f, 0xc7, 0x23]);
    c.poke(DATA, &[0x5a; 0x400]);
    (c.regs.r[RAX as usize], c.regs.r[RBX as usize]) = (7, DATA);
    assert_eq!(c.run(1), Exit::Limit);
    let area = data(&c);
    assert_eq!(area[520..528], (1u64 << 63 | 7).to_le_bytes());
    assert_eq!(area[528..576], [0x5a; 48])
}
