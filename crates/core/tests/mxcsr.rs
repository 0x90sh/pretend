//! The unit of the host has the modes and flags of the guest while guest code runs, and not while an
//! observer does.

use pretend_core::arch::kinds;
use pretend_core::code::Block;
use pretend_core::cpu::{Cpu, Exit, Fault, Seen};
use pretend_core::fpu;
use pretend_core::interp::Observer;
use pretend_core::ir::Op;
use pretend_core::jit::Jit;
use pretend_core::mem::{Mem, R, W, X};
use pretend_core::shade::Regset;
use std::hint::black_box;
use std::sync::{Arc, Mutex};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
/// The address of each instruction and MXCSR before it.
const WAY: [(u64, u32); 6] = [
    (CODE, 0x1f80),
    (CODE + 3, UP),
    (CODE + 7, UP | 0x20),
    (CODE + 9, UP | 0x20),
    (CODE + 13, UP | 0x30),
    (CODE + 16, UP | 0x30),
];
/// Rounds up, denormal numbers are zero.
const UP: u32 = 0xdfc0;
const SECOND: u64 = WAY[3].0;
const OTHER: u64 = CODE + 0x100;

fn machine(fast: bool) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | X);
    m.map_zero(DATA, 0x1000, R | W);
    let mut c = Cpu::new(m);
    // ldmxcsr [rsi]; addss xmm0, xmm1; jmp to the next; mulss xmm2, xmm3; stmxcsr [rdi]; syscall
    let code = [0x0f, 0xae, 0x16, 0xf3, 0x0f, 0x58, 0xc1, 0xeb, 0, 0xf3, 0x0f, 0x59, 0xd3, 0x0f, 0xae, 0x1f, 0x0f, 5];
    c.poke(CODE, &code);
    // ldmxcsr [rdx]; syscall
    c.poke(OTHER, &[0x0f, 0xae, 0x12, 0x0f, 5]);
    c.poke(DATA, &UP.to_le_bytes());
    c.poke(DATA + 8, &0x1f80u32.to_le_bytes());
    if fast {
        c.code.jit = Some(Jit::new().unwrap());
        (c.code.sync, c.code.hot) = (true, 0)
    }
    (c.regs.r[6], c.regs.r[7], c.regs.r[2]) = (DATA, DATA + 4, DATA + 8);
    for (i, v) in [1.0f32, 1e-20, 1e-30, 1e-30].into_iter().enumerate() {
        c.regs.v[i].0[0] = v.to_bits() as u64
    }
    c.regs.pc = CODE;
    c
}

fn result(c: &Cpu) -> (u32, u32, [u32; 2]) {
    let mut b = [0; 4];
    c.peek(DATA + 4, &mut b);
    (c.regs.mxcsr, u32::from_le_bytes(b), [0, 2].map(|i| c.regs.v[i].0[0] as u32))
}

const RIGHT: (u32, u32, [u32; 2]) = (UP | 0x30, UP | 0x30, [0x3f80_0001, 0]);

/// Fails with the modes of the guest, and raises flags that it must not get.
fn calculate() {
    assert_eq!(black_box(1.0f32) + black_box(1e-20), 1.0);
    assert_ne!(black_box(1e-30f32) * black_box(1e-10), 0.0);
    assert!((black_box(0.0f32) / black_box(0.0)).is_nan());
}

const OPS: u8 = 0;
const INSNS: u8 = 1;
const BLOCKS: u8 = 2;
const BORDERS: u8 = 3;
const SPARSE: u8 = 4;
const NO_LABELS: u8 = 5;

struct Look<const HOW: u8>(Vec<(u64, u32)>);
impl<const HOW: u8> Look<HOW> {
    fn look(&mut self, c: &Cpu) {
        self.0.push((c.regs.pc, c.regs.mxcsr));
        calculate()
    }
}

impl<const HOW: u8> Observer for Look<HOW> {
    const OPS: bool = HOW == OPS;
    const BLOCKS: bool = HOW == BLOCKS;
    const BORDERS: bool = HOW == BORDERS;
    const SPARSE: bool = HOW >= SPARSE;
    fn insn(&mut self, c: &mut Cpu, _: &Block, _: usize) -> bool {
        self.look(c);
        false
    }

    fn before(&mut self, _: &mut Cpu, _: &Op) {
        calculate()
    }

    fn after(&mut self, _: &mut Cpu, _: &Op, _: &[Seen]) {
        calculate()
    }

    fn end(&mut self, _: &mut Cpu, _: &Block) {
        calculate()
    }

    fn crossed(&mut self, c: &mut Cpu, _: u16, _: u16) -> bool {
        self.look(c);
        false
    }

    fn live(&self) -> Regset {
        if HOW == SPARSE {
            Regset::ALL
        } else {
            Regset::NONE
        }
    }
}

fn watched<const HOW: u8>(at: &[usize]) {
    for fast in [false, true] {
        let mut c = machine(fast);
        c.set_zones(Some(Arc::new(|at, _| 1 + (at >= SECOND) as u16)));
        let mut o = Look::<HOW>(vec![]);
        assert_eq!(c.run_observed(100, &mut o), Exit::Syscall);
        assert_eq!(result(&c), RIGHT, "{HOW} {fast}");
        assert_eq!(o.0, at.iter().map(|i| WAY[*i]).collect::<Vec<_>>(), "{HOW} {fast}")
    }
}

#[test]
fn observers_do_not_see_the_modes_of_the_guest() {
    let before = fpu::read();
    watched::<OPS>(&[0, 1, 2, 3, 4, 5]);
    watched::<INSNS>(&[0, 1, 2, 3, 4, 5]);
    watched::<BLOCKS>(&[0, 3]);
    watched::<BORDERS>(&[3]);
    watched::<NO_LABELS>(&[5]);
    assert_eq!(fpu::read(), before)
}

#[test]
fn followers_of_labels_do_not_see_the_modes_of_the_guest() {
    for fast in [false, true] {
        let mut c = machine(fast);
        let mut o = Look::<SPARSE>(vec![]);
        assert_eq!(c.run_observed(100, &mut o), Exit::Syscall);
        assert_eq!(result(&c), RIGHT);
        assert!([1, 3, 4].iter().all(|i| o.0.contains(&WAY[*i])), "{:x?}", o.0);
        assert!(o.0.iter().all(|x| WAY.contains(x)), "{:x?}", o.0)
    }
}

#[test]
fn conditions_do_not_see_the_modes_of_the_guest() {
    for fast in [false, true] {
        let mut c = machine(fast);
        let seen = Arc::new(Mutex::new(vec![]));
        let list = seen.clone();
        c.code.set_breaks([SECOND].into());
        c.gate = Some(Box::new(move |c: &mut Cpu| {
            list.lock().unwrap().push((c.regs.pc, c.regs.mxcsr));
            calculate();
            true
        }));
        assert_eq!(c.run(100), Exit::Syscall);
        assert_eq!(result(&c), RIGHT);
        assert_eq!(*seen.lock().unwrap(), [WAY[3]]);
    }
}

/// Before the addition, sets MXCSR or lets the guest do it in a run of its own.
struct Change(bool);
impl Observer for Change {
    fn insn(&mut self, c: &mut Cpu, _: &Block, _: usize) -> bool {
        if c.regs.pc == WAY[1].0 {
            if self.0 {
                let p = c.set_aside();
                c.regs.pc = OTHER;
                assert_eq!(c.run(c.icount + 100), Exit::Syscall);
                c.take_up(p)
            } else {
                c.regs.mxcsr = 0x1f80
            }
        }
        false
    }
}

#[test]
fn a_change_by_an_observer_counts() {
    for run in [false, true] {
        let mut c = machine(false);
        assert_eq!(c.run_observed(100, &mut Change(run)), Exit::Syscall);
        assert_eq!(result(&c), (0x1fb0, 0x1fb0, [0x3f80_0000, 0]), "{run}")
    }
}

#[test]
fn reserved_bits_do_not_reach_the_host() {
    // the second one does not mask inexact results, which has a way of its own
    for (mx, end, sum) in [(UP, Exit::Limit, 0x3f80_0001), (UP & !0x1000, Exit::Fault(Fault::Simd), 0x3f80_0000)] {
        let mut c = machine(false);
        c.regs.pc = CODE + 3;
        c.regs.mxcsr = 0xffff_0000 | mx;
        assert_eq!(c.run(1), end);
        assert_eq!((c.regs.v[0].0[0], c.regs.mxcsr), (sum, mx | 0x20))
    }
}

#[test]
fn other_guests_have_no_mxcsr() {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | X);
    let mut c = Cpu::new(m);
    kinds::find("arm64").unwrap().begin(&mut c);
    // fadd s0, s0, s1
    c.poke(CODE, &0x1e21_2800u32.to_le_bytes());
    for (i, v) in [1.0f32, 1e-20].into_iter().enumerate() {
        c.regs.v[i].0[0] = v.to_bits() as u64
    }
    c.regs.pc = CODE;
    assert_eq!(c.run(c.icount + 1), Exit::Limit);
    assert_eq!((c.regs.v[0].0[0], c.regs.mxcsr), (0x3f80_0000, 0x1f80))
}
