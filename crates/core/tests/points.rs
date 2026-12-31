//! Breakpoints of the x86 debug registers. `pretend-judge ring --points` compares them with a real
//! processor.

use pretend_core::cpu::{Cpu, Exit, Fault, Watch, RF};
use pretend_core::mem::{Mem, R, W, X};
use pretend_core::points::STEP;
use pretend_core::x86sys::at::DR;

fn machine(code: &[u8]) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(0x1000, 0x1000, R | X);
    m.map_zero(0x2000, 0x1000, R | W);
    let mut c = Cpu::new(m);
    c.poke(0x1000, code);
    (c.regs.pc, c.regs.r[7]) = (0x1000, 0x2000);
    c
}

#[test]
fn a_fault_after_a_watched_access_is_not_lost() {
    let mut c = machine(&[0xff, 0x37]);
    c.regs.r[4] = 0x9000;
    c.set_watch(vec![Watch { from: 0x2000, to: 0x2008, read: true, write: true }]);
    assert!(matches!(c.run(10), Exit::Fault(Fault::Page { at: 0x8ff8, .. })));
    assert_eq!(c.regs.pc, 0x1000);
}

#[test]
fn code_and_data() {
    let mut c = machine(&[0xff, 0x07, 0x90, 0x90]);
    c.regs.sys[DR] = 0x1002;
    c.regs.sys[DR + 1] = 0x2002;
    c.regs.sys[DR + 7] = 1 | 4 | 1 << 20;
    assert_eq!((c.run(10), c.trapped, c.regs.pc), (Exit::Step, 3, 0x1002));
    c.regs.fx |= RF;
    assert_eq!((c.run(2), c.regs.pc), (Exit::Limit, 0x1003));
    assert_eq!(c.regs.fx & RF, 0);
    c.regs.pc = 0x1000;
    c.regs.fx |= 0x100;
    c.set_watch(vec![Watch { from: 0x2000, to: 0x2004, read: false, write: true }]);
    assert_eq!((c.run(10), c.trapped), (Exit::Watch { at: 0x2000, write: true }, STEP | 3));
}
