//! Instructions that Linux libraries use and the judge does not cover.

use pretend_core::cpu::{Cpu, Exit};
use pretend_core::mem::{Mem, R, X};

#[test]
fn asking_for_a_shadow_stack_changes_nothing() {
    let mut m = Mem::new();
    m.map_zero(0x1000, 0x1000, R | X);
    let mut c = Cpu::new(m);
    c.poke(0x1000, &[0xf3, 0x48, 0x0f, 0x1e, 0xc8, 0xf3, 0x0f, 0x1e, 0xc9]);
    c.regs.pc = 0x1000;
    (c.regs.r[0], c.regs.r[1]) = (0, u64::MAX);
    assert_eq!(c.run(2), Exit::Limit);
    assert_eq!((c.regs.r[0], c.regs.r[1], c.regs.pc), (0, u64::MAX, 0x1009));
}
