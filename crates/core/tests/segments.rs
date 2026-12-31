//! In 32 bit code the code segment can be read but never written.

use pretend_core::cpu::{Cpu, Exit, Fault};
use pretend_core::mem::{Mem, R, W, X};

fn run(bits: u32, code: &[u8]) -> (Exit, u32) {
    let mut m = Mem::new();
    m.map_zero(0x1000, 0x1000, R | X);
    m.map_zero(0x10_0000, 0x1000, R | W);
    let mut c = Cpu::new(m);
    c.regs.bits = bits;
    c.poke(0x1000, code);
    c.regs.pc = 0x1000;
    (c.regs.r[0], c.regs.r[3]) = (7, 0x10_0000);
    let e = c.run(1);
    (e, c.read_u32(0x10_0000).unwrap())
}

#[test]
fn the_code_segment_is_not_writable() {
    let gp = Exit::Fault(Fault::Protection);
    for code in [
        &[0x2e, 0x89, 0x03][..],
        &[0x2e, 0x01, 0x03],
        &[0x2e, 0xff, 0x03],
        &[0x2e, 0x0f, 0x11, 0x03],
        &[0x2e, 0x8f, 0x03],
    ] {
        assert_eq!(run(32, code), (gp, 0), "{code:x?}");
    }
    for (bits, code) in [(32, &[0x2e, 0x8b, 0x03][..]), (32, &[0x2e, 0x3b, 0x03])] {
        assert_eq!(run(bits, code), (Exit::Limit, 0), "{code:x?}");
    }
    assert_eq!(run(32, &[0x3e, 0x89, 0x03]), (Exit::Limit, 7));
    assert_eq!(run(64, &[0x2e, 0x89, 0x03]), (Exit::Limit, 7));
}
