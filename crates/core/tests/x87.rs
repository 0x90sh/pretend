//! x87 state carried from one instruction to the next, and the speed of the common instructions.

use pretend_core::cpu::{Cpu, Exit, Fault};
use pretend_core::mem::{Mem, R, W, X};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x10_0000;

fn machine(code: &[u8], data: &[u8]) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | X);
    m.map_zero(DATA, 0x1000, R | W);
    let mut c = Cpu::new(m);
    c.poke(CODE, code);
    c.poke(DATA, data);
    c.regs.pc = CODE;
    c.regs.r[3] = DATA;
    c
}

#[test]
fn an_exception_shows_at_the_next_instruction() {
    let mut c =
        machine(&[0xd9, 0x2b, 0xd9, 0xe8, 0xd9, 0xee, 0xde, 0xf9, 0xdf, 0xe0, 0xd9, 0xe8], &0x37bu16.to_le_bytes());
    assert_eq!(c.run(100), Exit::Fault(Fault::X87));
    assert_eq!((c.icount, c.regs.pc), (5, CODE + 10));
    assert_eq!(c.regs.r[0] & 0xffff, 0x8084 | 6 << 11);
    assert_eq!((c.regs.x87.ip, c.regs.x87.op), (CODE + 6, 0x6f9));
    c.regs.x87.set_status(6 << 11);
    assert_eq!(c.run(6), Exit::Limit);
    assert_eq!((c.regs.x87.top, c.regs.x87.used), (5, 0xe0));
}

#[test]
fn a_store_that_faults_changes_nothing() {
    let mut c = machine(&[0xd9, 0xeb, 0xdb, 0xbb, 0xfc, 0x0f, 0, 0], &[]);
    assert_eq!(c.run(1), Exit::Limit);
    let before = c.regs.x87;
    assert!(matches!(c.run(2), Exit::Fault(Fault::Page { at, .. }) if at == DATA + 0x1000));
    assert_eq!(c.regs.x87, before);
    assert_eq!(c.read_u32(DATA + 0xffc), Ok(0));
}

/// Run with `cargo test --release -p pretend-core --test x87 -- --ignored --nocapture`.
#[test]
#[ignore = "measures"]
fn speed() {
    let mut data = vec![0u8; 64];
    data[..8].copy_from_slice(&1.1f64.to_le_bytes());
    data[8..16].copy_from_slice(&0.7f64.to_le_bytes());
    let cases: [(&str, &[u8], u32); 9] = [
        ("nop", &[0x90], 1),
        ("fld m64, fstp m64", &[0xdd, 0x03, 0xdd, 0x5b, 0x10], 2),
        ("fld m64, fadd m64, fstp m64", &[0xdd, 0x03, 0xdc, 0x43, 0x08, 0xdd, 0x5b, 0x10], 3),
        ("fld m64, fmul m64, fstp m64", &[0xdd, 0x03, 0xdc, 0x4b, 0x08, 0xdd, 0x5b, 0x10], 3),
        ("fld m64, fdiv m64, fstp m64", &[0xdd, 0x03, 0xdc, 0x73, 0x08, 0xdd, 0x5b, 0x10], 3),
        ("fld1, faddp", &[0xd9, 0xe8, 0xde, 0xc1], 2),
        ("fld st0, fmul st0 st1, fstp st1", &[0xd9, 0xc0, 0xd8, 0xc9, 0xdd, 0xd9], 3),
        ("fxch, fxch", &[0xd9, 0xc9, 0xd9, 0xc9], 2),
        ("fild m32, fistp m32", &[0xdb, 0x03, 0xdb, 0x5b, 0x10], 2),
    ];
    for (name, body, n) in cases {
        let mut code = vec![0xd9, 0xe8, 0xd9, 0xe8];
        (0..20).for_each(|_| code.extend(body));
        code.extend([0xff, 0xc9, 0x0f, 0x85]);
        let back = -(code.len() as i32 + 4 - 4);
        code.extend(back.to_le_bytes());
        let mut c = machine(&code, &data);
        c.regs.r[1] = 200_000;
        let t = std::time::Instant::now();
        let limit = 2 + 200_000 * (20 * n as u64 + 2);
        assert_eq!(c.run(limit), Exit::Limit, "{name}");
        println!("{name:36} {:5.1} ns per instruction", t.elapsed().as_nanos() as f64 / limit as f64);
    }
}
