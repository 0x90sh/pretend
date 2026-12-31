//! Minimal kernels: an unprivileged program touches a missing page, the kernel's own handler maps it
//! and the instruction runs again, followed by calls and interrupts.

use pretend_bare::{End, Machine, R, W, X};

fn put(m: &mut Machine, at: u64, code: &str) {
    let s: String = code.split_whitespace().collect();
    let b: Vec<u8> = (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect();
    m.write(at, &b).unwrap()
}

fn big(m: &Machine, at: u64, n: usize) -> u64 {
    let mut b = [0; 8];
    m.read(at, &mut b[8 - n..]).unwrap();
    u64::from_be_bytes(b)
}

fn regs(m: &mut Machine, v: &[(&str, u64)]) {
    v.iter().for_each(|(n, v)| m.set_reg(n, *v).unwrap())
}

/// Vectors at 1000h, tables at 8000h, supervisor stack below 7000h, user stack below 7800h.
/// Everything below 10000h is identity mapped.
fn m68k(model: &str) -> Machine {
    let mut m = Machine::new("m68k").unwrap();
    m.set_model(model).unwrap();
    m.map(0, 0x4_0000, R | W | X).unwrap();
    m.deliver(true).unwrap();
    for n in 2..64 {
        let at = 0x2000 + n * 0x20;
        m.write(0x1000 + 4 * n, &(at as u32).to_be_bytes()).unwrap();
        put(&mut m, at, &format!("7e{n:02x} 4e72 2700"))
    }
    put(&mut m, 0x8000, "0000 8203");
    put(&mut m, 0x8200, "0000 8403");
    for i in 0..16 {
        put(&mut m, 0x8400 + 4 * i, &format!("0000 {:04x}", i << 12 | 1))
    }
    regs(&mut m, &[("sr", 0x2700), ("vbr", 0x1000), ("sp", 0x7000), ("usp", 0x7800)]);
    m
}

fn pages(m: &mut Machine) {
    regs(m, &[("srp", 0x8000), ("urp", 0x8000), ("tc", 0x8000)])
}

#[test]
fn a_page_that_a_68k_brings() {
    for (model, at, status, want, format) in
        [("m68040", 0x14, 0xc, 0x0501, 0x7008), ("m68060", 8, 0xc, 0x0141_0200, 0x4008)]
    {
        let mut m = m68k(model);
        // move.l at(sp),500h; move.l status(sp),504h; move.w 6(sp),508h; move.l #page,8440h;
        // pflusha; rte
        put(
            &mut m,
            0x2040,
            &format!("21ef {at:04x} 0500 21ef {status:04x} 0504 31ef 0006 0508 23fc 0003 0001 0000 8440 f518 4e73"),
        );
        put(&mut m, 0x3_0234, "1122 3344");
        put(&mut m, 0x3000, "2039 0001 0234 5280 4e43");
        pages(&mut m);
        m.set_reg("sr", 0).unwrap();
        assert_eq!(m.run(0x3000, &[], 100), End::Halt, "{model}");
        assert_eq!((m.reg("d0").unwrap(), m.reg("d7").unwrap()), (0x1122_3345, 35));
        assert_eq!((big(&m, 0x500, 4), big(&m, 0x508, 2)), (0x1_0234, format), "{model}");
        assert_eq!(big(&m, 0x504, 4) >> if at == 8 { 0 } else { 16 }, want, "{model}");
        assert_eq!((m.reg("sp").unwrap(), big(&m, 0x6ff8, 8)), (0x6ff8, 0x0000_0000_300a_008c));
        assert_eq!((m.reg("sr").unwrap(), m.reg("usp").unwrap()), (0x2700, 0x7800));
        assert_eq!(big(&m, 0x8440, 4), 0x3_0009)
    }
}

#[test]
fn exceptions_of_a_68k() {
    for (model, code, n, frame) in [
        ("m68040", "4afc", 4, "0000 0000 3000 0010"),
        ("m68040", "4e70", 8, "0000 0000 3000 0020"),
        ("m68040", "82fc 0000", 5, "0000 0000 3004 2014 0000 3000"),
        ("m68040", "a123", 10, "0000 0000 3000 0028"),
        ("m68010", "82fc 0000", 5, "0000 0000 3004 0014"),
        ("m68000", "82fc 0000", 5, "0000 0000 3004"),
        ("m68000", "3038 3001", 3, "0011 0000 3001 3038 0000 0000 3000"),
        ("m68000", "33c0 0000 3001", 3, "0001 0000 3001 33c0 0000 0000 3000"),
        ("m5206", "4afc", 4, "4010 0000 0000 3000"),
    ] {
        let mut m = m68k(model);
        put(&mut m, 0x3000, code);
        let base = if model == "m68000" { 0 } else { 0x1000 };
        if base == 0 {
            let mut b = [0; 0x100];
            m.read(0x1000, &mut b).unwrap();
            m.write(0, &b).unwrap();
            m.set_reg("vbr", 0).unwrap()
        }
        m.set_reg("sr", 0).unwrap();
        assert_eq!(m.run(0x3000, &[], 100), End::Halt, "{model} {code}");
        let mut b = vec![0; frame.split(' ').count() * 2];
        let sp = 0x7000 - b.len() as u64;
        assert_eq!((m.reg("d7").unwrap(), m.reg("sp").unwrap()), (n, sp), "{model} {code}");
        m.read(sp, &mut b).unwrap();
        assert_eq!(
            b.chunks(2).map(|b| format!("{:02x}{:02x}", b[0], b[1])).collect::<Vec<_>>().join(" "),
            frame,
            "{model} {code}"
        )
    }
}

#[test]
fn interrupts_of_a_68k() {
    let mut m = m68k("m68040");
    put(&mut m, 0x2000 + 27 * 0x20, "5281 4e73");
    put(&mut m, 0x3000, "4e71 4e71 4e72 2000");
    m.set_reg("sr", 0x2300).unwrap();
    assert_eq!(m.run(0x3000, &[], 1), End::Count);
    assert_eq!((m.interrupt(3), m.interrupt(8)), (Ok(false), Ok(false)));
    m.set_reg("sr", 0x2200).unwrap();
    assert_eq!(m.interrupt(3), Ok(true));
    assert_eq!((m.reg("sr").unwrap(), m.pc(), m.reg("sp").unwrap()), (0x2300, 0x2000 + 27 * 0x20, 0x6ff8));
    assert_eq!(m.go_on(&[], 100), End::Halt);
    assert_eq!((m.reg("d1").unwrap(), m.reg("sp").unwrap(), m.pc()), (1, 0x7000, 0x3008));
    regs(&mut m, &[("isp", 0x6000), ("msp", 0x6800), ("sr", 0x3000)]);
    assert_eq!(m.interrupt(3), Ok(true));
    assert_eq!((m.reg("sr").unwrap(), m.reg("sp").unwrap(), m.reg("msp").unwrap()), (0x2300, 0x5ff8, 0x67f8));
    assert_eq!((big(&m, 0x5ff8, 8), big(&m, 0x67f8, 8)), (0x3000_0000_3008_106c, 0x3000_0000_3008_006c));
    assert_eq!(m.go_on(&[0x3008], 100), End::Address);
    assert_eq!((m.reg("sr").unwrap(), m.reg("sp").unwrap(), m.reg("isp").unwrap()), (0x3000, 0x6800, 0x6000));
}

#[test]
fn moves_uses_the_tables_of_the_program() {
    let mut m = m68k("m68040");
    put(&mut m, 0x9000, "0000 9203");
    put(&mut m, 0x9200, "0000 9403");
    put(&mut m, 0x9400, "0003 0001 0003 0005");
    put(&mut m, 0x3_0010, "cafe f00d");
    // moves.l (a0),d0; move.l (a0),d1; moves.l d2,(a1)
    put(&mut m, 0x3000, "0e90 0000 2210 0e91 2800 4e72 2700");
    put(&mut m, 0x10, "1234 5678");
    regs(&mut m, &[("a0", 0x10), ("a1", 0x1020), ("d2", 7), ("sfc", 1), ("dfc", 1)]);
    pages(&mut m);
    m.set_reg("urp", 0x9000).unwrap();
    assert_eq!(m.run(0x3000, &[], 100), End::Halt);
    assert_eq!((m.reg("d0").unwrap(), m.reg("d1").unwrap(), m.reg("d7").unwrap()), (0xcafe_f00d, 0x1234_5678, 2));
    assert_eq!(big(&m, m.reg("sp").unwrap() + 0x14, 4), 0x1020)
}

/// Handlers at 1000h, tables at 8000h, stack below 7000h. Everything below 10000h is identity mapped
/// in context 0, and the first page is read-only for user code.
fn sparc() -> Machine {
    let mut m = Machine::new("sparc").unwrap();
    m.map(0, 0x4_0000, R | W | X).unwrap();
    m.deliver(true).unwrap();
    for n in 1..256u64 {
        put(&mut m, 0x1000 + 16 * n, &format!("8e10 {:04x} 1080 0000 0100 0000", 0x2000 | n))
    }
    put(&mut m, 0x8000, "0000 0841");
    put(&mut m, 0x8400, "0000 0881");
    put(&mut m, 0x8800, "0000 08a1");
    for i in 0..16 {
        put(&mut m, 0x8a00 + 4 * i, &format!("0000 {:04x}", i << 8 | if i == 0 { 0x16 } else { 0xe }))
    }
    regs(&mut m, &[("psr", 0x10c1), ("tbr", 0x1000), ("sp", 0x6f00), ("ctxptr", 0x800), ("mmuctrl", 1)]);
    m
}

#[test]
fn a_page_that_a_sparc_brings() {
    let mut m = sparc();
    // rd %psr,%l0; or %g0,300h,%l3; lda [%l3]4,%l4; or %g0,400h,%l3; lda [%l3]4,%l5; st %l4,[%g1];
    // st %l5,[%g1+4]; st %l0,[%g1+8]; st %g2,[%g3]; sta %g0,[%g0]3; jmp %l1; rett %l2
    put(&mut m, 0x1090, "1080 0bdc 0100 0000");
    put(&mut m, 0x4000, "a148 0000 a610 2300 e884 c080 a610 2400 ea84 c080 e820 4000 ea20 6004 e020 6008 c420 c000 c0a0 0060 81c4 4000 81cc 8000");
    put(&mut m, 0x3_0234, "1122 3344");
    put(&mut m, 0x3000, "d001 0000 9002 2001 91d0 2005");
    regs(&mut m, &[("g1", 0x5800), ("g2", 0x300e), ("g3", 0x8a40), ("g4", 0x1_0234), ("psr", 0x1021)]);
    assert_eq!(m.run(0x3000, &[0x1854], 100), End::Address);
    assert_eq!(m.reg("g7").unwrap(), 0x85);
    assert_eq!((m.reg("i0").unwrap(), m.reg("l1").unwrap(), m.reg("l2").unwrap()), (0x1122_3345, 0x3008, 0x300c));
    assert_eq!((m.reg("psr").unwrap() & 0xff_ffff, m.reg("tbr").unwrap()), (0x1080, 0x1850));
    assert_eq!((big(&m, 0x5800, 4), big(&m, 0x5804, 4), big(&m, 0x580a, 2)), (0x306, 0x1_0234, 0x1080));
    assert_eq!(big(&m, 0x8a40, 4), 0x302e)
}

#[test]
fn exceptions_of_a_sparc() {
    for (code, n) in [
        ("0000 0000", 2),
        ("8348 0000", 3),
        ("c200 2002", 7),
        ("8270 4000", 0x2a),
        ("c201 4000", 9),
        ("9fc1 4000", 1),
        ("9de3 bf98", 5),
        ("8310 6001", 10),
        ("91d0 2003", 0x83),
    ] {
        let mut m = sparc();
        put(&mut m, 0x9000, "0000 0000");
        put(&mut m, 0x3000, &format!("{code} 0100 0000"));
        put(&mut m, 0x8a14, "0000 051e");
        regs(&mut m, &[("wim", 1), ("g5", 0x5000), ("g1", 1), ("psr", 0x1021)]);
        assert_eq!(m.run(0x3000, &[0x1004 + 16 * n], 100), End::Address, "{code}");
        assert_eq!((m.reg("g7").unwrap(), m.reg("psr").unwrap() & 0xff), (n, 0x80), "{code}");
        let at = if n == 1 { 0x5000 } else { 0x3000 };
        assert_eq!((m.reg("l1").unwrap(), m.reg("l2").unwrap()), (at, at + 4), "{code}")
    }
    let mut m = sparc();
    put(&mut m, 0x3000, "0000 0000");
    m.set_reg("psr", 0x10c1).unwrap();
    assert_eq!(m.run(0x3000, &[], 100), End::Shutdown)
}

#[test]
fn a_trap_behind_a_jump() {
    let mut m = sparc();
    put(&mut m, 0x1090, "c420 c000 81c4 4000 81cc 8000");
    put(&mut m, 0x3_0234, "1122 3344");
    put(&mut m, 0x3000, "1080 0004 d001 0000 0100 0000 0100 0000 91d0 2005");
    regs(&mut m, &[("g2", 0x300e), ("g3", 0x8a40), ("g4", 0x1_0234), ("psr", 0x1021)]);
    assert_eq!(m.run(0x3000, &[0x1854], 100), End::Address);
    assert_eq!((m.reg("l1").unwrap(), m.reg("i0").unwrap()), (0x3010, 0x1122_3344))
}

#[test]
fn interrupts_of_a_sparc() {
    let mut m = sparc();
    put(&mut m, 0x1140, "8200 6001 81c4 4000 81cc 8000");
    put(&mut m, 0x3000, "0100 0000 0100 0000 0100 0000");
    m.set_reg("psr", 0x1421).unwrap();
    assert_eq!(m.run(0x3000, &[], 1), End::Count);
    assert_eq!((m.interrupt(4), m.interrupt(16)), (Ok(false), Ok(false)));
    m.set_reg("psr", 0x1301).unwrap();
    assert_eq!((m.interrupt(4), m.interrupt(15)), (Ok(false), Ok(false)));
    m.set_reg("psr", 0x1321).unwrap();
    assert_eq!(m.interrupt(4), Ok(true));
    assert_eq!((m.pc(), m.reg("l1").unwrap(), m.reg("psr").unwrap() & 0xff_ffff), (0x1140, 0x3004, 0x1380));
    assert_eq!(m.go_on(&[0x3008], 100), End::Address);
    assert_eq!((m.reg("g1").unwrap(), m.reg("psr").unwrap() & 0xff_ffff), (1, 0x1321))
}

#[test]
fn a_kernel_looks_at_memory_of_a_program() {
    let mut m = sparc();
    put(&mut m, 0x8a14, "0000 051e");
    put(&mut m, 0x5000, "0102 0304");
    put(&mut m, 0x3000, "d081 4160 d281 4140 0100 0000");
    regs(&mut m, &[("g5", 0x5000), ("psr", 0x10e1), ("o1", 7)]);
    assert_eq!(m.run(0x3000, &[0x1094], 100), End::Address);
    assert_eq!((m.reg("i0").unwrap(), m.reg("i1").unwrap(), m.reg("l1").unwrap()), (0x0102_0304, 7, 0x3004));
    assert_eq!((m.reg("sfsr").unwrap(), m.reg("sfar").unwrap()), (0x30e, 0x5000));
    // with NF set, a fault is only recorded in the status register
    put(&mut m, 0x3000, "d0b9 4140 d281 4140 d4a1 4400 d681 4380 0100 0000");
    regs(&mut m, &[("psr", 0x10e1), ("sfsr", 0), ("mmuctrl", 3), ("o0", 1), ("o2", 0x55)]);
    assert_eq!(m.run(0x3000, &[0x3010], 100), End::Address);
    assert_eq!((m.reg("sfsr").unwrap(), m.reg("o3").unwrap(), big(&m, 0x5000, 4)), (0x30f, 0x55, 0x55));
}

#[test]
fn traps_of_a_sparc_v9() {
    for (model, gl) in [("sparc64", 0), ("sun_ultrasparc_t1", 1)] {
        let mut m = Machine::new("sparc64").unwrap();
        if gl == 1 {
            m.set_model(model).unwrap()
        }
        m.map(0, 0x4_0000, R | W | X).unwrap();
        m.deliver(true).unwrap();
        for up in [0, 0x4000] {
            for n in 8..0x200u64 {
                put(&mut m, 0x1_0000 + up + 32 * n, &format!("8e10 {:04x} 1080 0000 0100 0000", 0x2000 | n))
            }
        }
        put(&mut m, 0x1_0000 + 32 * 0x105, "8350 8000 81f0 0000");
        put(&mut m, 0x3000, "91d0 2005 8400 6001 0000 0000");
        regs(&mut m, &[("tba", 0x1_0000), ("pstate", 0x12), ("g1", 1), ("ccr", 0x99)]);
        assert_eq!(m.run(0x3000, &[0x1_0000 + 32 * 0x10 + 4], 100), End::Address, "{model}");
        assert_eq!((m.reg("g7").unwrap(), m.reg("tl").unwrap(), m.reg("gl").unwrap()), (0x10, 1, gl), "{model}");
        assert_eq!((m.reg("tpc").unwrap(), m.reg("tnpc").unwrap(), m.reg("tt").unwrap()), (0x3008, 0x300c, 0x10));
        assert_eq!((m.reg("tstate").unwrap() >> 32, m.reg("tstate").unwrap() >> 8 & 0xfff), (0x99, 0x12));
        assert_eq!(m.reg("pstate").unwrap(), if gl == 1 { 0x14 } else { 0x15 });
        put(&mut m, 0x3000, "c258 2001");
        assert_eq!(m.run(0x3000, &[0x1_4000 + 32 * 0x34 + 4], 100), End::Address);
        assert_eq!((m.reg("g7").unwrap(), m.reg("tl").unwrap(), m.reg("tt").unwrap()), (0x34, 2, 0x34));
        put(&mut m, 0x3000, "81f0 0000");
        assert_eq!(m.run(0x3000, &[], 1), End::Count);
        assert_eq!(m.run(0x3000, &[], 1), End::Count);
        assert_eq!((m.reg("g1").unwrap(), m.reg("g2").unwrap(), m.pc()), (1, 2, 0x300c), "{model}");
        m.set_reg("pil", 5).unwrap();
        assert_eq!((m.interrupt(5), m.interrupt(6)), (Ok(false), Ok(true)));
        assert_eq!((m.pc(), m.reg("tpc").unwrap()), (0x1_0000 + 32 * 0x46, 0x300c))
    }
}

/// Tables at 8000h and 9000h, everything below 10000h is identity mapped. All new PSWs are wait
/// states except `system` and `program`.
fn s390x() -> Machine {
    let mut m = Machine::new("s390x").unwrap();
    m.map(0, 0x4_0000, R | W | X).unwrap();
    m.deliver(true).unwrap();
    for class in [0x1b0, 0x1c0, 0x1d0] {
        put(&mut m, class, "0402 0001 8000 0000 0000 0000 0000 4000")
    }
    put(&mut m, 0x8000, "0000 0000 0000 9000");
    for i in 0..16 {
        put(&mut m, 0x9000 + 8 * i, &format!("0000 0000 0000 {:04x}", i << 12))
    }
    put(&mut m, 0x9080, "0000 0000 0000 0400");
    regs(&mut m, &[("cr1", 0x8000), ("psw", PROGRAM)]);
    m
}

const SYSTEM: u64 = 0x0400_0001_8000_0000;
const PROGRAM: u64 = 0x0401_0001_8000_0000;

#[test]
fn a_page_that_a_s390x_brings() {
    let mut m = s390x();
    put(&mut m, 0x1d0, "0400 0001 8000 0000 0000 0000 0000 4000");
    // stmg %r1,%r3,600h; l %r1,8ch; st %r1,500h; lg %r1,0a8h; stg %r1,508h; llilh %r2,3; llill
    // %r3,9080h; stg %r2,0(%r3); ptlb; lmg %r1,%r3,600h; lpswe 150h
    put(&mut m, 0x4000, "eb13 0600 0024 5810 008c 5010 0500 e310 00a8 0004 e310 0508 0024 a52e 0003 a53f 9080 e320 3000 0024 b20d 0000 eb13 0600 0004 b2b2 0150");
    put(&mut m, 0x3_0234, "1122 3344");
    put(&mut m, 0x3000, "a51e 0001 5840 1234 a74a 0001 0a03");
    assert_eq!(m.run(0x3000, &[], 100), End::Halt);
    assert_eq!((m.reg("r4").unwrap(), m.pc()), (0x1122_3345, 0x4000));
    assert_eq!((big(&m, 0x500, 4), big(&m, 0x508, 8)), (0x4_0011, 0x1_0800));
    assert_eq!((big(&m, 0x88, 4), big(&m, 0x140, 8), big(&m, 0x148, 8)), (0x2_0003, PROGRAM | 2 << 44, 0x300e))
}

#[test]
fn interruptions_of_a_s390x() {
    for (code, n, next, at, more) in [
        ("0000", 0x2_0001, 0x3002, 0x90, 0),
        ("b20d 0000", 0x4_0002, 0x3004, 0x90, 0),
        ("4400 0001", 0x4_0006, 0x3004, 0x90, 0),
        // mvcp 20h(%r3,%r1),0(%r1),%r5; lg %r4,20h(%r1); sacf 100h; lrag %r6,0(%r1)
        ("1d23", 0x2_0009, 0x3002, 0x90, 0),
        ("b960 8023", 0x4_0007, 0x3004, 0x90, 0xff),
        ("af05 1123", 0x4_0040, 0x3004, 0xb0, 0x1_0123),
        ("e340 1000 0024", 0x6_0011, 0x3000, 0xa8, 0x1_0400),
        ("e340 2000 0024", 0x6_0004, 0x3006, 0xa8, 0x5404),
    ] {
        let mut m = s390x();
        put(&mut m, 0x3000, code);
        put(&mut m, 0x9028, "0000 0000 0000 5200");
        regs(&mut m, &[("r1", 0x1_0000), ("r2", 0x5000), ("cr8", 1 << 10)]);
        if code == "1d23" {
            m.set_reg("r2", 0).unwrap()
        }
        if code.starts_with("b960") {
            m.set_reg("r3", 0x5000).unwrap()
        }
        assert_eq!(m.run(0x3000, &[], 100), End::Halt, "{code}");
        assert_eq!((big(&m, 0x8c, 4), big(&m, 0x158, 8)), (n, next), "{code}");
        assert_eq!(big(&m, at, if at == 0x90 { 4 } else { 8 }), more, "{code}");
        assert_eq!(big(&m, 0x94, 2), if n == 0x4_0040 { 5 } else { 0 })
    }
    let mut m = s390x();
    put(&mut m, 0x1d0, "0400 0001 0000 0000");
    assert_eq!(m.run(0x3000, &[], 100), End::Shutdown);
    put(&mut m, 0x1d0, "0000 0000 0000 0000 0000 0000 0000 0000");
    assert_eq!(m.run(0x3000, &[], 100), End::Invalid)
}

#[test]
fn interrupts_of_a_s390x() {
    let mut m = s390x();
    put(&mut m, 0x1b0, "0400 0001 8000 0000 0000 0000 0000 4000");
    put(&mut m, 0x4000, "a71b 0001 b2b2 0130");
    put(&mut m, 0x3000, "b2b2 0400 a72b 0001 0a00");
    put(&mut m, 0x400, "0502 0001 8000 0000 0000 0000 0000 3004");
    m.set_reg("psw", SYSTEM).unwrap();
    assert_eq!((m.run(0x3000, &[], 100), m.pc()), (End::Halt, 0x3004));
    assert_eq!(m.interrupt(0x1004), Ok(false));
    m.set_reg("cr0", 0x6_0800).unwrap();
    assert_eq!((m.interrupt(0x1004), m.pc(), m.reg("psw")), (Ok(true), 0x4000, Ok(SYSTEM)));
    assert_eq!((big(&m, 0x80, 8), big(&m, 0x130, 8), big(&m, 0x138, 8)), (0x1004, 0x0502_0001_8000_0000, 0x3004));
    assert_eq!((m.go_on(&[], 100), m.pc(), m.reg("r1").unwrap()), (End::Halt, 0x3004, 1));
    assert_eq!((m.go_on(&[], 1), m.reg("r2").unwrap()), (End::Count, 1))
}

#[test]
fn a_kernel_of_a_s390x_uses_other_spaces() {
    let mut m = s390x();
    put(&mut m, 0xa000, "0000 0000 0000 b000");
    put(&mut m, 0xb028, "0000 0000 0000 6000");
    put(&mut m, 0x6010, "1122 3344 5566 7788");
    regs(&mut m, &[("cr0", 0x406_0000), ("cr7", 0xa000), ("psw", SYSTEM), ("r1", 0x5010), ("r3", 8), ("r5", 0)]);
    put(&mut m, 0x3000, "da35 1020 1000 e340 1020 0004 b279 0100 e360 1000 0003");
    assert_eq!(m.run(0x3000, &[], 4), End::Count);
    assert_eq!((m.reg("r4").unwrap(), m.reg("r6").unwrap(), m.reg("cc").unwrap()), (0x1122_3344_5566_7788, 0x6010, 0));
    m.set_reg("psw", SYSTEM | 1 << 46).unwrap();
    assert_eq!(m.run(0x3006, &[], 1), End::Unknown)
}

fn arm(m: &mut Machine, at: u64, code: &[u32]) {
    m.write(at, &code.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<_>>()).unwrap()
}

#[test]
fn a_region_that_a_cortex_r_brings() {
    let mut m = Machine::new("arm").unwrap();
    m.set_model("cortex_r5").unwrap();
    m.map(0, 0x1_0000, R | W | X).unwrap();
    m.map(0xffff_0000, 0x1000, R | X).unwrap();
    m.deliver(true).unwrap();
    // data abort: DFSR to r4, DFAR to r5, region 2 becomes 100h bytes at 5000h with the rights in
    // r8, then return
    arm(
        &mut m,
        0xffff_0010,
        &[0xee15_4f10, 0xee16_5f10, 0xee06_6f12, 0xee06_7f11, 0xee06_9f51, 0xee06_8f91, 0xe25e_f008],
    );
    arm(&mut m, 0xffff_0008, &[0xe320_f003]);
    arm(&mut m, 0x3000, &[0xe590_1000, 0xef00_0000]);
    arm(&mut m, 0x5010, &[0x1234_5678]);
    for (n, base, size, rights) in [(0, 0x3000, 0x17, 0x300), (15, 0xffff_0000, 0x17, 0x100)] {
        regs(&mut m, &[("r0", n), ("r1", base), ("r2", size), ("r3", rights)]);
        arm(&mut m, 0x1000, &[0xee06_0f12, 0xee06_1f11, 0xee06_2f51, 0xee06_3f91]);
        assert_eq!(m.run(0x1000, &[0x1010], 100), End::Address)
    }
    regs(
        &mut m,
        &[
            ("r0", 0x5010),
            ("r6", 2),
            ("r7", 0x5000),
            ("r8", 0x200),
            ("r9", 0xf),
            ("sctlr", 0x00c5_2079),
            ("cpsr", 0x10),
        ],
    );
    assert_eq!(m.run(0x3000, &[], 100), End::Halt);
    assert_eq!(["r1", "r4", "r5"].map(|r| m.reg(r).unwrap()), [0x1234_5678, 0, 0x5010]);
    arm(&mut m, 0x3000, &[0xe580_1000]);
    regs(&mut m, &[("r8", 0x300), ("cpsr", 0x10)]);
    assert_eq!(m.run(0x3000, &[0x3004], 100), End::Address);
    assert_eq!(["r4", "r5"].map(|r| m.reg(r).unwrap()), [0x80d, 0x5010])
}
