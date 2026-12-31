//! Hardware task switches of x86: every way in and out, both TSS formats, and faults caused by
//! invalid fields.

use pretend_bare::{End, Machine, R, W, X};

const GDT: u32 = 0x3000;
const IDT: u32 = 0x4000;
const A: u32 = 0x5000;
const B: u32 = 0x5100;
const C: u32 = 0x5200;
const START: u32 = 0x1000;
const THERE: u32 = 0x2000;
const NOTES: u32 = 0x500;

fn num(m: &Machine, at: u32, n: usize) -> u32 {
    let mut b = [0; 4];
    m.read(at as u64, &mut b[..n]).unwrap();
    u32::from_le_bytes(b)
}

fn long(m: &mut Machine, at: u32, v: u32) {
    m.write(at as u64, &v.to_le_bytes()).unwrap()
}

fn reg(m: &Machine, name: &str) -> u32 {
    m.reg(name).unwrap() as u32
}

fn kind(m: &Machine, sel: u32) -> u32 {
    num(m, GDT + sel + 5, 1)
}

/// Task A runs, B and C are available at 20h and 28h. 30h is a task gate to B, 38h a data segment
/// that is not present, 40h a 16-bit stack. Interrupt 30h goes to B, exceptions to handlers that
/// record them and halt.
fn system() -> Machine {
    let mut m = Machine::new("x86").unwrap();
    m.map(0, 0x1_0000, R | W | X).unwrap();
    m.deliver(true).unwrap();
    let task = |at: u32, limit: u64, kind: u64| kind << 40 | (at as u64) << 16 | limit;
    let gdt = [
        0,
        0x00cf_9b00_0000_ffff,
        0x00cf_9300_0000_ffff,
        task(A, 0x67, 0x89),
        task(B, 0x67, 0x89),
        task(C, 0x2b, 0x81),
        0x20 << 16 | 0x85 << 40,
        0x00cf_1300_0000_ffff,
        0x0000_9300_0000_ffff,
    ];
    m.write(GDT as u64, &gdt.iter().flat_map(|v: &u64| v.to_le_bytes()).collect::<Vec<_>>()).unwrap();
    for i in 0..0x31u32 {
        let at = 0x6000 + i * 0x20;
        long(&mut m, IDT + 8 * i, 8 << 16 | at);
        long(&mut m, IDT + 8 * i + 4, 0x8e00);
        let mut code =
            vec![0xc7, 0x05, 0, 5, 0, 0, i as u8, 0, 0, 0, 0x8f, 0x05, 4, 5, 0, 0, 0x8f, 0x05, 8, 5, 0, 0, 0xf4];
        if !matches!(i, 8 | 10..=14) {
            code[12..16].copy_from_slice(&[8, 5, 0, 0]);
            code.truncate(16);
            code.push(0xf4)
        }
        m.write(at as u64, &code).unwrap()
    }
    gate(&mut m, 0x30, 0x20);
    for (at, eip) in [(A, 0), (B, THERE)] {
        for (i, v) in [
            (0x20, eip),
            (0x24, 2),
            (0x38, 0x9000),
            (0x48, 0x10),
            (0x4c, 8),
            (0x50, 0x10),
            (0x54, 0x10),
            (0x58, 0x10),
            (0x5c, 0x10),
        ] {
            long(&mut m, at + i, v)
        }
    }
    let short = [THERE as u16, 2, 1, 2, 3, 4, 0x9000, 5, 6, 7, 0x10, 8, 0x40, 0x10, 0];
    m.write(C as u64 + 0xe, &short.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>()).unwrap();
    for (name, v) in [
        ("gdtr_base", GDT),
        ("gdtr_limit", 0x47),
        ("idtr_base", IDT),
        ("idtr_limit", 0x187),
        ("cr0", 1),
        ("cs", 8),
        ("ss", 0x10),
        ("ds", 0x10),
        ("es", 0x10),
        ("esp", 0x8000),
    ] {
        m.set_reg(name, v as u64).unwrap()
    }
    m.write(0xf00, b"\x66\xb8\x18\x00\x0f\x00\xd8\xf4").unwrap();
    assert_eq!(m.run(0xf00, &[], 10), End::Halt);
    assert_eq!(kind(&m, 0x18), 0x8b);
    m
}

fn gate(m: &mut Machine, n: u32, sel: u32) {
    long(m, IDT + 8 * n, sel << 16);
    long(m, IDT + 8 * n + 4, 0x8500)
}

fn run(m: &mut Machine, code: &[u8]) {
    m.write(START as u64, code).unwrap();
    assert_eq!(m.run(START as u64, &[], 100), End::Halt, "{:x}", m.pc())
}

fn note(m: &Machine) -> (u32, u32, u32) {
    (num(m, NOTES, 4), num(m, NOTES + 4, 4), num(m, NOTES + 8, 4))
}

#[test]
fn a_jump_leaves_the_old_task_free() {
    for sel in [0x20, 0x30] {
        let mut m = system();
        long(&mut m, B + 0x2c, 77);
        m.set_reg("edi", 0x1234_5678).unwrap();
        m.write(THERE as u64, b"\x41\xf4").unwrap();
        run(&mut m, &[0xea, 1, 2, 3, 4, sel, 0]);
        assert_eq!((reg(&m, "ecx"), reg(&m, "esp"), reg(&m, "tr"), reg(&m, "cr0")), (78, 0x9000, 0x20, 9));
        assert_eq!(
            (num(&m, A + 0x20, 4), num(&m, A + 0x44, 4), num(&m, A + 0x38, 4)),
            (START + 7, 0x1234_5678, 0x8000)
        );
        assert_eq!((kind(&m, 0x18), kind(&m, 0x20), num(&m, B, 4), reg(&m, "eflags") & 0x4000), (0x89, 0x8b, 0, 0));
    }
}

#[test]
fn a_call_comes_back_with_iret() {
    let mut m = system();
    m.write(THERE as u64, b"\x41\xcf\x41\x41\xcf").unwrap();
    run(&mut m, b"\x9a\0\0\0\0\x20\0\x43\x9a\0\0\0\0\x30\0\x43\xf4");
    assert_eq!((reg(&m, "ebx"), reg(&m, "tr"), reg(&m, "esp")), (2, 0x18, 0x8000));
    assert_eq!((num(&m, B + 0x2c, 4), num(&m, B, 2), num(&m, B + 0x20, 4)), (3, 0x18, THERE + 5));
    assert_eq!((kind(&m, 0x18), kind(&m, 0x20), num(&m, B + 0x24, 4) & 0x4000), (0x8b, 0x89, 0));
}

#[test]
fn a_state_of_16_bit() {
    let mut m = system();
    m.write(THERE as u64, b"\x41\xcf").unwrap();
    m.set_reg("edx", 0xabcd_0009).unwrap();
    run(&mut m, b"\x9a\0\0\0\0\x28\0\xf4");
    let words: Vec<u32> = (0..15).map(|i| num(&m, C + 0xe + 2 * i, 2)).collect();
    assert_eq!(words, [THERE + 2, 0x86, 1, 3, 3, 4, 0x9000, 5, 6, 7, 0x10, 8, 0x40, 0x10, 0]);
    assert_eq!((num(&m, C, 2), kind(&m, 0x28), kind(&m, 0x18), reg(&m, "edx")), (0x18, 0x81, 0x8b, 0xabcd_0009));
    let mut m = system();
    m.write(THERE as u64, b"\xea\0\0\0\0\x20\0\xf4").unwrap();
    long(&mut m, B + 0x20, THERE + 7);
    run(&mut m, b"\xea\0\0\0\0\x28\0\xf4");
    assert_eq!(
        (num(&m, C + 0xe, 2), num(&m, C + 0x12, 2), num(&m, C + 0x24, 2), reg(&m, "tr")),
        (THERE + 7, 1, 8, 0x20)
    );
}

#[test]
fn an_interrupt_and_an_exception_through_a_gate() {
    let mut m = system();
    m.write(THERE as u64, b"\x41\xcf").unwrap();
    run(&mut m, b"\xcd\x30\x43\xf4");
    assert_eq!((reg(&m, "ebx"), num(&m, B + 0x2c, 4), num(&m, A + 0x20, 4)), (1, 1, START + 2));
    // a fault with an error code, which is pushed onto the stack of the new task: mov ds,
    // [7fff0000h] loads a selector beyond the table. The handler pops the code and skips the
    // instruction
    let mut m = system();
    gate(&mut m, 13, 0x20);
    m.write(THERE as u64, b"\x59\x83\x05\x20\x50\x00\x00\x02\xcf").unwrap();
    run(&mut m, b"\x66\xb8\x00\x02\x8e\xd8\x43\xf4");
    assert_eq!((reg(&m, "ebx"), num(&m, B + 0x2c, 4), num(&m, B + 0x38, 4), reg(&m, "tr")), (1, 0x200, 0x9000, 0x18));
    let mut m = system();
    m.write(THERE as u64, b"\x41\xf4").unwrap();
    m.set_reg("eflags", 0x202).unwrap();
    assert_eq!(m.interrupt(0x30), Ok(true));
    assert_eq!(m.go_on(&[], 100), End::Halt);
    assert_eq!((reg(&m, "tr"), reg(&m, "ecx"), num(&m, A + 0x24, 4) & 0x200), (0x20, 1, 0x200));
}

#[test]
fn what_is_wrong_before_belongs_to_the_old_task() {
    let jump = |sel: u8| [0xea, 0, 0, 0, 0, sel, 0, 0xf4];
    let gdt = |sel: u32, v: u8| (GDT + sel + 5, v);
    for (at, v, code, want) in [
        (gdt(0x20, 0x8b).0, 0x8b, jump(0x20).to_vec(), (13, 0x20)),
        (gdt(0x20, 0x09).0, 0x09, jump(0x20).to_vec(), (11, 0x20)),
        (GDT + 0x20, 0x66, jump(0x20).to_vec(), (10, 0x20)),
        (GDT, 0, jump(0x18).to_vec(), (13, 0x18)),
        (gdt(0x30, 0x05).0, 0x05, jump(0x30).to_vec(), (11, 0x30)),
        (GDT + 0x32, 8, jump(0x30).to_vec(), (13, 8)),
        (GDT + 0x28, 0x2a, jump(0x28).to_vec(), (10, 0x28)),
        (A, 0x20, b"\x9c\x81\x0c\x24\0\x40\0\0\x9d\xcf".to_vec(), (10, 0x20)),
    ] {
        let mut m = system();
        m.write(at as u64, &[v]).unwrap();
        let old: Vec<u32> = (1..26).map(|i| num(&m, A + 4 * i, 4)).collect();
        run(&mut m, &code);
        let from = if code.len() == 8 { START } else { START + 9 };
        assert_eq!(note(&m), (want.0, want.1, from), "{at:x} {v:x}");
        assert_eq!(reg(&m, "tr"), 0x18);
        assert_eq!(old, (1..26).map(|i| num(&m, A + 4 * i, 4)).collect::<Vec<_>>());
        assert_eq!(kind(&m, 0x18), 0x8b)
    }
}

#[test]
fn what_is_wrong_inside_belongs_to_the_new_task() {
    for (field, v, want) in [
        (0x60, 0x10, (10, 0x10)),
        (0x4c, 0x10, (10, 0x10)),
        (0x4c, 0, (10, 0)),
        (0x54, 0x38, (11, 0x38)),
        (0x54, 0x200, (10, 0x200)),
        (0x5c, 0x18, (10, 0x18)),
    ] {
        let mut m = system();
        long(&mut m, B + field, v);
        gate(&mut m, 10, 0x28);
        m.write(THERE as u64 + 0x100, b"\x66\x58\xf4").unwrap();
        m.write(C as u64 + 0xe, &(THERE as u16 + 0x100).to_le_bytes()).unwrap();
        run(&mut m, b"\xea\0\0\0\0\x20\0\xf4");
        if want.0 == 10 {
            assert_eq!((reg(&m, "tr"), reg(&m, "ax"), num(&m, B + 0x20, 4)), (0x28, want.1, THERE), "{field:x}");
            assert_eq!((kind(&m, 0x18), kind(&m, 0x20), num(&m, C, 2)), (0x89, 0x8b, 0x20))
        } else {
            assert_eq!((note(&m), reg(&m, "tr")), ((want.0, want.1, THERE), 0x20), "{field:x}")
        }
    }
    let mut m = system();
    long(&mut m, B + 0x50, 0x38);
    gate(&mut m, 12, 0x28);
    m.write(C as u64 + 0xe, &(THERE as u16 + 0x100).to_le_bytes()).unwrap();
    m.write(THERE as u64 + 0x100, b"\x66\x58\xf4").unwrap();
    run(&mut m, b"\xea\0\0\0\0\x20\0\xf4");
    assert_eq!((reg(&m, "tr"), reg(&m, "ax")), (0x28, 0x38));
    let mut m = system();
    m.write(GDT as u64 + 8, &0x0040_9b00_0000_7fffu64.to_le_bytes()).unwrap();
    m.set_reg("cs", 8).unwrap();
    long(&mut m, B + 0x20, 0x8000);
    run(&mut m, b"\xea\0\0\0\0\x20\0\xf4");
    assert_eq!(note(&m), (13, 0, 0x8000))
}

#[test]
fn a_task_can_ask_to_be_stopped_at_its_start() {
    let mut m = system();
    long(&mut m, B + 0x64, 1);
    m.write(THERE as u64, b"\x41\xf4").unwrap();
    run(&mut m, b"\xea\0\0\0\0\x20\0\xf4");
    assert_eq!((note(&m).0, note(&m).2, reg(&m, "ecx"), reg(&m, "dr6") & 0xe000), (1, THERE, 0, 0x8000));
}

#[test]
fn every_task_has_its_own_tables_for_pages() {
    let mut m = system();
    for (t, last) in [(0xa000u32, 0x9007u32), (0xc000, 0xe007)] {
        long(&mut m, t, t + 0x1007);
        for i in 0..16 {
            long(&mut m, t + 0x1000 + 4 * i, if i == 9 { last } else { i << 12 | 7 })
        }
    }
    long(&mut m, A + 0x1c, 0xa000);
    long(&mut m, B + 0x1c, 0xc000);
    long(&mut m, 0x9100, 1);
    long(&mut m, 0xe100, 2);
    m.set_reg("cr3", 0xa000).unwrap();
    m.set_reg("cr0", 0x8000_0001).unwrap();
    m.write(THERE as u64, b"\x8b\x0d\0\x91\0\0\xcf").unwrap();
    run(&mut m, b"\x8b\x0d\0\x91\0\0\x9a\0\0\0\0\x20\0\x8b\x15\0\x91\0\0\xf4");
    assert_eq!((reg(&m, "ecx"), reg(&m, "edx"), num(&m, B + 0x2c, 4), reg(&m, "cr3")), (1, 1, 2, 0xa000));
}
