//! A minimal system that boots from 16-bit to 64-bit mode with page tables, interrupts and an
//! unprivileged program, once at full speed and once with every instruction watched.

use iced_x86::code_asm::*;
use iced_x86::IcedError;
use pretend_bare::{on, Access, End, Machine, R, W, X};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

type Done = Result<(), IcedError>;
fn put(m: &mut Machine, bits: u32, at: u64, f: impl FnOnce(&mut CodeAssembler) -> Done) {
    let mut a = CodeAssembler::new(bits).unwrap();
    f(&mut a).unwrap();
    m.write(at, &a.assemble(at).unwrap()).unwrap()
}

fn words(m: &mut Machine, at: u64, v: &[u64]) {
    m.write(at, &v.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>()).unwrap()
}

fn num(m: &Machine, at: u64) -> u64 {
    let mut b = [0; 8];
    m.read(at, &mut b).unwrap();
    u64::from_le_bytes(b)
}

const GDT: u64 = 0x3000;
const IDT: u64 = 0x4000;
const TSS: u64 = 0x5000;
const PML4: u64 = 0x10000;
const NOTES: u64 = 0x500;

fn boot(m: &mut Machine) {
    m.map(0, 0x10_0000, R | W | X).unwrap();
    m.deliver(true).unwrap();
    // null, 32-bit code, data, 64-bit code, user data, 64-bit user code, TSS
    let task = 0x89u64 << 40 | (TSS & 0xff_ffff) << 16 | 0x67;
    words(
        m,
        GDT,
        &[
            0,
            0x00cf_9a00_0000_ffff,
            0x00cf_9200_0000_ffff,
            0x00af_9a00_0000_ffff,
            0x00cf_f200_0000_ffff,
            0x00af_fa00_0000_ffff,
            task,
            0,
        ],
    );
    m.write(0x600, &[&[0x3f, 0][..], &(GDT as u32).to_le_bytes()].concat()).unwrap();
    m.write(0x620, &[&[0xff, 0x0f][..], &IDT.to_le_bytes()].concat()).unwrap();
    m.write(TSS + 4, &0x9000u64.to_le_bytes()).unwrap();
    m.write(0x21 * 4, &[0x00, 0x7d, 0, 0]).unwrap();
    put(m, 16, 0x7d00, |a| {
        a.add(word_ptr(NOTES), 1)?;
        a.iret()
    });
    put(m, 16, 0x7c00, |a| {
        a.cli()?;
        a.xor(ax, ax)?;
        a.mov(ds, ax)?;
        a.mov(ss, ax)?;
        a.mov(sp, 0x7c00)?;
        a.int(0x21)?;
        a.lgdt(fword_ptr(0x600))?;
        a.mov(eax, cr0)?;
        a.or(eax, 1)?;
        a.mov(cr0, eax)?;
        a.db(&[0xea, 0x00, 0x80, 0x08, 0x00])
    });
    put(m, 32, 0x8000, |a| {
        a.mov(ax, 0x10)?;
        a.mov(ds, ax)?;
        a.mov(es, ax)?;
        a.mov(ss, ax)?;
        a.mov(esp, 0x9000)?;
        a.mov(eax, PML4 as u32)?;
        a.mov(cr3, eax)?;
        a.mov(eax, cr4)?;
        a.or(eax, 0x20)?;
        a.mov(cr4, eax)?;
        a.mov(ecx, 0xc000_0080u32)?;
        a.rdmsr()?;
        a.or(eax, 0x101)?;
        a.wrmsr()?;
        a.mov(eax, cr0)?;
        a.or(eax, 0x8000_0000u32)?;
        a.mov(cr0, eax)?;
        a.db(&[0xea, 0x00, 0x82, 0, 0, 0x18, 0x00])
    });
    words(m, PML4, &[0x1_1007]);
    words(m, 0x1_1000, &[0x1_2007]);
    words(m, 0x1_2000, &[0x87, 0x87, 0]);
    for i in 0..256u64 {
        let h = 0xa000 + i * 0x40;
        let kind = if i == 3 { 0xef } else { 0x8e };
        words(m, IDT + 16 * i, &[h & 0xffff | 0x18 << 16 | kind << 40, 0]);
    }
    put(m, 64, 0xa000 + 3 * 0x40, |a| {
        a.add(dword_ptr(NOTES + 0x10), 1)?;
        a.iretq()
    });
    put(m, 64, 0xa000 + 14 * 0x40, |a| {
        a.push(rax)?;
        a.mov(rax, cr2)?;
        a.mov(qword_ptr(NOTES + 0x18), rax)?;
        a.mov(rax, qword_ptr(rsp + 8))?;
        a.mov(qword_ptr(NOTES + 0x20), rax)?;
        a.mov(qword_ptr(0x1_2010), 0x87)?;
        a.pop(rax)?;
        a.add(rsp, 8)?;
        a.iretq()
    });
    put(m, 64, 0xa000 + 13 * 0x40, |a| {
        a.mov(rax, qword_ptr(rsp + 8))?;
        a.mov(qword_ptr(NOTES + 0x28), rax)?;
        a.hlt()
    });
    put(m, 64, 0xa000 + 0x20 * 0x40, |a| {
        a.add(dword_ptr(NOTES + 0x30), 1)?;
        a.iretq()
    });
    put(m, 64, 0xe600, |a| {
        a.add(rax, rax)?;
        a.sysretq()
    });
    put(m, 64, 0xe400, |a| {
        a.mov(eax, 21)?;
        a.syscall()?;
        a.mov(dword_ptr(NOTES + 0x38), eax)?;
        a.int3()?;
        a.hlt()
    });
    put(m, 64, 0x8200, |a| {
        a.mov(esp, 0x9000)?;
        a.lidt(fword_ptr(0x620))?;
        a.mov(ax, 0x30)?;
        a.ltr(ax)?;
        a.mov(rax, 0x1122_3344_5566u64)?;
        a.mov(qword_ptr(0x20_0000 + NOTES + 8), rax)?;
        a.int3()?;
        a.mov(dword_ptr(0x40_0000 + NOTES + 0x40), 77)?;
        for (n, v) in [(0xc000_0081u32, 0x1b_0018u64 << 32), (0xc000_0082, 0xe600), (0xc000_0084, 0x200)] {
            a.mov(ecx, n)?;
            a.mov(eax, v as u32)?;
            a.mov(edx, (v >> 32) as u32)?;
            a.wrmsr()?
        }
        a.sti()?;
        a.hlt()?;
        a.push(0x23)?;
        a.push(0x7000)?;
        a.push(0x202)?;
        a.push(0x2b)?;
        a.push(0xe400)?;
        a.iretq()
    });
}

fn check(m: &mut Machine) {
    assert_eq!(m.run(0x7c00, &[], 100_000), End::Halt, "{:x}", m.pc());
    assert_eq!(m.reg("cs").unwrap(), 0x18);
    assert_eq!(num(m, NOTES) as u16, 1);
    assert_eq!(num(m, NOTES + 8), 0x1122_3344_5566);
    assert_eq!(num(m, NOTES + 0x10) as u32, 1);
    assert_eq!((num(m, NOTES + 0x18), num(m, NOTES + 0x20)), (0x40_0000 + NOTES + 0x40, 2));
    assert_eq!(num(m, NOTES + 0x40) as u32, 77);
    assert_eq!(m.translate(0x20_0123), Some(0x123));
    let mut b = [0; 4];
    m.read_virtual(0x40_0000 + NOTES + 0x40, &mut b).unwrap();
    assert_eq!(b, [77, 0, 0, 0]);
    assert_eq!(m.interrupt(0x20), Ok(true));
    assert_eq!(m.go_on(&[], 100_000), End::Halt);
    assert_eq!(num(m, NOTES + 0x30) as u32, 1);
    assert_eq!((num(m, NOTES + 0x38) as u32, num(m, NOTES + 0x10) as u32), (42, 2));
    let (mut at, mut list) = (0xe400, vec![]);
    while at < num(m, NOTES + 0x28) {
        let (text, len) = m.text(at).unwrap();
        list.push(text);
        at += len as u64
    }
    assert_eq!(at, num(m, NOTES + 0x28), "not at the start of an instruction: {list:?}");
    assert_eq!((list.len(), m.text(at).unwrap().0.as_str()), (4, "hlt"), "{list:?}");
    assert_eq!(m.reg("cs").unwrap(), 0x18);
}

#[test]
fn from_16_bit_to_a_program_without_rights() {
    let mut m = Machine::new("x16").unwrap();
    boot(&mut m);
    let s = m.snapshot();
    check(&mut m);
    m.restore(&s).unwrap();
    let n = Rc::new(Cell::new(0));
    let k = n.clone();
    m.hook(on::CODE | on::READ | on::WRITE, 1, 0, move |_, _| {
        k.set(k.get() + 1);
        true
    });
    check(&mut m);
    assert!(n.get() > 100);
}

#[test]
fn without_tables_the_processor_gives_up() {
    let mut m = Machine::new("x86").unwrap();
    m.map(0x1000, 0x1000, R | X).unwrap();
    m.write(0x1000, b"\x0f\x0b").unwrap();
    m.deliver(true).unwrap();
    assert_eq!(m.run(0x1000, &[], 0), End::Shutdown);
}

#[test]
fn the_screen_and_a_port_of_the_16_bit_world() {
    let mut m = Machine::new("x16").unwrap();
    m.map(0x7000, 0x1000, R | W | X).unwrap();
    let screen = Rc::new(RefCell::new(vec![]));
    let s = screen.clone();
    let write = move |_: &mut Machine, at: u64, _: u32, v: u64| s.borrow_mut().push((at, v as u16));
    m.map_device(0xb8000, 0x1000, None::<fn(&mut Machine, u64, u32) -> u64>, Some(write)).unwrap();
    put(&mut m, 16, 0x7c00, |a| {
        a.mov(ax, 0xb800)?;
        a.mov(es, ax)?;
        a.xor(di, di)?;
        a.mov(ax, 0x0748)?;
        a.stosw()?;
        a.mov(ax, 0x0769)?;
        a.stosw()?;
        a.out(0xe9, al)?;
        a.hlt()
    });
    assert_eq!(m.run(0x7c00, &[], 0), End::Port { port: 0xe9, len: 1, write: true });
    let out = Rc::new(Cell::new(0));
    let o = out.clone();
    m.hook(on::PORT_OUT, 1, 0, move |_, e| {
        o.set(e.value);
        true
    });
    assert_eq!(m.go_on(&[], 0), End::Halt);
    assert_eq!(*screen.borrow(), [(0, 0x748), (2, 0x769)]);
    assert_eq!(out.get(), 0x69);
}

#[test]
fn segments_have_their_base() {
    let mut m = Machine::new("x16").unwrap();
    m.map(0x10000, 0x10000, R | W | X).unwrap();
    m.write(0x12340 + 0x10, b"\x8b\x07\xf4").unwrap();
    m.write(0x15000 + 0x20, &[0x34, 0x12]).unwrap();
    m.set_reg("cs", 0x1234).unwrap();
    m.set_reg("ds", 0x1500).unwrap();
    m.set_reg("bx", 0x20).unwrap();
    assert_eq!(m.run(0x10, &[], 0), End::Halt);
    assert_eq!((m.reg("ax").unwrap(), m.reg("ip").unwrap(), m.pc()), (0x1234, 0x13, 0x12353));
}

#[test]
fn a_jump_to_an_impossible_address_says_where() {
    let mut m = Machine::new("x64").unwrap();
    m.map(0x1000, 0x2000, R | W | X).unwrap();
    m.write(0x1000, b"\xff\xe0").unwrap();
    m.set_reg("rax", 0x8000_0000_0000).unwrap();
    let e = m.run(0x1000, &[], 0);
    assert!(
        matches!(
            e,
            End::Memory { at: 0x8000_0000_0000, access: Access::Run, why: pretend_bare::Why::NonCanonical, .. }
        ),
        "{e:?}"
    );
    assert_eq!(m.pc(), 0x1000);
    m.map(0xffff_8000_0000_0000, 0x1000, R | X).unwrap();
    m.write(0xffff_8000_0000_0000, b"\x48\xff\xc0\xf4").unwrap();
    m.set_reg("rax", 0xffff_8000_0000_0000).unwrap();
    assert_eq!(m.run(0x1000, &[], 0), End::Halt);
    assert_eq!(m.reg("rax").unwrap(), 0xffff_8000_0000_0001);
}

fn flat() -> Machine {
    let mut m = Machine::new("x86").unwrap();
    m.map(0, 0x1_0000, R | W | X).unwrap();
    m.deliver(true).unwrap();
    words(&mut m, GDT, &[0, 0x00cf_9a00_0000_ffff, 0x00cf_9200_0000_ffff]);
    m.write(0x600, &[&[0x17, 0][..], &(GDT as u32).to_le_bytes()].concat()).unwrap();
    m.write(0x620, &[&[0xff, 0x07][..], &(IDT as u32).to_le_bytes()].concat()).unwrap();
    for i in 0..64u64 {
        words(&mut m, IDT + 8 * i, &[(0x6000 + i * 0x40) & 0xffff | 0x8 << 16 | 0x8e << 40]);
    }
    put(&mut m, 32, 0x6000 + 6 * 0x40, |a| {
        a.add(dword_ptr(esp), 2)?;
        a.iretd()
    });
    put(&mut m, 32, 0x6000 + 0x20 * 0x40, |a| {
        a.inc(dword_ptr(NOTES))?;
        a.iretd()
    });
    put(&mut m, 32, 0x1000, |a| {
        a.lgdt(fword_ptr(0x600))?;
        a.lidt(fword_ptr(0x620))?;
        a.db(&[0xea, 0x20, 0x10, 0, 0, 8, 0])
    });
    put(&mut m, 32, 0x1020, |a| {
        a.mov(eax, 0x10)?;
        a.mov(ss, ax)?;
        a.mov(esp, 0x9000)?;
        a.sti()?;
        a.nop()?;
        a.hlt()
    });
    assert_eq!(m.run(0x1000, &[], 100), End::Halt);
    m
}

type Seen = Rc<RefCell<Vec<(u32, u64, u32)>>>;
fn watch(m: &mut Machine, kinds: u32, from: u64, to: u64) -> Seen {
    let seen = Seen::default();
    let s = seen.clone();
    m.hook(kinds, from, to, move |_, e| {
        s.borrow_mut().push((e.kind, e.at, e.len));
        true
    });
    seen
}

#[test]
fn a_handler_is_seen_from_its_first_instruction() {
    let code = b"\x0f\x0b\x90\xf4";
    let h = 0x6000 + 6 * 0x40;
    let mut m = flat();
    m.write(0x2000, code).unwrap();
    let seen = watch(&mut m, on::CODE, 1, 0);
    assert_eq!(m.run(0x2000, &[], 100), End::Halt);
    let at: Vec<u64> = seen.borrow().iter().map(|e| e.1).collect();
    assert_eq!(at, [0x2000, h, h + 4, 0x2002, 0x2003]);
    let mut m = flat();
    m.write(0x2000, code).unwrap();
    let seen = watch(&mut m, on::CODE, h, h);
    assert_eq!(m.run(0x2000, &[], 100), End::Halt);
    assert_eq!(*seen.borrow(), [(on::CODE, h, 4)]);
}

#[test]
fn what_the_processor_pushes_for_a_handler_is_seen() {
    let pushes = [(on::WRITE, 0x8ffc, 4), (on::WRITE, 0x8ff8, 4), (on::WRITE, 0x8ff4, 4)];
    for range in [(1, 0), (0x8000, 0x8fff)] {
        let mut m = flat();
        m.write(0x2000, b"\x0f\x0b\x90\xf4").unwrap();
        let seen = watch(&mut m, on::WRITE, range.0, range.1);
        assert_eq!(m.run(0x2000, &[], 100), End::Halt);
        let want: Vec<_> = pushes.into_iter().chain([(on::WRITE, 0x8ff4, 4)]).collect();
        assert_eq!(*seen.borrow(), want, "{range:x?}");
        seen.borrow_mut().clear();
        assert_eq!(m.interrupt(0x20), Ok(true));
        assert_eq!(*seen.borrow(), pushes, "{range:x?}");
        assert_eq!(m.go_on(&[], 1), End::Count);
        assert_eq!(num(&m, NOTES) as u32, 1);
    }
}

#[test]
fn an_interrupt_from_inside_a_hook_comes_between_two_instructions() {
    let code = b"\x6a\x05\x58\x43\x43\xf4";
    for (kind, at) in [(on::CODE, 0x2002), (on::WRITE, 0x8ffc), (on::LOADED, 0x8ffc)] {
        for wide in [false, true] {
            let mut m = flat();
            m.write(0x2000, code).unwrap();
            let sent = Rc::new(Cell::new(false));
            let s = sent.clone();
            let (from, to) = if wide { (1, 0) } else { (at, at) };
            m.hook(kind, from, to, move |m, e| {
                if e.at == at && !s.replace(true) {
                    assert_eq!(m.interrupt(0x20), Ok(true))
                }
                true
            });
            assert_eq!(m.run(0x2000, &[], 100), End::Halt);
            let r = |n: &str| m.reg(n).unwrap();
            assert_eq!((r("eax"), r("ebx"), r("esp"), num(&m, NOTES) as u32), (5, 2, 0x9000, 1), "{kind} {wide}");
        }
    }
    let mut m = flat();
    m.write(0x2000, b"\xfa\x90\x90\xfb\x90\x43\xf4").unwrap();
    m.hook(on::CODE, 0x2002, 0x2002, |m, _| {
        assert_eq!(m.interrupt(0x20), Ok(false));
        true
    });
    assert_eq!(m.run(0x2000, &[], 100), End::Halt);
    assert_eq!(num(&m, NOTES) as u32, 0);
}
