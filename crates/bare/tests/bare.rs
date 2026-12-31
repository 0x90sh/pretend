use pretend_bare::{on, Access, End, Event, Machine, Why, R, W, X};
use pretend_core::cpu::V;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

const CODE: u64 = 0x10000;
const DATA: u64 = 0x20000;
const ALL: (u64, u64) = (1, 0);

fn with(name: &str, code: &[u8]) -> Machine {
    let mut m = Machine::new(name).unwrap();
    m.map(CODE, 0x2000, R | X).unwrap();
    m.map(DATA, 0x2000, R | W).unwrap();
    m.write(CODE, code).unwrap();
    m.set_reg(if name == "x64" { "rsp" } else { "esp" }, DATA + 0x1000).unwrap();
    m
}

type List<T> = Rc<RefCell<Vec<T>>>;
fn list<T>() -> List<T> {
    Rc::default()
}

#[test]
fn runs_to_an_address_and_counts() {
    // inc rax; dec rcx; jnz -8; nop
    let mut m = with("x64", b"\x48\xff\xc0\x48\xff\xc9\x75\xf8\x90");
    m.set_reg("rcx", 1000).unwrap();
    assert_eq!(m.run(CODE, &[CODE + 8], 0), End::Address);
    assert_eq!((m.reg("rax").unwrap(), m.pc(), m.count()), (1000, CODE + 8, 3000));
    m.set_reg("rcx", 1000).unwrap();
    assert_eq!(m.run(CODE, &[], 7), End::Count);
    assert_eq!((m.reg("rcx").unwrap(), m.pc()), (998, CODE + 3));
    assert_eq!(m.run(CODE, &[CODE], 0), End::Address);
    assert_eq!(m.reg("rcx").unwrap(), 997);
}

#[test]
fn code_hooks_see_exact_flags_and_registers() {
    // cmp al, 5; mov ebx, 7; sub al, 1; nop
    let mut m = with("x64", b"\x3c\x05\xbb\x07\x00\x00\x00\x2c\x01\x90");
    m.set_reg("rax", 5).unwrap();
    let seen = list();
    let s = seen.clone();
    m.hook(on::CODE, ALL.0, ALL.1, move |m, e| {
        s.borrow_mut().push((e.at - CODE, e.len, m.reg("rflags").unwrap() & 0x8d5, m.reg("rbx").unwrap()));
        true
    });
    assert_eq!(m.run(CODE, &[CODE + 10], 0), End::Address);
    assert_eq!(*seen.borrow(), [(0, 2, 0, 0), (2, 5, 0x44, 0), (7, 2, 0x44, 7), (9, 1, 0, 7)]);
}

#[test]
fn a_hook_at_one_address_leaves_the_fast_path() {
    let mut m = with("x64", b"\x48\xff\xc0\x48\xff\xc9\x75\xf8\x90");
    m.set_reg("rcx", 3_000_000).unwrap();
    let n = Rc::new(Cell::new(0));
    let k = n.clone();
    m.hook(on::CODE, CODE + 8, CODE + 8, move |_, _| {
        k.set(k.get() + 1);
        true
    });
    assert_eq!(m.run(CODE, &[CODE + 9], 0), End::Address);
    assert_eq!((n.get(), m.reg("rax").unwrap()), (1, 3_000_000));
}

#[test]
fn hooks_stop_jump_and_change_code() {
    let code = b"\x48\xff\xc0\x48\xff\xc0\x48\xff\xc0\x48\xff\xc0";
    for all in [false, true] {
        let range = |a: u64| if all { ALL } else { (a, a) };
        let mut m = with("x64", code);
        let r = range(CODE + 6);
        m.hook(on::CODE, r.0, r.1, |m, e| {
            if e.at == CODE + 6 {
                m.stop()
            }
            true
        });
        assert_eq!(m.run(CODE, &[CODE + 12], 0), End::Asked);
        assert_eq!((m.reg("rax").unwrap(), m.pc()), (2, CODE + 6));

        let mut m = with("x64", code);
        let r = range(CODE + 3);
        m.hook(on::CODE, r.0, r.1, |m, e| {
            if e.at == CODE + 3 {
                m.set_reg("rip", CODE + 9).unwrap();
                assert_eq!(m.pc(), CODE + 9)
            }
            true
        });
        assert_eq!(m.run(CODE, &[CODE + 12], 0), End::Address);
        assert_eq!(m.reg("rax").unwrap(), 2);

        let mut m = with("x64", code);
        let r = range(CODE + 3);
        m.hook(on::CODE, r.0, r.1, |m, e| {
            if e.at == CODE + 3 {
                m.write(CODE + 3, b"\x48\xff\xc3").unwrap()
            }
            true
        });
        assert_eq!(m.run(CODE, &[CODE + 12], 0), End::Address);
        assert_eq!((m.reg("rax").unwrap(), m.reg("rbx").unwrap()), (3, 1));
    }
}

#[test]
fn memory_hooks_see_every_access() {
    // mov [rdi], eax; mov bl, [rdi+2]; push rax; pop rcx; movups [rdi+16], xmm0; add word [rdi], 1
    let code = b"\x89\x07\x8a\x5f\x02\x50\x59\x0f\x11\x47\x10\x66\x83\x07\x01\x90";
    let want = [
        (on::WRITE, DATA, 4, 0x11223344),
        (on::READ, DATA + 2, 1, 0),
        (on::LOADED, DATA + 2, 1, 0x22),
        (on::WRITE, DATA + 0xff8, 8, 0xaaaa_bbbb_1122_3344),
        (on::READ, DATA + 0xff8, 8, 0),
        (on::LOADED, DATA + 0xff8, 8, 0xaaaa_bbbb_1122_3344),
        (on::WRITE, DATA + 16, 16, 7),
        (on::READ, DATA, 2, 0),
        (on::LOADED, DATA, 2, 0x3344),
        (on::WRITE, DATA, 2, 0x3345),
    ];
    for range in [ALL, (DATA, DATA + 0x1fff)] {
        let mut m = with("x64", code);
        m.set_reg("rdi", DATA).unwrap();
        m.set_reg("rax", 0xaaaa_bbbb_1122_3344).unwrap();
        m.set_reg("xmm0", 7).unwrap();
        let seen = list();
        let s = seen.clone();
        m.hook(on::READ | on::WRITE | on::LOADED, range.0, range.1, move |_, e| {
            s.borrow_mut().push((e.kind, e.at, e.len, e.value));
            true
        });
        assert_eq!(m.run(CODE, &[CODE + 15], 0), End::Address);
        assert_eq!(*seen.borrow(), want, "{range:x?}");
        assert_eq!(m.count(), 6);
    }
}

#[test]
fn repeated_instructions_tell_every_element_and_take_no_more_time() {
    let run = |kinds: u32, range: (u64, u64)| {
        let mut m = with("x64", b"\xf3\xa4\x90");
        m.write(DATA, b"hello").unwrap();
        m.set_reg("rsi", DATA).unwrap();
        m.set_reg("rdi", DATA + 0x100).unwrap();
        m.set_reg("rcx", 5).unwrap();
        let seen = list();
        let s = seen.clone();
        if kinds != 0 {
            m.hook(kinds, range.0, range.1, move |_, e| {
                s.borrow_mut().push((e.kind, e.at - DATA, e.value as u8 as char));
                true
            });
        }
        assert_eq!(m.run(CODE, &[CODE + 2], 0), End::Address);
        let mut b = [0; 5];
        m.read(DATA + 0x100, &mut b).unwrap();
        assert_eq!((&b, m.count()), (b"hello", 1));
        let v = seen.borrow().clone();
        v
    };
    assert!(run(0, ALL).is_empty());
    for r in [ALL, (DATA, DATA + 0x1fff)] {
        let v = run(on::WRITE | on::LOADED, r);
        let want: Vec<_> = b"hello"
            .iter()
            .enumerate()
            .flat_map(|(i, c)| [(on::LOADED, i as u64, *c as char), (on::WRITE, 0x100 + i as u64, *c as char)])
            .collect();
        let sorted = |mut v: Vec<(u32, u64, char)>| {
            v.sort();
            v
        };
        assert_eq!(sorted(v), sorted(want));
    }
}

#[test]
fn missing_memory_can_be_brought() {
    let mut m = with("x64", b"\x48\x89\x07\x48\x8b\x1f\x90");
    m.set_reg("rax", 0x1122_3344_5566_7788).unwrap();
    m.set_reg("rdi", 0x5000_0ffc).unwrap();
    let end = m.run(CODE, &[CODE + 6], 0);
    assert_eq!(end, End::Memory { at: 0x5000_0ffc, len: 8, access: Access::Write, why: Why::Unmapped });
    assert_eq!(m.pc(), CODE);
    let seen = list();
    let s = seen.clone();
    m.hook(on::NO_WRITE, ALL.0, ALL.1, move |m, e| {
        s.borrow_mut().push((e.at, e.len, e.value));
        m.map(0x5000_0000, 0x2000, R | W).unwrap();
        true
    });
    assert_eq!(m.run(CODE, &[CODE + 6], 0), End::Address);
    assert_eq!(m.reg("rbx").unwrap(), 0x1122_3344_5566_7788);
    assert_eq!(*seen.borrow(), [(0x5000_0ffc, 8, 0x1122_3344_5566_7788)]);
    let mut m = with("x64", b"\x48\x8b\x07\x90");
    let n = Rc::new(Cell::new(0));
    let k = n.clone();
    m.hook(on::NO_READ, ALL.0, ALL.1, move |_, _| {
        k.set(k.get() + 1);
        true
    });
    assert_eq!(m.run(CODE, &[CODE + 3], 0), End::Memory { at: 0, len: 8, access: Access::Read, why: Why::Unmapped });
    assert_eq!(n.get(), 1);
}

#[test]
fn rights_are_kept() {
    let mut m = with("x64", b"\x48\x89\x07\x90");
    m.set_reg("rdi", CODE).unwrap();
    assert_eq!(m.run(CODE, &[], 1), End::Memory { at: CODE, len: 8, access: Access::Write, why: Why::Denied });
    assert_eq!(m.run(DATA, &[], 1), End::Memory { at: DATA, len: 1, access: Access::Run, why: Why::Denied });
    let k = Rc::new(Cell::new(0));
    let s = k.clone();
    m.hook(on::NOT_WRITE, ALL.0, ALL.1, move |m, _| {
        s.set(s.get() + 1);
        m.protect(CODE, 0x2000, R | W | X).unwrap();
        true
    });
    assert_eq!(m.run(CODE, &[CODE + 3], 0), End::Address);
    assert_eq!(k.get(), 1);
}

#[test]
fn ports_calls_and_interrupts() {
    // in eax, dx; out 0x43, al; int 0x80; syscall; cpuid; ud2
    let code = b"\xed\xe6\x43\xcd\x80\x0f\x05\x0f\xa2\x0f\x0b";
    let mut m = with("x64", code);
    m.set_reg("rdx", 0x3f8).unwrap();
    assert_eq!(m.run(CODE, &[], 0), End::Port { port: 0x3f8, len: 4, write: false });
    assert_eq!(m.pc(), CODE);
    let seen = list();
    let s = seen.clone();
    m.hook(on::PORT_IN | on::PORT_OUT | on::INTERRUPT | on::SYSCALL | on::INVALID, ALL.0, ALL.1, move |m, e| {
        s.borrow_mut().push((e.kind, e.pc - CODE, e.at, e.len, e.value, m.pc() - CODE));
        if e.kind == on::PORT_IN {
            e.value = 0x1234
        }
        if e.kind == on::INVALID {
            m.set_reg("rip", CODE + 11).unwrap()
        }
        true
    });
    m.hook_insn(Machine::insn_named("cpuid").unwrap(), ALL.0, ALL.1, |m, _| {
        m.set_reg("rax", 99).unwrap();
        true
    });
    assert_eq!(m.run(CODE, &[CODE + 11], 0), End::Address);
    let want = [
        (on::PORT_IN, 0, 0x3f8, 4, 0, 0),
        (on::PORT_OUT, 1, 0x43, 1, 0x34, 1),
        (on::INTERRUPT, 3, 0x80, 0, 0, 5),
        (on::SYSCALL, 5, 0, 0, 0, 7),
        (on::INVALID, 9, CODE + 9, 0, 0, 9),
    ];
    assert_eq!(*seen.borrow(), want);
    assert_eq!(m.reg("rax").unwrap(), 99);
}

#[test]
fn exceptions_without_a_taker_end_the_run() {
    let mut m = with("x64", b"\x31\xc9\xf7\xf1");
    assert_eq!(m.run(CODE, &[], 0), End::Interrupt { number: 0, code: 0 });
    assert_eq!(m.pc(), CODE + 2);
    let mut m = with("x64", b"\x0f\x0b");
    assert_eq!(m.run(CODE, &[], 0), End::Invalid);
    let mut m = with("x64", b"\xf4\x90");
    assert_eq!(m.run(CODE, &[], 0), End::Halt);
    assert_eq!(m.pc(), CODE + 1);
}

#[test]
fn devices_answer() {
    // mov eax, [rdi]; mov [rdi+4], eax; add dword [rdi+8], 3; movups xmm1, [rdi]
    for hooked in [false, true] {
        let mut m = with("x64", b"\x8b\x07\x89\x47\x04\x83\x47\x08\x03\x0f\x10\x0f\x90");
        let seen = list();
        let (a, b) = (seen.clone(), seen.clone());
        m.map_device(
            0x9000_0000,
            0x1000,
            Some(move |_: &mut Machine, at: u64, len: u32| {
                a.borrow_mut().push(('r', at, len, 0));
                0x1000 + at
            }),
            Some(move |_: &mut Machine, at: u64, len: u32, v: u64| b.borrow_mut().push(('w', at, len, v))),
        )
        .unwrap();
        if hooked {
            m.hook(on::READ | on::WRITE | on::CODE, ALL.0, ALL.1, |_, _| true);
        }
        m.set_reg("rdi", 0x9000_0000).unwrap();
        assert_eq!(m.run(CODE, &[CODE + 12], 0), End::Address);
        assert_eq!(
            *seen.borrow(),
            [('r', 0, 4, 0), ('w', 4, 4, 0x1000), ('r', 8, 4, 0), ('w', 8, 4, 0x100b), ('r', 0, 8, 0), ('r', 8, 8, 0)]
        );
        assert_eq!(m.reg("xmm1").unwrap(), 0x1000);
        assert_eq!(m.count(), 4);
    }
}

#[test]
fn memory_of_the_caller() {
    let mut own = vec![0u64; 1024];
    let p = own.as_mut_ptr().cast::<u8>();
    let p = unsafe { p.add(p.align_offset(4096)) };
    let mut m = with("x64", b"\x48\x89\x07\x48\x8b\x5f\x08\x90");
    unsafe {
        p.add(8).cast::<u64>().write(77);
        m.map_host(0x7000_0000, 0x1000, R | W, p).unwrap();
    }
    m.set_reg("rdi", 0x7000_0000).unwrap();
    m.set_reg("rax", 5).unwrap();
    assert_eq!(m.run(CODE, &[CODE + 7], 0), End::Address);
    assert_eq!((m.reg("rbx").unwrap(), unsafe { p.cast::<u64>().read() }), (77, 5));
}

#[test]
fn a_run_inside_of_a_hook() {
    let mut m = with("x64", b"\x48\xff\xc0\x48\xff\xc0\x48\xff\xc0\x90");
    m.map(0x40000, 0x1000, R | X).unwrap();
    m.write(0x40000, b"\x48\x83\xc3\x07\x48\x83\xc3\x07\x90").unwrap();
    m.hook(on::CODE, CODE, CODE + 9, |m, _| {
        assert_eq!(m.run(0x40000, &[0x40008], 0), End::Address);
        true
    });
    assert_eq!(m.run(CODE, &[CODE + 9], 0), End::Address);
    assert_eq!((m.reg("rax").unwrap(), m.reg("rbx").unwrap(), m.count(), m.pc()), (3, 42, 3, CODE + 9));
}

#[test]
fn blocks_edges_and_comparisons() {
    // cmp rcx, 3; je +2; nop; nop; dec rcx; jnz -12; nop
    let mut m = with("x64", b"\x48\x83\xf9\x03\x74\x01\x90\x48\xff\xc9\x75\xf4\x90");
    m.set_reg("rcx", 4).unwrap();
    let (blocks, edges, compares) = (list(), list(), list());
    let (a, b, c) = (blocks.clone(), edges.clone(), compares.clone());
    m.hook(on::BLOCK, ALL.0, ALL.1, move |_, e| {
        a.borrow_mut().push(e.at - CODE);
        true
    });
    m.hook(on::EDGE, ALL.0, ALL.1, move |_, e| {
        b.borrow_mut().push((e.more - CODE, e.at - CODE));
        true
    });
    m.hook(on::COMPARE, ALL.0, ALL.1, move |_, e| {
        c.borrow_mut().push((e.value, e.more, e.len));
        true
    });
    assert_eq!(m.run(CODE, &[CODE + 12], 0), End::Address);
    assert_eq!(*blocks.borrow(), [0, 6, 0, 7, 0, 6, 0, 6]);
    assert_eq!(*edges.borrow(), [(0, 6), (6, 0), (0, 7), (7, 0)]);
    assert_eq!(*compares.borrow(), [(4, 3, 8), (3, 3, 8), (2, 3, 8), (1, 3, 8)]);
}

#[test]
fn snapshots_and_files() {
    let mut m = with("x64", b"\x48\x89\x07\x48\xff\xc0\xeb\xf8");
    m.set_reg("rdi", DATA).unwrap();
    m.set_reg("xmm5", 9).unwrap();
    assert_eq!(m.run(CODE, &[], 30), End::Count);
    let s = m.snapshot();
    let bytes = m.save();
    let look = |m: &mut Machine| {
        let mut b = [0; 8];
        m.read(DATA, &mut b).unwrap();
        (u64::from_le_bytes(b), m.reg("rax").unwrap(), m.pc(), m.count(), m.reg("xmm5").unwrap())
    };
    let then = look(&mut m);
    assert_eq!(m.go_on(&[], 3000), End::Count);
    let later = look(&mut m);
    for _ in 0..3 {
        m.restore(&s).unwrap();
        assert_eq!(look(&mut m), then);
        assert_eq!(m.go_on(&[], 3000), End::Count);
        assert_eq!(look(&mut m), later);
    }
    let mut other = Machine::load(&bytes).unwrap();
    assert_eq!(look(&mut other), then);
    assert_eq!(other.go_on(&[], 3000), End::Count);
    assert_eq!(look(&mut other), later);
    assert!(Machine::load(&bytes[..bytes.len() - 1]).is_err());
    let c = m.context();
    m.set_reg("rax", 1).unwrap();
    m.set_context(&c).unwrap();
    assert_eq!(look(&mut m), later);
}

#[test]
fn a_model_with_wide_registers() {
    // vpaddd zmm17, zmm17, zmm17; vpcmpeqd k1, zmm17, zmm17
    let code = b"\x62\xa1\x75\x40\xfe\xc9\x62\xb1\x75\x40\x76\xc9";
    let mut m = with("x64", code);
    assert_eq!(m.run(CODE, &[CODE + 12], 0), End::Invalid);
    assert!(m.save().starts_with(b"PRETEND2"));
    m.set_model("alderlake-avx512").unwrap();
    let (zmm17, k1) = (m.reg_number("zmm17").unwrap(), m.reg_number("k1").unwrap());
    let old: [V; 2] = [V([1, 2, 3, 4]), V([5, 6, 7, 0x8_0000_0009])];
    m.set_reg_wide(zmm17, &old).unwrap();
    let s = m.snapshot();
    assert_eq!(m.run(CODE, &[CODE + 12], 0), End::Address);
    let new = ([V([2, 4, 6, 8]), V([10, 12, 14, 0x10_0000_0012])], 64);
    let mut other = Machine::load(&m.save()).unwrap();
    for m in [&mut m, &mut other] {
        assert_eq!((m.reg_wide(zmm17), m.reg_wide(k1).0[0].0[0]), (new, 0xffff))
    }
    m.restore(&s).unwrap();
    assert_eq!((m.reg_wide(zmm17), m.reg_wide(k1).0[0].0[0]), ((old, 64), 0));
}

#[test]
fn entries_in_files() {
    let mut m = Machine::new("mips").unwrap();
    m.map(CODE, 0x1000, R | X).unwrap();
    m.write(CODE, b"\x42\x00\x00\x02\x42\x00\x00\x01").unwrap();
    m.set_reg("entryhi", 0x40_0000).unwrap();
    assert_eq!(m.run(CODE, &[], 1), End::Count);
    m.set_reg("entryhi", 0).unwrap();
    let mut m = Machine::load(&m.save()).unwrap();
    assert_eq!(m.go_on(&[], 1), End::Count);
    assert_eq!(m.reg("entryhi").unwrap(), 0x40_0000);
}

#[test]
fn time_ends_a_run() {
    for hooked in [false, true] {
        let mut m = with("x64", b"\xeb\xfe");
        if hooked {
            m.hook(on::CODE, ALL.0, ALL.1, |_, _| true);
        }
        assert_eq!(m.run_for(Some(CODE), &[], 0, Some(Duration::from_millis(30))), End::Time);
        let s = m.stopper();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            s.stop()
        });
        assert_eq!(m.run(CODE, &[], 0), End::Asked);
        t.join().unwrap();
        assert_eq!(m.run(CODE, &[], 1000), End::Count);
    }
}

#[test]
fn hooks_come_and_go_during_a_run() {
    let mut m = with("x64", b"\x48\xff\xc0\x48\xff\xc0\x48\xff\xc0\x48\xff\xc0\x90");
    let n = Rc::new(Cell::new(0));
    let k = n.clone();
    let id = Rc::new(Cell::new(0));
    let i = id.clone();
    id.set(m.hook(on::CODE, CODE + 3, CODE + 3, move |m, _| {
        let k = k.clone();
        m.hook(on::CODE, ALL.0, ALL.1, move |_, _| {
            k.set(k.get() + 1);
            true
        });
        assert!(m.unhook(i.get()));
        true
    }));
    assert_eq!(m.run(CODE, &[CODE + 12], 0), End::Address);
    assert_eq!(n.get(), 3);
    assert!(!m.unhook(id.get()));
}

#[test]
fn pages_of_the_caller() {
    let mut m = with("x64", b"\x48\x89\x07\x90");
    m.own_pages(true);
    let seen = list();
    let s = seen.clone();
    m.hook(on::PAGE, ALL.0, ALL.1, move |_, e: &mut Event| {
        s.borrow_mut().push((e.at, e.len));
        match e.at >> 12 {
            0x700 => (e.value, e.more) = (CODE, (R | X) as u64),
            0x800 => (e.value, e.more) = (DATA + 0x1000, (R | W) as u64),
            _ => return false,
        }
        true
    });
    m.set_reg("rdi", 0x80_0010).unwrap();
    m.set_reg("rax", 42).unwrap();
    assert_eq!(m.run(0x70_0000, &[0x70_0003], 0), End::Address);
    let mut b = [0];
    m.read(DATA + 0x1010, &mut b).unwrap();
    assert_eq!(b, [42]);
    assert_eq!(*seen.borrow(), [(0x70_0000, 2), (0x80_0010, 1)]);
    m.set_reg("rdi", 0x90_0000).unwrap();
    assert!(matches!(m.run(0x70_0000, &[], 1), End::Memory { at: 0x90_0000, access: Access::Write, .. }));
}

#[test]
fn wrong_requests_say_why() {
    let mut m = with("x64", b"\x90");
    let text = |r: Result<(), pretend_bare::Bad>| r.unwrap_err().0;
    assert!(text(m.map(CODE, 0x1000, R)).contains("already"));
    assert!(text(m.map(0x123, 0, R)).contains("is empty"));
    assert!(text(m.unmap(0x9000_0000, 0x1000)).contains("nothing is mapped"));
    assert!(text(m.set_reg("nonsense", 1)).contains("nonsense"));
    assert!(text(m.write(0x9000_0000, b"x")).contains("0x90000000"));
    assert!(Machine::new("z80").err().unwrap().0.contains("x64"));
    assert_eq!(m.regions(), [(CODE, CODE + 0x1fff, R | X), (DATA, DATA + 0x1fff, R | W)]);
    assert_eq!(m.text(CODE), Some(("nop".into(), 1)));
}

/// Compares mappings of arbitrary size against a model with one entry per byte.
#[test]
fn pieces_of_any_size() {
    const FROM: u64 = 0x10_0000;
    const LEN: usize = 0x4000;
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum B {
        No,
        Mem(u8, u8),
        Dev(u64),
    }
    let mut m = with("x64", b"\x48\x8b\x07\x48\x89\x1f\x8a\x07");
    let mut all = vec![B::No; LEN];
    let told = Rc::new(RefCell::new(vec![]));
    let mut seed = 88172645463325252u64;
    let mut any = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for round in 0..6000 {
        let step = [1, 16, 1024, 4096][any(4) as usize];
        let (at, len) = (any(LEN as u64 / step) * step, (1 + any(6)) * step);
        let len = len.min(LEN as u64 - at);
        let part = at as usize..(at + len) as usize;
        let (there, free) =
            (all[part.clone()].iter().all(|b| *b != B::No), all[part.clone()].iter().all(|b| *b == B::No));
        let prot = [R, W, R | W, R | W][any(4) as usize];
        match any(8) {
            0 | 1 => {
                assert_eq!(m.map(FROM + at, len, prot).is_ok(), free, "{round}: {at:#x} {len:#x}");
                if free {
                    all[part].fill(B::Mem(0, prot))
                }
            }
            2 => {
                let s = told.clone();
                let r = m.map_device(
                    FROM + at,
                    len,
                    Some(move |_: &mut Machine, o, n| {
                        s.borrow_mut().push((at + o, n));
                        0x1111_1111_1111_1111 * (at & 15)
                    }),
                    None::<fn(&mut Machine, u64, u32, u64)>,
                );
                assert_eq!(r.is_ok(), free);
                if free {
                    all[part].fill(B::Dev(at))
                }
            }
            3 => {
                assert_eq!(m.unmap(FROM + at, len).is_ok(), there, "{round}: {at:#x} {len:#x}");
                if there {
                    all[part].fill(B::No)
                }
            }
            4 => {
                let memory = all[part.clone()].iter().all(|b| matches!(b, B::Mem(..)));
                if memory {
                    m.protect(FROM + at, len, prot).unwrap();
                    all[part].iter_mut().for_each(|b| {
                        if let B::Mem(v, _) = *b {
                            *b = B::Mem(v, prot)
                        }
                    });
                }
            }
            what => {
                let at = any(LEN as u64 - 8);
                let (one, write) = (what == 7, what == 6);
                let n = if one { 1 } else { 8 };
                let old = all[at as usize..][..n].to_vec();
                let v = any(u64::MAX);
                m.set_reg("rdi", FROM + at).unwrap();
                m.set_reg("rbx", v).unwrap();
                m.set_reg("rax", 0).unwrap();
                let end = m.run(CODE + [0, 3, 6][if one { 2 } else { write as usize }], &[], 1);
                let need = if write { W } else { R };
                let bad = old.iter().position(|b| match b {
                    B::No => true,
                    B::Mem(_, p) => p & need == 0,
                    B::Dev(_) => false,
                });
                if let Some(i) = bad {
                    let End::Memory { at: a, len, .. } = end else { panic!("{round}: {end:?} at {at:#x}, {old:?}") };
                    assert!(
                        FROM + at <= a && a <= FROM + at + i as u64 && len as usize <= n,
                        "{round}: {a:#x} {len} for {at:#x} {i}"
                    );
                    continue;
                }
                assert_eq!(end, End::Count, "{round}: {at:#x} {old:?}");
                for (i, b) in old.iter().enumerate() {
                    match b {
                        B::Mem(x, p) if write => {
                            all[at as usize + i] = B::Mem((v >> (8 * i)) as u8, *p);
                            let _ = x;
                        }
                        B::Mem(x, _) => assert_eq!((m.reg("rax").unwrap() >> (8 * i)) as u8, *x, "{round}"),
                        B::Dev(d) if !write => {
                            assert_eq!((m.reg("rax").unwrap() >> (8 * i)) as u8, (0x11 * (d & 15)) as u8, "{round}")
                        }
                        _ => {}
                    }
                }
            }
        }
        if round % 64 == 0 {
            let mut want = vec![];
            for (i, b) in all.iter().enumerate() {
                let key = match b {
                    B::No => continue,
                    B::Mem(_, p) => (*p, u64::MAX),
                    B::Dev(d) => (R | W, *d),
                };
                match want.last_mut() {
                    Some((_, last, k)) if *k == key && *last + 1 == i as u64 => *last = i as u64,
                    _ => want.push((i as u64, i as u64, key)),
                }
            }
            let have: Vec<_> = m
                .regions()
                .into_iter()
                .filter(|r| r.0 >= FROM && r.0 < FROM + LEN as u64)
                .map(|r| (r.0 - FROM, r.1 - FROM, r.2))
                .collect();
            assert_eq!(have, want.iter().map(|w| (w.0, w.1, w.2 .0)).collect::<Vec<_>>(), "{round}");
            let l = Machine::load(&m.save()).unwrap();
            for (i, b) in all.iter().enumerate() {
                let mut x = [0];
                let ok = l.read(FROM + i as u64, &mut x).is_ok();
                assert_eq!(
                    if ok { Some(x[0]) } else { None },
                    if let B::Mem(v, _) = b { Some(*v) } else { None },
                    "{round}: {i:#x}"
                );
            }
        }
    }
    assert!(!told.borrow().is_empty());
}

#[test]
fn ends_where_nothing_is() {
    let mut m = with("x64", b"\xff\xc0\xc3");
    m.write(CODE + 0x1ffe, b"\xff\xc0").unwrap();
    m.write(DATA + 0x1000, &0xdead_0000u64.to_le_bytes()).unwrap();
    m.hook(on::NO_RUN, ALL.0, ALL.1, |_, _| panic!("nobody has to bring this"));
    assert_eq!(m.run(CODE, &[0xdead_0000], 0), End::Address);
    assert_eq!(m.run(CODE + 0x1ffe, &[CODE + 0x2000], 0), End::Address);
    assert_eq!(m.reg("rax").unwrap(), 2);
}

#[test]
fn code_in_a_piece() {
    let mut m = Machine::new("x64").unwrap();
    m.map(0x1000, 0x123, R | X).unwrap();
    m.write(0x1120, b"\xff\xc0\x90").unwrap();
    assert_eq!(m.run(0x1120, &[], 0), End::Memory { at: 0x1123, len: 1, access: Access::Run, why: Why::Unmapped });
    assert_eq!(m.count(), 2);
    let h = m.hook(on::NO_RUN, ALL.0, ALL.1, |m, e: &mut Event| {
        m.map(e.at, 2, R | X).unwrap();
        m.write(e.at, b"\xff\xc0").unwrap();
        true
    });
    assert_eq!(m.run(0x1120, &[0x1125], 0), End::Address);
    assert_eq!(m.reg("rax").unwrap(), 3);
    m.unhook(h);
    m.write(0x1123, b"\x90\xb8").unwrap();
    assert_eq!(m.run(0x1123, &[], 0), End::Memory { at: 0x1125, len: 1, access: Access::Run, why: Why::Unmapped });
}

/// An instruction that writes into its own page runs once, is reported once and keeps the flags,
/// even if it changes the instruction after it.
#[test]
fn test_own_page() {
    // stc; adc [rip + 100], rax; mov byte ptr [rip], 0x91; nop, patched to xchg eax, ecx; adc rbx,
    // 0; nop
    let code = b"\xf9\x48\x11\x05\x64\x00\x00\x00\xc6\x05\x00\x00\x00\x00\x91\x90\x48\x83\xd3\x00\x90";
    for hooks in 0..4 {
        let mut m = with("x64", code);
        m.protect(CODE, 0x2000, R | W | X).unwrap();
        m.set_reg("rax", u64::MAX).unwrap();
        m.set_reg("rcx", 7).unwrap();
        let (told, wrote) = (list(), list());
        let (t, w) = (told.clone(), wrote.clone());
        if hooks & 1 != 0 {
            m.hook(on::CODE, ALL.0, ALL.1, move |_, e| {
                t.borrow_mut().push(e.at - CODE);
                true
            });
        }
        if hooks & 2 != 0 {
            m.hook(on::WRITE, ALL.0, ALL.1, move |_, e| {
                w.borrow_mut().push((e.at - CODE, e.len, e.value));
                true
            });
        }
        assert_eq!(m.run(CODE, &[CODE + 20], 0), End::Address);
        assert_eq!(
            (m.count(), m.reg("rax").unwrap(), m.reg("rcx").unwrap(), m.reg("rbx").unwrap()),
            (5, 7, 0xffff_ffff, 1),
            "{hooks}"
        );
        if hooks & 1 != 0 {
            assert_eq!(*told.borrow(), [0, 1, 8, 15, 16])
        }
        if hooks & 2 != 0 {
            assert_eq!(*wrote.borrow(), [(108, 8, 0), (15, 1, 0x91)])
        }
    }
}

#[test]
fn accesses_over_the_end_of_memory() {
    let mut m = with("x64", b"\x0f\x10\x06\x0f\x11\x07\x90");
    m.set_reg("rsi", DATA + 0x100).unwrap();
    m.set_reg("rdi", DATA + 0x2000 - 5).unwrap();
    m.write(DATA + 0x100, &std::array::from_fn::<u8, 16, _>(|i| i as u8 + 1)).unwrap();
    assert!(matches!(m.run(CODE, &[CODE + 6], 0), End::Memory { access: Access::Write, .. }));
    assert_eq!(m.pc(), CODE + 3);
    let seen = list();
    let s = seen.clone();
    m.hook(on::NO_WRITE, ALL.0, ALL.1, move |m, e| {
        s.borrow_mut().push((e.at, e.len, e.bytes().to_vec()));
        m.map(DATA + 0x2000, 0x1000, R | W).is_ok()
    });
    assert_eq!(m.run(CODE + 3, &[CODE + 6], 0), End::Address);
    let bytes: Vec<u8> = (1..17).collect();
    assert_eq!(*seen.borrow(), [(DATA + 0x2000 - 5, 16, bytes.clone())]);
    let mut b = [0; 16];
    m.read(DATA + 0x2000 - 5, &mut b).unwrap();
    assert_eq!((b.to_vec(), m.count()), (bytes, 2));
}

#[test]
fn processors_have_models() {
    let mut m = with("x64", b"\x0f\xa2\xc5\xf8\x58\xc1\x90");
    let run = |m: &mut Machine| {
        m.set_reg("rax", 1).unwrap();
        (m.run(CODE, &[CODE + 6], 0), m.reg("rax").unwrap())
    };
    assert_eq!((run(&mut m), m.model()), ((End::Address, 0x90675), "alderlake"));
    m.set_model("Nehalem").unwrap();
    assert_eq!(run(&mut m), (End::Invalid, 0x106a5));
    assert_eq!(run(&mut Machine::load(&m.save()).unwrap()), (End::Invalid, 0x106a5));
    m.set_model("haswell").unwrap();
    assert_eq!(run(&mut m), (End::Address, 0x306c3));
    assert!(m.set_model("z80").unwrap_err().0.contains("haswell"));
    assert!(Machine::models("x86").contains(&"486"));
}

#[test]
fn processors_by_the_name_of_a_model() {
    let m = Machine::new("cortex-m4").unwrap();
    assert_eq!((m.name(), m.model()), ("cortexm", "cortex_m4"));
    let same = Machine::load(&m.save()).unwrap();
    assert_eq!((same.name(), same.model()), ("cortexm", "cortex_m4"));
    for (name, model, reg, number) in [
        ("arm64", "a72", "midr_el1", 0x410f_d083),
        ("arm", "cortex-a8", "midr", 0x410f_c080),
        ("ppc", "e500v2", "pvr", 0x8021_0030),
        ("mips", "24kc", "prid", 0x1_9300),
    ] {
        let mut m = Machine::new(name).unwrap();
        m.set_model(model).unwrap();
        assert_eq!(m.reg(reg).unwrap() as u64, number, "{model}");
        assert!(Machine::models(name).contains(&m.model()));
    }
}

/// A heavily used page makes the machine watch every access, which must not start in the middle of
/// an instruction.
#[test]
fn a_busy_page_with_a_hook() {
    for size in [0x1000, 0x400] {
        let mut m = Machine::new("x64").unwrap();
        m.map(0x1000, 0x1000, R | X).unwrap();
        m.map(0x5000, size, R | W).unwrap();
        m.write(0x1000, b"\x89\x0f\x89\x4f\x40\xff\xc9\x75\xf7").unwrap();
        m.set_reg("rdi", 0x5000).unwrap();
        m.set_reg("rcx", 5000).unwrap();
        let n = Rc::new(Cell::new(0));
        let k = n.clone();
        m.hook(on::WRITE, 0x5040, 0x5043, move |_, _| {
            k.set(k.get() + 1);
            true
        });
        assert_eq!(m.run(0x1000, &[0x1009], 0), End::Address);
        assert_eq!(n.get(), 5000);
    }
}

#[test]
fn every_register_of_a_row_is_told() {
    let mut m = Machine::new("arm").unwrap();
    m.map(0x1000, 0x1000, R | X).unwrap();
    m.map(0x5000, 0x1000, R | W).unwrap();
    m.write(0x1000, &[0xe92d_000eu32, 0xe1cd_40d0].map(u32::to_le_bytes).concat()).unwrap();
    for (r, v) in [("r1", 1), ("r2", 2), ("r3", 3), ("sp", 0x5010)] {
        m.set_reg(r, v).unwrap()
    }
    let seen = list();
    let s = seen.clone();
    m.hook(on::READ | on::WRITE | on::LOADED, 1, 0, move |_, e| {
        s.borrow_mut().push((e.kind, e.at, e.len, e.value));
        true
    });
    assert_eq!(m.run(0x1000, &[0x1008], 0), End::Address);
    let (r, w, l) = (on::READ, on::WRITE, on::LOADED);
    assert_eq!(
        *seen.borrow(),
        [
            (w, 0x5004, 4, 1),
            (w, 0x5008, 4, 2),
            (w, 0x500c, 4, 3),
            (r, 0x5004, 4, 0),
            (r, 0x5008, 4, 0),
            (l, 0x5004, 4, 1),
            (l, 0x5008, 4, 2)
        ]
    );
}

#[test]
fn a_run_in_the_middle_of_an_instruction_changes_nothing_in_it() {
    for kind in [on::READ, on::LOADED, on::WRITE] {
        let mut m = with("x64", b"\x01\x07\x90");
        m.write(CODE + 0x100, b"\x01\x1e\x90").unwrap();
        for (r, v) in [("rdi", DATA), ("rsi", DATA + 8), ("rax", 5), ("rbx", 1)] {
            m.set_reg(r, v).unwrap()
        }
        m.write(DATA, &[100, 0, 0, 0, 0, 0, 0, 0, 30]).unwrap();
        m.hook(kind, DATA, DATA + 3, |m, _| {
            assert_eq!(m.run(CODE + 0x100, &[CODE + 0x102], 0), End::Address);
            true
        });
        assert_eq!(m.run(CODE, &[CODE + 2], 0), End::Address);
        let mut b = [0; 9];
        m.read(DATA, &mut b).unwrap();
        assert_eq!((b[0], b[8]), (105, 31), "{kind}");
    }
    // jr $t0; nop, where a hook in the delay slot runs another jr
    let mut m = Machine::new("mips").unwrap();
    m.map(CODE, 0x1000, R | X).unwrap();
    let jump = [1, 0, 0, 8, 0, 0, 0, 0];
    m.write(CODE, &jump).unwrap();
    m.write(CODE + 0x100, &jump).unwrap();
    m.set_reg("t0", CODE + 0x40).unwrap();
    m.hook(on::CODE, CODE + 4, CODE + 4, |m, _| {
        m.set_reg("t0", CODE + 0x200).unwrap();
        assert_eq!(m.run(CODE + 0x100, &[CODE + 0x200], 0), End::Address);
        true
    });
    assert_eq!((m.run(CODE, &[CODE + 0x40], 9), m.count()), (End::Address, 2));
}

#[test]
fn a_run_inside_of_a_hook_can_write_the_code_around_it() {
    let mut m = with("x64", b"\x48\xff\xc0\x48\xff\xc0\x48\xff\xc0\x90");
    m.protect(CODE, 0x1000, R | W | X).unwrap();
    m.write(CODE + 0x100, b"\xc6\x07\xc8\x90").unwrap();
    m.set_reg("rdi", CODE + 5).unwrap();
    let blocks = list();
    let b = blocks.clone();
    m.hook(on::BLOCK, CODE, CODE + 9, move |_, e| {
        b.borrow_mut().push(e.at - CODE);
        true
    });
    m.hook(on::CODE, CODE, CODE + 9, |m, e| {
        if e.at == CODE {
            assert_eq!(m.run(CODE + 0x100, &[CODE + 0x103], 0), End::Address);
        }
        true
    });
    assert_eq!(m.run(CODE, &[CODE + 9], 0), End::Address);
    assert_eq!((m.reg("rax").unwrap(), m.count(), blocks.borrow().clone()), (1, 3, vec![0]));
}

#[test]
fn a_panic_in_a_hook_leaves_a_machine_that_works() {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    let mut m = with("x64", b"\x48\xff\xc0\x48\x89\x07\x48\x8b\x0f\x90");
    m.set_reg("rdi", DATA).unwrap();
    for kind in [on::CODE, on::BLOCK, on::READ, on::WRITE, on::LOADED] {
        let id = m.hook(kind, ALL.0, ALL.1, |m, _| {
            m.set_reg("rip", 0x1234).unwrap();
            panic!("as wanted")
        });
        assert!(catch_unwind(AssertUnwindSafe(|| m.run(CODE, &[CODE + 9], 0))).is_err());
        m.unhook(id);
        assert_eq!((m.run(CODE, &[CODE + 9], 0), m.reg("rcx").unwrap()), (End::Address, m.reg("rax").unwrap()));
        let deep = m.hook(on::CODE, CODE + 3, CODE + 3, move |m, _| {
            if m.reg("rbx").unwrap() == 0 {
                m.set_reg("rbx", 1).unwrap();
                let id = m.hook(kind, ALL.0, ALL.1, |_, _| panic!("as wanted"));
                assert!(catch_unwind(AssertUnwindSafe(|| m.run(CODE, &[CODE + 9], 0))).is_err());
                m.unhook(id);
            }
            true
        });
        let n = m.count();
        assert_eq!(
            (m.run(CODE, &[CODE + 9], 0), m.reg("rcx").unwrap(), m.count() - n),
            (End::Address, m.reg("rax").unwrap(), 3)
        );
        m.unhook(deep);
        m.set_reg("rbx", 0).unwrap()
    }
}

#[test]
fn runs_inside_of_each_other_come_to_an_end() {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    let mut m = with("x64", b"\x48\xff\xc0\x90");
    m.hook(on::CODE, ALL.0, ALL.1, |m, _| {
        m.run(CODE, &[CODE + 4], 0);
        true
    });
    let e = catch_unwind(AssertUnwindSafe(|| m.run(CODE, &[CODE + 4], 0))).unwrap_err();
    assert!(e.downcast_ref::<String>().unwrap().contains("100 times"));
    drop(m)
}

#[test]
fn hooks_that_let_go_of_things_or_come_back_through_them() {
    struct Says(Rc<Cell<u32>>);
    impl Drop for Says {
        fn drop(&mut self) {
            let mut m = with("x64", b"\x48\xff\xc0\x90");
            m.run(CODE, &[CODE + 3], 0);
            self.0.set(self.0.get() + m.reg("rax").unwrap() as u32)
        }
    }
    let n = Rc::new(Cell::new(0));
    let mut m = with("x64", b"\x48\xff\xc0\x48\xff\xc0\x90");
    let (id, s) = (Rc::new(Cell::new(0)), Says(n.clone()));
    let me = id.clone();
    id.set(m.hook(on::CODE, CODE, CODE, move |m, _| {
        assert!(m.unhook(me.get()) && !m.unhook(me.get()));
        assert_eq!(s.0.get(), 0);
        true
    }));
    let s = Says(n.clone());
    m.hook(on::CODE, CODE + 3, CODE + 3, move |_, _| s.0.get() == 1);
    assert_eq!((m.run(CODE, &[CODE + 6], 0), n.get()), (End::Address, 1));
    drop(m);
    assert_eq!(n.get(), 2)
}
