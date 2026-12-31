//! Self-modifying and remapped code: new code runs at once, interpreted and compiled, and unchanged
//! code keeps running.

use pretend_core::cpu::{Access, Cpu, Exit, Fault};
use pretend_core::jit::Jit;
use pretend_core::mem::{Back, Mem, Why, R, W, X};

const CODE: u64 = 0x1_0000;
const FUNC: u64 = 0x2_0f00;
const ALIAS: u64 = 0x5_0000;
const DATA: u64 = 0x8_0000;
const STACK: u64 = 0x9_0000;

/// Calls a function `ecx` times and adds up its results: `xor ebx,ebx; again: call FUNC; add
/// ebx,eax; dec ecx; jnz again; int3`
fn machine(fast: bool, shared: bool) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | X);
    let back = if shared { Back::Shared(m.new_object(0x1000, None)) } else { Back::Zero };
    m.map(FUNC & !4095, 0x1000, R | W | X, back.clone(), 0, 0, FUNC & !4095);
    if shared {
        m.map(ALIAS, 0x1000, R | W, back, 0, 0, ALIAS)
    }
    m.map_zero(DATA, 0x1000, R | W);
    m.map_zero(STACK, 0x1000, R | W);
    let mut c = Cpu::new(m);
    c.regs.r[4] = STACK + 0x800;
    if fast {
        c.code.jit = Some(Jit::new().unwrap());
        (c.code.sync, c.code.hot) = (true, 3)
    }
    let mut code = vec![0x31, 0xdb, 0xe8];
    code.extend(((FUNC - CODE - 7) as u32).to_le_bytes());
    code.extend([0x01, 0xc3, 0xff, 0xc9, 0x75, 0xf5, 0xcc]);
    c.poke(CODE, &code);
    c.poke(FUNC, &gives(1));
    c
}

fn gives(n: u8) -> [u8; 6] {
    [0xb8, n, 0, 0, 0, 0xc3]
}

fn call(c: &mut Cpu, times: u64) -> (Exit, u64) {
    (c.regs.pc, c.regs.r[1]) = (CODE, times);
    let e = c.run(c.icount + 100_000);
    (e, c.regs.r[3])
}

fn right(c: &mut Cpu, each: u64) {
    assert_eq!(call(c, 50), (Exit::Int(3), 50 * each));
}

#[test]
fn new_code_runs_at_once() {
    for (fast, shared) in [(false, false), (false, true), (true, false), (true, true)] {
        let c = &mut machine(fast, shared);
        right(c, 1);
        c.poke(FUNC + 1, &[2]);
        right(c, 2);
        c.write(FUNC + 1, &[3]).unwrap();
        right(c, 3);
        if shared {
            c.write(ALIAS + (FUNC & 4095) + 1, &[4]).unwrap();
            right(c, 4);
            c.poke(ALIAS + (FUNC & 4095), &gives(5));
            right(c, 5);
            let Some(Back::Shared(o)) = c.mem.region(ALIAS).map(|r| r.back.clone()) else { panic!() };
            c.object_write(o, FUNC & 4095, &gives(6));
            right(c, 6)
        }
        c.poke(FUNC, &gives(1));
        right(c, 1);
        let before = c.epoch;
        c.write(FUNC + 6, &[9; 40]).unwrap();
        c.write(FUNC - 8, &[9; 8]).unwrap();
        right(c, 1);
        c.map(DATA + 0x1000, 0x3000, R | W, Back::Zero, 0, 0, DATA + 0x1000);
        c.protect(DATA, 0x1000, R);
        c.unmap(DATA + 0x2000, 0x1000);
        assert_eq!(c.write(DATA, &[1]).is_err(), true);
        right(c, 1);
        assert_eq!(c.epoch, before);

        c.map(FUNC & !4095, 0x1000, R | W | X, Back::Zero, 0, 0, FUNC & !4095);
        c.poke(FUNC, &gives(7));
        right(c, 7);
        if shared {
            c.poke(ALIAS + (FUNC & 4095), &gives(8));
            right(c, 7)
        }
        let no = |why: &(Exit, u64)| matches!(why.0, Exit::Fault(Fault::Page { at: FUNC, access: Access::Run, .. }));
        c.protect(FUNC & !4095, 0x1000, R | W);
        assert!(no(&call(c, 50)));
        c.protect(FUNC & !4095, 0x1000, R | X);
        right(c, 7);
        c.unmap(FUNC & !4095, 0x1000);
        assert!(no(&call(c, 50)))
    }
}

#[test]
fn a_program_changes_the_code_it_runs() {
    // again: add byte [rel n],1 ; n: mov eax,imm ; add ebx,eax ; dec ecx ; jnz again ; int3
    let code = [0x80, 0x05, 1, 0, 0, 0, 1, 0xb8, 0, 0, 0, 0, 0x01, 0xc3, 0xff, 0xc9, 0x75, 0xee, 0xcc];
    for fast in [false, true] {
        for across in [0u64, 8, 9] {
            let mut m = Mem::new();
            m.map_zero(CODE, 0x3000, R | W | X);
            let mut c = Cpu::new(m);
            if fast {
                c.code.jit = Some(Jit::new().unwrap());
                (c.code.sync, c.code.hot) = (true, 0)
            }
            let at = if across == 0 { CODE } else { CODE + 0x1000 - across };
            c.poke(at, &code);
            (c.regs.pc, c.regs.r[1], c.regs.r[3]) = (at, 100, 0);
            assert_eq!(c.run(100_000), Exit::Int(3));
            assert_eq!(c.regs.r[3], (1..=100).sum::<u64>(), "{fast} {across}");
        }
    }
}

#[test]
fn compiled_code_of_several_pieces() {
    let (f, g) = (CODE + 0x300, CODE + 0x900);
    let rel = |from: u64, to: u64| (to.wrapping_sub(from + 5) as u32).to_le_bytes();
    let mut code = vec![0xe8];
    code.extend(rel(CODE, f));
    code.push(0xe8);
    code.extend(rel(CODE + 5, g));
    code.extend([0xff, 0xc9, 0x75, 0xf2, 0xcc]);
    let adds = |n: u8| [0x83, 0xc3, n, 0xc3];
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | W | X);
    m.map_zero(STACK, 0x1000, R | W);
    let mut c = Cpu::new(m);
    c.code.jit = Some(Jit::new().unwrap());
    (c.code.sync, c.code.hot) = (true, 3);
    c.regs.r[4] = STACK + 0x800;
    c.poke(CODE, &code);
    for i in 0..60u8 {
        c.poke(if i % 3 == 0 { f } else { g }, &adds(i));
        if i > 0 {
            let (a, b) = (i - i % 3, if i % 3 == 0 { i - 1 } else { i });
            (c.regs.pc, c.regs.r[1], c.regs.r[3]) = (CODE, 100, 0);
            assert_eq!(c.run(c.icount + 100_000), Exit::Int(3));
            assert_eq!(c.regs.r[3], 100 * (a as u64 + b as u64), "{i}")
        }
    }
}

#[test]
fn an_address_to_stop_at_in_known_code() {
    for fast in [false, true] {
        let c = &mut machine(fast, false);
        right(c, 1);
        c.code.set_breaks([FUNC].into());
        assert_eq!(call(c, 50).0, Exit::Break);
        c.code.set_breaks([].into());
        right(c, 1);
        c.poke(FUNC, &gives(2));
        right(c, 2)
    }
}

#[test]
fn what_the_system_writes_is_seen_at_once() {
    for fast in [false, true] {
        let mut m = Mem::new();
        m.map_zero(CODE, 0x1000, R | X);
        let o = m.new_object(0x1000, None);
        m.map(DATA, 0x1000, R, Back::Shared(o), 0, 0, DATA);
        let mut c = Cpu::new(m);
        if fast {
            c.code.jit = Some(Jit::new().unwrap());
            (c.code.sync, c.code.hot) = (true, 3)
        }
        c.poke(CODE, &[0x8b, 0x06, 0xff, 0xc9, 0x75, 0xfa, 0xcc]);
        for i in 1..10u32 {
            c.object_write(o, 0, &i.to_le_bytes());
            c.regs.pc = CODE;
            c.regs.r[1] = 20_000;
            c.regs.r[6] = DATA;
            c.run(u64::MAX);
            assert_eq!(c.regs.r[0], i as u64);
            let _kept = c.mem.clone();
            c.flush_writes();
            c.object_write(o, 0, &(100 + i).to_le_bytes());
            c.regs.pc = CODE;
            c.regs.r[1] = 1;
            c.run(u64::MAX);
            assert_eq!(c.regs.r[0], 100 + i as u64);
        }
    }
}

#[test]
fn going_back_notices_other_pieces_and_sizes() {
    for fast in [false, true] {
        let mut c = machine(fast, false);
        c.mem.map_zero(ALIAS, 0x1000, R | W);
        let rights =
            |c: &mut Cpu, prot| assert!(c.cut(ALIAS, 0x80, |c| Some(pretend_core::cuts::Cut { prot, ..c.unwrap() })));
        rights(&mut c, R);
        c.mem.cut();
        let old = c.mem.clone();
        rights(&mut c, R | X);
        let no = |at, why| Exit::Fault(Fault::Page { at, access: Access::Run, why });
        for end in [ALIAS + 0x80, ALIAS] {
            (c.regs.pc, c.regs.r[0]) = (ALIAS, DATA);
            assert_eq!(c.run(c.icount + 1000), no(end, Why::Denied), "{fast}");
            c.go_back(&old, true)
        }

        let mut c = machine(fast, false);
        let mut file = vec![0; 0x2000];
        file[0x1000..0x1006].copy_from_slice(&gives(1));
        let id = c.mem.new_object(0x2000, Some(file.into()));
        c.object_resize(id, 0x2000);
        c.map((FUNC & !4095) - 0x1000, 0x2000, R | X, Back::Shared(id), 0, 0, 0);
        c.object_write(id, 0x1f00, &gives(1));
        right(&mut c, 1);
        c.mem.cut();
        let large = c.mem.clone();
        c.object_resize(id, 0x1000);
        c.mem.cut();
        let small = c.mem.clone();
        c.go_back(&large, false);
        c.mem.cut();
        right(&mut c, 1);
        c.go_back(&small, true);
        assert_eq!(call(&mut c, 9), (no(FUNC, Why::PastEnd), 0), "{fast}")
    }
}
