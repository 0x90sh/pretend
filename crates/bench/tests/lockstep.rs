//! Runs the interpreter and compiled code side by side and compares their state at the same
//! instruction counts.

use iced_x86::code_asm::*;
use iced_x86::*;
use pretend_bench::*;
use pretend_core::cpu::{Cpu, Exit, Fault, Regs, Watch};
use pretend_core::jit::Jit;
use pretend_core::mem::{Mem, R, W, X};
use std::collections::HashSet;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 20) % n
    }

    fn step(&mut self, max: u64) -> u64 {
        let m = [3, 40, 1000, max][self.below(4) as usize];
        1 + self.below(m.min(max))
    }

    fn value(&mut self) -> u64 {
        let v = self.next();
        match self.below(6) {
            0 => v,
            1 => v & 0xff,
            2 => v as i8 as u64,
            3 => 1 << (v & 63),
            4 => v as i32 as u64,
            _ => [0, 1, u64::MAX, 0x7fff_ffff, 0x8000_0000, 1 << 63][(v % 6) as usize],
        }
    }
}

fn fast(mut c: Box<Cpu>, hot: u32) -> Box<Cpu> {
    c.code.jit = Some(Jit::new().unwrap());
    c.code.hot = hot;
    c
}

fn early(c: Box<Cpu>, hot: u32) -> Box<Cpu> {
    let mut c = fast(c, hot);
    c.code.sync = true;
    c
}

#[derive(PartialEq, Debug)]
struct Look {
    exit: Exit,
    icount: u64,
    regs: Regs,
    pages: Vec<(u64, Vec<u8>)>,
    count: u64,
}

fn look(c: &mut Cpu, exit: Exit) -> Look {
    let pages = c.mem.cut();
    c.flush_writes();
    let pages = pages.into_iter().map(|vpn| {
        let mut b = vec![0; 4096];
        assert_eq!(c.peek(vpn << 12, &mut b), 4096);
        (vpn, b)
    });
    let pages = pages.collect();
    Look { exit, icount: c.icount, regs: c.regs.normal(), pages, count: c.mem.pages }
}

fn step(all: &mut [Box<Cpu>], to: u64, what: &str) -> Exit {
    let e = all[0].run(to);
    let want = look(&mut all[0], e);
    for (i, c) in all.iter_mut().enumerate().skip(1) {
        let e = c.run(to);
        let have = look(c, e);
        if have == want {
            continue;
        }
        let regs = |l: &Look| (l.exit, l.icount, l.regs.pc, l.regs.fl_r, l.regs.r);
        let bad = want
            .pages
            .iter()
            .zip(&have.pages)
            .find(|(a, b)| a != b)
            .map(|(a, b)| (a.0, b.0, a.1.iter().zip(&b.1).position(|(x, y)| x != y)));
        for (n, (a, b)) in want.regs.v.iter().zip(&have.regs.v).enumerate().filter(|(_, (a, b))| a != b) {
            println!("vector {n}: right {:x?} here {:x?}", a.0, b.0)
        }
        panic!(
            "{what}: machine {i} went another way\nright {:x?}\nhere  {:x?}\npages {} {} {:x?}, own pages {} {}, vectors {} mxcsr {:x} {:x}",
            regs(&want),
            regs(&have),
            want.pages.len(),
            have.pages.len(),
            bad,
            want.count,
            have.count,
            want.regs.v == have.regs.v,
            want.regs.mxcsr,
            have.regs.mxcsr
        );
    }
    want.exit
}

fn team(make: impl Fn() -> Box<Cpu>) -> Vec<Box<Cpu>> {
    vec![make(), early(make(), 20), fast(make(), 0), fast(make(), 1000)]
}

#[test]
fn programs_stop_at_the_same_places() {
    let mut rng = Rng(77);
    for (name, n) in PROGRAMS {
        let mut all = team(|| machine(name, (n / 400).max(1)));
        let (mut at, mut stops) = (0, 0);
        while all[0].regs.pc != STOP {
            at += rng.step(if stops < 300 { 5000 } else { 3_000_000 });
            let e = step(&mut all, at, name);
            assert!(e == Exit::Limit || all[0].regs.pc == STOP, "{name}: {e:?}");
            stops += 1;
        }
        println!("{name}: {} instructions, {stops} stops", all[0].icount);
    }
}

#[test]
fn breaks_and_watches() {
    let mut rng = Rng(5);
    for (name, _) in PROGRAMS {
        let mut c = machine(name, 3);
        let mut places = vec![];
        for i in 0..40_000 {
            if c.run(i) != Exit::Limit {
                break;
            }
            places.push(c.regs.pc)
        }
        let mut all = team(|| machine(name, 40));
        for round in 0..60 {
            let breaks: HashSet<u64> =
                (0..rng.below(4)).map(|_| places[rng.below(places.len() as u64) as usize]).collect();
            let watch: Vec<Watch> = (0..rng.below(3))
                .map(|_| {
                    let from = [DATA, STACK + 0xe000][rng.below(2) as usize] + rng.below(0x1000);
                    Watch { from, to: from + 1 + rng.below(16), read: rng.below(2) == 0, write: true }
                })
                .collect();
            for c in &mut all {
                c.code.set_breaks(breaks.clone());
                c.set_watch(watch.clone());
            }
            for _ in 0..25 {
                let to = all[0].icount + rng.step(200_000);
                if let Exit::Fault(_) = step(&mut all, to, &format!("{name} round {round}")) {
                    return;
                }
            }
        }
    }
}

#[test]
fn debug_registers() {
    let mut rng = Rng(9);
    let mut seen = [0; 4];
    for (name, _) in PROGRAMS {
        let mut c = machine(name, 3);
        let mut places = vec![];
        for i in 0..40_000 {
            if c.run(i) != Exit::Limit {
                break;
            }
            places.push(c.regs.pc)
        }
        let mut all = team(|| machine(name, 40));
        for round in 0..80 {
            let mut dr = [0; 8];
            for i in 0..4 {
                let run = rng.below(2) == 0;
                dr[i] = if run {
                    places[rng.below(places.len() as u64) as usize]
                } else {
                    [DATA, STACK + 0xe000][rng.below(2) as usize] + rng.below(0x1000)
                };
                let kind = if run { 0 } else { [1, 3][rng.below(2) as usize] | rng.below(4) << 2 };
                dr[7] |= kind << (16 + 4 * i) | (rng.below(3) != 0) as u64 * 1 << (2 * i)
            }
            let from = dr[rng.below(4) as usize] & !7;
            let watch =
                if rng.below(3) == 0 { vec![Watch { from, to: from + 8, read: true, write: true }] } else { vec![] };
            for c in &mut all {
                c.regs.sys.all_mut()[6..14].copy_from_slice(&dr);
                c.set_watch(watch.clone())
            }
            for _ in 0..40 {
                let to = all[0].icount + rng.step(200_000);
                let e = step(&mut all, to, &format!("{name} round {round}"));
                let why = all[0].trapped;
                assert!(all.iter().all(|c| c.trapped == why), "{name} round {round}: {why:x}");
                seen[0] += matches!(e, Exit::Fault(Fault::Trap(1))) as u32;
                seen[1] += (e == Exit::Step) as u32;
                seen[2] += (why & 0x4000 != 0 && why & 15 != 0) as u32;
                seen[3] += (why != 0 && matches!(e, Exit::Watch { .. })) as u32;
                let steps = rng.below(6) == 0;
                for c in &mut all {
                    if why & 15 != 0 {
                        c.regs.fx |= 0x1_0000
                    }
                    c.regs.fx = c.regs.fx & !0x100 | if steps { 0x100 } else { 0 }
                }
            }
        }
    }
    assert!(seen.iter().all(|n| *n > 3), "{seen:?}")
}

fn small(bits: u32, code: &[u8]) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x10000, R | W | X);
    m.map_zero(DATA, 0x10000, R | W);
    m.map_zero(STACK, 0x10000, R | W);
    let mut c = Cpu::new(m);
    c.poke(CODE, code);
    c.regs.bits = bits;
    c.regs.r[4] = STACK + 0x8000;
    c.regs.pc = CODE;
    c
}

/// Slow instructions advance the clock, and a timer fires before the first instruction past its
/// deadline. All engines have to agree on that point, even if a run is split into pieces.
#[test]
fn slow_instructions_and_timers() {
    let code = [
        0x41, 0xbf, 0xb8, 0x0b, 0, 0, 0xb8, 1, 0, 0, 0, 0x0f, 0xa2, 0x0f, 0x31, 0x48, 0x01, 0xc6, 0xa8, 0x03, 0x75,
        0x02, 0xf3, 0x90, 0x48, 0xff, 0xc7, 0x48, 0x01, 0xfd, 0x49, 0xff, 0xcf, 0x75, 0xe3, 0xf4,
    ];
    let mut rng = Rng(4);
    let mut all = team(|| small(64, &code));
    let mut cut = small(64, &code);
    let mut seen = vec![];
    loop {
        let wake = all[0].tsc() + 1 + rng.below(if seen.len() % 50 == 0 { 20_000 } else { 700 });
        all.iter_mut().chain([&mut cut]).for_each(|c| c.wake = wake);
        let e = step(&mut all, u64::MAX, "timers");
        while cut.tsc() < wake && cut.run(cut.icount + 1 + rng.below(9)) == Exit::Limit {}
        assert_eq!((cut.icount, cut.tsc()), (all[0].icount, all[0].tsc()));
        assert!(all.iter().all(|c| c.tsc() == cut.tsc()));
        if e != Exit::Limit {
            break;
        }
        assert!(cut.tsc() >= wake && cut.tsc() - wake < 200, "{} after {wake}", cut.tsc());
        seen.push(cut.icount)
    }
    let c = &all[0];
    assert!(seen.len() > 500 && c.regs.r[7] == 3000, "{} timers", seen.len());
    assert!(c.tsc() - c.icount * 3 > 3000 * 130)
}

fn compare(name: &str, make: impl Fn() -> Box<Cpu>, end: Exit, stops: u64) {
    let mut rng = Rng(name.len() as u64 * 1237 + 1);
    for part in [u64::MAX, stops] {
        let mut all = team(&make);
        let mut at = 0;
        loop {
            at = if part == u64::MAX { part } else { at + rng.step(part) };
            let e = step(&mut all, at, name);
            if e != Exit::Limit {
                assert_eq!(e, end, "{name}");
                break;
            }
        }
        assert!(all[0].icount > 1000, "{name} ended early");
    }
}

#[test]
fn code_that_changes_itself() {
    for every in [1, 3, 64, 900] {
        let mut a = CodeAssembler::new(64).unwrap();
        let (mut top, mut patch) = (a.create_label(), a.create_label());
        a.mov(ecx, 4_000).unwrap();
        a.xor(edx, edx).unwrap();
        a.set_label(&mut top).unwrap();
        a.inc(edx).unwrap();
        a.cmp(edx, every).unwrap();
        a.jne(patch).unwrap();
        a.xor(edx, edx).unwrap();
        a.lea(rsi, qword_ptr(patch)).unwrap();
        a.add(dword_ptr(rsi + 1), 7).unwrap();
        a.set_label(&mut patch).unwrap();
        a.mov(eax, 1000).unwrap();
        a.add(rbx, rax).unwrap();
        a.dec(ecx).unwrap();
        a.jnz(top).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(CODE).unwrap();
        compare(&format!("patch every {every}"), || small(64, &code), Exit::Fault(Fault::Protection), 3_000);
    }
}

#[test]
fn two_versions_of_a_function() {
    let mut a = CodeAssembler::new(64).unwrap();
    let mut top = a.create_label();
    let place = CODE + 0x3000;
    a.mov(ecx, 3000).unwrap();
    a.set_label(&mut top).unwrap();
    a.mov(eax, ecx).unwrap();
    a.and(eax, 3).unwrap();
    a.mov(rdi, place).unwrap();
    a.mov(dword_ptr(rdi), 0x00c3_8348u32 as i32).unwrap();
    a.mov(byte_ptr(rdi + 3), al).unwrap();
    a.mov(dword_ptr(rdi + 4), 0xc3ff_4890u32 as i32).unwrap();
    a.mov(byte_ptr(rdi + 8), 0xc3).unwrap();
    a.mov(esi, 60).unwrap();
    let mut inner = a.create_label();
    a.set_label(&mut inner).unwrap();
    a.call(rdi).unwrap();
    a.dec(esi).unwrap();
    a.jnz(inner).unwrap();
    a.dec(ecx).unwrap();
    a.jnz(top).unwrap();
    a.hlt().unwrap();
    let code = a.assemble(CODE).unwrap();
    compare("versions", || small(64, &code), Exit::Fault(Fault::Protection), 50_000);
}

#[test]
fn fault_in_a_hot_loop() {
    for (start, by) in [(DATA, 8), (DATA + 5, 8), (DATA, 1)] {
        for kind in 0..3 {
            let mut a = CodeAssembler::new(64).unwrap();
            let mut top = a.create_label();
            a.mov(rdi, start).unwrap();
            a.set_label(&mut top).unwrap();
            a.add(rax, 77).unwrap();
            a.imul_3(rbx, rax, 13).unwrap();
            match kind {
                0 => a.mov(qword_ptr(rdi), rbx).unwrap(),
                1 => a.add(qword_ptr(rdi), rbx).unwrap(),
                _ => a.movups(xmmword_ptr(rdi), xmm3).unwrap(),
            }
            a.adc(rdx, rbx).unwrap();
            a.add(rdi, by).unwrap();
            a.jmp(top).unwrap();
            let code = a.assemble(CODE).unwrap();
            let mut all = team(|| small(64, &code));
            let e = step(&mut all, u64::MAX, "walk");
            assert!(matches!(e, Exit::Fault(Fault::Page { .. })), "{e:?}");
            for c in &mut all {
                c.map(DATA + 0x10000, 0x3000, R | W, pretend_core::mem::Back::Zero, 0, 0, 0);
            }
            let e = step(&mut all, u64::MAX, "walk on");
            assert!(matches!(e, Exit::Fault(Fault::Page { .. })), "{e:?}");
        }
    }
}

#[test]
fn shared_between_machines() {
    let mut all: Vec<_> = (0..4).map(|_| fast(machine("g_sha", 60), 100)).collect();
    all.insert(0, machine("g_sha", 60));
    let e = step(&mut all, u64::MAX, "shared");
    assert!(matches!(e, Exit::Fault(_)));
    let other = |n: i32| {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut top = a.create_label();
        a.mov(ecx, 5000).unwrap();
        a.set_label(&mut top).unwrap();
        a.add(rax, n).unwrap();
        a.dec(ecx).unwrap();
        a.jnz(top).unwrap();
        a.hlt().unwrap();
        a.assemble(CODE).unwrap()
    };
    for n in 0..40 {
        let code = other(n);
        compare(&format!("other {n}"), || small(64, &code), Exit::Fault(Fault::Protection), 9000);
    }
}

const BASE: usize = 3;
const INDEX: usize = 5;
const COUNTER: usize = 6;

fn register(rng: &mut Rng, first: Register, n: u64) -> Register {
    first + rng.below(n) as u32
}

fn random(rng: &mut Rng, code: Code, bits: u32) -> Option<Instruction> {
    use OpCodeOperandKind as O;
    let op = code.op_code();
    let small = if bits == 64 { 16 } else { 8 };
    let mut ins = Instruction::default();
    ins.set_code(code);
    let to_mem = rng.below(2) == 0;
    let mut mem = false;
    for i in 0..op.op_count() {
        let r = match op.op_kind(i) {
            O::r8_or_mem
            | O::r16_or_mem
            | O::r32_or_mem
            | O::r64_or_mem
            | O::mm_or_mem
            | O::xmm_or_mem
            | O::ymm_or_mem
                if to_mem =>
            {
                mem = true;
                ins.set_op_kind(i, OpKind::Memory);
                continue;
            }
            O::mem => {
                mem = true;
                ins.set_op_kind(i, OpKind::Memory);
                continue;
            }
            O::r8_or_mem | O::r8_reg | O::r8_opcode => {
                if bits == 64 && rng.below(3) > 0 {
                    register(rng, Register::SPL, 12)
                } else {
                    register(rng, Register::AL, 8)
                }
            }
            O::r16_or_mem | O::r16_reg | O::r16_rm | O::r16_opcode => register(rng, Register::AX, small),
            O::r32_or_mem | O::r32_reg | O::r32_rm | O::r32_opcode | O::r32_vvvv => register(rng, Register::EAX, small),
            O::r64_or_mem | O::r64_reg | O::r64_rm | O::r64_opcode | O::r64_vvvv => register(rng, Register::RAX, small),
            O::mm_reg | O::mm_rm | O::mm_or_mem => register(rng, Register::MM0, 8),
            O::xmm_or_mem | O::xmm_reg | O::xmm_rm | O::xmm_vvvv | O::xmm_is4 => register(rng, Register::XMM0, small),
            O::ymm_or_mem | O::ymm_reg | O::ymm_rm | O::ymm_vvvv | O::ymm_is4 => register(rng, Register::YMM0, small),
            O::al => Register::AL,
            O::cl => Register::CL,
            O::ax => Register::AX,
            O::dx => Register::DX,
            O::eax => Register::EAX,
            O::rax => Register::RAX,
            O::imm8
            | O::imm8_const_1
            | O::imm8sex16
            | O::imm8sex32
            | O::imm8sex64
            | O::imm16
            | O::imm32
            | O::imm32sex64
            | O::imm64 => {
                let v = rng.value();
                let (k, v) = match op.op_kind(i) {
                    O::imm8 => (OpKind::Immediate8, v as u8 as i64),
                    O::imm8_const_1 => (OpKind::Immediate8, 1),
                    O::imm8sex16 => (OpKind::Immediate8to16, v as i8 as i64),
                    O::imm8sex32 => (OpKind::Immediate8to32, v as i8 as i64),
                    O::imm8sex64 => (OpKind::Immediate8to64, v as i8 as i64),
                    O::imm16 => (OpKind::Immediate16, v as u16 as i64),
                    O::imm32 => (OpKind::Immediate32, v as u32 as i64),
                    O::imm32sex64 => (OpKind::Immediate32to64, v as i32 as i64),
                    _ => {
                        ins.set_op_kind(i, OpKind::Immediate64);
                        ins.set_immediate64(v);
                        continue;
                    }
                };
                ins.set_op_kind(i, k);
                ins.set_immediate_i32(i, v as i32);
                continue;
            }
            _ => return None,
        };
        ins.set_op_kind(i, OpKind::Register);
        ins.set_op_register(i, r);
    }
    if mem {
        let first = if bits == 64 { Register::RAX } else { Register::EAX };
        ins.set_memory_base(first + BASE as u32);
        if rng.below(2) == 0 {
            ins.set_memory_index(first + INDEX as u32);
            ins.set_memory_index_scale(1 << rng.below(4));
        }
        ins.set_memory_displ_size(4);
        let at = [32 * rng.below(8), rng.below(256), 0xff8 + rng.below(9)][[0, 0, 0, 1, 2][rng.below(5) as usize]];
        ins.set_memory_displacement64(at);
    }
    if mem && op.can_use_lock_prefix() && ins.op_kind(0) == OpKind::Memory && rng.below(4) == 0 {
        ins.set_has_lock_prefix(true)
    }
    let mut f = InstructionInfoFactory::new();
    let kept = |r: Register| {
        r.is_gpr() && [BASE, INDEX, COUNTER, 4].contains(&(r.full_register() as usize - Register::RAX as usize))
    };
    let writes =
        |a: OpAccess| !matches!(a, OpAccess::Read | OpAccess::CondRead | OpAccess::NoMemAccess | OpAccess::None);
    let bad = f.info(&ins).used_registers().iter().any(|r| kept(r.register()) && writes(r.access()));
    (!bad).then_some(ins)
}

fn encode(ins: &Instruction, at: u64, bits: u32) -> Option<Vec<u8>> {
    let mut e = Encoder::new(bits);
    e.encode(ins, at).ok()?;
    Some(e.take_buffer())
}

fn forms(bits: u32) -> Vec<Code> {
    let mut rng = Rng(3);
    Code::values()
        .filter(|c| {
            let op = c.op_code();
            let mode = if bits == 64 { op.mode64() } else { op.mode32() };
            let odd = matches!(
                c.mnemonic(),
                Mnemonic::Bt
                    | Mnemonic::Bts
                    | Mnemonic::Btr
                    | Mnemonic::Btc
                    | Mnemonic::Popf
                    | Mnemonic::Popfd
                    | Mnemonic::Popfq
            );
            mode && op.is_instruction() && c.flow_control() == FlowControl::Next && !odd && !c.is_far_indirect_or_seg()
        })
        .filter(|c| {
            (0..20).any(|_| {
                let Some(ins) = random(&mut rng, *c, bits) else { return false };
                let Some(b) = encode(&ins, CODE, bits) else { return false };
                let mut m = small(bits, &b);
                start(&mut m, &mut Rng(9));
                m.run(1) == Exit::Limit && m.regs.pc == CODE + b.len() as u64
            })
        })
        .collect()
}

trait Odd {
    fn is_far_indirect_or_seg(&self) -> bool;
}

impl Odd for Code {
    fn is_far_indirect_or_seg(&self) -> bool {
        (0..self.op_code().op_count()).any(|i| self.op_code().op_kind(i) == OpCodeOperandKind::seg_reg)
    }
}

fn start(c: &mut Cpu, rng: &mut Rng) {
    let wide = if c.regs.bits == 64 { u64::MAX } else { u32::MAX as u64 };
    for r in 0..if c.regs.bits == 64 { 16 } else { 8 } {
        if r != 4 {
            c.regs.r[r] = rng.value() & wide
        }
    }
    c.regs.r[BASE] = DATA + 0x4000;
    c.regs.r[INDEX] = 8 * rng.below(4);
    c.regs.r[COUNTER] = 150;
    for v in &mut c.regs.v[..if c.regs.bits == 64 { 16 } else { 8 }] {
        v.bytes_mut().chunks_mut(8).for_each(|b| b.copy_from_slice(&rng.value().to_le_bytes()))
    }
    c.regs.set_eflags(rng.next() & 0x8d5);
    let data: Vec<u8> = (0..0x1800 / 8).flat_map(|_| rng.value().to_le_bytes()).collect();
    c.poke(DATA + 0x3800, &data);
}

fn program(rng: &mut Rng, forms: &[Code], ints: &[Code], bits: u32) -> Vec<u8> {
    const SLOT: u64 = 0x100;
    const TABLE: u64 = CODE + 0x4000;
    let blocks = 2 + rng.below(10);
    let mut image = vec![0u8; 0x5000];
    let place = |b: u64| CODE + SLOT * b;
    for i in 0..16u64 {
        let at = 0x4000 + 8 * i as usize;
        image[at..at + 8].copy_from_slice(&place(i % blocks).to_le_bytes());
    }
    let share = rng.below(4);
    for b in 0..blocks {
        let mut code = vec![];
        for _ in 0..1 + rng.below(12) {
            let list = if rng.below(4) < share { forms } else { ints };
            let form = list[rng.below(list.len() as u64) as usize];
            let Some(ins) = random(rng, form, bits) else { continue };
            code.extend(encode(&ins, place(b) + code.len() as u64, bits).unwrap_or_default());
        }
        if code.len() > 0xa0 {
            code.truncate(0)
        }
        let at = place(b) + code.len() as u64;
        let (x, y) = (place(rng.below(blocks)), place(rng.below(blocks)));
        let mut a = CodeAssembler::new(bits).unwrap();
        let end = place(blocks);
        let cc = rng.below(17);
        let mut other = a.create_label();
        if cc < 16 {
            let names: [fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>; 16] = [
                |a, t| a.jo(t),
                |a, t| a.jno(t),
                |a, t| a.jb(t),
                |a, t| a.jae(t),
                |a, t| a.je(t),
                |a, t| a.jne(t),
                |a, t| a.jbe(t),
                |a, t| a.ja(t),
                |a, t| a.js(t),
                |a, t| a.jns(t),
                |a, t| a.jp(t),
                |a, t| a.jnp(t),
                |a, t| a.jl(t),
                |a, t| a.jge(t),
                |a, t| a.jle(t),
                |a, t| a.jg(t),
            ];
            names[cc as usize](&mut a, other).unwrap();
        }
        let tail = |a: &mut CodeAssembler, to: u64, way: u64| {
            a.dec(esi).unwrap();
            a.je(end).unwrap();
            match way {
                0 => a.jmp(to).unwrap(),
                1 if bits == 64 => {
                    a.mov(r11, TABLE).unwrap();
                    a.mov(r10d, esi).unwrap();
                    a.and(r10d, 15).unwrap();
                    a.jmp(qword_ptr(r11 + r10 * 8)).unwrap();
                }
                1 => {
                    a.mov(edx, esi).unwrap();
                    a.and(edx, 15).unwrap();
                    a.jmp(dword_ptr(edx * 8 + TABLE as i32)).unwrap();
                }
                _ => {
                    a.push(to as i32).unwrap();
                    a.ret().unwrap();
                }
            }
        };
        tail(&mut a, x, rng.below(4));
        if cc < 16 {
            a.set_label(&mut other).unwrap();
            tail(&mut a, y, rng.below(4));
        }
        code.extend(a.assemble(at).unwrap());
        assert!(code.len() <= SLOT as usize);
        let at = (SLOT * b) as usize;
        image[at..at + code.len()].copy_from_slice(&code);
    }
    image[(SLOT * blocks) as usize] = 0xf4;
    image
}

fn random_programs(bits: u32, count: u64, seed: u64) {
    let forms = forms(bits);
    let ints: Vec<Code> = forms
        .iter()
        .copied()
        .filter(|c| {
            matches!(c.op_code().encoding(), EncodingKind::Legacy)
                && c.cpuid_features().iter().all(|f| {
                    matches!(
                        f,
                        CpuidFeature::INTEL8086
                            | CpuidFeature::INTEL186
                            | CpuidFeature::INTEL386
                            | CpuidFeature::INTEL486
                            | CpuidFeature::X64
                            | CpuidFeature::CMOV
                    )
                })
        })
        .collect();
    assert!(forms.len() > 400 && ints.len() > 200, "{} forms, {} plain ones", forms.len(), ints.len());
    let mut rng = Rng(seed);
    let (mut insns, mut faults, mut ends) = (0, 0, 0);
    for i in 0..count {
        let image = program(&mut rng, &forms, &ints, bits);
        let seed = rng.next();
        let name = format!("random program {i}, {bits} bit");
        let make = || {
            let mut c = small(bits, &image);
            start(&mut c, &mut Rng(seed));
            c
        };
        if std::env::var("PRETEND_SHOW").is_ok_and(|v| v == i.to_string()) {
            show(&image, bits)
        }
        // the first engine compiles the regions that the others reuse, so each has to come first at
        // times
        let mut all = vec![fast(make(), 0), early(make(), 3), early(make(), 15)];
        all.rotate_left(rng.below(3) as usize);
        all.insert(0, make());
        let many = rng.below(2) == 0;
        for _ in 0..200 {
            let to = all[0].icount + if many { rng.step(500) } else { 5000 };
            match step(&mut all, to, &name) {
                Exit::Limit => {}
                Exit::Fault(Fault::Protection) if all[0].peek_u8() == 0xf4 => {
                    ends += 1;
                    break;
                }
                e => {
                    faults += 1;
                    if !matches!(e, Exit::Fault(_) | Exit::Unknown) {
                        continue;
                    }
                    let mut b = [0; 15];
                    let pc = all[0].regs.pc;
                    all[0].peek(pc, &mut b);
                    let n = Decoder::new(bits, &b, 0).decode().len().max(1) as u64;
                    all.iter_mut().for_each(|c| c.regs.pc += n);
                }
            }
        }
        insns += all[0].icount;
    }
    println!(
        "{bits} bit: {} forms, {count} programs, {insns} instructions, {faults} faults, {ends} came to the end",
        forms.len()
    );
    println!("{:?}", pretend_core::jit::stats());
}

fn show(image: &[u8], bits: u32) {
    for at in (0..0x1000).step_by(0x100) {
        let mut d = Decoder::with_ip(bits, &image[at..at + 0x100], CODE + at as u64, 0);
        while d.can_decode() && image[at + d.position()..at + d.position() + 2] != [0, 0] {
            let i = d.decode();
            let mut text = String::new();
            IntelFormatter::new().format(&i, &mut text);
            println!("{:x} {text}", i.ip());
        }
    }
}

trait Peek {
    fn peek_u8(&mut self) -> u8;
}

impl Peek for Cpu {
    fn peek_u8(&mut self) -> u8 {
        let mut b = [0];
        self.peek(self.regs.pc, &mut b);
        b[0]
    }
}

fn amount() -> (u64, u64) {
    let get = |n: &str, or: u64| std::env::var(n).ok().and_then(|v| v.parse().ok()).unwrap_or(or);
    (get("PRETEND_COUNT", 300), get("PRETEND_SEED", 1))
}

#[test]
fn random_programs_64() {
    let (count, seed) = amount();
    random_programs(64, count, seed)
}

#[test]
fn random_programs_32() {
    let (count, seed) = amount();
    random_programs(32, count, seed + 1000)
}

fn every_form(bits: u32) {
    let (count, seed) = amount();
    let mut rng = Rng(seed + 7);
    for form in forms(bits) {
        for _ in 0..(count / 60).max(1) {
            let Some(ins) = random(&mut rng, form, bits) else { continue };
            let Some(mut code) = encode(&ins, CODE, bits) else { continue };
            let len = code.len();
            code.push(0xf4);
            let mut all = vec![small(bits, &code), fast(small(bits, &code), 0)];
            let mut text = String::new();
            IntelFormatter::new().format(&Decoder::with_ip(bits, &code[..len], CODE, 0).decode(), &mut text);
            for _ in 0..12 {
                let seed = rng.next();
                for c in &mut all {
                    start(c, &mut Rng(seed));
                    c.regs.pc = CODE;
                }
                let to = all[0].icount + 1;
                step(&mut all, to, &format!("{text} ({form:?})"));
            }
        }
    }
}

#[test]
fn every_form_64() {
    every_form(64)
}

#[test]
fn every_form_32() {
    every_form(32)
}
