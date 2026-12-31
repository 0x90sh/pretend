use crate::gen::*;
use crate::native::{self, *};
use crate::x87;
use iced_x86::*;
use pretend_core::cpu::{Access, Cpu, Exit, Fault};
use pretend_core::mem::{Mem, R, W, X};
use std::collections::BTreeMap;
use std::sync::Mutex;

struct Args {
    states: u32,
    count: u32,
    len: usize,
    only: Option<String>,
    bits: u32,
    jit: bool,
    out: Option<String>,
    seed: u64,
    show: usize,
}

pub fn main() {
    let mut it = std::env::args().skip(1);
    let mode = it.next().unwrap_or("forms".into());
    let mut a = Args {
        states: 200,
        count: 20000,
        len: 8,
        only: None,
        bits: 64,
        jit: false,
        out: None,
        seed: 0x1234_5678_9abc_def1,
        show: 1,
    };
    while let Some(k) = it.next() {
        let mut v = || it.next().expect("value missing");
        match k.as_str() {
            "--states" => a.states = v().parse().unwrap(),
            "--count" => a.count = v().parse().unwrap(),
            "--len" => a.len = v().parse().unwrap(),
            "--only" => a.only = Some(v().to_lowercase()),
            "--bits" => a.bits = v().parse().unwrap(),
            "--out" => a.out = Some(v()),
            "--seed" => a.seed = v().parse::<u64>().unwrap() | 1,
            "--jit" => a.jit = true,
            "--show" => a.show = v().parse().unwrap(),
            x => panic!("unknown option {x}"),
        }
    }

    unsafe { native::setup() };
    let ok = match mode.as_str() {
        "forms" => forms(&a),
        "blocks" => blocks(&a),
        "flags" => flags(&a),
        "x87" => x87_bytes(&a),
        "list" => {
            all_codes(&a).iter().for_each(|c| {
                println!("{} | {c:?} | {} | {:?}", group(*c), c.op_code().instruction_string(), c.cpuid_features())
            });
            true
        }
        m => panic!("unknown mode {m}, use forms, x87, blocks, flags or list"),
    };
    if a.jit {
        println!("{:?}", pretend_core::jit::stats());
    }
    let odd = NOT_AGAIN.lock().unwrap();
    if !odd.is_empty() {
        println!("{} differences did not come again in 20 runs, not counted:", odd.len());
        odd.iter().for_each(|t| println!("  {t}"))
    }
    std::process::exit(!ok as i32);
}

fn engine(jit: bool) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(SCRATCH, SCRATCH_LEN as u64, R | W);
    m.map_zero(CODE, CODE_LEN as u64, R | X);
    let mut c = Cpu::new(m);
    if jit {
        c.code.jit = pretend_core::jit::Jit::new().ok();
        c.code.hot = 0;
        assert!(c.code.jit.is_some(), "no compiler");
    }
    c
}

fn load(c: &mut Cpu, s: &State, scratch: &[u8], bits: u32) {
    let r = &mut c.regs;
    r.bits = bits;
    r.r = [0; pretend_core::cpu::reg::COUNT];
    r.r[..16].copy_from_slice(&s.r);
    if bits == 64 {
        r.r[pretend_core::cpu::reg::GSB as usize] = GS
    }
    r.set_eflags(s.flags);
    for (i, v) in s.v.iter().enumerate() {
        *r.v[i].bytes_mut() = *v
    }
    let w = |i: usize| u16::from_le_bytes([s.fx[i], s.fx[i + 1]]);
    let q = |i: usize| u64::from_le_bytes(s.fx[i..i + 8].try_into().unwrap());
    r.x87.set_control(w(0));
    r.x87.set_status(w(2));
    r.x87.used = s.fx[4];
    (r.x87.op, r.x87.ip, r.x87.dp) = (w(6), q(8), q(16));
    for i in 0..8 {
        let p = &mut r.x87.st[(r.x87.top as usize + i) & 7];
        p.m = q(32 + 16 * i);
        p.se = w(40 + 16 * i);
    }
    r.mxcsr = u32::from_le_bytes(s.fx[24..28].try_into().unwrap());
    r.seg = [0x2b, if bits == 64 { 0x33 } else { 0x23 }, 0x2b, 0x2b, 0, 0];
    r.pc = CODE;
    assert_eq!(c.poke(SCRATCH, scratch), scratch.len());
}

fn save(c: &mut Cpu, s: &State, scratch: &mut [u8]) -> State {
    let mut o = s.clone();
    let r = &c.regs;
    o.r.copy_from_slice(&r.r[..16]);
    o.flags = r.eflags();
    for (i, v) in o.v.iter_mut().enumerate() {
        *v = *r.v[i].bytes()
    }
    o.fx[0..2].copy_from_slice(&r.x87.cw.to_le_bytes());
    o.fx[2..4].copy_from_slice(&r.x87.status().to_le_bytes());
    o.fx[4] = r.x87.used;
    o.fx[6..8].copy_from_slice(&r.x87.op.to_le_bytes());
    o.fx[8..16].copy_from_slice(&r.x87.ip.to_le_bytes());
    o.fx[16..24].copy_from_slice(&r.x87.dp.to_le_bytes());
    for i in 0..8 {
        let p = &r.x87.st[(r.x87.top as usize + i) & 7];
        o.fx[32 + 16 * i..40 + 16 * i].copy_from_slice(&p.m.to_le_bytes());
        o.fx[40 + 16 * i..42 + 16 * i].copy_from_slice(&p.se.to_le_bytes());
    }
    o.fx[24..28].copy_from_slice(&r.mxcsr.to_le_bytes());
    o.pc = r.pc;
    c.peek(SCRATCH, scratch);
    o
}

const G64: [Register; 16] = {
    use Register::*;
    [RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15]
};

fn num(r: Register) -> usize {
    r.full_register() as usize - Register::RAX as usize
}

/// Register values that keep an instruction inside the scratch memory.
#[derive(Clone, Default)]
struct Needs {
    fixed: Vec<(usize, u64)>,
    small: Vec<(usize, u64)>,
    vsib: Option<(usize, bool)>,
    alone: bool,
    cut: Vec<usize>,
}

fn encode(mut ins: Instruction, at: u64, bits: u32) -> Option<Vec<u8>> {
    let short = ins.is_jcc_short() || ins.is_jmp_short() || ins.is_loop() || ins.is_loopcc() || ins.is_jcx_short();
    for len in if short { 2..=4 } else { 0..=0 } {
        if short {
            ins.set_near_branch64(at + len);
        }
        let mut enc = Encoder::new(bits);
        if let Ok(n) = enc.encode(&ins, at) {
            if !short || n as u64 == len {
                let b = enc.take_buffer();
                let same = Decoder::with_ip(bits, &b, at, DecoderOptions::NONE).decode().code() == ins.code();
                return same.then_some(b);
            }
        }
    }
    None
}

fn build(rng: &mut Rng, code: Code, variant: u32, bits: u32, taken: &mut Needs) -> Option<Instruction> {
    let op = code.op_code();
    let mut ins = Instruction::default();
    ins.set_code(code);
    let (mut mem, mut vsib) = (false, None);
    for i in 0..op.op_count() {
        let (k, r) = pick(rng, op.op_kind(i), variant & 1 == 1, bits)?;
        ins.set_op_kind(i, k);
        if k == OpKind::Register {
            ins.set_op_register(i, r)
        }
        mem |= k == OpKind::Memory;
        match op.op_kind(i) {
            OpCodeOperandKind::mem_vsib32x | OpCodeOperandKind::mem_vsib64x => vsib = Some(Register::XMM0),
            OpCodeOperandKind::mem_vsib32y | OpCodeOperandKind::mem_vsib64y => vsib = Some(Register::YMM0),
            OpCodeOperandKind::br32_1
            | OpCodeOperandKind::br64_1
            | OpCodeOperandKind::br32_4
            | OpCodeOperandKind::br64_4 => {
                ins.set_near_branch64(LAND);
            }
            _ => {}
        }
    }
    let mut used: Vec<Register> = (0..op.op_count())
        .filter(|&i| ins.op_kind(i) == OpKind::Register)
        .map(|i| ins.op_register(i).full_register())
        .collect();
    let mut f = InstructionInfoFactory::new();
    used.extend(f.info(&ins).used_registers().iter().map(|r| r.register().full_register()));
    let string = ins.is_string_instruction();
    if mem {
        let cand: &[Register] = if bits == 64 {
            &[Register::RBX, Register::RBP, Register::R13, Register::R9, Register::R14, Register::R12]
        } else {
            &[Register::RBX, Register::RBP, Register::RDI, Register::RSI]
        };
        let start = rng.below(cand.len() as u64) as usize;
        let mut free = (0..cand.len()).map(|i| cand[(start + i) % cand.len()]).filter(|r| {
            !used.contains(r)
                && !taken.fixed.iter().any(|f| f.0 == num(*r))
                && !taken.small.iter().any(|f| f.0 == num(*r))
        });
        let base = match taken.fixed.iter().find(|f| !used.contains(&G64[f.0])) {
            Some(b) if rng.below(2) == 0 => G64[b.0],
            _ => free.next()?,
        };
        let cut = bits == 64 && taken.alone && ins.mnemonic() != Mnemonic::Xlatb && rng.below(8) == 0;
        let native = |r: Register| if bits == 64 && !cut { r } else { Register::EAX + num(r) as u32 };
        ins.set_memory_base(native(base));
        ins.set_memory_displ_size(1);
        let align = 32;
        ins.set_memory_displacement64((rng.below(4) * align) as i64 as u64);
        if op.op_kind(0) == OpCodeOperandKind::mem_offs
            || op.op_count() > 1 && op.op_kind(1) == OpCodeOperandKind::mem_offs
        {
            ins.set_memory_base(Register::None);
            ins.set_memory_displ_size(bits / 8);
            ins.set_memory_displacement64(SCRATCH + 0x400 + 8 * rng.below(16));
            return Some(ins);
        }
        if bits == 64 && rng.below(8) == 0 {
            ins.set_segment_prefix(Register::GS)
        }
        if cut {
            taken.cut.push(num(base))
        }
        if let Some(first) = vsib {
            let free = (0..if bits == 64 { 16u32 } else { 8 }).find(|n| !used.contains(&(Register::ZMM0 + *n)))?;
            ins.set_memory_index(first + free);
            ins.set_memory_index_scale(1 << rng.below(3));
            let wide = format!("{:?}", op.op_kind(0)).contains("64") || format!("{:?}", op.op_kind(1)).contains("64");
            taken.vsib = Some((free as usize, wide));
        } else if rng.below(3) == 0 {
            if let Some(x) = free.next() {
                ins.set_memory_index(native(x));
                ins.set_memory_index_scale(1 << rng.below(4));
                taken.small.push((num(x), 8));
                if cut {
                    taken.cut.push(num(x))
                }
            }
        } else if bits == 64 && rng.below(8) == 0 && ins.mnemonic() != Mnemonic::Xlatb {
            ins.set_memory_base(Register::RIP);
            ins.set_memory_displacement64(SCRATCH + 0x400 + 32 * rng.below(8));
        }
        if !taken.fixed.iter().any(|f| f.0 == num(base)) {
            taken.fixed.push((num(base), SCRATCH + 0x400));
        }
        if matches!(ins.mnemonic(), Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc)
            && ins.op_kind(1) == OpKind::Register
        {
            let r = num(ins.op_register(1));
            if taken.small.iter().any(|s| s.0 == r) {
                return None;
            }
            taken.small.push((r, 0x8000 | 4096));
        }
    }
    let masked = matches!(ins.mnemonic(), Mnemonic::Maskmovq | Mnemonic::Maskmovdqu | Mnemonic::Vmaskmovdqu);
    if string || masked {
        if taken.small.iter().any(|s| s.0 == 7) {
            return None;
        }
        if string {
            taken.fixed.push((6, SCRATCH + 0x400));
            taken.small.push((1, 17));
        }
        if !taken.fixed.iter().any(|f| f.0 == 7) {
            taken.fixed.push((7, SCRATCH + if string { 0xc00 } else { 0x400 }));
        }
        if bits == 64 && rng.below(8) == 0 {
            ins.set_segment_prefix(Register::GS)
        }
    }
    if matches!(ins.mnemonic(), Mnemonic::Xlatb) {
        taken.fixed.push((3, SCRATCH + 0x400));
        ins.set_memory_base(if bits == 64 { Register::RBX } else { Register::EBX });
        ins.set_memory_index(Register::AL);
    }
    for i in 0..op.op_count() {
        let k = ins.op_kind(i);
        let v = if op.op_kind(i) == OpCodeOperandKind::imm8_const_1 { 1 } else { rng.gpr() as i8 as i32 };
        match k {
            OpKind::Immediate64 => ins.set_immediate64(rng.gpr()),
            OpKind::Immediate8 => ins.set_immediate_i32(i, v as u8 as i32),
            OpKind::Immediate16 => ins.set_immediate_i32(i, rng.gpr() as u16 as i32),
            OpKind::Immediate32 | OpKind::Immediate32to64 => ins.set_immediate_i32(i, rng.gpr() as i32),
            OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => ins.set_immediate_i32(i, v),
            _ => {}
        }
    }
    if string && variant >= 2 {
        if variant % 4 == 3 && op.can_use_repne_prefix() {
            ins.set_has_repne_prefix(true)
        } else if op.can_use_rep_prefix() {
            ins.set_has_rep_prefix(true)
        }
    }
    Some(ins)
}

fn start(rng: &mut Rng, n: &Needs, g: &str, taste: Taste, mmx: bool, string: bool, bits: u32) -> State {
    let mut s = State { r: [0; 16], flags: 0x202, v: [[0; 32]; 16], fx: [0; 512], pc: CODE };
    let count = if bits == 64 { 16 } else { 8 };
    for r in &mut s.r[..count] {
        *r = if bits == 64 { rng.gpr() } else { rng.gpr() as u32 as u64 };
    }
    if g == "shifts and rotates" {
        s.r[1] = rng.below(70)
    }
    if g == "mul and div" && rng.below(2) == 0 {
        s.r[2] = rng.below(3)
    }
    for (r, limit) in &n.small {
        s.r[*r] = if limit & 0x8000 != 0 {
            let v = rng.below(4096) as i64 - 2048;
            if bits == 64 {
                v as u64
            } else {
                v as u32 as u64
            }
        } else {
            rng.below(*limit)
        };
    }
    for (r, v) in &n.fixed {
        let odd = if rng.below(8) == 0 && (string || vector(g)) { rng.below(8) } else { 0 };
        s.r[*r] = v + 32 * rng.below(8) + odd;
        if vector(g) && rng.below(16) == 0 {
            s.r[*r] = EDGE - 8 * rng.below(20) - odd
        }
    }
    for r in &n.cut {
        s.r[*r] |= rng.next() << 32
    }
    s.r[4] = STACK;
    for b in [1u64, 4, 16, 64, 128, 2048] {
        if rng.below(2) == 1 {
            s.flags |= b
        }
    }
    if string && rng.below(3) == 0 {
        s.flags |= 0x400
    }
    let rc = if rng.below(4) == 0 { rng.below(4) as u16 } else { 0 };
    let pc = if rng.below(6) == 0 { [0u16, 2, 3][rng.below(3) as usize] } else { 3 };
    s.fx[0..2].copy_from_slice(&(0x7fu16 | pc << 8 | rc << 10).to_le_bytes());
    let top = if mmx && rng.below(2) == 0 { 0 } else { rng.below(8) as u16 };
    s.fx[2..4].copy_from_slice(&(top << 11).to_le_bytes());
    let used = if mmx { rng.next() as u8 } else { (0..5).fold(0u8, |a, i| a | 1 << ((top + i) & 7)) };
    s.fx[4] = used;
    let mut mx = 0x1f80u32 | (rc as u32) << 13;
    if rng.below(8) == 0 {
        mx |= [0x8040, 0x8000, 0x40][rng.below(3) as usize]
    }
    if (vector(g) || g.is_empty()) && rng.below(12) == 0 {
        mx = mx & !(rng.next() as u32 & 0x1f80) | rng.next() as u32 & 0x3f
    }
    if mmx && rng.below(16) == 0 {
        let e = 1 << rng.below(6);
        s.fx[0] &= !e;
        s.fx[2] |= e | 0x80;
        s.fx[3] |= 0x80;
    }
    s.fx[24..28].copy_from_slice(&mx.to_le_bytes());
    s.fx[28..32].copy_from_slice(&0xffffu32.to_le_bytes());
    for i in 0..8usize {
        let v = if mmx {
            let mut x = [0xffu8; 10];
            x[..8].copy_from_slice(&rng.vec(taste)[..8]);
            if rng.below(2) == 0 {
                x[8..].copy_from_slice(&to_x87(f64::from_bits(rng.f64()), 1)[8..])
            }
            x
        } else {
            to_x87(f64::from_bits(rng.f64()), rng.next())
        };
        s.fx[32 + 16 * i..42 + 16 * i].copy_from_slice(&v);
    }
    for v in s.v[..count].iter_mut() {
        v[..16].copy_from_slice(&rng.vec(taste));
        v[16..].copy_from_slice(&rng.vec(taste));
    }
    if bits == 32 {
        for v in s.v[8..].iter_mut() {
            *v = [0; 32]
        }
    }
    if let Some((x, wide)) = n.vsib {
        for l in 0..8usize {
            let v = if wide && l & 1 == 1 { s.v[x][4 * l - 1] as i8 as i32 >> 7 } else { rng.below(64) as i32 - 16 };
            s.v[x][4 * l..4 * l + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
    s
}

fn text(ins: &Instruction) -> String {
    let mut s = String::new();
    NasmFormatter::new().format(ins, &mut s);
    s
}

#[derive(Default, Debug)]
struct Verdict {
    wrong: Option<String>,
    undefined: Option<String>,
    status: Option<String>,
    refused: bool,
    no_cpu: bool,
}

fn kind_of(s: &Signal) -> String {
    match s.trap {
        0 => "divide".into(),
        3 => "int 3".into(),
        4 => "overflow".into(),
        5 => "bound".into(),
        6 => "invalid".into(),
        13 => "protection".into(),
        14 => format!("page {:x}", s.at),
        16 => "x87".into(),
        17 => "align".into(),
        19 => "simd".into(),
        t => format!("trap {t}"),
    }
}

fn kind_of_exit(e: &Exit) -> String {
    match e {
        Exit::Fault(f) => match f {
            Fault::Divide => "divide".into(),
            Fault::Overflow => "overflow".into(),
            Fault::Bound => "bound".into(),
            Fault::Invalid => "invalid".into(),
            Fault::Protection => "protection".into(),
            Fault::Page { why: pretend_core::mem::Why::NonCanonical, access: Access::Read | Access::Write, .. } => {
                "protection".into()
            }
            Fault::Page { at, .. } => format!("page {at:x}"),
            Fault::X87 => "x87".into(),
            Fault::Simd => "simd".into(),
            Fault::Align => "align".into(),
            Fault::Trap(n) => format!("trap {n}"),
            Fault::Outside(w) => format!("outside {w:?}"),
        },
        Exit::Int(3) => "int 3".into(),
        e => format!("{e:?}"),
    }
}

static NOT_AGAIN: Mutex<Vec<String>> = Mutex::new(vec![]);

/// Counts only runs on a performance core, because efficiency cores differ in a few details. A
/// difference that does not recur in 20 runs is printed at the end, but not counted.
#[allow(clippy::too_many_arguments)]
fn compare_big(
    c: &mut Cpu,
    s: &State,
    scratch: &[u8],
    len: usize,
    n: u64,
    bits: u32,
    undefined: u64,
    vectors: bool,
) -> Verdict {
    let mut once = || {
        for _ in 0..1000 {
            let before = native::big_core();
            let v = compare(c, s, scratch, len, n, bits, undefined, vectors);
            if before && native::big_core() || v.refused {
                return v;
            }
            std::thread::sleep(std::time::Duration::from_micros(300));
        }
        panic!("no big core for a long time")
    };
    let differs = |v: &Verdict| v.wrong.is_some() || v.status.is_some() || v.undefined.is_some();
    let first = once();
    if !differs(&first) {
        return first;
    }
    match (0..20).map(|_| once()).find(differs) {
        Some(v) => v,
        None => {
            let last = once();
            let mut code = vec![0u8; len];
            let _ = c.read(CODE, &mut code);
            let what = first.wrong.or(first.status).or(first.undefined).unwrap_or_default();
            NOT_AGAIN.lock().unwrap().push(format!("{code:02x?}: {what}"));
            last
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compare(
    c: &mut Cpu,
    s: &State,
    scratch: &[u8],
    len: usize,
    n: u64,
    bits: u32,
    undefined: u64,
    vectors: bool,
) -> Verdict {
    let mut v = Verdict::default();
    let mut m1 = scratch.to_vec();
    let real = unsafe { native::run(s, &mut m1, len, bits) };
    load(c, s, scratch, bits);
    let from = c.icount;
    let e = c.run(from + n);
    let mut m2 = scratch.to_vec();
    let ours = save(c, s, &mut m2);
    if e == Exit::Unknown {
        v.refused = true;
        if matches!(&real, Err((g, _)) if g.trap == 6) {
            v.no_cpu = true
        }
        return v;
    }
    let mut d = vec![];
    let real = match (real, &e) {
        (Ok(r), Exit::Limit) => r,
        (Ok(_), e) => {
            v.wrong = Some(format!("we stop with {}, the processor does not", kind_of_exit(e)));
            return v;
        }
        (Err((sig, r)), e) => {
            if sig.trap == 6 && n == 1 {
                v.no_cpu = true
            }
            if kind_of(&sig) != kind_of_exit(e) {
                v.wrong = Some(format!("processor: {}, we: {}", kind_of(&sig), kind_of_exit(e)));
                return v;
            }
            r
        }
    };
    let faulted = e != Exit::Limit;
    let names =
        ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    for i in 0..16 {
        if real.r[i] != ours.r[i] {
            d.push(format!("{} processor {:x} we {:x}", names[i], real.r[i], ours.r[i]))
        }
    }
    let fd = (real.flags ^ ours.flags) & 0x240cd5 & !0x100;
    if fd & !undefined != 0 {
        d.push(format!(
            "flags processor {:x} we {:x} (differ {:x})",
            real.flags & 0xcd5,
            ours.flags & 0xcd5,
            fd & !undefined
        ))
    }
    if real.pc != ours.pc {
        d.push(format!("goes to {:x}, we to {:x}", real.pc, ours.pc))
    }
    if m1 != m2 {
        let i = (0..m1.len()).find(|i| m1[*i] != m2[*i]).unwrap() & !15;
        d.push(format!(
            "memory +{i:x} processor {:02x?} we {:02x?} before {:02x?}",
            &m1[i..i + 16],
            &m2[i..i + 16],
            &scratch[i..i + 16]
        ))
    }
    if !faulted || vectors {
        for i in 0..16 {
            if real.v[i] != ours.v[i] {
                let h = if real.v[i][..16] != ours.v[i][..16] { 0 } else { 16 };
                d.push(format!("ymm{i}+{h} processor {:02x?} we {:02x?}", &real.v[i][h..h + 16], &ours.v[i][h..h + 16]))
            }
        }
        let w = |s: &State| u32::from_le_bytes(s.fx[24..28].try_into().unwrap());
        if w(&real) != w(&ours) {
            v.status = Some(format!("mxcsr processor {:x} we {:x}", w(&real), w(&ours)))
        }
    }
    let w = |s: &State, i: usize| u16::from_le_bytes([s.fx[i], s.fx[i + 1]]);
    let q = |s: &State, i: usize| u64::from_le_bytes(s.fx[i..i + 8].try_into().unwrap());
    for i in 0..8 {
        let f = |s: &State| (w(s, 40 + 16 * i), q(s, 32 + 16 * i));
        let (a, b) = (f(&real), f(&ours));
        if a != b {
            d.push(format!("st{i} processor {:04x}:{:016x} we {:04x}:{:016x}", a.0, a.1, b.0, b.1))
        }
    }
    if w(&real, 0) != w(&ours, 0) || real.fx[4] != ours.fx[4] || (w(&real, 2) ^ w(&ours, 2)) & 0x3800 != 0 {
        let f = |s: &State| format!("cw {:x} used {:02x} sw {:x}", w(s, 0), s.fx[4], w(s, 2));
        d.push(format!("processor {} we {}", f(&real), f(&ours)))
    }
    if real.fx[6..24] != ours.fx[6..24] {
        let f = |s: &State| format!("op {:x} ip {:x} dp {:x}", w(s, 6), q(s, 8), q(s, 16));
        d.push(format!("processor {} we {}", f(&real), f(&ours)))
    }
    if w(&real, 2) != w(&ours, 2) {
        v.status = Some(format!("fsw processor {:x} we {:x}", w(&real, 2), w(&ours, 2)))
    }
    if !d.is_empty() {
        v.wrong = Some(d.join("; "))
    } else if fd & undefined != 0 {
        v.undefined = Some(format!("processor {:x} we {:x} (differ {:x})", real.flags & 0xcd5, ours.flags & 0xcd5, fd))
    }
    v
}

fn flag_bits(f: u32) -> u64 {
    let mut m = 0;
    for (a, b) in [
        (RflagsBits::CF, 1),
        (RflagsBits::PF, 4),
        (RflagsBits::AF, 0x10),
        (RflagsBits::ZF, 0x40),
        (RflagsBits::SF, 0x80),
        (RflagsBits::OF, 0x800),
    ] {
        if f & a != 0 {
            m |= b
        }
    }
    m
}

#[derive(Default)]
struct Row {
    forms: u32,
    no_cpu: u32,
    right: u32,
    refused: u32,
    wrong: u32,
    undefined: u32,
    status: u32,
}

fn all_codes(a: &Args) -> Vec<Code> {
    Code::values()
        .filter(|c| !skip(*c, a.bits))
        .filter(|c| {
            a.only.as_ref().is_none_or(|o| {
                o.split(',')
                    .any(|o| format!("{c:?}").to_lowercase().contains(o) || group(*c).to_lowercase().contains(o))
            })
        })
        .collect()
}

fn needs_mmx(ins: &Instruction) -> bool {
    (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Register && ins.op_register(i).is_mm())
        || ins.mnemonic() == Mnemonic::Emms
}

fn check(rng: &mut Rng, c: &mut Cpu, code: Code, states: u32, bits: u32, show: usize) -> (Option<Verdict>, u64) {
    let g = group(code);
    let fpu = g.starts_with("x87");
    let mut found = [0usize; 3];
    let mut scratch = vec![0u8; SCRATCH_LEN];
    let mut total = Verdict::default();
    let mut tested = 0u64;
    for turn in 0..states.div_ceil(8) {
        let mut n = Needs { alone: true, ..Needs::default() };
        let Some(ins) = build(rng, code, turn, bits, &mut n) else { continue };
        let Some(mut bytes) = encode(ins, CODE, bits) else { continue };
        if fpu && turn & 12 == 12 && ins.op_code().table() == OpCodeTableKind::Normal {
            let p = [0x3e, 0xf2, 0xf3, if bits == 64 { 0x48 } else { 0x2e }][turn as usize >> 4 & 3];
            bytes.insert(0, p)
        }
        let more = fpu && turn & 2 != 0;
        if more {
            bytes.push(0x9b)
        }
        let len = bytes.len();
        unsafe { place(&bytes, bits) };
        c.poke(CODE, &bytes);
        let mut page = vec![0xccu8; 0x20];
        page[..len].copy_from_slice(&bytes);
        c.poke(CODE, &page);
        let undefined = flag_bits(ins.rflags_undefined());
        let (string, mmx, taste) = (ins.is_string_instruction(), needs_mmx(&ins), taste(code, turn));
        for i in 0..8 {
            if i == 0 || rng.below(2) == 0 {
                for x in (0x40..0xe0).chain(0x2f0..0x300) {
                    scratch[16 * x..16 * x + 16].copy_from_slice(&rng.vec(taste))
                }
                if fpu {
                    x87::memory(rng, &mut scratch[0x400..0xe00], &ins)
                }
            }
            let mut s = start(rng, &n, g, taste, mmx, string, bits);
            if fpu {
                x87::state(rng, &mut s, ins.mnemonic());
                x87::lose_memory(rng, &mut s, &n.fixed)
            }
            let v = compare_big(c, &s, &scratch, len, 1 + more as u64, bits, undefined, vector(g));
            tested += 1;
            total.refused |= v.refused;
            total.no_cpu |= v.no_cpu;
            for (k, (t, x)) in
                [(&mut total.wrong, v.wrong), (&mut total.undefined, v.undefined), (&mut total.status, v.status)]
                    .into_iter()
                    .enumerate()
            {
                let Some(x) = x else { continue };
                found[k] += 1;
                if found[k] <= show {
                    let t = t.get_or_insert_default();
                    t.push_str(&format!("{}{}: {x}", if found[k] > 1 { "\n    " } else { "" }, text(&ins)));
                    if fpu && show > 1 {
                        t.push_str(&format!(" FROM {}", x87::show(&s)));
                    }
                }
            }
        }
        if total.refused || total.no_cpu {
            break;
        }
    }
    (if tested == 0 { None } else { Some(total) }, tested)
}

fn forms(a: &Args) -> bool {
    let mut rng = Rng(a.seed);
    let mut c = engine(a.jit);
    let mut rows: BTreeMap<&'static str, Row> = BTreeMap::new();
    let mut lines: Vec<String> = vec![];
    let mut runs = 0u64;
    let t0 = std::time::Instant::now();
    for code in all_codes(a) {
        let g = group(code);
        let (total, n) = check(&mut rng, &mut c, code, a.states, a.bits, a.show);
        let Some(total) = total else { continue };
        runs += n;
        let r = rows.entry(g).or_default();
        r.forms += 1;
        let name = format!("{code:?}");
        if total.no_cpu && total.wrong.is_none() {
            r.no_cpu += 1;
            if a.out.is_some() {
                lines.push(format!("{g} | NOT HERE | {name}"));
            }
            continue;
        }
        if total.refused {
            r.refused += 1;
            lines.push(format!("{g} | REFUSED | {name}"));
        } else if let Some(w) = &total.wrong {
            r.wrong += 1;
            lines.push(format!("{g} | WRONG | {name} | {w}"));
        } else {
            r.right += 1
        }
        if let Some(w) = &total.undefined {
            r.undefined += 1;
            lines.push(format!("{g} | UNDEFINED | {name} | {w}"));
        }
        if let Some(w) = &total.status {
            r.status += 1;
            lines.push(format!("{g} | STATUS | {name} | {w}"));
        }
    }
    println!("{} bit, {} states per form, {} runs in {:.1} s", a.bits, a.states, runs, t0.elapsed().as_secs_f64());
    println!(
        "{:28} {:>6} {:>8} {:>6} {:>8} {:>6} {:>10} {:>7}",
        "group", "forms", "not here", "right", "refused", "wrong", "undefined", "status"
    );
    let mut t = Row::default();
    for (g, r) in &rows {
        println!(
            "{:28} {:>6} {:>8} {:>6} {:>8} {:>6} {:>10} {:>7}",
            g, r.forms, r.no_cpu, r.right, r.refused, r.wrong, r.undefined, r.status
        );
        t.forms += r.forms;
        t.no_cpu += r.no_cpu;
        t.right += r.right;
        t.refused += r.refused;
        t.wrong += r.wrong;
        t.undefined += r.undefined;
        t.status += r.status;
    }
    println!(
        "{:28} {:>6} {:>8} {:>6} {:>8} {:>6} {:>10} {:>7}",
        "together", t.forms, t.no_cpu, t.right, t.refused, t.wrong, t.undefined, t.status
    );
    match &a.out {
        Some(f) => std::fs::write(f, lines.join("\n") + "\n").unwrap(),
        None => lines.iter().take(60).for_each(|l| println!("{}", &l[..l.len().min(400)])),
    }
    t.wrong == 0
}

fn x87_bytes(a: &Args) -> bool {
    let mut rng = Rng(a.seed);
    let mut c = engine(a.jit);
    let mut scratch = vec![0u8; SCRATCH_LEN];
    let (mut seen, mut invalid, mut bad) = (0, 0, 0);
    for first in 0xd8..=0xdfu8 {
        for second in (3..=0x3bu8).step_by(8).chain(0xc0..=0xff) {
            let bytes = [first, second, 0x9b];
            let ins = Decoder::with_ip(a.bits, &bytes, CODE, DecoderOptions::NONE).decode();
            unsafe { place(&bytes, a.bits) };
            let mut page = vec![0xccu8; 0x20];
            page[..3].copy_from_slice(&bytes);
            c.poke(CODE, &page);
            let mut wrong = None;
            for _ in 0..a.states {
                let n = Needs { fixed: vec![(3, SCRATCH + 0x400)], ..Needs::default() };
                if second < 0xc0 {
                    x87::memory(&mut rng, &mut scratch[0x400..0xe00], &ins)
                }
                let mut s = start(&mut rng, &n, "", Taste::Any, false, false, a.bits);
                x87::state(&mut rng, &mut s, ins.mnemonic());
                x87::lose_memory(&mut rng, &mut s, &n.fixed);
                let v = compare_big(&mut c, &s, &scratch, 3, 2, a.bits, 0, false);
                let refused = v.refused.then(|| "refused".to_string());
                wrong = wrong.or(v.wrong).or(v.status).or(refused);
            }
            seen += 1;
            invalid += ins.is_invalid() as u32;
            if let Some(w) = wrong {
                bad += 1;
                println!("{first:02x} {second:02x} {}: {w}", text(&ins));
            }
        }
    }
    println!("{} bit, {seen} encodings, {invalid} of them invalid, {bad} not right", a.bits);
    bad == 0
}

fn blocks(a: &Args) -> bool {
    let mut rng = Rng(a.seed);
    let mut c = engine(a.jit);
    let codes: Vec<Code> = all_codes(a)
        .into_iter()
        .filter(|c| c.flow_control() == FlowControl::Next && !c.op_code().is_stack_instruction())
        .filter(|k| {
            let v = check(&mut rng, &mut c, *k, 32, a.bits, 1).0;
            v.is_some_and(|v| !v.no_cpu && !v.refused && v.wrong.is_none())
        })
        .collect();
    println!("{} forms", codes.len());
    let mut scratch = vec![0u8; SCRATCH_LEN];
    let (mut done, mut bad, mut refused) = (0u32, 0u32, 0u32);
    let t0 = std::time::Instant::now();
    while done < a.count && bad < 20 {
        let mut n = Needs::default();
        let mut bytes = vec![];
        let (mut list, mut undefined, mut written) = (vec![], 0u64, vec![]);
        let mut tries = 0;
        while list.len() < a.len && tries < 200 {
            tries += 1;
            let code = codes[rng.below(codes.len() as u64) as usize];
            // XSAVE reports whether vector registers were touched since VZEROALL, the emulator looks
            // at their contents; they differ only in this bit
            let name = |c: Code| format!("{:?}", c.mnemonic()).to_lowercase();
            if name(code).starts_with("xsave") && list.iter().any(|i: &Instruction| name(i.code()).contains("vzero")) {
                continue;
            }
            let mut m = n.clone();
            let variant = rng.below(4) as u32;
            let Some(ins) = build(&mut rng, code, variant, a.bits, &mut m) else { continue };
            let mut f = InstructionInfoFactory::new();
            let writes: Vec<usize> = f
                .info(&ins)
                .used_registers()
                .iter()
                .filter(|r| {
                    !matches!(r.access(), OpAccess::Read | OpAccess::CondRead | OpAccess::NoMemAccess | OpAccess::None)
                })
                .filter(|r| r.register().is_gpr())
                .map(|r| num(r.register()))
                .collect();
            let holds = |n: &Needs, r: usize| n.fixed.iter().any(|f| f.0 == r) || n.small.iter().any(|f| f.0 == r);
            if written.iter().any(|r| holds(&m, *r) && !holds(&n, *r)) {
                continue;
            }
            if writes.iter().any(|r| holds(&m, *r) || *r == 4) || ins.is_string_instruction() || m.vsib.is_some() {
                continue;
            }
            let Some(b) = encode(ins, CODE + bytes.len() as u64, a.bits) else { continue };
            bytes.extend(b);
            undefined |= flag_bits(ins.rflags_undefined());
            n = m;
            written.extend(writes);
            list.push(ins);
            if undefined != 0 {
                break;
            }
        }
        if bytes.len() > 0x7c0 || list.is_empty() {
            continue;
        }

        unsafe { place(&bytes, a.bits) };
        let mut page = vec![0xccu8; 0x800];
        page[..bytes.len()].copy_from_slice(&bytes);
        c.poke(CODE, &page);
        for x in (0x40..0xe0).chain(0x2f0..0x300) {
            scratch[16 * x..16 * x + 16].copy_from_slice(&rng.vec(Taste::Any))
        }
        let mut s = start(&mut rng, &n, "", Taste::Any, false, false, a.bits);
        if list.iter().any(|i| group(i.code()).starts_with("x87")) {
            x87::state(&mut rng, &mut s, Mnemonic::Fadd)
        }
        let v = compare_big(&mut c, &s, &scratch, bytes.len(), list.len() as u64, a.bits, undefined, true);
        done += 1;
        refused += v.refused as u32;
        if let Some(w) = v.wrong.or(v.status) {
            bad += 1;
            println!("--- {w}");
            list.iter().for_each(|i| println!("    {}", text(i)));
        }
    }
    println!(
        "{done} sequences, {bad} wrong, {refused} with an unknown instruction, {:.1} s",
        t0.elapsed().as_secs_f64()
    );
    bad == 0
}

/// Observed values of undefined flags, one per line: name, width, a, b, count, flags before, result,
/// flags after.
fn flags(a: &Args) -> bool {
    use iced_x86::code_asm::*;
    let mut rng = Rng(a.seed);
    let mut out = String::new();
    let mut scratch = vec![0u8; SCRATCH_LEN];
    type F = fn(&mut CodeAssembler, u8);
    macro_rules! ops {
        ($($n:ident)*) => { vec![$(
            (stringify!($n), 1, (|x, _| x.$n(bl, cl).unwrap()) as F), (stringify!($n), 2, (|x, _| x.$n(bx, cl).unwrap()) as F),
            (stringify!($n), 4, (|x, _| x.$n(ebx, cl).unwrap()) as F), (stringify!($n), 8, (|x, _| x.$n(rbx, cl).unwrap()) as F)),*] };
    }
    let mut list = ops!(shl shr sar rol ror rcl rcr);
    list.push(("shld", 2, |x, _| x.shld(bx, dx, cl).unwrap()));
    list.push(("shld", 4, |x, _| x.shld(ebx, edx, cl).unwrap()));
    list.push(("shld", 8, |x, _| x.shld(rbx, rdx, cl).unwrap()));
    list.push(("shrd", 2, |x, _| x.shrd(bx, dx, cl).unwrap()));
    list.push(("shrd", 4, |x, _| x.shrd(ebx, edx, cl).unwrap()));
    list.push(("shrd", 8, |x, _| x.shrd(rbx, rdx, cl).unwrap()));
    list.push(("rol_imm", 1, |x, n| x.rol(bl, n as i32).unwrap()));
    list.push(("rol_imm", 2, |x, n| x.rol(bx, n as i32).unwrap()));
    list.push(("rol_imm", 4, |x, n| x.rol(ebx, n as i32).unwrap()));
    list.push(("rol_imm", 8, |x, n| x.rol(rbx, n as i32).unwrap()));
    list.push(("ror_imm", 1, |x, n| x.ror(bl, n as i32).unwrap()));
    list.push(("ror_imm", 2, |x, n| x.ror(bx, n as i32).unwrap()));
    list.push(("ror_imm", 4, |x, n| x.ror(ebx, n as i32).unwrap()));
    list.push(("ror_imm", 8, |x, n| x.ror(rbx, n as i32).unwrap()));
    list.push(("shld_imm", 2, |x, n| x.shld(bx, dx, n as i32).unwrap()));
    list.push(("shrd_imm", 2, |x, n| x.shrd(bx, dx, n as i32).unwrap()));
    for (name, sz, f) in list {
        if a.only.as_ref().is_some_and(|o| !name.contains(o.as_str())) {
            continue;
        }
        for n in 0..if sz == 8 { 64u64 } else { 32 } {
            let mut x = CodeAssembler::new(64).unwrap();
            f(&mut x, n as u8);
            let bytes = x.assemble(CODE).unwrap();
            unsafe { place(&bytes, 64) };
            for _ in 0..a.states {
                let mut s = start(&mut rng, &Needs::default(), "", Taste::Any, false, false, 64);
                s.r[1] = n;
                let (va, vb) = (rng.next(), rng.next());
                (s.r[3], s.r[2]) = (va, vb);
                let m = pretend_core::cpu::mask(sz);
                if let Ok(r) = unsafe { native::run(&s, &mut scratch, bytes.len(), 64) } {
                    use std::fmt::Write;
                    writeln!(
                        out,
                        "{name} {sz} {:x} {:x} {n} {:x} {:x} {:x}",
                        va & m,
                        vb & m,
                        s.flags & 0x8d5,
                        r.r[3] & m,
                        r.flags & 0x8d5
                    )
                    .unwrap();
                }
            }
        }
    }
    std::fs::write(a.out.as_deref().unwrap_or("target/flags.txt"), out).unwrap();
    true
}
