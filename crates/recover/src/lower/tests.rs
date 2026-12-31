//! Functions of 64-bit ARM against the interpreter of the core.

use super::arm64::{decode, Kind, Then, SP};
use super::float::{self, Calc};
use super::{lower, lower_for};
use crate::world::Plain;
use crate::{Area, Options, Recovered, World};
use pretend_core::arch::{gpr, vr, Arch};
use pretend_core::cpu::{Cpu, Exit, Regs};
use pretend_core::mem::{Mem, R, W, X};
use pretend_ssa::check::check;
use pretend_ssa::eval::{self, from_bytes, word, Left, Outside, W as Bits};
use pretend_ssa::text::print;
use pretend_ssa::{Abi, Call, End, Float, Func, Mem as How, Native, Op, Part, Place, Spot, To, Ty, Val};

const CODE: u64 = 0x10_0000;
const SPARE: u64 = CODE + 0x800;
const DATA: u64 = 0x20_0000;
const STACK: u64 = 0x30_8000;
const SIZE: u64 = 0x8000;
/// Where the function returns to, and a jump that nothing resolves goes. There is no code.
const BACK: u64 = 0x7000_0000;
const JUNK: u64 = 0x5a5a_a5a5_5a5a_a5a5;
const RET: u32 = 0xd65f_03c0;
/// mov x19, x20: from here on a jump cannot take the place of the function.
const BUSY: u32 = 0xaa14_03f3;

struct Code {
    p: Plain,
    abis: Vec<(u64, Abi)>,
    /// Functions that have a name and nothing else that is known.
    named: Vec<u64>,
    moves: bool,
}

impl World for Code {
    fn bits(&self) -> u32 {
        self.p.bits()
    }
    fn arch(&self) -> Arch {
        Arch::Arm64
    }
    fn windows(&self) -> bool {
        false
    }
    fn area(&self, at: u64) -> Area {
        self.p.area(at)
    }
    fn code(&self, at: u64, to: &mut [u8]) -> usize {
        self.p.code(at, to)
    }
    fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
        self.p.fixed(at, to)
    }
    fn private(&self, _: u64, _: &mut [u8]) -> bool {
        false
    }
    fn import(&self, at: u64) -> Option<u64> {
        self.named.contains(&at).then_some(at)
    }
    fn abi(&self, at: u64) -> Option<Abi> {
        self.abis.iter().find(|x| x.0 == at).map(|x| x.1.clone())
    }
    fn moves(&self, _: u64) -> bool {
        self.moves
    }
}

fn bytes_of(code: &[u32]) -> Vec<u8> {
    code.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn world(code: &[u32]) -> Code {
    let p = Plain { bits: 64, windows: false, parts: vec![(CODE, bytes_of(code), Area::Program, true)] };
    Code { p, abis: vec![], named: vec![], moves: false }
}

fn machine(code: &[u32]) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | X);
    m.map_zero(DATA, SIZE, R | W);
    m.map_zero(STACK - SIZE / 2, SIZE, R | W);
    let mut c = Cpu::new(m);
    c.regs = Regs { arch: Arch::Arm64, bits: 64, pc: CODE, ..Default::default() };
    (Arch::Arm64.family().unwrap().reset)(&mut c.regs);
    c.regs.r[SP as usize] = STACK;
    c.regs.r[gpr(30) as usize] = BACK;
    c.poke(CODE, &bytes_of(code));
    let fill: Vec<u8> = (0..SIZE).map(|i| (i * 167 >> 3) as u8).collect();
    c.poke(DATA, &fill);
    c
}

fn get(r: &Regs, at: Spot) -> Bits {
    match at {
        Spot::Reg(n) => word(r.r[gpr(n) as usize]),
        Spot::Vec(n) => from_bytes(&r.v[vr(n) as usize].bytes()[..16]),
        Spot::Flags => word((r.family().flags)(r)),
        _ => panic!("{at:?}"),
    }
}

fn set(r: &mut Regs, at: Spot, v: &Bits) {
    match at {
        Spot::Reg(n) => r.r[gpr(n) as usize] = v[0],
        Spot::Vec(n) => r.v[vr(n) as usize].0 = [v[0], v[1], 0, 0],
        Spot::Flags => (r.family().set_flags)(r, v[0]),
        // the memory of both is the same
        Spot::Stack(_) => {}
        _ => panic!("{at:?}"),
    }
}

/// The machine is the memory around the function, and runs what the function calls or keeps.
struct Around(Box<Cpu>);

impl Around {
    /// Registers that nothing sets have a value that shows when it is used.
    fn junk(&mut self) {
        (0..32).for_each(|i| set(&mut self.0.regs, Spot::Reg(i), &word(JUNK)));
        (0..32).for_each(|i| set(&mut self.0.regs, Spot::Vec(i), &[JUNK; 8]));
        set(&mut self.0.regs, Spot::Flags, &word(0xa000_0000))
    }
}

impl Outside for Around {
    fn stack(&self) -> u64 {
        STACK - 8
    }

    fn load(&mut self, _: How, at: u64, to: &mut [u8]) -> Result<(), String> {
        let n = self.0.peek(at, to);
        (n == to.len()).then_some(()).ok_or_else(|| format!("nothing to load at {at:#x}"))
    }

    fn store(&mut self, _: How, at: u64, from: &[u8]) -> Result<(), String> {
        let n = self.0.poke(at, from);
        (n == from.len()).then_some(()).ok_or_else(|| format!("nothing to store at {at:#x}"))
    }

    fn call(&mut self, _: &Func, c: &Call, args: &[Bits]) -> Result<Vec<Bits>, String> {
        let (to, args) = match c.to {
            To::Code(a) | To::Import(a) => (a, args),
            To::Value => (args[0][0], &args[1..]),
        };
        self.junk();
        c.abi.params.iter().zip(args).for_each(|(p, v)| set(&mut self.0.regs, p.at, v));
        let sp = self.stack().wrapping_add(c.sp as u64);
        let r = &mut self.0.regs;
        (r.r[SP as usize], r.r[gpr(30) as usize], r.pc) = (sp, BACK, to);
        self.0.run(self.0.icount + 1000);
        if self.0.regs.pc != BACK {
            return Err(format!("the function at {to:#x} stopped at {:#x}", self.0.regs.pc));
        }
        Ok(c.abi.rets.iter().map(|p| part(&self.0.regs, p)).collect())
    }

    fn native(&mut self, _: &Func, n: &Native, args: &[Bits]) -> Result<Vec<Bits>, String> {
        self.junk();
        n.ins.iter().zip(args).for_each(|(p, v)| set(&mut self.0.regs, fixed(p), v));
        self.0.poke(SPARE, &n.code);
        self.0.regs.pc = SPARE;
        match self.0.run(self.0.icount + 1) {
            Exit::Limit => Ok(n.outs.iter().map(|p| get(&self.0.regs, fixed(&p.0))).collect()),
            e => Err(format!("{:02x?} ends with {e:?}", n.code)),
        }
    }
}

fn fixed(p: &Place) -> Spot {
    match p {
        Place::Fixed(at) => *at,
        _ => panic!("{p:?}"),
    }
}

fn made(w: &Code) -> Recovered {
    let r = lower(w, CODE, &Options::default()).unwrap();
    assert_eq!(check(&r.f), Vec::<String>::new(), "{}", print(&r.f));
    r
}

fn part(r: &Regs, p: &Part) -> Bits {
    match get(r, p.at) {
        v if p.ty.is_int() => word(v[0] & p.ty.mask()),
        v => v,
    }
}

fn given(f: &Func, c: &Cpu) -> Vec<Bits> {
    let one = |p: &Part| match p.at {
        Spot::Stack(n) => {
            let mut b = [0; 8];
            c.peek((STACK - 8).wrapping_add(n as u64), &mut b);
            word(u64::from_le_bytes(b))
        }
        _ => part(&c.regs, p),
    };
    f.abi.params.iter().map(one).collect()
}

fn at(all: &[Part]) -> Vec<Spot> {
    all.iter().map(|p| p.at).collect()
}

/// What the function returns in x0 for these arguments, by the interpreter and by the new function.
fn both(w: &Code, code: &[u32], args: &[u64]) -> (u64, u64) {
    let r = made(w);
    let mut c = machine(code);
    args.iter().enumerate().for_each(|(i, v)| c.regs.r[i] = *v);
    let mut out = Around(machine(code));
    let old = eval::run(&r.f, &given(&r.f, &c), &mut out, 100_000);
    c.run(100_000);
    assert_eq!(c.regs.pc, BACK);
    let (Ok(Left::Ret(all)) | Ok(Left::Tail(all))) = old else { panic!("{old:?}\n{}", print(&r.f)) };
    let i = r.f.abi.rets.iter().position(|p| p.at == Spot::Reg(0)).expect("a result");
    assert_eq!(memory(&c, DATA), memory(&out.0, DATA), "{}", print(&r.f));
    (c.regs.r[0], all[i][0])
}

fn memory(c: &Cpu, at: u64) -> Vec<u8> {
    let mut all = vec![0; SIZE as usize];
    c.peek(at, &mut all);
    all
}

fn same(w: &Code, code: &[u32], args: &[u64]) {
    let (old, new) = both(w, code, args);
    assert_eq!(old, new, "{args:x?}\n{}", print(&made(w).f))
}

fn lost(f: &Func) -> Option<&Vec<(Spot, Val)>> {
    f.blocks.iter().find_map(|b| if let End::Lost(_, all) = &b.end { Some(all) } else { None })
}

fn count(f: &Func, is: impl Fn(Op) -> bool) -> usize {
    f.blocks.iter().flat_map(|b| &b.insts).filter(|v| is(f.op(**v))).count()
}

struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        self.0 ^ self.0 >> 32
    }

    fn of(&mut self, n: u64) -> u64 {
        (self.next() >> 8) % n
    }

    fn value(&mut self) -> u64 {
        match self.of(6) {
            0 => self.of(70),
            1 => !self.of(70),
            2 => 1 << self.of(64),
            3 => self.next() as u32 as u64,
            _ => self.next(),
        }
    }
}

/// x17 has the target of the last jump, x27 a small index and x28 an address in the data.
const TAKEN: [u64; 3] = [17, 27, 28];

fn access(d: &mut Dice) -> u32 {
    let mut free = || loop {
        let r = d.of(32);
        if !TAKEN.contains(&r) {
            return r as u32;
        }
    };
    let (t, t2) = (free(), free());
    let base = if d.of(3) == 0 { 31 << 5 } else { 28 << 5 };
    let v = (d.of(3) == 0) as u32;
    let (size, opc) = ((d.of(4) as u32) << 30, (d.of(4) as u32) << 22);
    let whole = size | v << 26 | opc | t;
    match d.of(5) {
        0 => 0x3900_0000 | whole | (d.of(64) as u32) << 10 | base,
        1 => 0x3800_0000 | whole | (d.of(512) as u32) << 12 | (d.of(4) as u32) << 10 | base,
        2 => 0x3820_0800 | whole | 27 << 16 | (d.of(8) as u32) << 13 | (d.of(2) as u32) << 12 | 28 << 5,
        3 => 0x1800_0000 | size | v << 26 | (d.of(40) as u32) << 5 | t,
        _ => {
            let how = (d.of(4) as u32) << 23 | (d.of(2) as u32) << 22;
            0x2800_0000 | size | v << 26 | how | (d.of(128) as u32) << 15 | t2 << 10 | base | t
        }
    }
}

/// An instruction that only goes on to the next one and leaves some registers alone.
fn any(d: &mut Dice, at: u64) -> u32 {
    loop {
        let (kind, r) = (d.of(8), d.next() as u32);
        let w = match kind {
            0..=2 => 0x1000_0000 | r & 0xe3ff_ffff,
            3..=5 => 0x0a00_0000 | r & 0xf1ff_ffff,
            6 => access(d),
            _ => 0x0e00_0000 | r & 0xf1ff_ffff,
        };
        let (i, then) = decode(at, w);
        let writes = i.touch().1.r;
        let bad = writes >> SP & 1 != 0 || TAKEN.iter().any(|t| writes >> gpr(*t as u8) & 1 != 0);
        // what is no number looks different afterwards
        let bad = bad || float::of(w).is_some();
        if then == Then::On && matches!(i.kind, Kind::Plain | Kind::Kept) && (kind == 6 || !bad) {
            return w;
        }
    }
}

#[test]
fn straight_code_does_what_the_core_does() {
    let mut d = Dice(7);
    let mut kept = 0;
    for _ in 0..200 {
        let mut code: Vec<u32> = vec![BUSY];
        code.extend((1..15).map(|i| any(&mut d, CODE + 4 * i)));
        // br x17
        code.push(0xd61f_0220);
        let r = made(&world(&code));
        let show = || format!("{code:08x?}\n{}", print(&r.f));
        kept += r.f.natives.len();
        assert_eq!((r.open.len(), r.open[0].from, r.steps), (1, CODE + 60, 16), "{}", show());

        let mut c = machine(&code);
        (0..31).for_each(|i| c.regs.r[gpr(i) as usize] = d.value());
        (0..32).for_each(|i| set(&mut c.regs, Spot::Vec(i), &[d.value(), d.value(), 0, 0, 0, 0, 0, 0]));
        set(&mut c.regs, Spot::Flags, &[0; 8]);
        for (r, v) in TAKEN.into_iter().zip([BACK, 0x21, DATA + SIZE / 2]) {
            c.regs.r[gpr(r as u8) as usize] = v
        }
        let mut out = Around(machine(&code));
        let new = eval::run(&r.f, &given(&r.f, &c), &mut out, 10_000);
        let first = c.regs.clone();
        assert_eq!(c.run(c.icount + 15), Exit::Limit, "{}", show());

        let Ok(Left::Lost(BACK, values)) = new else { panic!("{new:x?}\n{}", show()) };
        let all = lost(&r.f).unwrap();
        assert_eq!(all.iter().filter(|x| matches!(x.0, Spot::Reg(_))).count(), 32, "{}", show());
        for ((at, _), v) in all.iter().zip(&values) {
            let v = if *at == Spot::Flags { word(v[0] as u32 as u64) } else { *v };
            assert_eq!(get(&c.regs, *at), v, "{at:?}\n{}", show())
        }
        // what is not listed was not changed
        for at in (0..32).map(Spot::Vec).filter(|at| all.iter().all(|x| x.0 != *at)) {
            assert_eq!(get(&c.regs, at), get(&first, at), "{at:?}\n{}", show())
        }
        for at in [DATA, STACK - SIZE / 2] {
            assert_eq!(memory(&c, at), memory(&out.0, at), "{}", show())
        }
    }
    assert!(kept > 10, "{kept}")
}

/// Numbers with 64 or 32 bits, which stay what they are except for the bits of something that is none.
#[test]
fn floating_point_does_what_the_core_does() {
    let mut d = Dice(11);
    for k in 0..200 {
        let ty = if k % 2 == 0 { Ty::F64 } else { Ty::F32 };
        let mut code: Vec<u32> = vec![BUSY];
        while code.len() < 13 {
            let r = d.next() as u32;
            let base = [0x1e20_0000, 0x1e20_0000, 0x1f00_0000, 0x9e22_0000][d.of(4) as usize];
            let w = base | r & if base >> 24 == 0x9e { 0x0041_03ff } else { 0x007f_ffff };
            let is = |x: (Ty, Calc)| x.0 == ty && !matches!(x.1, Calc::Convert(..) | Calc::Lanes(..));
            if float::of(w).is_some_and(is) {
                code.push(w)
            }
        }
        // br x17
        code.push(0xd61f_0220);
        let r = made(&world(&code));
        let show = || format!("{code:08x?}\n{}", print(&r.f));
        assert!(r.f.natives.is_empty(), "{}", show());
        let mut c = machine(&code);
        (0..31).for_each(|i| c.regs.r[gpr(i) as usize] = d.value());
        c.regs.r[gpr(17) as usize] = BACK;
        for i in 0..32 {
            let v = (d.of(4000) as f64 - 2000.0) / 16.0;
            let v = if ty == Ty::F64 { v.to_bits() } else { (v as f32).to_bits() as u64 };
            set(&mut c.regs, Spot::Vec(i), &word(v))
        }
        let mut out = Around(machine(&code));
        let new = eval::run(&r.f, &given(&r.f, &c), &mut out, 10_000);
        let Ok(Left::Lost(BACK, values)) = new else { panic!("{new:x?}\n{}", show()) };
        assert_eq!(c.run(c.icount + 13), Exit::Limit, "{}", show());
        let none = |v: u64| if ty == Ty::F64 { f64::from_bits(v).is_nan() } else { f32::from_bits(v as u32).is_nan() };
        for ((at, _), v) in lost(&r.f).unwrap().iter().zip(&values) {
            let old = get(&c.regs, *at);
            let same = old == *v || matches!(at, Spot::Vec(_)) && none(old[0]) && none(v[0]);
            assert!(same, "{at:?} {old:x?} {v:x?}\n{}", show())
        }
    }
}

#[test]
fn comparisons_of_numbers() {
    let values = [0.0, -0.0, 1.5, -2.0, f64::INFINITY, f64::NAN];
    for cond in 0..14 {
        // fcmp d0, d1; b.c; mov x0, 1; ret; mov x0, 2; ret
        let code = [0x1e61_2000, 0x5400_0060 | cond, 0xd280_0020, RET, 0xd280_0040, RET];
        let (r, mut c, mut out) = (made(&world(&code)), machine(&code), Around(machine(&code)));
        for (a, b) in values.into_iter().flat_map(|a| values.map(|b| (a, b))) {
            c.regs.pc = CODE;
            set(&mut c.regs, Spot::Vec(0), &word(a.to_bits()));
            set(&mut c.regs, Spot::Vec(1), &word(b.to_bits()));
            let new = eval::run(&r.f, &given(&r.f, &c), &mut out, 100);
            c.run(c.icount + 100);
            assert_eq!((new, c.regs.pc), (Ok(Left::Ret(vec![word(c.regs.r[0])])), BACK), "{a} {b} {cond}")
        }
        let mixed = count(&r.f, |o| matches!(o, Op::And | Op::Or | Op::Xor));
        assert_eq!((count(&r.f, |o| matches!(o, Op::Fcmp(_))), mixed), (1, 0), "{}", print(&r.f))
    }
}

#[test]
fn vector_registers_that_are_saved() {
    // f(a, b) = g(b) + a with a in d8, and g(a) = a * a
    let code = [
        0xa9be_7bfd,
        0xfd00_0be8,
        0x1e60_4008,
        0x1e60_4020,
        0x9400_0005,
        0x1e68_2800,
        0xfd40_0be8,
        0xa8c2_7bfd,
        RET,
        0x1e60_0800,
        RET,
    ];
    let r = made(&world(&code));
    assert!(r.open.is_empty() && r.f.notes.is_empty() && r.f.natives.is_empty(), "{}", print(&r.f));
    assert_eq!((at(&r.f.abi.params), at(&r.f.abi.rets)), ([0, 1].map(Spot::Vec).to_vec(), vec![Spot::Vec(0)]));
    assert!(r.f.abi.keeps.has(Spot::Vec(8)) && r.f.abi.keeps.has(Spot::Reg(19)));
    assert_eq!(count(&r.f, |o| matches!(o, Op::Load(_) | Op::Store(_))), 0, "{}", print(&r.f));
    assert_eq!(count(&r.f, |o| o == Op::Float(Float::Add)), 1);
    let mut c = machine(&code);
    set(&mut c.regs, Spot::Vec(0), &word(1.5f64.to_bits()));
    set(&mut c.regs, Spot::Vec(1), &word(3f64.to_bits()));
    let new = eval::run(&r.f, &given(&r.f, &c), &mut Around(machine(&code)), 100);
    assert_eq!(new, Ok(Left::Ret(vec![word(10.5f64.to_bits())])));
    // f(a, b) = (g(b) + a) * b with stp d8, d9 and ldp d8, d9
    let code = [
        0x6dbe_27e8,
        0xf900_0bfe,
        0x1e60_4008,
        0x1e60_4029,
        0x1e60_4020,
        0x9400_0006,
        0x1e68_2800,
        0x1e69_0800,
        0xf940_0bfe,
        0x6cc2_27e8,
        RET,
        0x1e60_0800,
        RET,
    ];
    let r = made(&world(&code));
    assert!(r.open.is_empty() && r.f.notes.is_empty(), "{}", print(&r.f));
    assert_eq!((at(&r.f.abi.params), at(&r.f.abi.rets)), ([0, 1].map(Spot::Vec).to_vec(), vec![Spot::Vec(0)]));
    assert!([8, 9].iter().all(|n| r.f.abi.keeps.has(Spot::Vec(*n))));
    assert_eq!(count(&r.f, |o| matches!(o, Op::Load(_) | Op::Store(_))), 0, "{}", print(&r.f));
    let new = eval::run(&r.f, &given(&r.f, &c), &mut Around(machine(&code)), 100);
    assert_eq!(new, Ok(Left::Ret(vec![word(31.5f64.to_bits())])));
    // stp d8, d0: only one of them is for the caller. ldr d8; ldr d0, [sp, 8]; add sp; ret
    let code = [0x6dbf_03e8, 0x1e60_4028, 0xfd40_03e8, 0xfd40_07e0, 0x9100_43ff, RET];
    let r = made(&world(&code));
    assert!(r.open.is_empty() && r.f.notes.is_empty(), "{}", print(&r.f));
    let new = eval::run(&r.f, &given(&r.f, &c), &mut Around(machine(&code)), 100);
    assert_eq!((at(&r.f.abi.rets), new), (vec![Spot::Vec(0)], Ok(Left::Ret(vec![word(1.5f64.to_bits())]))))
}

#[test]
fn a_comparison_with_zero_reads_one_register() {
    // fcmp s8, 0.0
    let (i, then) = decode(CODE, 0x1e20_2108);
    assert_eq!((then, i.touch().0.v), (Then::On, 1 << vr(8)))
}

/// cmp w0, 2; b.hi; and a table with a byte for each case, which counts instructions.
const CHOICE: [u32; 16] = [
    0x7100_081f,
    0x5400_0188,
    0x1000_01a2,
    0x3860_4843,
    0x1000_0064,
    0x8b03_0884,
    0xd61f_0080,
    0x9100_0420,
    RET,
    0x8b01_0020,
    RET,
    0xd100_0420,
    RET,
    0xd280_00e0,
    RET,
    0x0004_0200,
];

#[test]
fn jumps_through_tables() {
    let w = world(&CHOICE);
    [0, 1, 2, 3, 1 << 32 | 1, u64::MAX].into_iter().for_each(|n| same(&w, &CHOICE, &[n, 10]));
    let r = made(&w);
    assert!(r.open.is_empty() && r.f.notes.is_empty());
    let cases = r.f.blocks.iter().find_map(|b| if let End::Switch(_, l, None) = &b.end { Some(l) } else { None });
    assert_eq!(cases.unwrap().iter().map(|c| c.0).collect::<Vec<_>>(), [0, 1, 2]);
    assert_eq!(count(&r.f, |o| matches!(o, Op::Load(_))), 0, "{}", print(&r.f));
    // without the comparison nothing limits the index
    let mut code = CHOICE;
    (code[0], code[1]) = (BUSY, 0xd503_201f);
    let r = made(&world(&code));
    assert_eq!((r.open.len(), r.open[0].from), (1, CODE + 24));
    // the user can say where it goes
    let to = [7, 9, 11].map(|n| CODE + 4 * n).to_vec();
    let o = Options { targets: vec![(CODE + 24, to)], ..Options::default() };
    let r = lower(&world(&code), CODE, &o).unwrap();
    assert!(r.open.is_empty() && check(&r.f).is_empty(), "{}", print(&r.f));
    assert_eq!(r.code.len(), 13)
}

#[test]
fn jumps_with_a_single_target() {
    // the same table with 0 for every case; and adr x1, 12; br x1; with code behind that
    let mut same_way = CHOICE;
    same_way[15] = 0;
    let to_code = [BUSY, 0x1000_0061, 0xd61f_0020, 0, 0x9100_0400, RET];
    for code in [&same_way[..], &to_code] {
        let w = world(code);
        [0, 2, 5].into_iter().for_each(|n| same(&w, code, &[n, 10]));
        let r = made(&w);
        assert!(r.open.is_empty(), "{}", print(&r.f));
        assert!(r.f.blocks.iter().all(|b| !matches!(b.end, End::Switch(..))), "{}", print(&r.f))
    }
}

#[test]
fn an_index_that_waits_on_the_stack() {
    // the same with w0 stored before the comparison and loaded for the table
    let code = [
        0xd100_43ff,
        0xb900_0fe0,
        0x7100_081f,
        0x5400_01e8,
        0x1000_0202,
        0xb940_0fe5,
        0x3865_4843,
        0x1000_0084,
        0x8b03_0884,
        0xd61f_0080,
        0,
        0x9100_0420,
        0x1400_0006,
        0x8b01_0020,
        0x1400_0004,
        0xd100_0420,
        0x1400_0002,
        0,
        0x9100_43ff,
        RET,
        0x0004_0200,
    ];
    let w = world(&code);
    [0, 1, 2].into_iter().for_each(|n| same(&w, &code, &[n, 10]));
    assert!(made(&w).open.is_empty())
}

#[test]
fn memory_of_any_size_on_the_stack() {
    let code = [
        0xa9bf_7bfd,
        0x9100_03fd,
        0x9100_3c02,
        0x927c_ec42,
        0xcb22_63ff,
        0x9100_03e3,
        0xf900_0061,
        0xf940_0060,
        0x9100_0400,
        0x9100_03bf,
        0xa8c1_7bfd,
        RET,
    ];
    let w = world(&code);
    [0x18, 0x30].into_iter().for_each(|n| same(&w, &code, &[n, 9]));
    let r = made(&w);
    assert!(r.open.is_empty() && r.f.notes.is_empty(), "{}", print(&r.f));
    assert_eq!(count(&r.f, |o| o == Op::Alloc), 1);
    // and sp, x9, -64 with x9 = sp - 80: only the address is another one
    let code =
        [0xa9bf_7bfd, 0x9100_03fd, 0xd101_43e9, 0x927a_e53f, 0xf900_03e0, 0xf940_03e0, 0x9100_03bf, 0xa8c1_7bfd, RET];
    let w = world(&code);
    same(&w, &code, &[77]);
    let f = made(&w).f;
    assert_eq!((count(&f, |o| o == Op::And), f.low), (1, -8 - 80 - 64), "{}", print(&f));
    // memory of x0 bytes with x1 in it, then a call with x1 on the stack, and the sum of its result and x1
    let code = [
        0xa9bf_7bfd,
        0x9100_03fd,
        0xcb20_63ff,
        0x9100_03e3,
        0xf900_0061,
        0xd100_43ff,
        0xf900_03e1,
        0x9400_0007,
        0x9100_43ff,
        0xf940_03e2,
        0x8b02_0000,
        0x9100_03bf,
        0xa8c1_7bfd,
        RET,
        0xf940_03e0,
        0x9100_0400,
        RET,
    ];
    let r = made(&world(&code));
    assert!(r.open.is_empty(), "{:?}", r.open);
    let news: Vec<Val> =
        r.f.blocks.iter().flat_map(|b| &b.insts).copied().filter(|v| r.f.op(*v) == Op::Alloc).collect();
    let loads = r.f.blocks.iter().flat_map(|b| &b.insts).filter(|v| matches!(r.f.op(**v), Op::Load(_)));
    // the argument is in the second one, and afterwards the stack pointer is at the first one again
    assert_eq!(loads.map(|v| r.f.args(*v)[0]).collect::<Vec<_>>(), [news[1], news[0]], "{}", print(&r.f));
    assert_eq!(at(&r.f.calls[0].abi.params), [Spot::Stack(8)]);
    // the same without the second part, and cbz x2, 8; mov x0, 5 before the call
    let code = [
        0xa9bf_7bfd,
        0x9100_03fd,
        0xcb20_63ff,
        0xf900_03e1,
        0xb400_0042,
        0xd280_00a0,
        0x9400_0004,
        0x9100_03bf,
        0xa8c1_7bfd,
        RET,
        0xf940_03e0,
        RET,
    ];
    let r = made(&world(&code));
    let loads = r.f.blocks.iter().flat_map(|b| &b.insts).filter(|v| matches!(r.f.op(**v), Op::Load(_)));
    // the stack pointer that both ways bring
    assert_eq!(loads.map(|v| r.f.op(r.f.args(*v)[0])).collect::<Vec<_>>(), [Op::Param], "{}", print(&r.f))
}

#[test]
fn arguments_on_the_stack() {
    // f(a) = g(..., a) with a on the stack, and g gives it back with 1 more
    let code = [
        0xd100_83ff,
        0xf900_0bfe,
        0xf900_03e0,
        0x9400_0004,
        0xf940_0bfe,
        0x9100_83ff,
        RET,
        0xf940_03e0,
        0x9100_0400,
        RET,
    ];
    let w = world(&code);
    same(&w, &code, &[41]);
    let f = made(&w).f;
    assert_eq!(at(&f.calls[0].abi.params), [Spot::Stack(8)]);
    assert!(!f.calls[0].abi.more);
    let g = lower(&w, CODE + 28, &Options::default()).unwrap().f;
    assert_eq!(at(&g.abi.params), [Spot::Stack(8)])
}

#[test]
fn code_behind_a_call_that_never_comes_back_is_left_out() {
    // cbz w0; ret; bl g; and what follows is no code. g is an endless loop
    let r = made(&world(&[0x3400_0040, RET, 0x9400_0002, 0, 0x1400_0000]));
    assert_eq!(r.code, [CODE, CODE + 4, CODE + 8]);
    assert!(r.f.calls[0].effects.stops && r.open.is_empty())
}

#[test]
fn functions_by_their_address_at_the_end() {
    // ldr x1, [x0]; br x1
    let r = made(&world(&[0xf940_0001, 0xd61f_0020]));
    let ends = |r: &Recovered| r.f.blocks.iter().filter(|b| matches!(b.end, End::Tail(_))).count();
    assert_eq!((ends(&r), r.open.len(), r.f.calls[0].to), (1, 0, To::Value));
    // adr x8, 0x1000; ldr x1, [x8]; br x1: a variable of the program has the address
    let r = made(&world(&[0x1000_8008, 0xf940_0101, 0xd61f_0020]));
    assert_eq!((ends(&r), r.open.len(), r.f.calls[0].to), (1, 0, To::Value))
}

#[test]
fn callers_tell_what_a_function_returns() {
    // f leaves x0 and x1. Two callers: one adds x1 to something, the other one uses nothing
    let code = [0x9100_0400, 0x9100_0421, RET, 0x97ff_fffd, 0x8b01_0042, 0xd280_0000, 0xd280_0001, RET, 0x97ff_fff8];
    let w = world(&[&code[..], &[0xd280_0000, 0xd280_0001, RET]].concat());
    let rets = |callers: Option<&[u64]>| {
        let r = lower_for(&w, CODE, &Options::default(), callers).unwrap();
        at(&r.f.abi.rets)
    };
    assert_eq!(rets(None), [0, 1].map(Spot::Reg));
    assert_eq!(rets(Some(&[])), [Spot::Reg(0)]);
    assert_eq!(rets(Some(&[CODE + 12])), [Spot::Reg(1)]);
    assert!(rets(Some(&[CODE + 32])).is_empty())
}

#[test]
fn every_way_behind_a_call_tells_what_is_read() {
    // the same function, and a caller that changes x1 on one way: cbz x0, 8; mov x1, 5; add x2, x1, x3; mov x0, 0; ret
    let code = [0x9100_0400, 0x9100_0421, RET, 0x97ff_fffd, 0xb400_0040, 0xd280_00a1, 0x8b03_0022, 0xd280_0000, RET];
    let r = lower_for(&world(&code), CODE, &Options::default(), Some(&[CODE + 12])).unwrap();
    assert_eq!(at(&r.f.abi.rets), [0, 1].map(Spot::Reg))
}

#[test]
fn v0_is_no_result_if_the_caller_returns_x0() {
    // movi v0.2d, 0; str q0, [x0]; mov w0, 1; ret. One caller sets w0 to 0 and returns, another one needs x0 for
    // something else: ldr x0, [x19]; str x0, [x19]; ret
    let code = [&[0x6f00_e400, 0x3d80_0000, 0x5280_0020, RET][..], &[0x97ff_fffc, 0x5280_0000, RET]].concat();
    let code = [&code[..], &[0x97ff_fff9, 0xf940_0260, 0xf900_0260, RET]].concat();
    let rets = |caller: u64| {
        let f = lower_for(&world(&code), CODE, &Options::default(), Some(&[caller])).unwrap().f;
        (at(&f.abi.rets), f.notes.len())
    };
    assert_eq!(rets(CODE + 16), (vec![], 1));
    assert_eq!(rets(CODE + 28), (vec![Spot::Vec(0)], 1))
}

#[test]
fn conditions() {
    let values = [0, 1, 2, 1 << 63, (1 << 63) - 1, u64::MAX, 1 << 31, 0xffff_ffff];
    for cond in 0..14 {
        // cmp x0, x1; b.c; mov x0, 1; ret; mov x0, 2; ret
        let code = [0xeb01_001f, 0x5400_0060 | cond, 0xd280_0020, RET, 0xd280_0040, RET];
        let (r, mut c, mut out) = (made(&world(&code)), machine(&code), Around(machine(&code)));
        for (a, b) in values.into_iter().flat_map(|a| values.map(|b| (a, b))) {
            (c.regs.pc, c.regs.r[0], c.regs.r[1]) = (CODE, a, b);
            let new = eval::run(&r.f, &given(&r.f, &c), &mut out, 100);
            c.run(c.icount + 100);
            assert_eq!((new, c.regs.pc), (Ok(Left::Ret(vec![word(c.regs.r[0])])), BACK), "{a:x} {b:x} {cond}")
        }
        if let 10 | 11 = cond {
            assert_eq!((count(&r.f, |o| o == Op::Xor), count(&r.f, |o| o == Op::Slt)), (0, 1), "{}", print(&r.f))
        }
    }
}

#[test]
fn a_frame_and_a_call() {
    // f(a, b) = g(a) + b with b in x19, and g(a) = 3 * a
    let code = [
        0xa9be_7bfd,
        0x9100_03fd,
        0xf900_0bf3,
        0xaa01_03f3,
        0x9400_0005,
        0x8b13_0000,
        0xf940_0bf3,
        0xa8c2_7bfd,
        RET,
        0x8b00_0400,
        RET,
    ];
    let w = world(&code);
    same(&w, &code, &[5, 100]);
    let r = made(&w);
    assert!(r.open.is_empty() && r.f.notes.is_empty());
    assert_eq!(at(&r.f.abi.params), [Spot::Reg(0), Spot::Reg(1)]);
    assert_eq!(at(&r.f.abi.rets), [Spot::Reg(0)]);
    assert_eq!((r.f.low, r.f.calls.len(), r.f.calls[0].sp), (-24, 1, -24));
    assert_eq!((r.f.calls[0].to, at(&r.f.calls[0].abi.params)), (To::Code(CODE + 36), vec![Spot::Reg(0)]));
    assert_eq!(count(&r.f, |o| matches!(o, Op::Load(_) | Op::Store(_))), 0, "{}", print(&r.f));
    assert_eq!(r.code, (0..9).map(|i| CODE + 4 * i).collect::<Vec<_>>())
}

#[test]
fn registers_that_a_called_function_leaves_alone_keep_their_value() {
    // f(a, b) = g(a) + b with b in x5 and the return address in x9, and g(a) = 3 * a
    let code = [0xaa1e_03e9, 0xaa01_03e5, 0x9400_0004, 0x8b05_0000, 0xaa09_03fe, RET, 0x8b00_0400, RET];
    let w = world(&code);
    same(&w, &code, &[5, 100]);
    let r = made(&w);
    assert!(r.open.is_empty());
    assert_eq!(at(&r.f.abi.params), [Spot::Reg(0), Spot::Reg(1)]);
    // str xzr, [x0]; ret: the argument is still in x0, which may be the result
    let keeps = |code: &[u32]| made(&world(code)).f.abi.keeps.r & 3;
    assert_eq!((keeps(&[0xf900_001f, RET]), keeps(&[0x9100_0400, RET])), (3, 2))
}

#[test]
fn called_functions_take_other_registers_too() {
    // f(a, b) has b in x19 and a in x9, and calls code that several functions share: x0 = x19 + x9
    let code = [
        0xa9be_7bfd,
        0xf900_0bf3,
        0xaa01_03f3,
        0xaa00_03e9,
        0x9400_0004,
        0xf940_0bf3,
        0xa8c2_7bfd,
        RET,
        0x8b09_0260,
        RET,
    ];
    let w = world(&code);
    same(&w, &code, &[5, 100]);
    assert_eq!(at(&made(&w).f.calls[0].abi.params), [Spot::Reg(9), Spot::Reg(19)]);
    // g(a, b) = b ? a : 1 leaves x0 alone on one way
    let code = [0xa9bf_7bfd, 0x9400_0003, 0xa8c1_7bfd, RET, 0x3500_0041, 0xd280_0020, RET];
    let w = world(&code);
    [[7, 1], [7, 0]].iter().for_each(|args| same(&w, &code, args));
    assert_eq!(at(&made(&w).f.calls[0].abi.params), [Spot::Reg(0), Spot::Reg(1)]);
    // f(a, b) = x9 + b with a in x19, and shared code: x9 = x19
    let start = [0xa9be_7bfd, 0xf900_0bf3, 0xaa00_03f3];
    let end = [0xf940_0bf3, 0xa8c2_7bfd, RET];
    let code = [&start[..], &[0x9400_0005, 0x8b01_0120], &end, &[0xaa13_03e9, RET]].concat();
    same(&world(&code), &code, &[5, 100]);
    // f(a) = x19 + 1, which code calculates that the shared code calls
    let code = [&start[..], &[0x9400_0004], &end, &[0xaa1e_03e9, 0x9400_0003, 0xaa09_03fe, RET, 0x9100_0660, RET]];
    let code = code.concat();
    same(&world(&code), &code, &[41]);
    // or that it jumps to
    let code = [&start[..], &[0x9400_0004], &end, &[0x1400_0002, 0, 0x9100_0660, RET]].concat();
    let mut w = world(&code);
    w.named = vec![CODE + 36];
    same(&w, &code, &[41])
}

#[test]
fn called_functions_leave_other_registers_too() {
    // f(a, b) = x8 + x9 after x9 = 7 and shared code: x8 = a + b, and x9 = 1 if b is 0
    let code = [
        0xa9bf_7bfd,
        0xd280_00e9,
        0x9400_0004,
        0x8b09_0100,
        0xa8c1_7bfd,
        RET,
        0x8b01_0008,
        0x3500_0041,
        0xd280_0029,
        RET,
    ];
    let w = world(&code);
    [[5, 3], [5, 0]].iter().for_each(|args| same(&w, &code, args));
    let f = made(&w).f;
    assert_eq!(at(&f.calls[0].abi.params), [0, 1, 9].map(Spot::Reg));
    assert_eq!((at(&f.calls[0].abi.rets), at(&f.abi.rets)), ([8, 9].map(Spot::Reg).to_vec(), vec![Spot::Reg(0)]));
    // f(a, b) = x19 + b after shared code: x19 = a
    let code = [0xa9be_7bfd, 0xf900_0bf3, 0x9400_0005, 0x8b13_0020, 0xf940_0bf3, 0xa8c2_7bfd, RET, 0xaa00_03f3, RET];
    let w = world(&code);
    same(&w, &code, &[5, 100]);
    assert!(made(&w).f.notes.is_empty())
}

#[test]
fn functions_that_are_called_by_their_address_are_read() {
    // f(a, b) = b + x19 after adr x8, 24; blr x8 to shared code: x19 = a
    let code = [
        0xa9be_7bfd,
        0xf900_0bf3,
        0x1000_00c8,
        0xd63f_0100,
        0x8b13_0020,
        0xf940_0bf3,
        0xa8c2_7bfd,
        RET,
        0xaa00_03f3,
        RET,
    ];
    let w = world(&code);
    same(&w, &code, &[5, 100]);
    let f = made(&w).f;
    assert_eq!((f.calls[0].to, f.notes.len()), (To::Code(CODE + 32), 0), "{}", print(&f));
    // x8 is a + 1, and only the table that is found afterwards leads to code with a + 2 in x8
    let code = [
        0xa9bf_7bfd,
        0x1000_0188,
        0x7100_081f,
        0x5400_00e8,
        0x1000_01a2,
        0x3860_4843,
        0x1000_0064,
        0x8b03_0884,
        0xd61f_0080,
        0x1000_00c8,
        0xd63f_0100,
        0xa8c1_7bfd,
        RET,
        0x9100_0400,
        RET,
        0x9100_0800,
        RET,
        0x0000_0100,
    ];
    let w = world(&code);
    [0, 1, 2, 3].into_iter().for_each(|n| same(&w, &code, &[n]));
    let r = made(&w);
    assert_eq!((r.f.calls[0].to, r.open.len()), (To::Value, 0), "{}", print(&r.f))
}

#[test]
fn called_functions_share_vector_registers() {
    // f(a): saves d8, fmov d8, x0, and shared code: fmov x0, d8; add x0, x0, 1
    let start = [0xa9be_7bfd, 0xfd00_0be8];
    let end = [0xfd40_0be8, 0xa8c2_7bfd, RET];
    let code = [&start[..], &[0x9e67_0008, 0x9400_0004], &end, &[0x9e66_0100, 0x9100_0400, RET]].concat();
    let w = world(&code);
    same(&w, &code, &[41]);
    assert_eq!(at(&made(&w).f.calls[0].abi.params), [Spot::Vec(8)]);
    // f(a): fmov x0, d8 after shared code: fmov d8, x0
    let code = [&start[..], &[0x9400_0005, 0x9e66_0100], &end, &[0x9e67_0008, RET]].concat();
    let w = world(&code);
    same(&w, &code, &[41]);
    assert_eq!(at(&made(&w).f.calls[0].abi.rets), [Spot::Vec(8)]);
    // a function that saves d8 before it uses it, alone or with d9
    for (save, load) in [(0xfc1f_0fe8, 0xfc41_07e8), (0x6dbf_27e8, 0x6cc1_27e8)] {
        let own = [save, 0x9e67_0008, 0x9e66_0100, load, RET];
        let code = [&[0xa9bf_7bfd, 0x9400_0003, 0xa8c1_7bfd, RET], &own[..]].concat();
        let w = world(&code);
        same(&w, &code, &[41]);
        let f = made(&w).f;
        assert_eq!((at(&f.calls[0].abi.params), at(&f.calls[0].abi.rets)), (vec![Spot::Reg(0)], vec![Spot::Reg(0)]))
    }
    // the first one with shared code that has all of v8 on the stack: str q8, [sp, -16]!; ldr x0, [sp], 16; ret
    let shared = [0x3c9f_0fe8, 0xf841_07e0, RET];
    let code = [&start[..], &[0x9e67_0008, 0x9400_0004], &end, &shared].concat();
    same(&world(&code), &code, &[41])
}

#[test]
fn called_functions_change_variables_on_the_stack() {
    // f(a): v = a, h(&v), returns v, and h adds 5
    let code = [
        0xd100_83ff,
        0xf900_0bfe,
        0xf900_07e0,
        0x9100_23e0,
        0x9400_0005,
        0xf940_07e0,
        0xf940_0bfe,
        0x9100_83ff,
        RET,
        0xf940_0001,
        0x9100_1421,
        0xf900_0001,
        RET,
    ];
    let w = world(&code);
    assert_eq!(both(&w, &code, &[37]), (42, 42));
    let f = made(&w).f;
    // the variable stays in memory, and the place of x30 is gone
    assert_eq!(count(&f, |o| matches!(o, Op::Store(_))), 1, "{}", print(&f));
    assert_eq!(f.abi.params.len(), 1)
}

#[test]
fn loops() {
    // the sum of x1 words at x0
    let code = [0xd280_0002, 0x3400_00a1, 0xf840_8403, 0x8b03_0042, 0x7100_0421, 0x54ff_ffa1, 0xaa02_03e0, RET];
    let w = world(&code);
    [0, 1, 7].into_iter().for_each(|n| same(&w, &code, &[DATA, n]))
}

#[test]
fn accesses_for_other_threads_stay_instructions() {
    // adds x1 to the word at x0: ldxr, add, stxr, cbnz, dmb, and the same again with ldaddal
    let code = [0xc85f_7c02, 0x8b01_0042, 0xc803_7c02, 0x35ff_ffa3, 0xd503_3bbf, 0xf8e1_0004, 0x8b04_0040, RET];
    let w = world(&code);
    same(&w, &code, &[DATA + 64, 0x1_0000_0001]);
    let f = made(&w).f;
    let kept: Vec<u64> = f.natives.iter().map(|n| (n.at - CODE) / 4).collect();
    assert_eq!(kept, [0, 2, 4, 5]);
    assert!(f.natives.iter().all(|n| n.effects.reads && n.effects.writes && n.effects.state));
    assert_eq!(f.natives[1].outs, [(Place::Fixed(Spot::Reg(3)), Ty::I64)])
}

#[test]
fn memory_is_cleared_without_vector_instructions() {
    // movi v0.2d, 0; str q0, [x0]; ret
    let f = made(&world(&[0x6f00_e400, 0x3d80_0000, RET])).f;
    assert!(f.natives.is_empty());
    let zero = |v: &Val| matches!(f.op(*v), Op::Wide(n) if f.wide[n as usize] == [0; 64]);
    let stores = f.blocks.iter().flat_map(|b| &b.insts).filter(|v| matches!(f.op(**v), Op::Store(_)));
    assert_eq!(stores.map(|v| zero(&f.args(*v)[1])).collect::<Vec<_>>(), [true])
}

#[test]
fn system_calls_take_the_registers() {
    // mov x8, 64; svc 0; ret
    let f = made(&world(&[0xd280_0808, 0xd400_0001, RET])).f;
    let ins: Vec<Spot> = f.natives[0].ins.iter().map(fixed).collect();
    assert_eq!(ins, (0..=8).map(Spot::Reg).collect::<Vec<_>>());
    assert_eq!(f.con(f.natives[0].args[8]), Some(64));
    assert_eq!(f.abi.params.len(), 8);
    // svc 0; ret: the caller sets the number
    let f = made(&world(&[0xd400_0001, RET])).f;
    assert!(f.natives[0].ins.contains(&Place::Fixed(Spot::Reg(8))));
    // brk 0; and udf 0
    for word in [0xd420_0000, 0] {
        let f = made(&world(&[word])).f;
        assert!(f.natives[0].effects.stops && f.blocks[1].end == End::Stop)
    }
}

#[test]
fn events_for_other_threads_stay_instructions() {
    // sev; paciasp; nop; ret
    let f = made(&world(&[0xd503_209f, 0xd503_233f, 0xd503_201f, RET])).f;
    assert_eq!(f.natives.iter().map(|n| n.at - CODE).collect::<Vec<_>>(), [0])
}

#[test]
fn addresses_move_with_the_program() {
    // ldr x0, 8; ret; and a word
    let code = [0x5800_0040, RET, CODE as u32 + 0x100, 0];
    let result = |w: &Code| {
        let f = made(w).f;
        let all = f.blocks.iter().find_map(|b| if let End::Ret(all) = &b.end { Some(all.clone()) } else { None });
        f.op(all.unwrap()[0])
    };
    let mut w = world(&code);
    assert_eq!(result(&w), Op::Con(CODE + 0x100));
    w.moves = true;
    assert_eq!(result(&w), Op::Image(CODE + 0x100));
    // adr x0, 4; and adrp x0, 0 with add x0, x0, 12
    assert_eq!(result(&world(&[0x1000_0020, RET])), Op::Image(CODE + 4));
    assert_eq!(result(&world(&[0x9000_0000, 0x9100_3000, RET])), Op::Image(CODE + 12))
}

#[test]
fn the_function_ends_where_a_target_is_not_known() {
    let ends = |code: &[u32]| {
        let r = made(&world(code));
        let to = r.f.blocks.iter().find_map(|b| if let End::Lost(v, _) = b.end { Some(r.f.op(v)) } else { None });
        (r.open.first().map(|o| (o.from - CODE, o.why.clone())), to)
    };
    // br x1
    let (open, to) = ends(&[BUSY, 0xd61f_0020]);
    assert_eq!((open.unwrap().0, to), (4, Some(Op::Param)));
    // mov x30, x0; ret
    assert_eq!(ends(&[0xaa00_03fe, RET]).0.unwrap().0, 4);
    // mov x0, 0; sub sp, sp, x1; ret
    let (from, why) = ends(&[0xd280_0000, 0xcb21_63ff, RET]).0.unwrap();
    assert!(from == 8 && why.contains("stack pointer"), "{why}");
    // mov x0, 0; add sp, x1, 0; ret: the code before the stack pointer is something else is there
    let (open, to) = ends(&[0xd280_0000, 0x9100_003f, RET]);
    let (from, why) = open.unwrap();
    assert!(from == 4 && why.contains("stack pointer"), "{why}");
    assert_eq!(to, Some(Op::Image(CODE + 4)));
    // the code ends
    assert_eq!(ends(&[0xd280_0000]).0.unwrap().1, "there is no code");
    // bl 8; ret; and shared code that moves the stack pointer
    let (open, to) = ends(&[0x9400_0002, RET, 0xf81f_0ffe, RET]);
    assert_eq!((open.unwrap().0, to), (0, Some(Op::Image(CODE))))
}

#[test]
fn nothing_runs_on_another_stack() {
    let open = |code: &[u32], named: &[u64]| {
        let mut w = world(code);
        w.named = named.iter().map(|n| CODE + n).collect();
        let r = made(&w);
        r.open.first().map(|o| (o.from - CODE, o.why.contains("stack pointer")))
    };
    // stp x29, x30, [sp, -32]!; str x19, [sp, 16]; mov x19, sp; mov sp, x0; bl 24; mov sp, x19; and back; ret
    let start = [0xa9be_7bfd, 0xf900_0bf3, 0x9100_03f3, 0x9100_001f, 0x9400_0005, 0x9100_027f];
    let code = [&start[..], &[0xf940_0bf3, 0xa8c2_7bfd, RET, 0x9100_03e0, RET]].concat();
    assert_eq!(open(&code, &[]), Some((12, true)));
    // stp x29, x30, [sp, -16]!; bl 12; ldp x29, x30, [sp], 16; ret
    let calls = |shared: &[u32]| [&[0xa9bf_7bfd, 0x9400_0003, 0xa8c1_7bfd, RET], shared].concat();
    // mov sp, x1; ret, and sub sp, sp, x1; ret
    assert_eq!(open(&calls(&[0x9100_003f, RET]), &[]), Some((4, true)));
    assert_eq!(open(&calls(&[0xcb21_63ff, RET]), &[]), Some((4, true)));
    // b 8 to a function with a name: str x30, [sp, -16]!; ret
    let tail = [0x1400_0002, 0, 0xf81f_0ffe, RET];
    assert_eq!(open(&tail, &[8]), Some((8, true)));
    assert_eq!(open(&calls(&tail), &[24]), Some((4, true)));
    // the same function by its address: adr x8, 16; blr x8
    let code = [0xa9bf_7bfd, 0x1000_0088, 0xd63f_0100, 0xa8c1_7bfd, RET, 0xf81f_0ffe, RET];
    assert_eq!(open(&code, &[]), Some((8, true)));
    // a function that changes to another stack comes back when that one does:
    // mov x9, sp; str x9, [x0]; ldr x9, [x1]; mov sp, x9; ldr x30, [sp], 16; ret
    let swap = [0x9100_03e9, 0xf900_0009, 0xf940_0029, 0x9100_013f, 0xf841_07fe, RET];
    assert_eq!(open(&calls(&swap), &[]), None)
}

#[test]
fn flags_that_a_called_function_leaves() {
    // stp x29, x30, [sp, -16]!; bl 16; csel x0, x0, x1, lt; ldp; ret; and shared code: cmp x0, x1; ret
    let mut code = [0xa9bf_7bfd, 0x9400_0004, 0x9a81_b000, 0xa8c1_7bfd, RET, 0xeb01_001f, RET];
    let r = made(&world(&code));
    assert_eq!(r.open.iter().map(|o| o.from - CODE).collect::<Vec<_>>(), [4], "{}", print(&r.f));
    // nothing reads them: add x0, x0, x1 in place of csel
    code[2] = 0x8b01_0000;
    same(&world(&code), &code, &[5, 100]);
    // and flags that it leaves alone: cmp x0, x1 in front of the call, and mov x2, 0; ret
    let code = [0xa9bf_7bfd, 0xeb01_001f, 0x9400_0004, 0x9a81_b000, 0xa8c1_7bfd, RET, 0xd280_0002, RET];
    [[5, 100], [100, 5]].iter().for_each(|args| same(&world(&code), &code, args))
}

#[test]
fn flags_for_a_function_at_the_end() {
    // cmp x0, x1; b 8; and with a name: csel x0, x0, x1, lt; ret
    let mut w = world(&[0xeb01_001f, 0x1400_0002, 0, 0x9a81_b000, RET]);
    assert!(made(&w).open.is_empty());
    w.named = vec![CODE + 12];
    let r = made(&w);
    assert_eq!(r.open.iter().map(|o| o.from - CODE).collect::<Vec<_>>(), [12]);
    assert!(lost(&r.f).unwrap().iter().any(|x| x.0 == Spot::Flags), "{}", print(&r.f))
}

#[test]
fn registers_stay_on_the_stack_if_the_original_goes_on() {
    // stp x29, x30, [sp, -16]!; br x1
    let f = made(&world(&[0xa9bf_7bfd, 0xd61f_0020])).f;
    assert_eq!(count(&f, |o| matches!(o, Op::Store(_))), 2);
    let sp = lost(&f).unwrap().iter().find(|x| x.0 == Spot::Reg(31)).unwrap().1;
    assert_eq!(f.op(sp), Op::Stack(-8))
}

#[test]
fn jumps_to_other_functions() {
    // adr x16, 8; br x16; and a function that adds 1
    let code = [0x1000_0050, 0xd61f_0200, 0x9100_0400, RET];
    let mut w = world(&code);
    same(&w, &code, &[41]);
    let is_tail = |w: &Code| {
        let f = made(w).f;
        f.blocks.iter().any(|b| matches!(b.end, End::Tail(_))) && f.calls[0].to == To::Code(CODE + 8)
    };
    assert!(is_tail(&w));
    // the same with a constant target, which is another function because its convention is known
    let code = [0x1400_0002, 0, 0x9100_0400, RET];
    w = world(&code);
    assert!(!is_tail(&w));
    let one = vec![Part { at: Spot::Reg(0), ty: Ty::I64 }];
    w.abis.push((CODE + 8, Abi { params: one.clone(), rets: one, ..Abi::default() }));
    assert!(is_tail(&w));
    same(&w, &code, &[41])
}

#[test]
fn functions_of_which_only_the_name_is_known_are_read() {
    // mov x9, x30; bl 12; mov x30, x9; ret; and a function that adds 1
    let mut w = world(&[0xaa1e_03e9, 0x9400_0003, 0xaa09_03fe, RET, 0x9100_0400, RET]);
    w.named = vec![CODE + 16];
    let f = made(&w).f;
    assert_eq!((f.calls[0].to, at(&f.calls[0].abi.params)), (To::Import(CODE + 16), vec![Spot::Reg(0)]));
    assert!(f.notes.is_empty(), "{:?}", f.notes);
    // b 8; and that function
    let mut w = world(&[0x1400_0002, 0, 0x9100_0400, RET]);
    w.named = vec![CODE + 8];
    let f = made(&w).f;
    assert!(f.blocks.iter().any(|b| matches!(b.end, End::Tail(_))) && f.calls[0].to == To::Import(CODE + 8))
}

#[test]
fn conventions_that_are_known() {
    // f(a: i32, b) with a call of g(a: i32) that has b on the stack
    let code = [
        0xa9be_7bfd,
        0xd100_43ff,
        0xf900_03e1,
        0x9400_0005,
        0x9100_43ff,
        0xa8c2_7bfd,
        RET,
        0,
        0xf940_03e1,
        0x0b01_0000,
        RET,
    ];
    let mut w = world(&code);
    let part = |at: Spot, ty: Ty| Part { at, ty };
    let ret = vec![part(Spot::Reg(0), Ty::I32)];
    let g = Abi { params: vec![ret[0], part(Spot::Stack(8), Ty::I64)], rets: ret.clone(), ..Abi::default() };
    w.abis = vec![
        (CODE, Abi { params: vec![ret[0], part(Spot::Reg(1), Ty::I64)], rets: ret, ..Abi::default() }),
        (CODE + 32, g.clone()),
    ];
    assert_eq!(both(&w, &code, &[40, 2]), (42, 42));
    let f = made(&w).f;
    assert_eq!((&f.abi, &f.calls[0].abi), (&w.abis[0].1, &g))
}

#[test]
fn functions_are_recovered_for_the_processor_of_their_program() {
    // add x0, x0, 1; ret
    let w = world(&[0x9100_0400, RET]);
    let f = crate::recover(&w, CODE, &Options::default()).unwrap().f;
    assert_eq!(print(&f), print(&made(&w).f))
}
