//! Encodes any EVEX or VEX form from the tables of the decoder and runs single instructions.

use iced_x86::{
    Code, CpuidFeature as F, Decoder, EncodingKind, Instruction, MandatoryPrefix as P, OpCodeTableKind as T,
};
use pretend_core::cpu::{reg, Cpu, Exit, Fault, Regs, V};
use pretend_core::mem::{Mem, R, W, X};

pub const CODE: u64 = 0x40_0000;
pub const DATA: u64 = 0x50_0000;
/// The end of the readable data.
pub const END: u64 = DATA + 0x2000;

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 20) % n
    }

    pub fn of<T: Copy>(&mut self, list: &[T]) -> T {
        list[self.below(list.len() as u64) as usize]
    }

    fn float(&mut self, n: usize) -> u64 {
        let (bits, frac) = [(16, 10), (32, 23), (64, 52)][n.trailing_zeros() as usize - 1];
        let bias = (1u64 << (bits - frac - 2)) - 1;
        let v = self.next() >> (64 - bits);
        let sign = v & 1 << (bits - 1);
        let part = v & ((1 << frac) - 1);
        let exp = |e: u64| e << frac;
        match self.below(16) {
            0 => sign,
            1 => sign | exp(2 * bias + 1),
            2 => sign | exp(2 * bias + 1) | part,
            3 => sign | part,
            4 => sign | self.below(4),
            5 => sign | exp(bias),
            6 => sign | exp(2 * bias) | part,
            7 => sign | exp(1) | part,
            8 => sign | exp(bias + self.below(5)) | part & !0 << (frac - 2),
            9 => v,
            _ => sign | exp(bias - 4 + self.below(9)) | part,
        }
    }

    /// Lanes of integers or floating point numbers, among them those at the limits.
    pub fn vector(&mut self) -> [u8; 64] {
        let mut b = [0; 64];
        let n = self.of(&[2, 4, 4, 8, 8]);
        let floats = self.below(3) > 0;
        for at in (0..64).step_by(n) {
            let v = match (floats, self.below(5)) {
                (true, _) => self.float(n),
                (_, 0) => self.of(&[0, 1, u64::MAX, 0x7fff_ffff_7fff_7fff, 0x8000_0000_8000_8000, 1 << 63]),
                (_, 1) => self.below(130),
                _ => self.next(),
            };
            b[at..at + n].copy_from_slice(&v.to_le_bytes()[..n])
        }
        b
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Rm {
    Reg(u8),
    /// `[rdi + 0]` with a long displacement.
    Mem,
    /// `[rdi + register]`.
    Index(u8),
}

#[derive(Clone, Copy, Debug)]
pub struct Fields {
    pub reg: u8,
    pub v: u8,
    pub rm: Rm,
    pub k: u8,
    pub z: bool,
    pub b: bool,
    pub l: Option<u8>,
    pub imm: u8,
}

impl Default for Fields {
    fn default() -> Self {
        Fields { reg: 1, v: 2, rm: Rm::Reg(3), k: 0, z: false, b: false, l: None, imm: 0 }
    }
}

struct Place {
    map: u8,
    prefix: u8,
    op: u8,
    group: Option<u8>,
    l: u8,
}

fn place(code: Code) -> Place {
    let o = code.op_code();
    Place {
        map: match o.table() {
            T::T0F => 1,
            T::T0F38 => 2,
            T::T0F3A => 3,
            T::MAP5 => 5,
            _ => 6,
        },
        prefix: match o.mandatory_prefix() {
            P::P66 => 1,
            P::PF3 => 2,
            P::PF2 => 3,
            _ => 0,
        },
        op: o.op_code() as u8,
        group: u8::try_from(o.group_index()).ok(),
        l: o.l() as u8,
    }
}

fn ending(p: &Place, f: &Fields, out: &mut Vec<u8>) {
    let r = p.group.unwrap_or(f.reg) & 7;
    out.push(p.op);
    match f.rm {
        Rm::Reg(n) => out.push(0xc0 | r << 3 | n & 7),
        Rm::Mem => out.extend([0x87 | r << 3, 0, 0, 0, 0]),
        Rm::Index(n) => out.extend([0x84 | r << 3, (n & 7) << 3 | 7, 0, 0, 0, 0]),
    }
    out.push(f.imm)
}

fn decoded(bytes: Vec<u8>) -> Option<(Instruction, Vec<u8>)> {
    let i = Decoder::with_ip(64, &bytes, CODE, 0).decode();
    (!i.is_invalid()).then(|| (i, bytes[..i.len()].to_vec()))
}

/// The bytes of a form with an EVEX prefix, or `None` if it does not have these fields.
pub fn evex(code: Code, w: bool, f: Fields) -> Option<(Instruction, Vec<u8>)> {
    let p = place(code);
    let bit = |v: u8, n: u8| !v >> n & 1;
    let (x, b) = match f.rm {
        Rm::Reg(n) => (bit(n, 4), bit(n, 3)),
        Rm::Mem => (1, 1),
        Rm::Index(n) => (bit(n, 3), 1),
    };
    let r = if p.group.is_some() { 0 } else { f.reg };
    let high = if let Rm::Index(n) = f.rm { n } else { f.v };
    let mut out = vec![
        0x62,
        bit(r, 3) << 7 | x << 6 | b << 5 | bit(r, 4) << 4 | p.map,
        (w as u8) << 7 | (!f.v & 15) << 3 | 4 | p.prefix,
        (f.z as u8) << 7 | f.l.unwrap_or(p.l) << 5 | (f.b as u8) << 4 | bit(high, 4) << 3 | f.k,
    ];
    ending(&p, &f, &mut out);
    decoded(out)
}

/// `evex` for this code and no other one, with the second source only if there is one.
pub fn form(code: Code, f: Fields) -> Option<(Instruction, Vec<u8>)> {
    let w = code.op_code().w() == 1;
    [f, Fields { v: 0, ..f }].into_iter().find_map(|f| evex(code, w, f).filter(|(i, _)| i.code() == code))
}

/// The same place in the tables with a VEX prefix.
pub fn vex(code: Code, w: bool, f: Fields) -> Option<(Instruction, Vec<u8>)> {
    let p = place(code);
    if p.map > 3 {
        return None;
    }
    let bit = |v: u8, n: u8| !v >> n & 1;
    let b = if let Rm::Reg(n) = f.rm { bit(n, 3) } else { 1 };
    let r = if p.group.is_some() { 0 } else { f.reg };
    let mut out = vec![
        0xc4,
        bit(r, 3) << 7 | 0x40 | b << 5 | p.map,
        (w as u8) << 7 | (!f.v & 15) << 3 | (f.l.unwrap_or(p.l) & 1) << 2 | p.prefix,
    ];
    ending(&p, &f, &mut out);
    decoded(out)
}

pub fn codes() -> impl Iterator<Item = Code> {
    Code::values().filter(|c| {
        c.op_code().encoding() == EncodingKind::EVEX
            && !c
                .cpuid_features()
                .iter()
                .any(|f| matches!(f, F::AVX512ER | F::AVX512PF | F::AVX512_4FMAPS | F::AVX512_4VNNIW))
    })
}

pub fn slot(n: u8) -> usize {
    if n < 16 {
        n as usize
    } else {
        (n - 16 + reg::V16) as usize
    }
}

pub fn zmm(r: &Regs, n: u8) -> [u8; 64] {
    let v = r.zmm(slot(n));
    let mut b = [0; 64];
    b[..32].copy_from_slice(v[0].bytes());
    b[32..].copy_from_slice(v[1].bytes());
    b
}

pub fn set_zmm(r: &mut Regs, n: u8, b: &[u8; 64]) {
    let mut v = [V::default(); 2];
    v[0].bytes_mut().copy_from_slice(&b[..32]);
    v[1].bytes_mut().copy_from_slice(&b[32..]);
    r.set_zmm(slot(n), v)
}

pub fn k(r: &Regs, n: u8) -> u64 {
    r.r[(reg::K0 + n) as usize]
}

pub fn set_k(r: &mut Regs, n: u8, v: u64) {
    r.r[(reg::K0 + n) as usize] = v
}

pub fn regs(r: &mut Rng) -> Regs {
    let mut g = Regs { pc: CODE, mxcsr: 0x1f80, ..Regs::default() };
    (0..16).for_each(|i| g.r[i] = r.next());
    g.r[reg::RDI as usize] = DATA + 0x400;
    (0..32).for_each(|n| set_zmm(&mut g, n, &r.vector()));
    (0..8).for_each(|n| set_k(&mut g, n, r.next()));
    g
}

pub struct Machine {
    pub c: Box<Cpu>,
    at: u64,
}

impl Machine {
    pub fn new() -> Machine {
        let mut m = Mem::new();
        m.map_zero(CODE, 0x10_0000, R | W | X);
        m.map_zero(DATA, END - DATA, R | W);
        let mut c = Cpu::new(m);
        c.profile.avx512 = true;
        Machine { c, at: 0 }
    }

    /// Runs one instruction with these registers.
    pub fn run(&mut self, bytes: &[u8], g: &Regs) -> Result<Regs, Fault> {
        self.at = (self.at + 16) % 0xf_fff0;
        self.c.poke(CODE + self.at, bytes);
        self.c.regs = g.clone();
        self.c.regs.pc = CODE + self.at;
        let end = self.c.icount + 1;
        match self.c.run(end) {
            Exit::Fault(f) => Err(f),
            Exit::Limit => {
                let mut r = self.c.regs.normal();
                assert_eq!(r.pc, CODE + self.at + bytes.len() as u64);
                r.pc = g.pc;
                Ok(r)
            }
            e => panic!("{e:?}"),
        }
    }

    pub fn data(&self, at: u64) -> [u8; 64] {
        let mut b = [0; 64];
        self.c.peek(at, &mut b);
        b
    }
}
