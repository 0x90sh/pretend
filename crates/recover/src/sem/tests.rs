//! Random instructions on random values: the operations have to do what one step of the engine does.

use super::run::{give, slot, take};
use super::*;
use iced_x86::{
    Encoder, EncodingKind, FlowControl, Formatter, MandatoryPrefix as Prefix, NasmFormatter, OpCodeTableKind as Table,
};
use pretend_core::cpu::{mask, reg, DF, F80};
use pretend_core::mem::{R, W, X};
use pretend_core::{Cpu, Exit, Mem as Pages, V};
use pretend_ssa::check::check;
use pretend_ssa::eval::{self, bytes, from_bytes, Left, Outside, W as Wide};
use pretend_ssa::{Control, End, Func, Order, Part, Round, Spot, Turn, ENTRY};
use std::collections::BTreeMap;
use std::sync::LazyLock;

const CODE: u64 = 0x7a31_0000;
const DATA: u64 = 0x2_0000;
const SIZE: usize = 0x3000;
const BASES: [u64; 2] = [0x40, 0x80];
const KEPT: [u8; 7] = [0, 2, 4, 6, 7, 10, 11];

struct Rng(u64);

/// What the random instructions are mostly about.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    All,
    Vector,
    X87,
    Wide,
}

/// Numbers at the borders of what an operation can do: zeros, infinities, NaNs with a content,
/// denormals, halves and the limits of integers.
const SINGLE: [u32; 24] = [
    0,
    0x8000_0000,
    0x3f80_0000,
    0xbf80_0000,
    0x7f80_0000,
    0xff80_0000,
    0x7fc0_0000,
    0xffc1_2345,
    0x7f81_2345,
    1,
    0x807f_ffff,
    0x4f00_0000,
    0xcf00_0000,
    0x4eff_ffff,
    0x5f00_0000,
    0xdf00_0000,
    0x3f00_0000,
    0x3fc0_0000,
    0x4020_0000,
    0xbfc0_0000,
    0x7f7f_ffff,
    0x0080_0000,
    0x4f80_0000,
    0x3eff_ffff,
];
const DOUBLE: [u64; 24] = [
    0,
    1 << 63,
    0x3ff0_0000_0000_0000,
    0xbff0_0000_0000_0000,
    0x7ff0_0000_0000_0000,
    0xfff0_0000_0000_0000,
    0x7ff8_0000_0000_0000,
    0xfff8_0000_1234_5678,
    0x7ff0_0000_1234_5678,
    1,
    0x800f_ffff_ffff_ffff,
    0x41e0_0000_0000_0000,
    0xc1e0_0000_0000_0000,
    0x41df_ffff_ffc0_0000,
    0x43e0_0000_0000_0000,
    0xc3e0_0000_0000_0000,
    0x3fe0_0000_0000_0000,
    0x3ff8_0000_0000_0000,
    0x4004_0000_0000_0000,
    0xc1e0_0000_0010_0000,
    0x7fef_ffff_ffff_ffff,
    0x0010_0000_0000_0000,
    0x47ef_ffff_f000_0000,
    0x3690_0000_0000_0000,
];

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pointer(&mut self) -> u64 {
        DATA + 0x800 + self.below(SIZE as u64 - 0x1000)
    }

    fn value(&mut self) -> u64 {
        match self.below(10) {
            0..=3 => self.pointer(),
            4 => 0,
            5 => self.below(130),
            6 => self.below(130).wrapping_neg(),
            7 => [i64::MAX as u64, i64::MIN as u64, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x7fff, 0x8080]
                [self.below(7) as usize],
            _ => self.next(),
        }
    }

    fn number(&mut self) -> u64 {
        match self.below(6) {
            0 | 1 => DOUBLE[self.below(24) as usize],
            2 | 3 => SINGLE[self.below(24) as usize] as u64 | (SINGLE[self.below(24) as usize] as u64) << 32,
            4 => ((self.next() as i32 >> self.below(30)) as f64 / 8.0).to_bits(),
            _ => {
                let mut one = || ((self.next() as i32 >> self.below(30)) as f32 / 8.0).to_bits() as u64;
                one() | one() << 32
            }
        }
    }

    fn mxcsr(&mut self) -> u32 {
        let flush = if self.below(8) == 0 { [0x40, 0x8000, 0x8040][self.below(3) as usize] } else { 0 };
        0x1f80 | (self.below(4) as u32) << 13 | flush
    }

    fn control(&mut self) -> u16 {
        [0x37f, 0x27f, 0x7f][self.below(3) as usize] | (self.below(4) as u16) << 10
    }

    /// A valid number for an x87 register.
    fn extended(&mut self) -> F80 {
        let (se, m) = match self.below(8) {
            0 => {
                let quiet = 0xe000_1234_0000_0000;
                [(0, 0), (0x8000, 0), (0x7fff, 1 << 63), (0xffff, 1 << 63), (0x7fff, 3 << 62), (0xffff, quiet)]
                    [self.below(6) as usize]
            }
            1 => {
                let signaling = 0xa000_0000_0000_1234;
                let below = (0x8000, u64::MAX >> 1);
                [(0x7fff, signaling), (0, 1), below, (1, 1 << 63), (0x3fff + 63, 1 << 63), (0x7ffe, u64::MAX)]
                    [self.below(6) as usize]
            }
            2 => (0x3fff, 1 << 63),
            3 => ((self.below(2) << 15) as u16 | (0x3fff - 70 + self.below(150)) as u16, self.next() | 1 << 63),
            4 => (0x3fff + self.below(40) as u16, (self.next() | 1 << 63) & !0u64 << (24 + self.below(39))),
            _ => (
                (self.below(2) << 15) as u16 | (0x3fff - 3 + self.below(20)) as u16,
                (self.next() | 1 << 63) & !0 << 48,
            ),
        };
        F80 { m, se, ..Default::default() }
    }

    fn x87(&mut self) -> Vec<u8> {
        let how = self.next() as u8;
        if self.below(5) > 0 {
            let mut c = vec![0xd8 | self.below(8) as u8, if self.below(5) < 3 { how | 0xc0 } else { how }];
            c.extend(self.next().to_le_bytes());
            c.extend(self.next().to_le_bytes());
            c.truncate(15);
            return c;
        }
        // the conditions after a comparison, as programs read them
        let mut c = match self.below(4) {
            0 => vec![0xd9, [0xe4, 0xe5][self.below(2) as usize]],
            n => vec![[0xd8, 0xdd][n as usize & 1], [0xd0, 0xd8, 0xe0, 0xe9][self.below(4) as usize]],
        };
        c.extend([0xdf, 0xe0]);
        let mask = [0x41, 0x05, 0x44, 0x45, 0x01, 0x40, 0x04][self.below(7) as usize];
        match self.below(4) {
            0 => c.push(0x9e),
            1 => c.extend([0xf6, 0xc4, mask]),
            2 => c.extend([0x80, 0xe4, mask, 0x80, 0xfc, mask & [0x40, 0x01, 0x05][self.below(3) as usize]]),
            _ => c.extend([0x66, 0xa9, 0, mask]),
        }
        c
    }

    /// An instruction of AVX-512 from the tables of the decoder, with random fields.
    fn wide(&mut self) -> Vec<u8> {
        let code = WIDE[self.below(WIDE.len() as u64) as usize];
        let o = code.op_code();
        let map = match o.table() {
            Table::T0F => 1,
            Table::T0F38 => 2,
            Table::T0F3A => 3,
            Table::MAP5 => 5,
            _ => 6,
        };
        let prefix = match o.mandatory_prefix() {
            Prefix::P66 => 1,
            Prefix::PF3 => 2,
            Prefix::PF2 => 3,
            _ => 0,
        };
        let (w, l) = ((o.w() as u8) << 7, o.l() as u8);
        let any = self.next().to_le_bytes();
        let first = if self.below(2) == 0 { 0xf0 } else { any[0] & 0xf0 };
        let v = if self.below(2) == 0 && o.op_count() < 4 { 0x78 } else { any[1] & 0x78 };
        let mut c = if o.encoding() == EncodingKind::VEX {
            vec![0xc4, first | 0x60 | map, w | v | l << 2 | prefix]
        } else {
            let round = self.below(4) == 0;
            let l = if round { any[2] >> 6 & 3 } else { l };
            let k = if self.below(3) == 0 { 0 } else { any[3] & 0x87 };
            let high = if v == 0x78 { 8 } else { any[2] & 8 };
            vec![0x62, first | map, w | v | 4 | prefix, k | l << 5 | (round as u8) << 4 | high]
        };
        let group = u8::try_from(o.group_index()).ok();
        let how = [0xc0, 0xc0, 0xc0, 0x80, 0x80, 0x40][self.below(6) as usize];
        c.extend([o.op_code() as u8, how | group.unwrap_or(any[4]) << 3 & 0x38 | any[5] & 7]);
        c.extend(self.next().to_le_bytes());
        c
    }

    fn insn(&mut self, kind: Kind) -> Vec<u8> {
        let mut c = vec![];
        if kind == Kind::Wide && self.below(10) > 0 {
            return self.wide();
        }
        if kind == Kind::X87 && self.below(8) > 0 {
            return self.x87();
        }
        if matches!(kind, Kind::Vector | Kind::Wide) && self.below(8) > 0 {
            let how = [0x66, 0xf3, 0xf2, 0][self.below(4) as usize];
            let map = self.below(6);
            let op = match (map, self.below(8)) {
                (0..=2, 0..=2) => 0x50 + self.below(16) as u8,
                (0..=2, 3) => [0x10, 0x28][self.below(2) as usize] + self.below(8) as u8,
                (0..=2, 4) => [0x60, 0x70, 0xc0][self.below(3) as usize] + self.below(16) as u8,
                (0..=2, _) => 0xc2 + self.below(0x3e) as u8,
                (3 | 4, 0..=3) => self.below(0x40) as u8,
                (5, 0..=5) => self.below(0x23) as u8,
                _ => self.next() as u8,
            };
            if self.below(2) == 0 {
                if how != 0 {
                    c.push(how)
                }
                if self.below(3) == 0 {
                    c.push(0x40 | self.below(16) as u8)
                }
                c.push(0x0f);
                match map {
                    0..=2 => {}
                    3 | 4 => c.push(0x38),
                    _ => c.push(0x3a),
                }
            } else {
                let p = [1, 2, 3, 0][[0x66, 0xf3, 0xf2, 0].iter().position(|h| *h == how).unwrap()];
                c.extend([
                    0xc4,
                    self.next() as u8 & 0x60 | 0x80 | [1, 1, 1, 2, 2, 3][map as usize],
                    self.next() as u8 & !3 | p,
                ])
            }
            c.push(op);
            c.extend(self.next().to_le_bytes());
            c.extend(self.next().to_le_bytes());
            c.truncate(15);
            return c;
        }
        let kind = self.below(20);
        if kind < 16 {
            for (p, n) in [(0x67u8, 40), (0x64, 40), (0x65, 40), (0xf0, 25), (0x66, 6), (0xf3, 9), (0xf2, 12)] {
                if self.below(n) == 0 {
                    c.push(p)
                }
            }
            if self.below(2) == 0 {
                c.push(0x40 | self.below(16) as u8)
            }
            match kind {
                0..=8 => {}
                9..=12 => c.push(0x0f),
                13 | 14 => c.extend([0x0f, 0x38]),
                _ => c.extend([0x0f, 0x3a]),
            }
        } else if kind == 16 {
            c.extend([0xc5, self.next() as u8])
        } else {
            c.extend([0xc4, self.next() as u8 & 0xe0 | 1 + self.below(3) as u8, self.next() as u8])
        }
        c.extend(self.next().to_le_bytes());
        c.extend(self.next().to_le_bytes());
        c.truncate(15);
        c
    }
}

static WIDE: LazyLock<Vec<Code>> = LazyLock::new(|| {
    use iced_x86::CpuidFeature::*;
    let other =
        |c: &Code| c.cpuid_features().iter().any(|f| matches!(f, AVX512ER | AVX512PF | AVX512_4FMAPS | AVX512_4VNNIW));
    let masks =
        |c: &Code| (0..c.op_code().op_count()).any(|n| format!("{:?}", c.op_code().op_kind(n)).starts_with("k_"));
    let fits = |c: &Code| match c.op_code().encoding() {
        EncodingKind::EVEX => !other(c),
        EncodingKind::VEX => masks(c),
        _ => false,
    };
    Code::values().filter(fits).collect()
});

/// Registers of a function that starts in the middle of a program.
struct State {
    r: [Val; 16],
    v: [Val; 32],
    k: [Val; 8],
    full: Ty,
    f: [Val; 12],
    mxcsr: Val,
    control: Val,
    st: [Val; 8],
    top: Option<u8>,
    in_use: (u8, u8),
    status: [Val; 4],
    /// Memory as it was, while nothing wrote to it.
    fixed: Option<Vec<u8>>,
}

impl State {
    fn new() -> State {
        State {
            r: [Val::NONE; 16],
            v: [Val::NONE; 32],
            k: [Val::NONE; 8],
            full: Ty::V256,
            f: [Val::NONE; 12],
            mxcsr: Val::NONE,
            control: Val::NONE,
            st: [Val::NONE; 8],
            top: None,
            in_use: (0, 0),
            status: [Val::NONE; 4],
            fixed: None,
        }
    }
}

impl Place for State {
    fn reg(&mut self, _: &mut Build, r: u8) -> Val {
        self.r[r as usize]
    }
    fn set_reg(&mut self, b: &mut Build, r: u8, v: Val) {
        assert_eq!(b.f.ty(v), b.f.word());
        self.r[r as usize] = v
    }
    fn vec(&mut self, _: &mut Build, r: u8) -> Val {
        self.v[r as usize]
    }
    fn set_vec(&mut self, b: &mut Build, r: u8, v: Val) {
        assert_eq!(b.f.ty(v), self.full);
        self.v[r as usize] = v
    }
    fn full(&self) -> Ty {
        self.full
    }
    fn mask(&mut self, _: &mut Build, k: u8) -> Option<Val> {
        Some(self.k[k as usize]).filter(|v| *v != Val::NONE)
    }
    fn set_mask(&mut self, b: &mut Build, k: u8, v: Val) {
        assert_eq!(b.f.ty(v), Ty::I64);
        self.k[k as usize] = v
    }
    fn flag(&mut self, _: &mut Build, bit: u8) -> Val {
        self.f[bit as usize]
    }
    fn set_flag(&mut self, b: &mut Build, bit: u8, v: Val) {
        assert_eq!(b.f.ty(v), Ty::I1);
        self.f[bit as usize] = v
    }
    fn load(&mut self, b: &mut Build, m: Mem, ty: Ty, at: Val) -> Val {
        if let (Some(all), Some(k)) = (&self.fixed, b.f.con(at)) {
            let from = (k + base(m)).wrapping_sub(DATA) as usize;
            if let Some(some) = from.checked_add(ty.bytes() as usize).and_then(|to| all.get(from..to)) {
                let mut v = [0; 64];
                v[..some.len()].copy_from_slice(some);
                return parts::constant(b, ty, v);
            }
        }
        b.load(m, ty, at)
    }
    fn store(&mut self, b: &mut Build, m: Mem, at: Val, v: Val) {
        self.fixed = None;
        b.store(m, at, v);
    }
    fn store_mask(&mut self, b: &mut Build, m: Mem, lane: Ty, at: Val, mask: Val, v: Val) {
        self.fixed = None;
        b.add(Op::StoreMask(m, lane), b.f.ty(v), &[at, mask, v]);
    }
    fn mxcsr(&mut self, _: &mut Build) -> Option<Val> {
        Some(self.mxcsr).filter(|v| *v != Val::NONE)
    }
    fn set_mxcsr(&mut self, b: &mut Build, v: Val) {
        assert_eq!(b.f.ty(v), Ty::I32);
        let n = Native::mxcsr(b.from, v);
        self.native(b, n, &[]);
        self.mxcsr = v
    }
    fn top(&self) -> Option<u8> {
        self.top
    }
    fn set_top(&mut self, top: Option<u8>) {
        self.top = top.filter(|_| self.control != Val::NONE)
    }
    fn st(&mut self, _: &mut Build, r: u8) -> Val {
        self.st[r as usize]
    }
    fn set_st(&mut self, b: &mut Build, r: u8, v: Val) {
        assert_eq!(b.f.ty(v), Ty::F80);
        self.st[r as usize] = v
    }
    fn in_use(&self) -> (u8, u8) {
        self.in_use
    }
    fn set_in_use(&mut self, full: u8, empty: u8) {
        self.in_use = (full, empty)
    }
    fn status(&mut self, _: &mut Build, n: u8) -> Val {
        self.status[n as usize]
    }
    fn set_status(&mut self, b: &mut Build, n: u8, v: Val) {
        assert_eq!(b.f.ty(v), Ty::I1);
        self.status[n as usize] = v
    }
    fn control(&mut self, _: &mut Build) -> Option<Val> {
        Some(self.control).filter(|v| *v != Val::NONE)
    }
    fn set_control(&mut self, b: &mut Build, v: Val) {
        assert_eq!(b.f.ty(v), Ty::I16);
        let n = Native::control(b.from, v);
        self.native(b, n, &[]);
        self.control = v
    }
    fn native(&mut self, b: &mut Build, n: Native, memory: &[Touch]) -> Val {
        assert!(!n.effects.writes || !memory.is_empty() || n.effects == pretend_ssa::Effects::ALL || n.code.len() > 1);
        if n.effects.writes || n.effects.state {
            self.fixed = None
        }
        b.f.natives.push(n);
        b.effect(Op::Native(b.f.natives.len() as u32 - 1))
    }
}

fn base(m: Mem) -> u64 {
    match m.space {
        Space::Flat => 0,
        Space::Fs => BASES[0],
        Space::Gs => BASES[1],
    }
}

/// A second processor, in which only the kept instructions run.
struct Twin<'a> {
    c: &'a mut Cpu,
    sp: u64,
    rng: Rng,
}

impl Twin<'_> {
    fn base(&self, m: Mem) -> u64 {
        match m.space {
            Space::Flat => 0,
            Space::Fs => self.c.regs.r[reg::FSB as usize],
            Space::Gs => self.c.regs.r[reg::GSB as usize],
        }
    }
}

impl Outside for Twin<'_> {
    fn stack(&self) -> u64 {
        self.sp
    }
    fn control(&self) -> Control {
        Control { cw: self.c.regs.x87.cw, mxcsr: self.c.regs.mxcsr }
    }
    fn load(&mut self, m: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        let at = at.wrapping_add(self.base(m));
        self.c.read(at, to).map_err(|e| format!("load at {at:#x}: {e:?}"))
    }
    fn store(&mut self, m: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        let at = at.wrapping_add(self.base(m));
        self.c.write(at, from).map_err(|e| format!("store at {at:#x}: {e:?}"))
    }
    fn call(&mut self, _: &Func, _: &pretend_ssa::Call, _: &[Wide]) -> Result<Vec<Wide>, String> {
        Err("a call".into())
    }

    fn native(&mut self, f: &Func, n: &Native, args: &[Wide]) -> Result<Vec<Wide>, String> {
        use pretend_ssa::Place as At;
        if n.ins == [At::Fixed(Spot::Mxcsr)] {
            self.c.regs.mxcsr = args[0][0] as u32 & 0xffff;
            return Ok(vec![]);
        }
        if n.ins == [At::Fixed(Spot::Control)] {
            self.c.regs.x87.cw = args[0][0] as u16 & 0x1f3f | 0x40;
            return Ok(vec![]);
        }
        let mut i = Decoder::with_ip(f.bits, &n.code, n.at, DecoderOptions::NONE).decode();
        let c = &mut *self.c;
        let mut code = n.code.clone();
        // everything that is not listed gets a random value, and has to keep it
        let limit = mask(f.bits as u8 / 8);
        (0..16).for_each(|r| c.regs.r[r] = self.rng.next() & limit);
        (0..32).for_each(|r| c.regs.v[slot(r)] = V(std::array::from_fn(|_| self.rng.next())));
        if c.profile.avx512 {
            (0..32).for_each(|r| c.regs.high.set(slot(r), V(std::array::from_fn(|_| self.rng.next()))));
            (0..8).for_each(|k| c.regs.r[(reg::K0 + k) as usize] = self.rng.next())
        }
        c.regs.set_arith(self.rng.next());
        if n.ins.iter().chain(n.outs.iter().map(|o| &o.0)).any(|p| matches!(p, At::Fixed(Spot::St(_)))) {
            c.regs.x87.top = 0
        }
        for (at, w) in n.ins.iter().zip(args) {
            give(&mut c.regs, &i, *at, &bytes(w))
        }
        if let Some(k) = n.ins.iter().position(|p| matches!(p, At::Address(_))) {
            let named = |r: u8| {
                (0..i.op_count()).any(|n| {
                    i.op_kind(n) == OpKind::Register && i.op_register(n).is_gpr() && number(i.op_register(n)) == r
                }) || n.ins.iter().chain(n.outs.iter().map(|o| &o.0)).any(|p| *p == At::Fixed(Spot::Reg(r)))
            };
            let free = [3, 1, 6, 7, 2, 0, 5].into_iter().find(|r| !named(*r)).unwrap();
            i.set_memory_base(Cx::named(free, f.word()));
            if !i.is_vsib() {
                i.set_memory_index(Register::None)
            }
            i.set_memory_displacement64(0);
            i.set_memory_displ_size(0);
            c.regs.r[free as usize] = args[k][0];
            let mut e = Encoder::new(f.bits);
            e.encode(&i, n.at).map_err(|e| e.to_string())?;
            code = e.take_buffer()
        }
        // the numbers on the stack are values, not registers of this processor
        let stack = n.ins.iter().chain(n.outs.iter().map(|o| &o.0));
        let own = stack.clone().any(|p| matches!(p, At::Fixed(Spot::St(_)))).then(|| c.regs.x87.clone());
        if own.is_some() {
            c.regs.x87.used = (0..8).filter(|r| n.ins.contains(&At::Fixed(Spot::St(*r)))).map(|r| 1 << r).sum();
            c.regs.x87.sw = 0;
        }
        let before = c.regs.clone();
        c.poke(n.at, &code);
        c.regs.pc = n.at;
        let r = c.run(c.icount + 1);
        if r != Exit::Limit {
            return Err(format!("{:02x?} ends with {r:?}", code));
        }
        let out = |s: Spot| {
            n.outs.iter().any(|o| match o.0 {
                At::Operand(k) => {
                    let r = i.op_register(k as u32);
                    s == if r.is_gpr() { Spot::Reg(number(r)) } else { Spot::Vec(r.number() as u8) }
                }
                At::Fixed(p) => p == s,
                _ => false,
            })
        };
        for r in 0..16u8 {
            if !out(Spot::Reg(r)) && before.r[r as usize] != c.regs.r[r as usize] {
                return Err(format!("{:02x?} changes register {r}, which is not listed", code));
            }
        }
        for r in (0..32).filter(|r| !out(Spot::Vec(*r))) {
            if before.zmm(slot(r as usize)) != c.regs.zmm(slot(r as usize)) {
                return Err(format!("{:02x?} changes vector {r}, which is not listed", code));
            }
        }
        for k in (0..8).filter(|k| !n.outs.iter().any(|o| o.0 == At::Fixed(Spot::Mask(*k)))) {
            if before.r[(reg::K0 + k) as usize] != c.regs.r[(reg::K0 + k) as usize] {
                return Err(format!("{:02x?} changes mask {k}, which is not listed", code));
            }
        }
        if !out(Spot::Flags) && before.arith() != c.regs.arith() {
            return Err(format!("{:02x?} changes flags, which are not listed", code));
        }
        let all = n.outs.iter().map(|(at, ty)| from_bytes(&take(&c.regs, &i, *at, *ty))).collect();
        if let Some(own) = own {
            c.regs.x87 = own
        }
        Ok(all)
    }
}

fn machine(bits: u32, memory: &[u8]) -> Box<Cpu> {
    let mut m = Pages::new();
    m.map_zero(CODE, 0x1000, R | W | X);
    m.map_zero(DATA, SIZE as u64, R | W);
    let mut c = Cpu::new(m);
    c.regs.bits = bits;
    c.regs.seg = [0x2b, if bits == 64 { 0x33 } else { 0x23 }, 0x2b, 0x2b, 0x53, 0x2b];
    c.regs.r[reg::FSB as usize] = BASES[0];
    c.regs.r[reg::GSB as usize] = BASES[1];
    c.poke(DATA, memory);
    c
}

fn restore(c: &mut Cpu, memory: &[u8], now: &mut [u8]) {
    c.peek(DATA, now);
    if now != memory {
        c.poke(DATA, memory);
    }
}

fn shown(bits: u32, code: &[u8]) -> String {
    let mut all = String::new();
    let mut f = NasmFormatter::new();
    for i in &mut Decoder::with_ip(bits, code, CODE, DecoderOptions::NONE) {
        f.format(&i, &mut all);
        all += "; "
    }
    all
}

/// Makes the memory operand of the first instruction likely to exist.
fn aim(rng: &mut Rng, bits: u32, code: &mut [u8], at: u64, regs: Option<&mut [u64]>) {
    let mut d = Decoder::with_ip(bits, code, at, DecoderOptions::NONE);
    let i = d.decode();
    if i.is_invalid() || !(0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory) {
        return;
    }
    let o = d.get_constant_offsets(&i);
    let bare = i.memory_base() == Register::None || i.is_ip_rel_memory_operand();
    if o.displacement_size() == 4 {
        let v = if i.is_ip_rel_memory_operand() {
            rng.pointer().wrapping_sub(i.next_ip())
        } else if bare {
            rng.pointer()
        } else {
            rng.below(256).wrapping_sub(128)
        };
        let from = o.displacement_offset();
        code[from..from + 4].copy_from_slice(&(v as u32).to_le_bytes())
    }
    let i = Decoder::with_ip(bits, code, at, DecoderOptions::NONE).decode();
    let (b, x) = (i.memory_base(), i.memory_index());
    if let Some(regs) = regs {
        if bare || b == x || !b.is_gpr() || x != Register::None && !x.is_gpr() {
            return;
        }
        let index = if x == Register::None {
            0
        } else {
            let n = number(x) as usize;
            if rng.below(3) > 0 {
                regs[n] = rng.below(100)
            }
            regs[n].wrapping_mul(i.memory_index_scale() as u64)
        };
        let mut to = rng.pointer();
        if rng.below(2) == 0 {
            to &= !63
        }
        regs[number(b) as usize] = to.wrapping_sub(i.memory_displacement64()).wrapping_sub(index)
    }
}

struct Report {
    done: BTreeMap<String, u32>,
    left: BTreeMap<String, u32>,
    native: BTreeMap<String, u32>,
    bad: Vec<String>,
    steps: u64,
    kept: u64,
}

/// What a register adds to an address.
fn address(r: &pretend_core::Regs, name: Register) -> u64 {
    match name {
        Register::FS => BASES[0],
        Register::GS => BASES[1],
        name if name.is_segment_register() => 0,
        name => r.r[number(name) as usize] & mask(name.size() as u8),
    }
}

/// Whether an instruction writes registers of the unit that the kept instructions do not have.
fn shows_x87(m: M) -> bool {
    use M::*;
    matches!(
        m,
        Fnstenv | Fnsave | Fxsave | Fxsave64 | Fldenv | Xsave | Xsave64 | Xsavec | Xsavec64 | Xsaveopt | Xsaveopt64
    )
}

/// Whether the results of the instruction are the same in every run.
fn is_steady(m: M) -> bool {
    !matches!(m, M::Rdtsc | M::Rdtscp | M::Rdrand | M::Rdseed | M::Pause)
}

fn one_program(rng: &mut Rng, bits: u32, kind: Kind, c: &mut Cpu, twin: &mut Cpu, memory: &[u8], out: &mut Report) {
    let limit = mask(bits as u8 / 8);
    let clean = c.regs.clone();
    let count = if bits == 64 { 16 } else { 8 };
    (0..count).for_each(|r| c.regs.r[r] = rng.value() & limit);
    c.regs.r[4] = rng.pointer() & !15 | 8;
    let mut top = None;
    if kind == Kind::X87 {
        let deep = rng.below(9) as u8;
        let x = &mut c.regs.x87;
        x.cw = rng.control();
        x.top = rng.below(8) as u8;
        (0..deep).for_each(|n| {
            let r = x.top + n & 7;
            x.st[r as usize] = rng.extended();
            x.used |= 1 << r
        });
        x.sw = [0u16, 0x100, 0x4000, 0x500][rng.below(4) as usize];
        top = Some(x.top)
    }
    let special = kind != Kind::All || rng.below(4) == 0;
    let (vecs, masks) = if kind == Kind::Wide { (if bits == 64 { 32 } else { 8 }, 8) } else { (count, 0) };
    if special {
        c.regs.mxcsr = rng.mxcsr()
    }
    for r in 0..vecs {
        let mut some = || match rng.below(6) {
            _ if special && rng.below(4) > 0 => V(std::array::from_fn(|_| rng.number())),
            0 => V([0; 4]),
            1 => V([u64::MAX; 4]),
            2 => V(std::array::from_fn(|_| (rng.below(1000) as f64 / 8.0).to_bits())),
            _ => V(std::array::from_fn(|_| rng.next())),
        };
        let all = [some(), some()];
        c.regs.v[slot(r)] = all[0];
        if kind == Kind::Wide {
            c.regs.high.set(slot(r), all[1])
        }
    }
    for k in 0..masks {
        let v = [0, u64::MAX, 1, 0xff, rng.next(), rng.next(), rng.next() & rng.next()][rng.below(7) as usize];
        c.regs.r[reg::K0 as usize + k] = v
    }
    c.regs.set_arith(rng.next());
    c.regs.fx = 0x202 | if rng.below(4) == 0 { DF } else { 0 };
    let mut code: Vec<u8> = vec![];
    let mut start = c.regs.clone();
    let most = 1 + rng.below(if kind == Kind::X87 { 7 } else { 5 });
    let (mut n, mut names, mut raised) = (0, vec![], 0);
    // what the notes take for granted did not hold
    let (mut far, mut loose, mut down, mut turned) = (false, false, false, c.regs.x87.cw >> 10 & 3 != 0);
    c.regs.pc = CODE;
    let mut rest = vec![];
    for _ in 0..40 {
        let at = CODE + code.len() as u64;
        // a sequence of instructions is shorter than one with random bytes behind it
        let mut some = if rest.is_empty() { rng.insn(kind) } else { std::mem::take(&mut rest) };
        let follows = kind == Kind::X87 && some.len() <= 10;
        aim(rng, bits, &mut some, at, if n == 0 { Some(&mut c.regs.r[..count]) } else { None });
        if n == 0 {
            (0..count).for_each(|r| c.regs.r[r] &= limit)
        }
        let i = Decoder::with_ip(bits, &some, at, DecoderOptions::NONE).decode();
        if i.is_invalid() || !is_steady(i.mnemonic()) || kind == Kind::X87 && shows_x87(i.mnemonic()) {
            continue;
        }
        let mmx = (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Register && i.op_register(n).is_mm());
        let mmx = kind == Kind::X87 && mmx;
        if mmx && n > 0 {
            continue;
        }
        if follows {
            rest = some.split_off(i.len())
        }
        some.truncate(i.len());
        c.poke(at, &some);
        let before = c.regs.clone();
        let r = c.run(c.icount + 1);
        // a register that holds nothing or is taken already
        let empty = c.regs.x87.used >> c.regs.x87.top & 1 == 0;
        let x = &c.regs.x87;
        let v = &x.st[x.top as usize & 7];
        let odd = match i.mnemonic() {
            _ if x.sw & 0x40 != 0 => true,
            M::Fxam => empty,
            M::Fstpnce => before.x87.used >> before.x87.top & 1 == 0,
            // the encodings that no processor writes
            M::Fld => (v.se & 0x7fff == 0) == (v.m >> 63 == 1) && (v.se & 0x7fff, v.m) != (0, 0),
            M::Fldcw => {
                x.cw & 0x7f != 0x7f || x.cw >> 8 & 3 == 1 || {
                    let at = i.virtual_address(0, 0, |r, _, _| Some(address(&before, r)));
                    let mut w = [0; 2];
                    c.peek(at.unwrap_or(0), &mut w);
                    u16::from_le_bytes(w) != x.cw
                }
            }
            // a signaling NaN in memory becomes a quiet one before the operation
            M::Fadd | M::Fmul | M::Fsub | M::Fsubr | M::Fdiv | M::Fdivr => {
                i.op0_kind() == OpKind::Memory && v.se & 0x7fff == 0x7fff && v.m << 1 != 0
            }
            _ => false,
        };
        let misused = kind == Kind::X87 && odd;
        if r != Exit::Limit || misused {
            // these may have written something before
            let partial = i.op0_kind() == OpKind::Memory && (misused || kind == Kind::Wide)
                || i.is_string_instruction()
                || matches!(i.mnemonic(), M::Enter | M::Pushad | M::Pusha | M::Call);
            c.regs = before;
            if partial {
                c.regs = clean;
                return;
            }
            continue;
        }
        let start_of = before.clone();
        if n == 0 {
            start = before
        }
        c.regs.fx = c.regs.fx & DF | 0x202;
        code.extend(some);
        names.push(i.mnemonic());
        n += 1;
        raised |= c.regs.x87.sw as u32 | c.regs.mxcsr;
        far |= matches!(i.mnemonic(), M::Fptan | M::Fsincos) && c.regs.x87.sw & 0x400 != 0;
        turned |= c.regs.x87.cw >> 10 & 3 != 0;
        down |= i.is_string_instruction() && start_of.fx & DF != 0;
        // no quotient, so the manual says nothing about the conditions
        let odd = |n: u8| {
            let v = &start_of.x87.st[(start_of.x87.top + n & 7) as usize];
            v.m == 0 || v.se & 0x7fff == 0x7fff
        };
        loose |= matches!(i.mnemonic(), M::Fprem | M::Fprem1) && (odd(0) || odd(1));
        if n == most || i.flow_control() != FlowControl::Next || mmx {
            break;
        }
    }
    let end = c.regs.clone();
    c.regs = clean;
    if n == 0 {
        return;
    }
    let mut f = Func::new(CODE, bits);
    let mut args = vec![];
    let mut list = vec![];
    let word = f.word();
    let how = rng.below(4);
    let known = |r: &mut Rng| how == 1 || how == 2 && r.below(2) == 0;
    let mut param = |f: &mut Func, at: Spot, ty: Ty, w: Wide| {
        args.push(w);
        list.push(Part { at, ty });
        f.new_param(ENTRY, ty)
    };
    let mut p = State { top, fixed: (how > 0).then(|| memory.to_vec()), ..State::new() };
    if kind == Kind::Wide {
        p.full = Ty::V512
    }
    for r in 0..count {
        let v = start.r[r];
        p.r[r] = if known(rng) {
            f.new_inst(Op::Con(v), word, &[], 0)
        } else if r == 4 && how != 0 && v & 15 == 8 {
            f.new_inst(Op::Stack(0), word, &[], 0)
        } else {
            param(&mut f, Spot::Reg(r as u8), word, eval::word(v))
        };
    }
    for r in 0..vecs {
        let all = whole(&start, r, p.full);
        p.v[r] = if known(rng) {
            f.wide.push(bytes(&all));
            f.new_inst(Op::Wide(f.wide.len() as u32 - 1), p.full, &[], 0)
        } else {
            param(&mut f, Spot::Vec(r as u8), p.full, all)
        }
    }
    for k in 0..masks {
        let v = start.r[reg::K0 as usize + k];
        p.k[k] = if known(rng) {
            f.new_inst(Op::Con(v), Ty::I64, &[], 0)
        } else {
            param(&mut f, Spot::Mask(k as u8), Ty::I64, eval::word(v))
        }
    }
    p.mxcsr = if known(rng) {
        f.new_inst(Op::Con(start.mxcsr as u64), Ty::I32, &[], 0)
    } else {
        param(&mut f, Spot::Mxcsr, Ty::I32, eval::word(start.mxcsr as u64))
    };
    if top.is_some() {
        p.in_use = (start.x87.used, !start.x87.used);
        p.control = if known(rng) {
            f.new_inst(Op::Con(start.x87.cw as u64), Ty::I16, &[], 0)
        } else {
            param(&mut f, Spot::Control, Ty::I16, eval::word(start.x87.cw as u64))
        };
        for (n, k) in [8, 9, 10, 14].into_iter().enumerate() {
            let v = eval::word(start.x87.sw as u64 >> k & 1);
            p.status[n] = param(&mut f, Spot::Stack(0x100 + n as i32), Ty::I1, v)
        }
        for (n, v) in start.x87.st.iter().enumerate() {
            let w = [v.m, v.se as u64, 0, 0, 0, 0, 0, 0];
            p.st[n] = if known(rng) {
                let op = f.constant(Ty::F80, &w);
                f.new_inst(op, Ty::F80, &[], 0)
            } else {
                param(&mut f, Spot::St(n as u8), Ty::F80, w)
            }
        }
    }
    let flags = start.eflags();
    for b in KEPT {
        let v = flags >> b & 1;
        p.f[b as usize] = if b == 10 || known(rng) {
            f.new_inst(Op::Con(v), Ty::I1, &[], 0)
        } else {
            param(&mut f, Spot::Stack(b as i32), Ty::I1, eval::word(v))
        }
    }
    // constants belong to the first block
    let first: Vec<Val> = (0..f.insts.len() as u32).map(Val).filter(|v| f.op(*v) != Op::Param).collect();
    f.block_mut(ENTRY).insts = first;
    let mut b = Build::new(&mut f, ENTRY);
    let (mut at, mut last) = (0, Next::On);
    for m in &names {
        assert_eq!(last, Next::On, "{}", shown(bits, &code));
        let (len, next) = step(&mut b, &mut p, CODE + at as u64, &code[at..]);
        if matches!(next, Next::Trap(BY_ZERO | TOO_LARGE)) {
            out.bad.push(format!("{} ends with {next:?}", shown(bits, &code)));
            return;
        }
        if matches!(next, Next::Trap(_) | Next::Unknown) {
            *out.left.entry(format!("{m:?} {next:?}")).or_default() += 1;
            return;
        }
        *out.done.entry(format!("{m:?}")).or_default() += 1;
        out.steps += 1;
        at += len;
        last = next
    }
    if at != code.len() {
        out.bad.push(format!("{} has {} bytes, not {at}", shown(bits, &code), code.len()));
        return;
    }
    let follow = b.word(CODE + at as u64);
    let to = match last {
        Next::Jump(v) | Next::Call(v) | Next::Ret(v) => v,
        Next::If(c, to) => {
            let to = b.word(to);
            b.select(c, to, follow)
        }
        _ => follow,
    };
    let mut rets = vec![(Spot::Reg(0), to)];
    (0..count).for_each(|r| rets.push((Spot::Reg(r as u8), p.r[r])));
    (0..vecs).for_each(|r| rets.push((Spot::Vec(r as u8), p.v[r])));
    (0..masks).for_each(|k| rets.push((Spot::Mask(k as u8), p.k[k])));
    KEPT.iter().for_each(|k| rets.push((Spot::Flags, p.f[*k as usize])));
    rets.push((Spot::Mxcsr, p.mxcsr));
    if top.is_some() {
        rets.push((Spot::Control, p.control));
        p.status.iter().for_each(|v| rets.push((Spot::Status, *v)));
        p.st.iter().enumerate().for_each(|(n, v)| rets.push((Spot::St(n as u8), *v)))
    }
    f.abi.params = list;
    f.abi.rets = rets.iter().map(|(at, v)| Part { at: *at, ty: f.ty(*v) }).collect();
    f.block_mut(ENTRY).end = End::Ret(rets.iter().map(|x| x.1).collect());
    for n in &f.natives {
        out.kept += 1;
        let i = Decoder::with_ip(bits, &n.code, n.at, DecoderOptions::NONE).decode();
        *out.native.entry(format!("{:?}", i.mnemonic())).or_default() += 1
    }
    let noted = |w: &str| f.notes.iter().any(|n| n.starts_with(w));
    let taken = noted("the constant") && turned
        || noted("the numbers")
        || noted("the angle") && far
        || noted("the direction flag") && down;
    let told = names.iter().any(|m| matches!(m, M::Fnstsw | M::Fstsw));
    if taken || told && loose || (told || noted("the floating-point")) && raised & 0x3f != 0 {
        return;
    }
    let mut fail = |what: String| {
        let regs: Vec<String> = start.r[..count].iter().map(|r| format!("{r:x}")).collect();
        out.bad.push(format!(
            "{bits} bit: {}{what}\n{code:02x?} {} {flags:x} {:x}\n{}",
            shown(bits, &code),
            regs.join(" "),
            start.mxcsr,
            pretend_ssa::text::print(&f)
        ))
    };
    let mistakes = check(&f);
    if !mistakes.is_empty() {
        return fail(mistakes.join(", "));
    }
    let clean_twin = twin.regs.clone();
    let mut t = Twin { c: twin, sp: start.r[4], rng: Rng(rng.next()) };
    t.c.regs.mxcsr = start.mxcsr;
    t.c.regs.x87 = start.x87.clone();
    let regs = clean_twin;
    let r = eval::run(&f, &args, &mut t, 100_000);
    let mut after = std::mem::replace(&mut twin.regs, regs);
    let all = match r {
        Ok(Left::Ret(all)) => all,
        r => return fail(format!("{r:?}")),
    };
    let mut wrong = vec![];
    let mut same = |name: String, got: Wide, want: Wide| {
        if got != want {
            wrong.push(format!("{name} is {got:x?}, not {want:x?}"))
        }
    };
    same("the next address".into(), all[0], eval::word(end.pc));
    for r in 0..count {
        same(format!("register {r}"), all[1 + r], eval::word(end.r[r]));
    }
    for r in 0..vecs {
        same(format!("vector {r}"), all[1 + count + r], whole(&end, r, p.full))
    }
    let flags_at = 1 + count + vecs + masks;
    for k in 0..masks {
        same(format!("mask {k}"), all[flags_at - masks + k], eval::word(end.r[reg::K0 as usize + k]))
    }
    let flags = end.eflags();
    for (k, b) in KEPT.iter().enumerate() {
        same(format!("flag {b}"), all[flags_at + k], eval::word(flags >> b & 1))
    }
    let mxcsr = all[flags_at + KEPT.len()][0] & !0x3f;
    same("MXCSR".into(), eval::word(mxcsr), eval::word(end.mxcsr as u64 & !0x3f));
    if let Some(top) = p.top.filter(|_| top.is_some()) {
        let at = flags_at + 1 + KEPT.len();
        let x = &end.x87;
        same("the top".into(), eval::word(top as u64), eval::word(x.top as u64));
        let (full, empty) = p.in_use;
        same("full registers".into(), eval::word((full & !x.used) as u64), eval::word(0));
        same("empty registers".into(), eval::word((empty & x.used) as u64), eval::word(0));
        same("control".into(), eval::word(all[at][0] & 0x1f3f | 0x40), eval::word(x.cw as u64));
        for (n, k) in [8, 9, 10, 14].into_iter().enumerate() {
            // every instruction changes C1, but only one gives it a meaning
            if !loose && (n != 1 || matches!(names.last(), Some(M::Fxam | M::Fprem | M::Fprem1))) {
                same(format!("C{n}"), all[at + 1 + n], eval::word(x.sw as u64 >> k & 1))
            }
        }
        for n in (0..8).filter(|n| x.used >> n & 1 == 1 && f.op(p.st[*n]) != Op::Undef) {
            let v = &x.st[n];
            same(format!("x87 register {n}"), all[at + 5 + n], [v.m, v.se as u64, 0, 0, 0, 0, 0, 0])
        }
        after.x87 = end.x87.clone()
    }
    // the kept instruction can name another base register
    (after.x87.ip, after.x87.op) = (end.x87.ip, end.x87.op);
    if after.x87 != end.x87 {
        wrong.push(format!("x87 is {:x?}, not {:x?}", after.x87, end.x87))
    }
    if after.mxcsr & !0x3f != end.mxcsr & !0x3f || after.seg != end.seg {
        wrong.push("MXCSR or segments differ".into())
    }
    let (mut x, mut y) = (vec![0; SIZE], vec![0; SIZE]);
    c.peek(DATA, &mut x);
    twin.peek(DATA, &mut y);
    if let Some(k) = (0..SIZE).find(|k| x[*k] != y[*k]) {
        wrong.push(format!(
            "memory at {:#x} is {:x?}, not {:x?}",
            DATA as usize + k,
            &y[k..(k + 16).min(SIZE)],
            &x[k..(k + 16).min(SIZE)]
        ))
    }
    if !wrong.is_empty() {
        fail(wrong.join(", "))
    }
}

/// A vector register with the bytes that are followed.
fn whole(r: &pretend_core::Regs, n: usize, full: Ty) -> Wide {
    let v = r.zmm(slot(n));
    let mut all = [0; 64];
    all[..32].copy_from_slice(v[0].bytes());
    if full == Ty::V512 {
        all[32..].copy_from_slice(v[1].bytes())
    }
    from_bytes(&all)
}

fn compare(bits: u32, kind: Kind, seed: u64, programs: u32) {
    let mut rng = Rng(seed);
    let mut memory = vec![0; SIZE];
    for w in memory.chunks_exact_mut(8) {
        let v = if rng.below(3) == 0 { rng.number() } else { rng.value() };
        w.copy_from_slice(&v.to_le_bytes())
    }
    if kind == Kind::X87 {
        for w in memory.chunks_exact_mut(32) {
            w[..2].copy_from_slice(&rng.control().to_le_bytes())
        }
    }
    let (mut c, mut twin) = (machine(bits, &memory), machine(bits, &memory));
    (c.profile.avx512, twin.profile.avx512) = (kind == Kind::Wide, kind == Kind::Wide);
    let mut now = vec![0; SIZE];
    let mut out = Report {
        done: BTreeMap::new(),
        left: BTreeMap::new(),
        native: BTreeMap::new(),
        bad: vec![],
        steps: 0,
        kept: 0,
    };
    for _ in 0..programs {
        one_program(&mut rng, bits, kind, &mut c, &mut twin, &memory, &mut out);
        restore(&mut c, &memory, &mut now);
        restore(&mut twin, &memory, &mut now);
        if out.bad.len() > 12 {
            break;
        }
    }
    println!("{bits} bit: {} instructions of {} kinds, {} kept", out.steps, out.done.len(), out.kept);
    println!("ends: {:?}", out.left);
    if std::env::var("KINDS").is_ok() {
        println!("{:?}\nkept: {:?}", out.done, out.native)
    }
    out.bad.sort_by_key(|b| b.len());
    assert!(out.bad.is_empty(), "{}", out.bad.iter().take(6).cloned().collect::<Vec<_>>().join("\n\n"));
}

fn programs() -> u32 {
    std::env::var("PROGRAMS").ok().and_then(|n| n.parse().ok()).unwrap_or(12_000)
}

fn seed() -> u64 {
    std::env::var("SEED").ok().and_then(|n| n.parse().ok()).unwrap_or(1)
}

#[test]
fn like_the_engine_64() {
    compare(64, Kind::All, seed(), programs())
}

#[test]
fn vectors_like_the_engine_64() {
    compare(64, Kind::Vector, seed(), programs())
}

#[test]
fn x87_like_the_engine_64() {
    compare(64, Kind::X87, seed(), programs())
}

#[test]
fn avx512_like_the_engine_64() {
    compare(64, Kind::Wide, seed(), programs())
}

#[test]
fn avx512_like_the_engine_32() {
    compare(32, Kind::Wide, seed(), programs() / 2)
}

#[test]
fn x87_like_the_engine_32() {
    compare(32, Kind::X87, seed(), programs())
}

#[test]
fn vectors_like_the_engine_32() {
    compare(32, Kind::Vector, seed(), programs() / 2)
}

#[test]
fn like_the_engine_32() {
    compare(32, Kind::All, seed(), programs())
}

#[test]
fn conditions_read_like_comparisons() {
    // cmp ecx, edx; setl al; cmp rcx, 5; seta bl; test rdx, rdx; setle cl; pushfq; pop rsi; push rsi; popfq; sete dl
    let code = [
        0x39, 0xd1, 0x0f, 0x9c, 0xc0, 0x48, 0x83, 0xf9, 5, 0x0f, 0x97, 0xc3, 0x48, 0x85, 0xd2, 0x0f, 0x9e, 0xc1, 0x9c,
        0x5e, 0x56, 0x9d, 0x0f, 0x94, 0xc2,
    ];
    let mut f = Func::new(CODE, 64);
    let mut p = State::new();
    p.r.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I64));
    p.f.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I1));
    let mut b = Build::new(&mut f, ENTRY);
    let mut at = 0;
    while at < code.len() {
        let (n, next) = step(&mut b, &mut p, CODE + at as u64, &code[at..]);
        assert_eq!(next, Next::On);
        at += n
    }
    let mut low = |r: usize| {
        let v = part(&mut b, p.r[r], 0, Ty::I1);
        b.f.op(v)
    };
    assert_eq!([low(0), low(3), low(1)], [Op::Slt, Op::Ult, Op::Sle])
}

/// The operations of a run of code that starts with unknown registers, without constants.
fn forms(bits: u32, full: Ty, code: &[u8]) -> (Vec<Op>, State) {
    let mut f = Func::new(CODE, bits);
    let mut p = State { full, top: Some(6), ..State::new() };
    let word = f.word();
    p.r.iter_mut().for_each(|r| *r = f.new_param(ENTRY, word));
    p.v.iter_mut().for_each(|r| *r = f.new_param(ENTRY, full));
    p.k.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I64));
    p.f.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I1));
    p.st.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::F80));
    p.status.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I1));
    let control = f.new_param(ENTRY, Ty::I16);
    let mut b = Build::new(&mut f, ENTRY);
    p.control = b.with(Op::Or, control, 0xc00);
    let mut at = 0;
    while at < code.len() {
        let (n, next) = step(&mut b, &mut p, CODE + at as u64, &code[at..]);
        assert_eq!(next, Next::On);
        at += n
    }
    let ops = f.block(ENTRY).insts.iter().map(|v| f.op(*v));
    (ops.filter(|o| !matches!(o, Op::Con(_))).collect(), p)
}

#[test]
fn masks_and_truth_tables_become_plain() {
    // kxnorw k1, k1, k1; vpaddd zmm0{k1}, zmm1, zmm2; vpternlogd zmm3, zmm4, zmm5, 96h
    let code = [0xc5, 0xf4, 0x46, 0xc9, 0x62, 0xf1, 0x75, 0x49, 0xfe, 0xc2, 0x62, 0xf3, 0x5d, 0x48, 0x25, 0xdd, 0x96];
    let (ops, _) = forms(64, Ty::V512, &code);
    let all: Vec<Op> = ops.into_iter().filter(|o| !matches!(o, Op::Or | Op::Trunc)).collect();
    assert_eq!(all, [Op::Each(Ty::I32, pretend_ssa::Alu::Add), Op::Xor, Op::Xor]);
    // registers of AVX-512 that are not followed are asked for, not guessed
    let mut f = Func::new(CODE, 64);
    let next = step(&mut Build::new(&mut f, ENTRY), &mut State::new(), CODE, &code[4..]).1;
    assert_eq!(next, Next::Unknown)
}

#[test]
fn gathers_have_the_address_of_their_base() {
    use pretend_ssa::Place as At;
    // vpgatherdd ymm0, [rcx+ymm2*4+20h], ymm1; vpscatterdd [rcx+zmm18*4+40h]{k1}, zmm3
    let gather = [0xc4, 0xe2, 0x75, 0x90, 0x44, 0x91, 0x20];
    let scatter = [0x62, 0xf2, 0x7d, 0x41, 0xa0, 0x5c, 0x91, 0x10];
    for (code, full, index, far) in [(&gather[..], Ty::V256, 2, 0x20), (&scatter[..], Ty::V512, 18, 0x40)] {
        let mut f = Func::new(CODE, 64);
        let mut p = State { full, ..State::new() };
        p.r.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I64));
        p.v.iter_mut().for_each(|r| *r = f.new_param(ENTRY, full));
        p.k.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I64));
        let (base, vector) = (p.r[1], p.v[index as usize]);
        assert_eq!(step(&mut Build::new(&mut f, ENTRY), &mut p, CODE, code), (code.len(), Next::On));
        let n = &f.natives[0];
        let value = |p: fn(&At) -> bool| n.ins.iter().position(p).map(|k| n.args[k]).unwrap();
        let at = f.inst(value(|p| matches!(p, At::Address(_))));
        assert_eq!((at.op, at.a[0], f.con(at.a[1])), (Op::Add, base, Some(far)));
        let fixed = n.ins.iter().zip(&n.args).find(|x| *x.0 == At::Fixed(Spot::Vec(index)));
        assert_eq!(fixed.map(|x| *x.1), Some(vector));
        assert!(!n.ins.iter().any(|p| matches!(p, At::Fixed(Spot::Reg(_)))), "{:?}", n.ins)
    }
}

#[test]
fn a_gather_of_all_elements_keeps_nothing() {
    use pretend_ssa::Place as At;
    // vpcmpeqd ymm0, ymm0, ymm0; vgatherdps ymm1, [rcx+ymm2*4], ymm0, and the same without the first one
    let short = [0xc5, 0xfd, 0x76, 0xc0, 0xc4, 0xe2, 0x7d, 0x92, 0x0c, 0x91];
    // kxnorw k1, k1, k1; vgatherdps zmm1{k1}, [rcx+zmm2*4]
    let long = [0xc5, 0xf4, 0x46, 0xc9, 0x62, 0xf2, 0x7d, 0x49, 0x92, 0x0c, 0x91];
    for (code, stays) in [(&short[..], false), (&short[4..], true), (&long[..], false), (&long[4..], true)] {
        let mut f = Func::new(CODE, 64);
        let mut p = State { full: Ty::V512, ..State::new() };
        p.r.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I64));
        p.v.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::V512));
        p.k.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I64));
        let (mut b, mut at) = (Build::new(&mut f, ENTRY), 0);
        while at < code.len() {
            let (n, next) = step(&mut b, &mut p, CODE + at as u64, &code[at..]);
            assert_eq!(next, Next::On);
            at += n
        }
        assert_eq!(f.natives[0].ins.contains(&At::Operand(0)), stays, "{:?}", f.natives[0].ins)
    }
}

#[test]
fn bits_around_an_inserted_field_stay() {
    use pretend_ssa::Place as At;
    // insertq xmm8, xmm11, 27, 0; insertq xmm8, xmm11
    for code in [&[0xf2, 0x45, 0x0f, 0x78, 0xc3, 0x1b, 0][..], &[0xf2, 0x45, 0x0f, 0x79, 0xc3]] {
        let mut f = Func::new(CODE, 64);
        let mut p = State { full: Ty::V128, ..State::new() };
        p.v.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::V128));
        let (to, from) = (p.v[8], p.v[11]);
        assert_eq!(step(&mut Build::new(&mut f, ENTRY), &mut p, CODE, code), (code.len(), Next::On));
        let n = &f.natives[0];
        assert_eq!((&n.ins[..], &n.args[..]), (&[At::Operand(0), At::Operand(1)][..], &[to, from][..]))
    }
}

#[test]
fn old_conversions_round_to_zero() {
    // fistp dword [ecx], after the control word went through or 0c00h
    let (ops, p) = forms(32, Ty::V256, &[0xdb, 0x19]);
    let all: Vec<&Op> = ops.iter().filter(|o| matches!(o, Op::Turn(_))).collect();
    assert!(matches!(all[..], [Op::Turn(Turn::ToS(Round::Zero))]), "{ops:?}");
    assert_eq!(p.top, Some(7))
}

#[test]
fn old_comparisons_are_one_comparison() {
    // fcompp; fnstsw ax; test ah, 41h; setz cl
    let (ops, p) = forms(32, Ty::V256, &[0xde, 0xd9, 0xdf, 0xe0, 0xf6, 0xc4, 0x41, 0x0f, 0x94, 0xc1]);
    assert!(ops.contains(&Op::Fcmp(Order::Lt)), "{ops:?}");
    assert_eq!(p.top, Some(0));
    // the same with sahf and seta
    let (ops, _) = forms(32, Ty::V256, &[0xde, 0xd9, 0xdf, 0xe0, 0x9e, 0x0f, 0x97, 0xc1]);
    assert!(ops.contains(&Op::Fcmp(Order::Lt)), "{ops:?}")
}

/// How the engine leaves one instruction that starts with these registers, all others are 0.
fn left_by_engine(bits: u32, code: &[u8], regs: &[(usize, u64)]) -> (Exit, Box<Cpu>) {
    let mut c = machine(bits, &[0x11; SIZE]);
    regs.iter().for_each(|(r, v)| c.regs.r[*r] = *v);
    c.poke(CODE, code);
    c.regs.pc = CODE;
    let r = c.run(c.icount + 1);
    (r, c)
}

/// How one instruction ends if only these registers are known.
fn carried_out(bits: u32, code: &[u8], regs: &[(usize, u64)]) -> (Next, Func) {
    let mut f = Func::new(CODE, bits);
    let word = f.word();
    let mut p = State::new();
    p.r.iter_mut().for_each(|r| *r = f.new_param(ENTRY, word));
    p.v.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::V256));
    p.f.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I1));
    let mut b = Build::new(&mut f, ENTRY);
    regs.iter().for_each(|(r, v)| p.r[*r] = b.word(*v));
    let (len, next) = step(&mut b, &mut p, CODE, code);
    assert_eq!(len, code.len());
    (next, f)
}

#[test]
fn an_exchange_that_does_not_load_keeps_whole_registers() {
    // cmpxchg8b [rsi]; lock cmpxchg8b [rsi]; cmpxchg [rsi], ecx; lock cmpxchg [rsi], ecx
    let all: [&[u8]; 4] =
        [&[0x0f, 0xc7, 0x0e], &[0xf0, 0x0f, 0xc7, 0x0e], &[0x0f, 0xb1, 0x0e], &[0xf0, 0x0f, 0xb1, 0x0e]];
    for code in all {
        for low in [0x1111_1111, 0x2222_2222] {
            let high = 0xa5a5_5a5a_0000_0000;
            let mut regs: Vec<(usize, u64)> = (0..16).map(|r| (r, high | 0x1000 * r as u64)).collect();
            (regs[0].1, regs[2].1, regs[6].1) = (high | low, high | low, DATA);
            let (r, c) = left_by_engine(64, code, &regs);
            assert_eq!(r, Exit::Limit);
            assert_eq!(c.regs.r[0] >> 32 != 0, low == 0x1111_1111, "{code:02x?}");
            let mut f = Func::new(CODE, 64);
            let mut p = State::new();
            p.r.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I64));
            p.f.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I1));
            assert_eq!(step(&mut Build::new(&mut f, ENTRY), &mut p, CODE, code), (code.len(), Next::On));
            f.block_mut(ENTRY).end = End::Ret(p.r.to_vec());
            let args: Vec<Wide> = regs.iter().map(|r| r.1).chain([0; 12]).map(eval::word).collect();
            let mut twin = machine(64, &[0x11; SIZE]);
            let sp = regs[4].1;
            let r = eval::run(&f, &args, &mut Twin { c: &mut twin, sp, rng: Rng(1) }, 1000);
            let want: Vec<Wide> = c.regs.r[..16].iter().map(|v| eval::word(*v)).collect();
            assert_eq!(r, Ok(Left::Ret(want)), "{code:02x?} with {low:x}");
            let (mut x, mut y) = ([0; 8], [0; 8]);
            c.peek(DATA, &mut x);
            twin.peek(DATA, &mut y);
            assert_eq!(x, y, "{code:02x?} with {low:x}")
        }
    }
}

#[test]
fn divisions_that_certainly_fault_are_traps() {
    let (min, ones) = (0x8000_0000, 0xffff_ffff);
    let (idiv, div, idiv_cl, div_cl) = (&[0xf7, 0xf9][..], &[0xf7, 0xf1][..], &[0xf6, 0xf9][..], &[0xf6, 0xf1][..]);
    let all: [(&[u8], &[(usize, u64)], Option<&str>); 16] = [
        (idiv, &[(0, min), (2, ones), (1, ones)], Some(TOO_LARGE)),
        (idiv, &[(0, min), (2, ones), (1, 1)], None),
        (idiv, &[(0, min + 1), (2, ones), (1, ones)], None),
        (idiv, &[(0, 0), (2, 1), (1, 1)], Some(TOO_LARGE)),
        (idiv, &[(0, 0), (2, 1), (1, 4)], None),
        (idiv, &[(1, 0)], Some(BY_ZERO)),
        // the lower half does not count if the upper one is too large already
        (div, &[(2, 5), (1, 5)], Some(TOO_LARGE)),
        (div, &[(2, 4), (1, 5)], None),
        (div, &[(2, 0), (1, 1)], None),
        (idiv_cl, &[(0, 0xff80), (1, 0xff)], Some(TOO_LARGE)),
        (idiv_cl, &[(0, 0xff81), (1, 0xff)], None),
        (idiv_cl, &[(0, 0x4000), (1, 2)], Some(TOO_LARGE)),
        (div_cl, &[(0, 0x0400), (1, 4)], Some(TOO_LARGE)),
        (div_cl, &[(0, 0x03ff), (1, 4)], None),
        // aam 0; aam 10
        (&[0xd4, 0], &[], Some(BY_ZERO)),
        (&[0xd4, 10], &[], None),
    ];
    for (code, regs, fault) in all {
        assert_eq!(left_by_engine(32, code, regs).0 == Exit::Limit, fault.is_none(), "{code:02x?} {regs:x?}");
        let next = carried_out(32, code, regs).0;
        assert_eq!(next, fault.map_or(Next::On, Next::Trap), "{code:02x?} {regs:x?}")
    }
}

#[test]
fn kept_instructions_name_the_state_that_they_use() {
    let all: [(&[u8], bool); 12] = [
        // cpuid: what it says changes, and the time that it takes is measured
        (&[0x0f, 0xa2], true),
        // rcpps xmm0, xmm1; rsqrtss xmm0, xmm1: the same whatever the control register says
        (&[0x0f, 0x53, 0xc1], false),
        (&[0xf3, 0x0f, 0x52, 0xc1], false),
        // vcvtph2ps xmm0, xmm1; vcvtps2ph xmm1, xmm0 with 0, 2, 3 and 4
        (&[0xc4, 0xe2, 0x79, 0x13, 0xc1], false),
        (&[0xc4, 0xe3, 0x79, 0x1d, 0xc1, 0], false),
        (&[0xc4, 0xe3, 0x79, 0x1d, 0xc1, 2], true),
        (&[0xc4, 0xe3, 0x79, 0x1d, 0xc1, 3], false),
        (&[0xc4, 0xe3, 0x79, 0x1d, 0xc1, 4], true),
        // cvtpi2ps xmm0, [rcx]; cvtpi2pd xmm0, [rcx]
        (&[0x0f, 0x2a, 0x01], true),
        (&[0x66, 0x0f, 0x2a, 0x01], false),
        // vfmaddps xmm0, xmm1, xmm2, xmm3; vfrczps xmm0, xmm1
        (&[0xc4, 0xe3, 0x71, 0x68, 0xc2, 0x30], true),
        (&[0x8f, 0xe9, 0x78, 0x80, 0xc1], true),
    ];
    for (code, state) in all {
        let (next, f) = carried_out(64, code, &[]);
        assert_eq!(next, Next::On, "{code:02x?}");
        let kept = f.block(ENTRY).insts.iter().find(|v| matches!(f.op(**v), Op::Native(_))).unwrap();
        assert_eq!((f.effects(*kept).state, f.may_drop(*kept)), (state, !state), "{code:02x?}")
    }
}

/// The state after x87 instructions with a number on top, or an unknown one, and what is noted.
fn with_top(code: &[u8], number: Option<(u16, u64)>) -> (Val, State, Func) {
    let mut f = Func::new(CODE, 64);
    let mut p = State { control: f.new_param(ENTRY, Ty::I16), top: Some(6), ..State::new() };
    p.st.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::F80));
    p.status.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I1));
    let (mut b, mut at) = (Build::new(&mut f, ENTRY), 0);
    if let Some((exponent, significand)) = number {
        let mut v = [0; 64];
        v[..8].copy_from_slice(&significand.to_le_bytes());
        v[8..10].copy_from_slice(&exponent.to_le_bytes());
        p.st[6] = b.wide(Ty::F80, v)
    }
    let x = p.st[6];
    while at < code.len() {
        let (n, next) = step(&mut b, &mut p, CODE + at as u64, &code[at..]);
        assert_eq!(next, Next::On);
        at += n
    }
    (x, p, f)
}

#[test]
fn known_angles_decide_about_the_push() {
    let (one, sign) = (1 << 63, 0x8000);
    let all = [
        (0x3fff, one, true),
        (0x3fff + 62, u64::MAX, true),
        (0x3fff + 63, one, false),
        (sign | 0x3fff + 63, one, false),
        (0x7ffe, u64::MAX, false),
        // infinity, and an encoding that is no number
        (0x7fff, one, true),
        (0x7ffe, 1, true),
    ];
    // fptan; fsincos
    for code in [[0xd9, 0xf2], [0xd9, 0xfb]] {
        for (exponent, significand, pushes) in all {
            let (x, p, f) = with_top(&code, Some((exponent, significand)));
            let what = format!("{code:02x?} of {exponent:x} {significand:x}");
            assert_eq!(p.top, Some(if pushes { 5 } else { 6 }), "{what}");
            assert_eq!(f.con(p.status[2]), Some(!pushes as u64), "{what}");
            assert_eq!(p.st[6] == x, !pushes, "{what}");
            assert!(f.notes.is_empty(), "{what}: {:?}", f.notes)
        }
        let (_, p, f) = with_top(&code, None);
        assert_eq!((p.top, f.notes.len()), (Some(5), 1), "{:?}", f.notes)
    }
}

#[test]
fn a_register_of_unknown_content_may_be_empty() {
    // fxam; then the same after fld1
    let (_, _, f) = with_top(&[0xd9, 0xe5], None);
    assert!(f.notes.iter().any(|n| n.contains("not empty")), "{:?}", f.notes);
    let (_, p, f) = with_top(&[0xd9, 0xe8, 0xd9, 0xe5], None);
    assert!(f.notes.is_empty(), "{:?}", f.notes);
    assert_eq!([0, 2, 3].map(|n| f.con(p.status[n])), [Some(0), Some(1), Some(0)])
}

/// Compares x87 instructions with the engine, with these registers in use at the start.
fn on_stack(code: &[u8], count: u64, used: u8) {
    let what = format!("{code:02x?} with {used:08b}");
    let mut c = machine(64, &[0x11; SIZE]);
    let number = |n: u16| F80 { m: 1 << 63 | (n as u64) << 40, se: 0x3fff + n | (n & 1) << 15, ..Default::default() };
    (0..8).for_each(|n| c.regs.x87.st[n as usize] = number(n));
    c.regs.x87.used = used;
    c.regs.set_arith(0);
    c.regs.r[6] = DATA + 0x40;
    c.poke(CODE, code);
    c.regs.pc = CODE;
    let mut f = Func::new(CODE, 64);
    let mut b = Build::new(&mut f, ENTRY);
    let mut p = State { top: Some(0), in_use: (used, !used), ..State::new() };
    p.r = [b.con(Ty::I64, DATA + 0x40); 16];
    p.f = [b.con(Ty::I1, 0); 12];
    p.status = [b.con(Ty::I1, 0); 4];
    p.control = b.con(Ty::I16, 0x37f);
    p.st = c.regs.x87.st.map(|v| {
        let mut all = [0; 64];
        all[..8].copy_from_slice(&v.m.to_le_bytes());
        all[8..10].copy_from_slice(&v.se.to_le_bytes());
        b.wide(Ty::F80, all)
    });
    let mut twin = machine(64, &[0x11; SIZE]);
    assert_eq!(c.run(c.icount + count), Exit::Limit, "{what}");
    let mut at = 0;
    for _ in 0..count {
        let (n, next) = step(&mut b, &mut p, CODE + at as u64, &code[at..]);
        assert_eq!(next, Next::On, "{what}");
        at += n
    }
    assert_eq!(at, code.len(), "{what}");
    let rets: Vec<Val> = p.st.iter().chain(&p.status).copied().collect();
    f.abi.rets = rets.iter().map(|v| Part { at: Spot::Reg(0), ty: f.ty(*v) }).collect();
    f.block_mut(ENTRY).end = End::Ret(rets);
    assert_eq!(check(&f), Vec::<String>::new(), "{what}");
    let r = eval::run(&f, &[], &mut Twin { c: &mut twin, sp: DATA, rng: Rng(1) }, 1000);
    let Ok(Left::Ret(all)) = &r else { panic!("{what}: {r:?}") };
    let x = &c.regs.x87;
    assert_eq!((p.top, p.in_use), (Some(x.top), (x.used, !x.used)), "{what}");
    for n in (0..8).filter(|n| x.used >> n & 1 == 1) {
        let v = &x.st[n];
        assert_eq!(all[n][..2], [v.m, v.se as u64], "{what}: register {n}")
    }
    // C1 also tells that a result was rounded up, which is not followed
    let shows_sign = x.sw & 0x40 != 0 || code.ends_with(&[0xd9, 0xe5]);
    for (n, k) in [8, 9, 10, 14].into_iter().enumerate().filter(|c| c.0 != 1 || shows_sign) {
        assert_eq!(all[8 + n][0], x.sw as u64 >> k & 1, "{what}: C{n}")
    }
    let (mut x, mut y) = ([0; 0x80], [0; 0x80]);
    c.peek(DATA, &mut x);
    twin.peek(DATA, &mut y);
    assert_eq!(x, y, "{what}")
}

#[test]
fn empty_and_full_registers_give_the_indefinite_number() {
    let all: [(&[u8], u64); 34] = [
        // fld1; fldz; fld st1; fld st0; fild dword [rsi]
        (&[0xd9, 0xe8], 1),
        (&[0xd9, 0xee], 1),
        (&[0xd9, 0xc1], 1),
        (&[0xd9, 0xc0], 1),
        (&[0xdb, 0x06], 1),
        // fxtract; fsincos; fptan
        (&[0xd9, 0xf4], 1),
        (&[0xd9, 0xfb], 1),
        (&[0xd9, 0xf2], 1),
        // fchs; fabs; fsqrt; frndint; f2xm1; fsin
        (&[0xd9, 0xe0], 1),
        (&[0xd9, 0xe1], 1),
        (&[0xd9, 0xfa], 1),
        (&[0xd9, 0xfc], 1),
        (&[0xd9, 0xf0], 1),
        (&[0xd9, 0xfe], 1),
        // fadd st0, st1; faddp st1, st0; fsub st2, st0; fdivr st0, st3
        (&[0xd8, 0xc1], 1),
        (&[0xde, 0xc1], 1),
        (&[0xdc, 0xea], 1),
        (&[0xd8, 0xfb], 1),
        // fxch st1; fst st2; fstp st1; fstp qword [rsi]; fistp dword [rsi]
        (&[0xd9, 0xc9], 1),
        (&[0xdd, 0xd2], 1),
        (&[0xdd, 0xd9], 1),
        (&[0xdd, 0x1e], 1),
        (&[0xdb, 0x1e], 1),
        // fcom st1; fcompp; ftst; fcomi st0, st1; fcmovb st0, st1; fcmovnb st0, st1
        (&[0xd8, 0xd1], 1),
        (&[0xde, 0xd9], 1),
        (&[0xd9, 0xe4], 1),
        (&[0xdb, 0xf1], 1),
        (&[0xda, 0xc1], 1),
        (&[0xdb, 0xc1], 1),
        // fscale; fpatan; fxam
        (&[0xd9, 0xfd], 1),
        (&[0xd9, 0xf3], 1),
        (&[0xd9, 0xe5], 1),
        // ffree st0; fxam; fstp st0; fincstp; fld1
        (&[0xdd, 0xc0, 0xd9, 0xe5, 0xdd, 0xd8, 0xd9, 0xf7, 0xd9, 0xe8], 5),
        // fninit; fxam
        (&[0xdb, 0xe3, 0xd9, 0xe5], 2),
    ];
    for (code, count) in all {
        // nothing, only the top, everything but the top, and all of them
        for used in [0, 1, 0b1111_1110, 0xff] {
            on_stack(code, count, used)
        }
    }
}

/// Time for one instruction, printed only: cargo test --release speed -- --ignored --nocapture
#[test]
#[ignore]
fn speed() {
    // mov rax, [rsi]; add rsi, 8; xor rax, rbx; rol rax, 7; lea rbx, [rbx+rax+0x1234]; mov [rdi+rcx*8], rax;
    // movzx edx, byte [rsi]; inc rsi; not dl; add dl, bl; and edx, 0x78; sub rbp, 8; mov rax, [rdi+rdx]; cmp rax, rbx
    let code = [
        0x48, 0x8b, 0x06, 0x48, 0x83, 0xc6, 8, 0x48, 0x31, 0xd8, 0x48, 0xc1, 0xc0, 7, 0x48, 0x8d, 0x9c, 0x03, 0x34,
        0x12, 0, 0, 0x48, 0x89, 0x04, 0xcf, 0x0f, 0xb6, 0x16, 0x48, 0xff, 0xc6, 0xf6, 0xd2, 0x00, 0xda, 0x83, 0xe2,
        0x78, 0x48, 0x83, 0xed, 8, 0x48, 0x8b, 0x04, 0x17, 0x48, 0x39, 0xd8,
    ];
    for fixed in [false, true] {
        let start = std::time::Instant::now();
        let (mut steps, mut insts) = (0u64, 0);
        for _ in 0..2_000 {
            let mut f = Func::new(CODE, 64);
            let mut p = State::new();
            p.r.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I64));
            p.f.iter_mut().for_each(|r| *r = f.new_param(ENTRY, Ty::I1));
            let mut b = Build::new(&mut f, ENTRY);
            for n in 0..40u64 {
                if fixed {
                    for r in [1, 3, 5, 6, 7] {
                        p.r[r] = b.word(DATA + 64 * n + 8 * r as u64)
                    }
                }
                let mut at = 0;
                while at < code.len() {
                    at += step(&mut b, &mut p, CODE + at as u64, &code[at..]).0;
                    steps += 1
                }
            }
            insts += f.insts.len()
        }
        let ns = start.elapsed().as_nanos() as f64 / steps as f64;
        println!("{ns:.0} ns and {:.1} values for one instruction", insts as f64 / steps as f64)
    }
}
