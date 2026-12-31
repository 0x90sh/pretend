//! Runs a function twice, as it is and as emitted code in the engine, in the same surroundings.

use iced_x86::{Decoder, DecoderOptions, OpKind, Register};
use pretend_bare::{End, Machine, R, W as WRITE, X};
use pretend_core::cpu::{reg, F80, V, X87};
use pretend_emit::{emit, Emitted, Kind, Options, Target};
use pretend_ssa::eval::{self, bytes, word, Left, Outside, W};
use pretend_ssa::real::{turn, Control, Turn};
use pretend_ssa::{Call, Func, Level, Mem, Native, Place, RegSet, Space, Spot, To, Ty};

pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n
    }

    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn pick<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }

    pub fn number(&mut self) -> u64 {
        match self.below(6) {
            0 => self.below(4),
            1 => self.below(300),
            2 => (1u64 << self.below(64)).wrapping_sub(self.below(2)),
            3 => !self.below(300),
            4 => self.next() & 0xffff_ffff,
            _ => self.next(),
        }
    }
}

pub const FLAGS: u64 = 0x8d5;
pub const SIZE: usize = 0x1000;
/// Stack below the part that is compared, for memory whose size is known at run time.
pub const DEEP: u64 = 0x10_0000;

/// Addresses for a function with 32 or 64 bits.
#[derive(Clone, Copy)]
pub struct Map {
    pub bits: u32,
    pub windows: bool,
    pub image: u64,
    /// The stack pointer at the entry.
    pub stack: u64,
}

impl Map {
    pub fn new(bits: u32, windows: bool) -> Map {
        let (image, stack) = if bits == 64 { (0x1_4000_0000, 0x7f_0001_0ff8) } else { (0x40_0000, 0x7f01_0ffc) };
        Map { bits, windows, image, stack }
    }

    pub fn code(self) -> u64 {
        self.image + 0x1000
    }
    pub fn back(self) -> u64 {
        self.image + 0x5000
    }
    pub fn callee(self, n: u64) -> u64 {
        self.image + 0x6000 + 16 * n
    }
    /// Holds the address of the callee with the same number.
    pub fn slot(self, n: u64) -> u64 {
        self.data() + 0xf00 + 8 * n
    }
    pub fn data(self) -> u64 {
        self.image + 0x8000
    }
    /// The lowest address of the stack.
    pub fn bottom(self) -> u64 {
        self.areas()[1].0 - DEEP
    }
    fn segment(self, s: Space) -> u64 {
        (self.stack & !0xfff) + if s == Space::Gs { 0x11_0000 } else { 0x10_0000 }
    }
    pub fn word(self) -> u64 {
        self.bits as u64 / 8
    }
    /// Data, own stack with some of the caller, and the two segments.
    fn areas(self) -> [(u64, usize); 5] {
        let above = (self.stack & !0xfff) + 0x1000;
        [
            (self.data(), SIZE),
            (above - 8 * SIZE as u64, 8 * SIZE),
            (self.segment(Space::Fs), SIZE),
            (self.segment(Space::Gs), SIZE),
            (above, SIZE),
        ]
    }
}

fn mix(a: u64, b: u64) -> u64 {
    let x = (a ^ b.rotate_left(23)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (x ^ x >> 29).wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ x >> 32
}

/// Memory, the functions around and what they saw.
pub struct World<'a> {
    pub map: Map,
    pub seed: u64,
    pub mem: Vec<(u64, Vec<u8>)>,
    /// Memory whose size is known at run time, the newest last.
    new: Vec<(u64, Vec<u8>)>,
    calls: u64,
    pub log: Vec<String>,
    oracle: &'a mut Machine,
    control: Control,
}

fn spot(s: Spot) -> u64 {
    match s {
        Spot::Reg(n) => n as u64,
        Spot::Vec(n) => 0x100 + n as u64,
        Spot::Stack(n) => 0x1_0000 + n as u32 as u64,
        Spot::Flags => 0x200,
        Spot::Control => 0x201,
        Spot::Mxcsr => 0x202,
        Spot::Status => 0x203,
        Spot::St(n) => 0x210 + n as u64,
        Spot::Mask(n) => 0x220 + n as u64,
    }
}

pub fn cut(p: Spot, ty: Ty, mut w: W) -> W {
    if p == Spot::Flags {
        return word(w[0] & FLAGS);
    }
    if let (Spot::St(_), Ty::F32 | Ty::F64) = (p, ty) {
        // the way through the longer format changes some that are no numbers
        let k = Control::default();
        w = turn(Turn::Real, Ty::F80, ty, &turn(Turn::Real, ty, Ty::F80, &w, k), k)
    }
    if ty.is_int() {
        w = word(w[0] & ty.mask())
    } else {
        w = eval::from_bytes(&bytes(&w)[..ty.bytes() as usize])
    }
    w
}

impl World<'_> {
    pub fn new(map: Map, seed: u64, oracle: &mut Machine) -> World<'_> {
        let fill = |(a, n): (u64, usize)| (a, (0..n as u64).map(|i| mix(seed, a + i) as u8).collect());
        let mem = map.areas().map(fill).to_vec();
        let mut w = World { map, seed, mem, new: vec![], calls: 0, log: vec![], oracle, control: Control::default() };
        for n in 0..16 {
            w.at(map.slot(n), 8).unwrap().copy_from_slice(&map.callee(n).to_le_bytes())
        }
        w
    }

    pub fn at(&mut self, at: u64, n: usize) -> Result<&mut [u8], String> {
        for (a, b) in self.new.iter_mut().chain(&mut self.mem) {
            if at >= *a && at + n as u64 <= *a + b.len() as u64 {
                let i = (at - *a) as usize;
                return Ok(&mut b[i..i + n]);
            }
        }
        Err(format!("no memory at {at:#x}"))
    }

    fn hash(&self) -> u64 {
        [0, 2, 3]
            .iter()
            .flat_map(|n| self.mem[*n].1.chunks(8))
            .fold(0, |h, c| mix(h, c.iter().fold(0, |x, b| x << 8 | *b as u64)))
    }

    fn is_own(&self, v: u64) -> bool {
        v < self.map.stack && v >= self.mem[1].0
    }

    /// What every function outside does. `sp` is the stack pointer before the call.
    pub fn callee(&mut self, c: &Call, args: &[W], sp: u64) -> Result<Vec<W>, String> {
        self.calls += 1;
        let mut line = format!("call {:?}", c.to);
        let n = mix(self.seed, self.calls);
        for (p, w) in c.abi.params.iter().zip(args) {
            let w = cut(p.at, p.ty, *w);
            if self.is_own(w[0]) {
                let b = self.at(w[0], 16)?;
                line += &format!(" {}->{b:x?}", p.at);
                if c.effects.writes {
                    b[4..12].copy_from_slice(&n.to_le_bytes())
                }
            } else {
                line += &format!(" {}={w:x?}", p.at)
            }
        }
        if c.abi.more {
            let home = if self.map.windows && self.map.bits == 64 { 32 } else { 0 };
            let word = self.map.bits as u64 / 8;
            let named = |n: u64| c.abi.params.iter().any(|p| p.at == Spot::Stack((n + word) as i32));
            for n in (home..home + 16).step_by(word as usize).filter(|n| !named(*n)) {
                line += &format!(" more {:x?}", self.at(sp + n, word as usize)?)
            }
        }
        line += &format!(" control {:x} {:x}", self.control.cw, self.control.mxcsr);
        line += &format!(" memory {:x}", self.hash());
        self.log.push(line);
        if c.effects.writes {
            let at = self.map.data() + n % 0x100;
            self.at(at, 8)?.copy_from_slice(&n.to_le_bytes())
        }
        Ok(c.abi.rets.iter().map(|p| std::array::from_fn(|i| mix(n ^ i as u64, spot(p.at)))).collect())
    }
}

fn slot(n: u8) -> usize {
    if n < 16 {
        n as usize
    } else {
        (n - 16 + reg::V16) as usize
    }
}

pub fn set(m: &mut Machine, bits: u32, s: Spot, w: &W) {
    match s {
        Spot::Reg(n) => m.set_reg(name(bits, n), w[0]).unwrap(),
        Spot::Vec(n) => {
            let half = |n: usize| V([w[n], w[n + 1], w[n + 2], w[n + 3]]);
            m.cpu().regs.set_zmm(slot(n), [half(0), half(4)])
        }
        Spot::Flags => m.set_reg("eflags", w[0] & FLAGS | 0x202).unwrap(),
        Spot::Mask(n) => m.cpu().regs.r[(reg::K0 + n) as usize] = w[0],
        Spot::Mxcsr => m.cpu().regs.mxcsr = w[0] as u32,
        Spot::Control => m.cpu().regs.x87.set_control(w[0] as u16),
        Spot::St(n) => {
            let x = &mut m.cpu().regs.x87;
            let at = (x.top + n) as usize & 7;
            x.st[at] = F80 { m: w[0], se: w[1] as u16, pad: [0; 3] };
            x.used |= 1 << at
        }
        _ => {}
    }
}

pub fn get(m: &mut Machine, bits: u32, s: Spot) -> W {
    match s {
        Spot::Reg(n) => word(m.reg(name(bits, n)).unwrap()),
        Spot::Vec(n) => {
            let v = m.cpu().regs.zmm(slot(n));
            std::array::from_fn(|i| v[i / 4].0[i % 4])
        }
        Spot::Flags => word(m.reg("eflags").unwrap() & FLAGS),
        Spot::Mask(n) => word(m.cpu().regs.r[(reg::K0 + n) as usize]),
        Spot::Mxcsr => word(m.cpu().regs.mxcsr as u64),
        Spot::Control => word(m.cpu().regs.x87.cw as u64),
        Spot::Status => word(m.reg("fpsw").unwrap()),
        Spot::St(n) => {
            let x = &m.cpu().regs.x87;
            let v = x.st[(x.top + n) as usize & 7];
            [v.m, v.se as u64, 0, 0, 0, 0, 0, 0]
        }
        _ => [0; 8],
    }
}

/// How numbers are rounded at the moment, without the notes about what happened.
fn control_of(m: &mut Machine) -> Control {
    Control { cw: m.cpu().regs.x87.cw, mxcsr: m.cpu().regs.mxcsr & !0x3f }
}

/// A value as it is in this place, which has another format for some.
fn shape(s: Spot, ty: Ty, w: &W) -> W {
    match (s, ty) {
        (Spot::St(_), Ty::F32 | Ty::F64) => turn(Turn::Real, ty, Ty::F80, w, Control::default()),
        _ => *w,
    }
}

fn set_as(m: &mut Machine, bits: u32, s: Spot, ty: Ty, w: &W) {
    set(m, bits, s, &shape(s, ty, w))
}

fn get_as(m: &mut Machine, bits: u32, s: Spot, ty: Ty) -> W {
    let w = get(m, bits, s);
    match (s, ty) {
        (Spot::St(_), Ty::F32 | Ty::F64) => turn(Turn::Real, Ty::F80, ty, &w, Control::default()),
        _ => w,
    }
}

fn name(bits: u32, n: u8) -> &'static str {
    const LONG: [&str; 16] =
        ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    const SHORT: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
    if bits == 64 {
        LONG[n as usize]
    } else {
        SHORT[n as usize & 7]
    }
}

fn spot_of(r: Register) -> (Spot, bool) {
    let full = r.full_register();
    if r.is_gpr() {
        let high = matches!(r, Register::AH | Register::CH | Register::DH | Register::BH);
        (Spot::Reg(if high { r.number() as u8 & 3 } else { full.number() as u8 }), high)
    } else if r.is_k() {
        (Spot::Mask(r.number() as u8), false)
    } else {
        (Spot::Vec(full.number() as u8), false)
    }
}

impl Outside for World<'_> {
    fn stack(&self) -> u64 {
        self.map.stack
    }

    fn control(&self) -> Control {
        self.control
    }

    fn load(&mut self, m: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        let at = if m.space == Space::Flat { at } else { at + self.map.segment(m.space) };
        to.copy_from_slice(self.at(at, to.len())?);
        Ok(())
    }

    fn store(&mut self, m: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        let at = if m.space == Space::Flat { at } else { at + self.map.segment(m.space) };
        self.at(at, from.len())?.copy_from_slice(from);
        Ok(())
    }

    fn fresh(&mut self, at: u64, size: u64) -> Result<(), String> {
        // the ones that are still in use are above
        self.new.retain(|x| x.0 >= at + size);
        self.new.push((at, vec![0xa5; size as usize]));
        Ok(())
    }

    fn call(&mut self, _: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String> {
        let skip = (c.to == To::Value) as usize;
        let sp = self.map.stack.wrapping_add(c.sp as u64);
        let r = self.callee(c, &args[skip..], sp)?;
        Ok(c.abi.rets.iter().zip(r).map(|(p, w)| cut(p.at, p.ty, w)).collect())
    }

    /// Runs the original instruction in the engine.
    fn native(&mut self, f: &Func, n: &Native, args: &[W]) -> Result<Vec<W>, String> {
        let bits = f.bits;
        let i = Decoder::with_ip(bits, &n.code, n.at, DecoderOptions::NONE).decode();
        match n.ins[..] {
            [Place::Fixed(Spot::Control)] => {
                self.control.cw = args[0][0] as u16;
                return Ok(vec![]);
            }
            [Place::Fixed(Spot::Mxcsr)] => {
                self.control.mxcsr = args[0][0] as u32;
                return Ok(vec![]);
            }
            _ => {}
        }
        self.oracle.cpu().profile.avx512 = f.level == Level::Avx512;
        self.oracle.cpu().regs.x87 = X87::default();
        set(self.oracle, bits, Spot::Control, &word(self.control.cw as u64));
        set(self.oracle, bits, Spot::Mxcsr, &word(self.control.mxcsr as u64));
        set(self.oracle, bits, Spot::Flags, &[0; 8]);
        // a register can hold a value and a longer one that begins with it
        let mut given: Vec<_> = n.ins.iter().zip(args).zip(&n.args).collect();
        given.sort_by_key(|x| f.ty(*x.1).bytes());
        for ((p, w), _) in given {
            match p {
                Place::Operand(k) => {
                    let (s, high) = spot_of(i.op_register(*k as u32));
                    let mut w = *w;
                    if high {
                        w[0] = w[0] << 8 | get(self.oracle, bits, s)[0] & !0xff00
                    }
                    set(self.oracle, bits, s, &w)
                }
                Place::Address(_) => {
                    let at = w[0].wrapping_sub(i.memory_displacement64());
                    let base = if i.is_vsib() || i.memory_index() == Register::None { 0 } else { 1 };
                    assert_eq!(base, 0, "the oracle knows no index");
                    set(self.oracle, bits, spot_of(i.memory_base()).0, &word(at))
                }
                Place::Fixed(s) => set(self.oracle, bits, *s, w),
            }
        }
        let data = self.map.data();
        self.oracle.write(data, &self.mem[0].1).unwrap();
        let at = self.map.back();
        self.oracle.write(at, &n.code).unwrap();
        let end = self.oracle.run(at, &[at + n.code.len() as u64], 1000);
        if end != End::Address {
            return Err(format!("the instruction ends with {end:?}"));
        }
        self.oracle.read(data, &mut self.mem[0].1).unwrap();
        self.control = control_of(self.oracle);
        let mut all = vec![];
        for (p, ty) in &n.outs {
            let (s, high) = match p {
                Place::Fixed(s) => (*s, false),
                Place::Operand(k) if i.op_kind(*k as u32) == OpKind::Register => spot_of(i.op_register(*k as u32)),
                _ => return Err("a result in memory".into()),
            };
            let mut w = get(self.oracle, bits, s);
            if high {
                w[0] >>= 8
            }
            all.push(cut(s, *ty, w))
        }
        Ok(all)
    }
}

/// An instruction that the processor of this level does not have, or one with an encoding that does
/// not belong to the rest.
fn strange(level: Level, code: &[u8], bits: u32) -> Option<String> {
    use iced_x86::{CpuidFeature as C, EncodingKind as E};
    for i in Decoder::with_ip(bits, code, 0, DecoderOptions::NONE).iter() {
        let needs = i.cpuid_features().iter().map(|c| match c {
            C::SSE3 | C::SSSE3 | C::SSE4_1 | C::SSE4_2 | C::POPCNT => Level::Sse4,
            C::AVX => Level::Avx,
            C::AVX2 | C::FMA | C::F16C => Level::Avx2,
            C::AVX512F | C::AVX512BW | C::AVX512DQ | C::AVX512VL | C::AVX512CD | C::AVX512_VBMI => Level::Avx512,
            C::AVX512_VBMI2 | C::AVX512_BITALG | C::AVX512_VPOPCNTDQ => Level::Avx512,
            _ => Level::Sse2,
        });
        let e = i.code().op_code().encoding();
        let vector =
            (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Register && i.op_register(k).is_vector_register());
        let old = level >= Level::Avx && vector && e == E::Legacy;
        if needs.max() > Some(level) || old {
            return Some(format!("{:?} at {:#x} does not belong to {level:?}", i.code(), i.ip()));
        }
    }
    None
}

pub fn machine(map: Map) -> Machine {
    let mut m = Machine::new(if map.bits == 64 { "x64" } else { "x86" }).unwrap();
    m.map(map.image, 0x8000, R | WRITE | X).unwrap();
    for (a, n) in map.areas() {
        m.map(a, n as u64, R | WRITE).unwrap()
    }
    m.map(map.bottom(), DEEP, R | WRITE).unwrap();
    m.set_reg("fs_base", map.segment(Space::Fs)).unwrap();
    m.set_reg("gs_base", map.segment(Space::Gs)).unwrap();
    m
}

/// The bytes as they are at this address.
pub fn place(e: &Emitted, at: u64, base: u64) -> Vec<u8> {
    let mut b = e.bytes.clone();
    for f in &e.fixes {
        let to = match f.to {
            Target::At(a) => a,
            Target::Here(n) => at + n as u64,
        };
        let (n, long) = match f.kind {
            Kind::Relative { more } => (to.wrapping_sub(at + f.at as u64 + 4 + more as u64), false),
            Kind::Absolute32 => (to, false),
            Kind::Absolute64 => (to, true),
            Kind::Image32 => (to - base, false),
        };
        let n = n.to_le_bytes();
        let from = f.at as usize;
        b[from..from + if long { 8 } else { 4 }].copy_from_slice(&n[..if long { 8 } else { 4 }])
    }
    b
}

pub fn listing(e: &Emitted, at: u64, map: Map) -> String {
    use iced_x86::Formatter;
    let b = place(e, at, map.image);
    let mut d = Decoder::with_ip(map.bits, &b[..e.data as usize], at, DecoderOptions::NONE);
    let mut f = iced_x86::NasmFormatter::new();
    f.options_mut().set_space_after_operand_separator(true);
    f.options_mut().set_branch_leading_zeros(false);
    f.options_mut().set_hex_prefix("0x");
    f.options_mut().set_hex_suffix("");
    f.options_mut().set_uppercase_hex(false);
    let mut out = String::new();
    while d.can_decode() {
        let i = d.decode();
        let mut s = String::new();
        f.format(&i, &mut s);
        out += &format!("{:x}: {s}\n", i.ip() - at)
    }
    out
}

/// Follows the description for the unwinder from a stack pointer in the middle of the function.
/// Returns the place of the return address and the registers before the function.
fn unwind(
    info: &[u8],
    sp: u64,
    mut pointer: impl FnMut(u8) -> u64,
    b: &mut World,
) -> Result<(u64, Vec<(Spot, u64)>), String> {
    let codes: Vec<u16> = info[4..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let from = if info[3] != 0 { pointer(info[3] & 15) - (info[3] >> 4) as u64 * 16 } else { sp };
    let (mut sp, mut i, mut regs) = (from, 0, vec![]);
    let read = |b: &mut World, at: u64| b.at(at, 8).map(|x| u64::from_le_bytes(x.try_into().unwrap()));
    let mut last = u16::MAX;
    while i < info[2] as usize {
        let (at, op, n) = (codes[i] & 0xff, codes[i] >> 8 & 15, codes[i] >> 12);
        assert!(at <= last && at <= info[1] as u16, "the steps are not sorted");
        last = at;
        let next = codes.get(i + 1).copied().unwrap_or(0) as u64;
        i += match op {
            0 => {
                regs.push((Spot::Reg(n as u8), read(b, sp)?));
                sp += 8;
                1
            }
            1 if n == 0 => {
                sp += next * 8;
                2
            }
            2 => {
                sp += n as u64 * 8 + 8;
                1
            }
            3 => 1,
            4 => {
                regs.push((Spot::Reg(n as u8), read(b, from + next * 8)?));
                2
            }
            8 => {
                regs.push((Spot::Vec(n as u8), read(b, from + next * 16)?));
                2
            }
            _ => return Err(format!("unwind code {op}")),
        }
    }
    Ok((sp, regs))
}

/// The same with the steps of a function for Linux, from this place in its code.
fn caller(
    steps: &[u8],
    at: u64,
    word: u64,
    mut register: impl FnMut(u8) -> u64,
    b: &mut World,
) -> Result<(u64, Vec<(Spot, u64)>), String> {
    let (mut base, mut far, mut saved) = (4, word, [0; 16]);
    for s in steps.chunks_exact(10) {
        let half = |k: usize| u32::from_le_bytes([s[k], s[k + 1], s[k + 2], s[k + 3]]) as u64;
        if half(0) > at {
            break;
        }
        match s[4] {
            0 => (base, far) = (s[5], half(6)),
            1 => saved[s[5] as usize & 15] = half(6),
            2 => saved[s[5] as usize & 15] = 0,
            kind => return Err(format!("unwind step {kind}")),
        }
    }
    let top = register(base).wrapping_add(far);
    let mut regs = vec![];
    for (n, below) in saved.iter().enumerate().filter(|x| *x.1 != 0) {
        let from = b.at(top.wrapping_sub(*below), word as usize)?;
        regs.push((Spot::Reg(n as u8), from.iter().rev().fold(0, |v, x| v << 8 | *x as u64)))
    }
    Ok((top.wrapping_sub(word), regs))
}

/// Machines for one kind of function, used again for every one.
pub struct Bench {
    pub map: Map,
    pub engine: Machine,
    oracle: Machine,
    /// How numbers are rounded.
    pub control: Control,
    /// No kept instruction asks for more than the level of the function.
    pub strict: bool,
}

impl Bench {
    pub fn new(bits: u32, windows: bool) -> Bench {
        let map = Map::new(bits, windows);
        Bench { map, engine: machine(map), oracle: machine(map), control: Control::default(), strict: false }
    }

    /// Compares both. `own` lists places on the stack of the function that matter if the original
    /// code goes on. Returns whether the function could be run.
    pub fn compare(&mut self, f: &Func, seed: u64, own: &[(i64, i64)]) -> Result<bool, String> {
        let (map, bits, control) = (self.map, f.bits, self.control);
        let mut r = Random(seed | 1);
        let start: Vec<W> =
            (0..60).map(|_| std::array::from_fn(|i| if i == 0 { r.number() } else { r.next() })).collect();
        let first = |s: Spot| match s {
            Spot::Reg(n) => start[n as usize],
            Spot::Vec(n) => start[16 + n as usize],
            Spot::St(n) => start[49 + n as usize],
            Spot::Mask(n) => start[52 + (n & 7) as usize],
            Spot::Mxcsr => word(control.mxcsr as u64),
            Spot::Control => word(control.cw as u64),
            _ => start[48],
        };
        let mut a = World::new(map, seed, &mut self.oracle);
        a.control = control;
        let mut args = vec![];
        for p in &f.abi.params {
            let w = match p.at {
                Spot::Stack(n) => {
                    let mut w = [0; 8];
                    let b = a.at(map.stack.wrapping_add(n as u64), p.ty.bytes() as usize)?;
                    w.iter_mut().zip(eval::from_bytes(b)).for_each(|(w, x)| *w = x);
                    w
                }
                s => first(s),
            };
            args.push(cut(p.at, p.ty, w))
        }
        let left = match eval::run(f, &args, &mut a, 20_000) {
            Err(e) if e.contains("undefined") => return Ok(false),
            Err(e) => return Err(format!("the function itself: {e}")),
            Ok(Left::Long) => return Ok(false),
            Ok(l) => l,
        };
        if let Left::Ret(list) = &left {
            for (p, w) in f.abi.rets.iter().zip(list) {
                if let Spot::Stack(n) = p.at {
                    let n = map.stack.wrapping_add(n as u64);
                    a.at(n, p.ty.bytes() as usize)?.copy_from_slice(&bytes(w)[..p.ty.bytes() as usize])
                }
            }
        }
        if let Left::Ret(list) = &left {
            for (p, w) in f.abi.rets.iter().zip(list) {
                match p.at {
                    Spot::Control => a.control.cw = w[0] as u16,
                    Spot::Mxcsr => a.control.mxcsr = w[0] as u32,
                    _ => {}
                }
            }
        }
        let (want, log, after) = (std::mem::take(&mut a.mem), std::mem::take(&mut a.log), a.control);

        let o = Options { windows: map.windows, base: if seed % 3 == 0 { 0 } else { map.image } };
        let mut e = emit(f, &o)?;
        // what refers to the function finds it at its new place
        let moved = e.fixes.iter_mut().filter(|x| x.to == Target::At(f.at));
        moved.for_each(|x| x.to = Target::Here(0));
        let code = place(&e, map.code(), map.image);
        if code.len() > 0x4000 {
            return Ok(false);
        }
        if let Some(s) = strange(f.level, &code[..e.data as usize], bits).filter(|_| self.strict) {
            return Err(format!("{s}\n{}", listing(&e, map.code(), map)));
        }
        let wide = f.level == Level::Avx512;
        // code that ran before keeps the meaning that it had without the extension
        if self.engine.cpu().profile.avx512 != wide {
            self.engine = machine(map);
            self.engine.cpu().profile.avx512 = wide
        }
        let m = &mut self.engine;
        m.write(map.code(), &code).unwrap();
        let mut b = World::new(map, seed, &mut self.oracle);
        b.control = control;
        let word = map.word() as usize;
        b.at(map.stack, word)?.copy_from_slice(&map.back().to_le_bytes()[..word]);
        for (at, x) in &b.mem {
            m.write(*at, x).unwrap()
        }
        for n in 0..if bits == 64 { 16 } else { 8 } {
            set(m, bits, Spot::Reg(n), &first(Spot::Reg(n)));
            set(m, bits, Spot::Vec(n), &first(Spot::Vec(n)));
            set(m, bits, Spot::Vec(n | 16), &first(Spot::Vec(n | 16)));
            set(m, bits, Spot::Mask(n & 7), &first(Spot::Mask(n & 7)))
        }
        m.cpu().regs.x87 = X87::default();
        for s in [Spot::Control, Spot::Mxcsr] {
            set(m, bits, s, &first(s))
        }
        for p in f.abi.params.iter().filter(|p| matches!(p.at, Spot::St(_))) {
            set_as(m, bits, p.at, p.ty, &cut(p.at, p.ty, first(p.at)))
        }
        set(m, bits, Spot::Flags, &first(Spot::Flags));
        set(m, bits, Spot::Reg(4), &eval::word(map.stack));
        let callees: Vec<u64> = (0..16).map(|n| map.callee(n)).chain([map.back()]).collect();
        let mut from = map.code();
        let mut done = 0;
        let show = |s: String| format!("{s}\n{}", listing(&e, map.code(), map));
        loop {
            let end = m.run(from, &callees, 200_000);
            let pc = m.reg(if bits == 64 { "rip" } else { "eip" }).unwrap();
            let read = |m: &mut Machine, b: &mut World| b.mem.iter_mut().for_each(|(a, x)| m.read(*a, x).unwrap());
            read(m, &mut b);
            let sp = get(m, bits, Spot::Reg(4))[0];
            let is_stop = matches!(end, End::Interrupt { number: 3 | 6, .. } | End::Invalid);
            if left == Left::Stop && is_stop {
                break;
            }
            if end != End::Address {
                return Err(show(format!("{end:?} at {:#x}, stack {sp:#x}", pc.wrapping_sub(map.code()))));
            }
            if let Left::Lost(to, list) = &left {
                if done == log.len() && pc == *to {
                    let Some(pretend_ssa::End::Lost(_, all)) = f
                        .blocks
                        .iter()
                        .map(|b| &b.end)
                        .find(|e| matches!(e, pretend_ssa::End::Lost(_, l) if l.len() == list.len()))
                    else {
                        return Err("no such end".into());
                    };
                    for ((s, v), w) in all.iter().zip(list) {
                        let got = cut(*s, f.ty(*v), get_as(m, bits, *s, f.ty(*v)));
                        if got != cut(*s, f.ty(*v), *w) {
                            return Err(show(format!("{s} is {got:x?} instead of {w:x?}")));
                        }
                    }
                    for (n, size) in own {
                        let i = (map.stack as i64 + n - want[1].0 as i64) as usize;
                        if want[1].1[i..i + *size as usize] != b.mem[1].1[i..i + *size as usize] {
                            return Err(show(format!("the stack differs at {n:#x}")));
                        }
                    }
                    break;
                }
            }
            if pc == map.back() {
                let Left::Ret(list) = &left else { return Err(show(format!("returned instead of {left:x?}"))) };
                if sp != map.stack + word as u64 + f.abi.pops as u64 {
                    return Err(show(format!("the stack pointer is off by {:#x}", sp.wrapping_sub(map.stack))));
                }
                for (p, w) in f.abi.rets.iter().zip(list) {
                    let got = match p.at {
                        Spot::Stack(n) => {
                            eval::from_bytes(b.at(map.stack.wrapping_add(n as u64), p.ty.bytes() as usize)?)
                        }
                        s => get_as(m, bits, s, p.ty),
                    };
                    let (got, w) = (cut(p.at, p.ty, got), cut(p.at, p.ty, *w));
                    if got != w {
                        return Err(show(format!("{} is {got:x?} instead of {w:x?}", p.at)));
                    }
                }
                break;
            }
            // a function outside, or the one that takes the place of this one
            let Some(c) = f.calls.iter().find(|c| match c.to {
                To::Code(a) => a == pc,
                To::Import(a) => a - map.slot(0) == (pc - map.callee(0)) / 2,
                To::Value => pc == map.callee(9),
            }) else {
                return Err(show(format!("a call of {pc:#x}")));
            };
            let mut list = vec![];
            for p in &c.abi.params {
                list.push(match p.at {
                    Spot::Stack(n) => {
                        eval::from_bytes(b.at(sp.wrapping_add(n as u64), p.ty.bytes() as usize).map_err(&show)?)
                    }
                    s => get_as(m, bits, s, p.ty),
                })
            }
            // the callee takes its arguments from the stack of x87 and finds it empty otherwise
            let taken = c.abi.params.iter().filter(|p| matches!(p.at, Spot::St(_))).count() as u32;
            let left_there = m.cpu().regs.x87.used.count_ones();
            if left_there != taken {
                return Err(show(format!("{left_there} numbers on the stack of x87 at a call")));
            }
            b.control = control_of(m);
            m.cpu().regs.x87 = X87::default();
            set(m, bits, Spot::Control, &eval::word(b.control.cw as u64));
            if (bits == 64 || !map.windows) && (sp + word as u64) % 16 != 0 {
                return Err(show("the stack is not aligned at a call".into()));
            }
            let r = b.callee(c, &list, sp + word as u64).map_err(&show)?;
            if b.log.last() != log.get(done) {
                return Err(show(format!("{:?} instead of {:?}", b.log.last(), log.get(done))));
            }
            done += 1;
            let ret = b.at(sp, word)?.iter().rev().fold(0, |v, b| v << 8 | *b as u64);
            let is_last = matches!((&left, done == log.len()), (Left::Tail(_), true));
            // everywhere but on Windows no function is without a description
            if !is_last && (!map.windows || !e.unwind.is_empty()) {
                let below = sp + word as u64;
                let register = |n: u8| if n == 4 { below } else { get(m, bits, Spot::Reg(n))[0] };
                let found = if map.windows {
                    unwind(&e.unwind, below, register, &mut b)
                } else {
                    // the address behind the call can belong to the next block
                    caller(&e.unwind, ret.wrapping_sub(map.code() + 1), word as u64, register, &mut b)
                };
                let (at, regs) = found.map_err(&show)?;
                let all = if bits == 32 { u32::MAX as u64 } else { u64::MAX };
                if at != map.stack || regs.iter().any(|(s, v)| *v != first(*s)[0] & all) {
                    return Err(show(format!("unwinding ends at {at:#x} with {regs:x?}")));
                }
            }
            if ret == map.back() {
                let Left::Tail(_) = left else { return Err(show("a call at the end that is none".into())) };
                if sp != map.stack {
                    return Err(show("the stack pointer is wrong at the last call".into()));
                }
                break;
            }
            // the callee uses its registers, its stack and the memory of its arguments
            let home = if bits == 64 && map.windows { 32 } else { 0 };
            let junk = |i: u64| mix(seed ^ 0x77, i) as u8;
            let below = sp - 0x100;
            b.at(below, 0x100 + word + home)?.iter_mut().enumerate().for_each(|(i, x)| *x = junk(i as u64));
            for p in &c.abi.params {
                if let Spot::Stack(n) = p.at {
                    b.at(sp + n as u64, p.ty.bytes() as usize)?.fill(0x5a)
                }
            }
            for s in RegSet::RARE.without(c.abi.keeps).spots() {
                set(m, bits, s, &std::array::from_fn(|i| mix(seed ^ i as u64, spot(s))))
            }
            for n in 0..if bits == 64 { 16 } else { 8 } {
                for s in [Spot::Reg(n), Spot::Vec(n)] {
                    if !c.abi.keeps.has(s) && s != Spot::Reg(4) {
                        set(m, bits, s, &std::array::from_fn(|i| mix(seed ^ i as u64, n as u64)))
                    } else if let Spot::Vec(_) = s {
                        // only the lower half is kept
                        let w = get(m, bits, s);
                        set(m, bits, s, &[w[0], w[1], !w[0], !w[1], 0, 0, 0, 0])
                    }
                }
            }
            set(m, bits, Spot::Flags, &eval::word(mix(seed, 5)));
            for (p, w) in c.abi.rets.iter().zip(&r) {
                match p.at {
                    Spot::Stack(n) => {
                        b.at(sp + n as u64, p.ty.bytes() as usize)?.copy_from_slice(&bytes(w)[..p.ty.bytes() as usize])
                    }
                    s => set_as(m, bits, s, p.ty, &cut(s, p.ty, *w)),
                }
            }
            for (at, x) in &b.mem {
                m.write(*at, x).unwrap()
            }
            let pops = if c.abi.loose { 4 * (mix(seed, 6) % 9) } else { c.abi.pops as u64 };
            set(m, bits, Spot::Reg(4), &eval::word(sp + word as u64 + pops));
            from = ret
        }
        if done != log.len() {
            return Err(show(format!("{done} calls instead of {}", log.len())));
        }
        let hashes = [want.clone(), b.mem.clone()].map(|mem| {
            let mut mem = mem;
            // the return address, and what was passed to the function
            let i = (map.stack - mem[1].0) as usize;
            mem[1].1[i..i + word].fill(0);
            [mem.swap_remove(4), mem.swap_remove(3), mem.swap_remove(2), mem.swap_remove(0)]
        });
        if left != Left::Stop && !matches!(left, Left::Tail(_)) && hashes[0] != hashes[1] {
            for (x, y) in hashes[0].iter().zip(&hashes[1]) {
                if let Some(i) = (0..SIZE).find(|i| x.1[*i] != y.1[*i]) {
                    return Err(show(format!(
                        "memory differs at {:#x}: {:x?}, {:x?}",
                        x.0 + i as u64,
                        &x.1[i..i + 8.min(SIZE - i)],
                        &y.1[i..i + 8.min(SIZE - i)]
                    )));
                }
            }
        }
        if !matches!(left, Left::Ret(_)) {
            return Ok(true);
        }
        let given = f.abi.rets.iter().filter(|p| matches!(p.at, Spot::St(_))).count() as u32;
        let left_there = m.cpu().regs.x87.used.count_ones();
        if left_there != given {
            return Err(show(format!("{left_there} numbers on the stack of x87 at the end")));
        }
        let now = control_of(m);
        if (now.cw, now.mxcsr) != (after.cw, after.mxcsr) {
            return Err(show(format!("the control registers are {now:x?} instead of {after:x?}")));
        }
        for n in 0..if bits == 64 { 16 } else { 8 } {
            for s in [Spot::Reg(n), Spot::Vec(n)] {
                if f.abi.keeps.has(s) && !f.abi.rets.iter().any(|p| p.at == s) && s != Spot::Reg(4) {
                    let (got, old) = (get(m, bits, s), first(s));
                    let mask = if bits == 32 && matches!(s, Spot::Reg(_)) { u32::MAX as u64 } else { u64::MAX };
                    let half = matches!(s, Spot::Vec(_)) as usize;
                    if got[0] != old[0] & mask || half == 1 && got[1] != old[1] {
                        return Err(show(format!("{s} is not kept")));
                    }
                }
            }
        }
        // unlike of the others, a caller that knows about one of these uses all of its bits
        let given = f.abi.rets.iter().map(|p| p.at).collect();
        for s in f.abi.keeps.both(RegSet::RARE).without(given).spots().filter(|_| wide && bits == 64) {
            let count = if matches!(s, Spot::Vec(_)) { 8 } else { 1 };
            if get(m, bits, s)[..count] != first(s)[..count] {
                return Err(show(format!("{s} is not kept")));
            }
        }
        Ok(true)
    }
}
