//! Random functions that look like recovered machine code, and random surroundings to compare two
//! versions of a function by what they do.

use crate::abi::{Abi, Conv, Part, Spot, RAX, RBX, RDX};
use crate::eval::{run, Left, Outside, W};
use crate::real::{Control, Float, Order, Round, Turn};
use crate::wide::{mask_of, Alu, Cmp};
use crate::{Bb, Build, Call, Edge, Effects, End, Func, Level, Mem, Native, Op, Place, Space, To, Ty, Val, ENTRY};
use shared::Shared;
use std::collections::BTreeMap;

mod parts;
mod shared;
mod small;

pub use small::{paste, smaller};

#[derive(Clone, Debug)]
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Random {
        Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n.max(1)
    }

    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn pick<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }

    /// Small numbers, limits of the types and anything else.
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

/// What a random function may contain.
#[derive(Clone, Copy, Debug)]
pub struct Wish {
    pub bits: u32,
    /// Roughly the number of machine instructions.
    pub size: usize,
    pub stack: bool,
    pub memory: bool,
    pub calls: bool,
    pub vectors: bool,
    pub loops: bool,
    /// Parts whose order is decided by a state variable.
    pub flat: bool,
    /// Floating-point numbers and the vectors of this level.
    pub wide: Option<Level>,
    /// Memory on the stack whose size is only known at run time.
    pub alloc: bool,
    /// Changes of the control registers for floating-point numbers.
    pub modes: bool,
    /// Loops over memory that are written out, also some in which one round does not fit the others.
    pub copies: bool,
    /// Registers of an interpreter in a structure that a pointer leads to.
    pub fields: bool,
    /// Parts whose order is decided by small numbers, which can be in memory or follow from each other.
    pub states: bool,
    /// Several results of the function and of what it calls. With AVX-512 some are in registers that only it has.
    pub many: bool,
}

impl Wish {
    pub fn all(bits: u32, size: usize) -> Wish {
        let wide = None;
        let (alloc, modes, copies) = (false, false, false);
        let (fields, states, many) = (false, false, false);
        let all = true;
        Wish {
            bits,
            size,
            stack: all,
            memory: all,
            calls: all,
            vectors: all,
            loops: all,
            flat: all,
            wide,
            alloc,
            modes,
            copies,
            fields,
            states,
            many,
        }
    }

    /// With every operation on floating-point numbers and vectors up to this level.
    pub fn wide(bits: u32, size: usize, level: Level) -> Wish {
        Wish { wide: Some(level), ..Wish::all(bits, size) }
    }
}

const REGS: [u8; 6] = [1, 2, 3, 6, 7, 0];
const DATA: u64 = 0x1_4001_0000;
const LOW: i64 = -0x70;
/// Start of the memory for pointers that are rounded down, below that of calls.
const ROUNDED: i64 = LOW - 0x120;

struct Maker<'a> {
    b: Build<'a>,
    r: Random,
    w: Wish,
    word: Ty,
    regs: Vec<Val>,
    left: usize,
    /// Loops inside of loops multiply the steps.
    deep: usize,
    /// Pointers to structures.
    bases: Vec<Val>,
    /// Arguments in vectors and masks, and where results of this kind go.
    others: Vec<(Part, Val)>,
}

/// A function with this seed, the same one every time.
pub fn func(seed: u64, w: &Wish) -> Func {
    let mut f = Func::new(if w.bits == 64 { 0x1_4000_1000 } else { 0x40_1000 }, w.bits);
    f.level = w.wide.unwrap_or_default();
    let word = f.word();
    let conv = if w.bits == 64 { Conv::Win64 } else { Conv::Cdecl };
    let mut regs = vec![];
    for r in REGS {
        regs.push(f.new_param(ENTRY, word));
        f.abi.params.push(Part { at: Spot::Reg(r), ty: word })
    }
    f.new_param(ENTRY, word);
    f.abi.params.push(Part { at: Spot::Stack(0x30), ty: word });
    f.abi.rets = vec![Part { at: Spot::Reg(RAX), ty: word }, Part { at: Spot::Reg(RBX), ty: word }];
    let mut others = vec![];
    if w.many {
        f.abi.rets.push(Part { at: Spot::Reg(RDX), ty: word });
        for p in parts::registers(w) {
            others.push((p, f.new_param(ENTRY, p.ty)));
            f.abi.params.push(p);
            f.abi.rets.push(p)
        }
    }
    f.abi.keeps = conv.keeps();
    if w.stack && seed % 4 == 3 {
        f.low = ROUNDED - if w.bits == 64 { 0x20 } else { 0 }
    }
    let (size, saved) = (w.size, regs[2]);
    let (b, r) = (Build::new(&mut f, ENTRY), Random::new(seed));
    let mut m = Maker { b, r, w: *w, word, regs, left: size, deep: 0, bases: vec![], others };
    let slot = m.b.stack(-8);
    m.b.store(Mem::FLAT, slot, saved);
    if w.fields {
        m.structures()
    }
    while m.left > 0 {
        m.block(3)
    }
    let slot = m.b.stack(-8);
    let old = m.b.load(Mem::FLAT, word, slot);
    let end = match m.r.below(12) {
        0 if w.calls => {
            let abi = Abi { rets: m.b.f.abi.rets.clone(), ..conv.abi(&[word], None) };
            let (to, args) = (To::Code(0x40_3000), vec![m.regs[0]]);
            m.b.f.calls.push(Call { to, abi, args, sp: 0, effects: Effects::ALL });
            End::Tail(m.b.f.calls.len() as u32 - 1)
        }
        1 => End::Lost(m.regs[1], vec![(Spot::Reg(RAX), m.regs[5]), (Spot::Reg(RBX), old)]),
        _ => {
            let mut all = vec![m.regs[5], old];
            all.extend(m.results());
            End::Ret(all)
        }
    };
    let at = m.b.at;
    m.b.f.block_mut(at).end = end;
    f
}

impl Maker<'_> {
    fn end(&mut self, e: End) {
        let at = self.b.at;
        self.b.f.block_mut(at).end = e
    }

    fn join(&mut self) -> Bb {
        let b = self.b.f.new_block(0);
        for _ in 0..self.regs.len() {
            self.b.f.new_param(b, self.word);
        }
        b
    }

    fn edge(&self, to: Bb) -> Edge {
        Edge { to, args: self.regs.clone() }
    }

    fn enter(&mut self, b: Bb) {
        self.b.go(b);
        self.regs = self.b.f.block(b).params.clone()
    }

    /// Goes on in a block without parameters that has one way in.
    fn inner(&mut self) -> Bb {
        self.b.f.new_block(0)
    }

    fn block(&mut self, depth: usize) {
        let n = 1 + self.r.below(6);
        for _ in 0..n {
            if self.w.alloc && self.r.chance(10) {
                self.area()
            } else if self.b.f.low != 0 && self.r.chance(10) {
                self.rounded()
            } else {
                self.step()
            }
            self.left = self.left.saturating_sub(1)
        }
        if depth == 0 || self.left == 0 {
            return;
        }
        if self.w.states && self.deep < 2 && self.r.chance(40) {
            return self.dispatcher(depth);
        }
        match self.r.below(8) {
            0..=2 => self.branch(depth),
            3 if self.w.loops && self.deep < 2 => self.repeat(depth, true),
            4 if self.w.loops && self.deep < 2 => self.repeat(depth, false),
            5 => self.switch(depth),
            6 if self.w.flat && self.deep < 2 => self.flat(depth),
            _ => {}
        }
    }

    /// New memory on the stack, used at a constant and at a calculated place.
    fn area(&mut self) {
        let size = self.reg();
        let size = self.b.with(Op::And, size, 0x70);
        let size = self.b.with(Op::Add, size, 0x40);
        let at = self.b.alloc(size);
        let (first, i, v) = (self.reg(), self.reg(), self.reg());
        let i = self.b.with(Op::And, i, 0x38);
        let other = self.b.bin(Op::Add, at, i);
        self.b.store(Mem::FLAT, at, first);
        self.b.store(Mem::FLAT, other, v);
        for at in [at, other] {
            let v = self.b.load(Mem::FLAT, self.word, at);
            self.set(v)
        }
        if self.r.chance(50) {
            self.b.release(at);
        }
    }

    /// A pointer that is rounded down, so that it may be below every distance in the function.
    fn rounded(&mut self) {
        let k = 3 + self.r.below(4);
        let at = self.b.stack(ROUNDED + (1 << k) + self.r.below(0x20) as i64);
        let at = if self.r.chance(70) {
            self.b.with(Op::And, at, (self.word.mask() >> k) << k)
        } else {
            let at = self.b.with(Op::Shr, at, k);
            self.b.with(Op::Shl, at, k)
        };
        let (i, first, v) = (self.reg(), self.reg(), self.reg());
        let i = self.b.with(Op::And, i, 0x38);
        let other = self.b.bin(Op::Add, at, i);
        self.b.store(Mem::FLAT, at, first);
        self.b.store(Mem::FLAT, other, v);
        if self.w.calls && self.r.chance(60) {
            let (abi, args) = (self.convention(2), vec![self.reg(), self.reg()]);
            self.call_with(abi, args, self.b.f.low)
        }
        for at in [at, other] {
            let v = self.b.load(Mem::FLAT, self.word, at);
            self.set(v)
        }
    }

    fn branch(&mut self, depth: usize) {
        let c = self.condition();
        let (yes, no, on) = (self.inner(), self.inner(), self.join());
        self.end(End::If(c, Edge::new(yes), Edge::new(no)));
        let old = self.regs.clone();
        self.b.go(yes);
        self.block(depth - 1);
        self.end(End::Jump(self.edge(on)));
        self.b.go(no);
        self.regs = old;
        if self.r.chance(60) {
            self.block(depth - 1)
        }
        self.end(End::Jump(self.edge(on)));
        self.enter(on)
    }

    fn switch(&mut self, depth: usize) {
        let x = self.reg();
        let n = 2 + self.r.below(3);
        let x = self.b.with(Op::And, x, 7);
        let on = self.join();
        let all: Vec<Bb> = (0..=n).map(|_| self.inner()).collect();
        let list = (0..n).map(|i| (i, Edge::new(all[i as usize]))).collect();
        self.end(End::Switch(x, list, Some(Edge::new(all[n as usize]))));
        let old = self.regs.clone();
        for b in all {
            self.b.go(b);
            self.regs = old.clone();
            self.block(depth - 1);
            self.end(End::Jump(self.edge(on)))
        }
        self.enter(on)
    }

    fn repeat(&mut self, depth: usize, top: bool) {
        let head = self.join();
        let count = self.b.f.new_param(head, self.word);
        let first = self.r.below(5) + !top as u64;
        let mut e = self.edge(head);
        e.args.push(self.b.con(self.word, first));
        self.end(End::Jump(e));
        self.enter(head);
        self.regs.pop();
        self.deep += 1;
        let on = self.join();
        let test = |m: &mut Self, v: Val, back: Edge, on: Bb| {
            let c = m.b.with(Op::Eq, v, 0);
            let out = m.edge(on);
            m.end(End::If(c, out, back))
        };
        if top {
            let body = self.inner();
            test(self, count, Edge::new(body), on);
            self.b.go(body)
        }
        self.block(depth - 1);
        let next = self.b.with(Op::Sub, count, 1);
        let mut back = self.edge(head);
        back.args.push(next);
        if top {
            self.end(End::Jump(back))
        } else {
            test(self, next, back, on)
        }
        self.deep -= 1;
        self.enter(on)
    }

    fn flat(&mut self, depth: usize) {
        let head = self.join();
        let state = self.b.f.new_param(head, Ty::I32);
        let n = 2 + self.r.below(3) as usize;
        let codes: Vec<u64> = (0..=n).map(|i| self.r.next() & 0xffff_ff00 | i as u64).collect();
        let mut e = self.edge(head);
        e.args.push(self.b.con(Ty::I32, codes[0]));
        self.end(End::Jump(e));
        self.enter(head);
        self.regs.pop();
        let old = self.regs.clone();
        let on = self.join();
        self.deep += 1;
        for i in 0..n {
            let (hit, miss) = (self.inner(), self.inner());
            let c = self.b.with(Op::Eq, state, codes[i]);
            self.end(End::If(c, Edge::new(hit), Edge::new(miss)));
            self.b.go(hit);
            self.regs = old.clone();
            self.block(depth.saturating_sub(2));
            let next = self.b.con(Ty::I32, codes[i + 1]);
            let next = if i + 2 <= n && self.r.chance(50) {
                let (c, far) = (self.condition(), self.r.below((n - i) as u64) as usize + i + 1);
                let far = self.b.con(Ty::I32, codes[far]);
                self.b.select(c, next, far)
            } else {
                next
            };
            let mut back = self.edge(head);
            back.args.push(next);
            self.end(End::Jump(back));
            self.b.go(miss)
        }
        self.regs = old;
        self.end(End::Jump(self.edge(on)));
        self.deep -= 1;
        self.enter(on)
    }

    fn reg(&mut self) -> Val {
        self.r.pick(&self.regs)
    }

    fn set(&mut self, v: Val) {
        let n = self.r.below(self.regs.len() as u64) as usize;
        self.regs[n] = v
    }

    /// Writes a part of a register the way the processor does.
    fn write(&mut self, v: Val) {
        let n = self.r.below(self.regs.len() as u64) as usize;
        let ty = self.b.f.ty(v);
        self.regs[n] = if ty.bits() >= 32 {
            self.b.zext(v, self.word)
        } else {
            let high = self.b.with(Op::And, self.regs[n], !ty.mask() & self.word.mask());
            let low = self.b.zext(v, self.word);
            self.b.bin(Op::Or, high, low)
        }
    }

    fn width(&mut self) -> Ty {
        let t = self.r.pick(&[Ty::I8, Ty::I16, Ty::I32, Ty::I32, Ty::I64, Ty::I64]);
        if t.bits() > self.word.bits() {
            Ty::I32
        } else {
            t
        }
    }

    fn part(&mut self, ty: Ty) -> Val {
        let v = self.reg();
        self.b.fit(v, ty)
    }

    fn operand(&mut self, ty: Ty) -> Val {
        if self.r.chance(40) {
            let n = self.r.number();
            self.b.con(ty, n)
        } else {
            self.part(ty)
        }
    }

    fn condition(&mut self) -> Val {
        let ty = self.width();
        let (a, b) = (self.part(ty), self.operand(ty));
        match self.r.below(9) {
            0 => {
                // the sign differs from the overflow, as after a comparison of the processor
                let d = self.b.bin(Op::Sub, a, b);
                let (x, y) = (self.b.bin(Op::Xor, a, b), self.b.bin(Op::Xor, a, d));
                let o = self.b.bin(Op::And, x, y);
                let zero = self.b.con(ty, 0);
                let (s, o) = (self.b.bin(Op::Slt, d, zero), self.b.bin(Op::Slt, o, zero));
                self.b.bin(Op::Ne, s, o)
            }
            1 => {
                let d = self.b.bin(Op::Sub, a, b);
                self.b.with(Op::Eq, d, 0)
            }
            2 => {
                let bit = self.r.below(ty.bits() as u64);
                let s = self.b.with(Op::Shr, a, bit);
                self.b.trunc(s, Ty::I1)
            }
            n => self.b.bin([Op::Eq, Op::Ne, Op::Ult, Op::Ule, Op::Slt, Op::Sle][n as usize - 3], a, b),
        }
    }

    fn slot(&mut self, size: i64) -> Val {
        let n = if self.r.chance(70) { LOW + 8 * self.r.below(12) as i64 } else { LOW + self.r.below(90) as i64 };
        self.b.stack(n.min(-8 - size))
    }

    fn address(&mut self) -> (Mem, Val) {
        let hard = self.r.chance(5);
        let space = if self.r.chance(5) { Space::Gs } else { Space::Flat };
        let base = if self.r.chance(50) { self.b.image(DATA & self.word.mask()) } else { self.regs[1] };
        let mut at = self.b.with(Op::Add, base, self.r.0 & 24);
        if self.r.chance(30) {
            let i = self.reg();
            let i = self.b.with(Op::And, i, 15);
            let i = self.b.with(Op::Shl, i, 2);
            at = self.b.bin(Op::Add, at, i)
        }
        (Mem { space, hard }, at)
    }

    /// A value of any type, calculated by up to `deep` operations in a row.
    fn any(&mut self, ty: Ty, deep: usize) -> Val {
        if ty.is_vector() {
            return self.lanes(ty, deep);
        }
        if ty.is_float() {
            return self.number(ty, deep);
        }
        if ty == Ty::I1 {
            return self.condition();
        }
        if ty.bits() <= self.word.bits() {
            return self.operand(ty);
        }
        let (low, high) = (self.part(Ty::I32), self.operand(Ty::I32));
        let (low, high) = (self.b.zext(low, ty), self.b.zext(high, ty));
        let high = self.b.with(Op::Shl, high, 32);
        self.b.bin(Op::Or, high, low)
    }

    fn round(&mut self) -> Round {
        self.r.pick(&[Round::Now, Round::Near, Round::Down, Round::Up, Round::Zero, Round::Zero])
    }

    fn number(&mut self, ty: Ty, deep: usize) -> Val {
        let small = if self.r.chance(50) { Ty::F32 } else { Ty::F64 };
        if deep == 0 || self.r.chance(20) {
            return match self.r.below(3) {
                0 if ty != Ty::F80 => {
                    let special = [0.0f64, -0.0, 1.0, -2.5, 1e30, 1e-310, f64::INFINITY, f64::NAN, 4294967296.0];
                    let v = self.r.pick(&special);
                    let bits = if ty == Ty::F64 { v.to_bits() } else { (v as f32).to_bits() as u64 };
                    self.b.pure(Op::Real(bits), ty, &[])
                }
                1 if ty != Ty::F80 => {
                    let v = self.any(if ty == Ty::F64 { Ty::I64 } else { Ty::I32 }, 0);
                    self.b.pure(Op::Raw, ty, &[v])
                }
                _ => {
                    let from = self.r.pick(&[Ty::I16, Ty::I32, Ty::I64]);
                    let v = self.any(from, 0);
                    self.b.pure(Op::Turn(Turn::FromS), ty, &[v])
                }
            };
        }
        let d = deep - 1;
        if self.r.chance(20) {
            let v = self.number(if ty == Ty::F80 { small } else { Ty::F80 }, d);
            return self.b.pure(Op::Turn(Turn::Real), ty, &[v]);
        }
        let mut all = vec![Float::Add, Float::Sub, Float::Mul, Float::Div, Float::Sqrt, Float::Neg, Float::Abs];
        all.push(Float::Round(self.round()));
        if ty == Ty::F80 {
            all.extend([Float::Sin, Float::Cos, Float::Atan, Float::Log, Float::Exp1, Float::Scale, Float::Exponent])
        } else {
            all.extend([Float::Min, Float::Max]);
            if self.w.wide >= Some(Level::Avx2) {
                all.extend([Float::Fma, Float::Fms, Float::Fnma, Float::Fnms])
            }
        }
        let op = self.r.pick(&all);
        let a: Vec<Val> = (0..op.count()).map(|_| self.number(ty, d)).collect();
        self.b.pure(Op::Float(op), ty, &a)
    }

    fn lane(&mut self) -> Ty {
        self.r.pick(&[Ty::I8, Ty::I16, Ty::I32, Ty::I64])
    }

    fn mask(&mut self, ty: Ty, lane: Ty, deep: usize) -> Val {
        let to = mask_of(ty, lane);
        if deep == 0 || self.r.chance(30) {
            return self.any(to, 0);
        }
        let a = self.lanes(ty, deep - 1);
        if self.r.chance(30) {
            return self.b.pure(Op::Signs(lane), to, &[a]);
        }
        let b = self.lanes(ty, deep - 1);
        let (lane, c) = if lane.bits() >= 32 && self.r.chance(50) {
            let o = self.r.pick(&[Order::Eq, Order::Lt, Order::Le, Order::Un]);
            (if lane == Ty::I32 { Ty::F32 } else { Ty::F64 }, Cmp::Float(o))
        } else {
            (lane, self.r.pick(&[Cmp::Eq, Cmp::Ne, Cmp::Ult, Cmp::Ule, Cmp::Slt, Cmp::Sle]))
        };
        self.b.pure(Op::EachCmp(lane, c), to, &[a, b])
    }

    fn lanes(&mut self, ty: Ty, deep: usize) -> Val {
        let lane = self.lane();
        if deep == 0 || self.r.chance(15) {
            return match self.r.below(4) {
                0 => {
                    let v = self.any(lane, 0);
                    self.b.pure(Op::Splat, ty, &[v])
                }
                1 => {
                    let v = std::array::from_fn(|_| self.r.next() as u8);
                    self.b.wide(ty, v)
                }
                2 if self.w.stack => {
                    let at = self.slot(ty.bytes() as i64);
                    self.b.load(Mem::FLAT, ty, at)
                }
                _ => {
                    let mut v = self.b.wide(ty, [0; 64]);
                    for _ in 0..2 {
                        let x = self.any(lane, 0);
                        let at = self.r.below((ty.bytes() / lane.bytes()) as u64) as u32 * lane.bytes();
                        v = self.b.pure(Op::Put(at as u8), ty, &[v, x])
                    }
                    v
                }
            };
        }
        let d = deep - 1;
        let real = if self.r.chance(50) { Ty::F32 } else { Ty::F64 };
        match self.r.below(16) {
            0..=2 => {
                let op = self.r.pick(&[Op::And, Op::Or, Op::Xor, Op::Not]);
                let a: Vec<Val> = (0..op.count()).map(|_| self.lanes(ty, d)).collect();
                self.b.pure(op, ty, &a)
            }
            3..=5 => {
                let ints = [
                    [Alu::Add, Alu::Sub, Alu::Mul, Alu::HighU, Alu::HighS, Alu::HighR],
                    [Alu::AddSatU, Alu::AddSatS, Alu::SubSatU, Alu::SubSatS, Alu::MinU, Alu::MinS],
                    [Alu::MaxU, Alu::MaxS, Alu::AvgU, Alu::Abs, Alu::Popcnt, Alu::Clz],
                    [Alu::Shl, Alu::Shr, Alu::Sar, Alu::Rol, Alu::Ror, Alu::Add],
                ];
                let op = self.r.pick(&self.r.clone().pick(&ints));
                let mut a: Vec<Val> = (0..op.count()).map(|_| self.lanes(ty, d)).collect();
                if matches!(op, Alu::Shl | Alu::Shr | Alu::Sar | Alu::Rol | Alu::Ror) && self.r.chance(80) {
                    let n = self.r.below(lane.bits() as u64 + 2);
                    let n = self.b.con(lane, n);
                    a[1] = self.b.pure(Op::Splat, ty, &[n])
                }
                self.b.pure(Op::Each(lane, op), ty, &a)
            }
            6 | 7 => {
                let mut all = vec![Float::Add, Float::Sub, Float::Mul, Float::Div, Float::Min, Float::Max, Float::Sqrt];
                all.push(Float::Round(self.round()));
                let op = self.r.pick(&all);
                let a: Vec<Val> = (0..op.count()).map(|_| self.lanes(ty, d)).collect();
                self.b.pure(Op::Each(real, Alu::Float(op)), ty, &a)
            }
            8 => {
                let turns = [
                    (Ty::I32, Ty::F32, Turn::FromS),
                    (Ty::I32, Ty::F64, Turn::FromS),
                    (Ty::F32, Ty::I32, Turn::ToS(Round::Zero)),
                    (Ty::F64, Ty::I32, Turn::ToS(Round::Now)),
                    (Ty::F32, Ty::F64, Turn::Real),
                    (Ty::F64, Ty::F32, Turn::Real),
                    (Ty::I8, Ty::I32, Turn::Sext),
                    (Ty::I8, Ty::I16, Turn::Zext),
                    (Ty::I32, Ty::I64, Turn::Zext),
                    (Ty::I16, Ty::I8, Turn::SatSU),
                    (Ty::I32, Ty::I16, Turn::SatS),
                    (Ty::I64, Ty::I32, Turn::Trunc),
                ];
                let (from, to, t) = self.r.pick(&turns);
                let a = self.lanes(ty, d);
                self.b.pure(Op::EachTurn(from, to, t), ty, &[a])
            }
            9 => {
                let m = self.mask(ty, lane, d);
                self.b.pure(Op::Spread(lane), ty, &[m])
            }
            10 => {
                let (m, a, b) = (self.mask(ty, lane, d), self.lanes(ty, d), self.lanes(ty, d));
                self.b.pure(Op::Blend(lane), ty, &[m, a, b])
            }
            11 | 12 => {
                let (a, b) = (self.lanes(ty, d), self.lanes(ty, d));
                let (n, size) = ((ty.bytes() / lane.bytes()) as u64, lane.bytes() as u8);
                let mut list = vec![];
                for _ in 0..n {
                    let from = self.r.below(2 * n + 1) as u8;
                    list.extend((0..size).map(|i| if from as u64 == 2 * n { 255 } else { from * size + i }))
                }
                self.b.shuffle(ty, a, b, list)
            }
            13 => {
                let (i, a) = (self.lanes(ty, d), self.lanes(ty, d));
                self.b.pure(self.r.clone().pick(&[Op::PickBytes, Op::Pick(lane)]), ty, &[i, a])
            }
            14 => {
                let (i, a, b) = (self.lanes(ty, d), self.lanes(ty, d), self.lanes(ty, d));
                self.b.pure(Op::Pick2(lane), ty, &[i, a, b])
            }
            _ => {
                let (m, a, b) = (self.mask(ty, lane, d), self.lanes(ty, d), self.lanes(ty, d));
                self.b.pure(self.r.clone().pick(&[Op::Compress(lane), Op::Expand(lane)]), ty, &[m, a, b])
            }
        }
    }

    /// Floating-point numbers and vectors, with a result that ends in a register or in memory.
    fn wide(&mut self, level: Level) {
        let ty = match level {
            Level::Sse2 | Level::Sse4 => Ty::V128,
            Level::Avx512 => self.r.pick(&[Ty::V128, Ty::V256, Ty::V512]),
            _ => self.r.pick(&[Ty::V128, Ty::V256]),
        };
        let lane = self.lane();
        let v = match self.r.below(8) {
            0 | 1 => {
                let from = self.r.pick(&[Ty::F32, Ty::F64, Ty::F64, Ty::F80]);
                let v = self.number(from, 2);
                let to = self.width();
                let t = Turn::ToS(self.round());
                self.b.pure(Op::Turn(t), if to == Ty::I8 { Ty::I32 } else { to }, &[v])
            }
            2 => {
                let from = self.r.pick(&[Ty::F32, Ty::F64, Ty::F80]);
                let (a, b) = (self.number(from, 1), self.number(from, 1));
                let o = self.r.pick(&[Order::Eq, Order::Lt, Order::Le, Order::Un]);
                let c = self.b.pure(Op::Fcmp(o), Ty::I1, &[a, b]);
                self.b.zext(c, Ty::I8)
            }
            3 => {
                let m = self.mask(ty, lane, 2);
                self.b.fit(m, Ty::I32)
            }
            4 if self.w.stack => {
                let (at, v) = (self.slot(ty.bytes() as i64), self.lanes(ty, 2));
                self.b.store(Mem::FLAT, at, v);
                return;
            }
            5 if self.w.stack => {
                let (at, m, v) = (self.slot(ty.bytes() as i64), self.mask(ty, lane, 1), self.lanes(ty, 1));
                self.b.add(Op::StoreMask(Mem::FLAT, lane), ty, &[at, m, v]);
                let v = self.b.add(Op::LoadMask(Mem::FLAT, lane), ty, &[at, m, v]);
                self.b.pure(Op::Lane(0), Ty::I32, &[v])
            }
            _ => {
                let v = self.lanes(ty, 2);
                let to = self.width();
                let at = self.r.below((ty.bytes() / to.bytes()) as u64) as u32 * to.bytes();
                self.b.pure(Op::Lane(at as u8), to, &[v])
            }
        };
        self.write(v)
    }

    fn step(&mut self) {
        self.b.from += 4;
        if self.w.modes && self.r.chance(12) {
            return self.rounding();
        }
        if let Some(l) = self.w.wide.filter(|_| self.r.chance(30)) {
            return self.wide(l);
        }
        if self.w.copies && self.r.chance(10) {
            return self.copies();
        }
        if !self.bases.is_empty() && self.r.chance(45) {
            return self.field();
        }
        if !self.others.is_empty() && self.r.chance(8) {
            return self.other();
        }
        let ty = self.width();
        match self.r.below(24) {
            0..=7 => {
                let op = self.r.pick(&[Op::Add, Op::Sub, Op::And, Op::Or, Op::Xor, Op::Mul, Op::Add, Op::Xor]);
                let (a, b) = (self.part(ty), self.operand(ty));
                let v = self.b.bin(op, a, b);
                self.write(v)
            }
            8 | 9 => {
                let op = self.r.pick(&[Op::Shl, Op::Shr, Op::Sar, Op::Rol, Op::Ror]);
                let a = self.part(ty);
                let v = if self.r.chance(70) {
                    let n = self.r.below(ty.bits() as u64);
                    self.b.with(op, a, n)
                } else {
                    let n = self.part(ty);
                    let n = self.b.with(Op::And, n, ty.bits() as u64 - 1);
                    self.b.bin(op, a, n)
                };
                self.write(v)
            }
            10 => {
                let ops = [Op::Not, Op::Neg, Op::Popcnt, Op::Clz, Op::Ctz, Op::Bswap];
                let op = self.r.pick(&ops[..if ty.bits() >= 32 { 6 } else { 5 }]);
                let a = self.part(ty);
                let v = self.b.un(op, a);
                self.write(v)
            }
            11 => self.divide(ty),
            12 | 13 => {
                let (c, a) = (self.condition(), self.part(ty));
                let b = self.operand(ty);
                let v = self.b.select(c, a, b);
                self.write(v)
            }
            14 => {
                let c = self.condition();
                let v = self.b.zext(c, Ty::I8);
                self.write(v)
            }
            15 => {
                let a = self.part(ty);
                let v = if self.r.chance(50) { self.b.sext(a, self.word) } else { self.b.zext(a, self.word) };
                self.set(v)
            }
            16 | 17 if self.w.stack => {
                let (at, v) = (self.slot(ty.bytes() as i64), self.part(ty));
                self.b.store(Mem::FLAT, at, v);
            }
            18 | 19 if self.w.stack => {
                let at = self.slot(ty.bytes() as i64);
                let v = self.b.load(Mem::FLAT, ty, at);
                self.write(v)
            }
            20 if self.w.stack && self.r.chance(20) => {
                let (i, v) = (self.reg(), self.part(Ty::I32));
                let i = self.b.with(Op::And, i, 7);
                let i = self.b.with(Op::Shl, i, 2);
                let base = self.b.stack(LOW);
                let at = self.b.bin(Op::Add, base, i);
                self.b.store(Mem::FLAT, at, v);
            }
            21 if self.w.calls && self.r.chance(40) => self.call(),
            22 if self.w.vectors && self.r.chance(30) => self.vector(),
            23 if self.w.calls && self.r.chance(40) => self.native(),
            _ if self.w.memory => {
                let (m, at) = self.address();
                if self.r.chance(50) {
                    let v = self.b.load(m, ty, at);
                    self.write(v)
                } else {
                    let v = self.part(ty);
                    self.b.store(m, at, v);
                }
            }
            _ => {}
        }
    }

    /// Memory for up to 0x60 bytes.
    fn array(&mut self) -> Val {
        if !self.w.memory || self.w.stack && self.r.chance(50) {
            self.b.stack(LOW)
        } else if self.r.chance(50) {
            self.b.image(DATA & self.word.mask())
        } else {
            self.regs[1]
        }
    }

    /// `to[place(i)] = calculated(from[i])` for each `i`, one after the other.
    fn copies(&mut self) {
        if !self.w.stack && !self.w.memory {
            return;
        }
        if self.w.loops && self.deep < 2 && self.r.chance(50) {
            return self.rolled();
        }
        let ty = self.r.pick(&[Ty::I8, Ty::I8, Ty::I16, Ty::I32]);
        let size = ty.bytes() as u64;
        let count = (4 + self.r.below(9)).min(0x50 / size);
        let to = self.array();
        let from = if self.r.chance(50) { to } else { self.array() };
        let far = self.r.pick(&[0, 0, 1, size, 0x10]).min(0x60 - count * size);
        let (key, step, kind, op) = (self.r.next(), self.r.below(9), self.r.below(4), self.r.pick(&[Op::Add, Op::Xor]));
        let (early, by_table) = (self.r.chance(30), self.r.chance(40));
        // a round that differs, and how
        let (odd, how) = (self.r.below(count * 2), self.r.below(4));
        let table = self.b.image((DATA + 0x100) & self.word.mask());
        let mut order: Vec<u64> = (0..count).collect();
        if odd + 1 < count && how == 0 {
            order.swap(odd as usize, odd as usize + 1)
        }
        let mut ready = vec![];
        for round in 0..count * (1 + early as u64) {
            let i = order[(round % count) as usize];
            let mut v = ready.get(i as usize).copied().flatten();
            if v.is_none() {
                let off = far + size * i + (i == odd && how == 1) as u64;
                let at = self.b.with(Op::Add, from, off);
                let x = self.b.load(Mem::FLAT, ty, at);
                let op = if i == odd && how == 2 { Op::Sub } else { op };
                let x = match kind {
                    0 => x,
                    1 => self.b.with(op, x, key & ty.mask()),
                    2 => self.b.with(op, x, key.wrapping_add(step * i) & ty.mask()),
                    _ => {
                        let x = self.b.fit(x, self.word);
                        let x = self.b.with(Op::And, x, 31);
                        let at = self.b.bin(Op::Add, x, table);
                        let x = self.b.load(Mem::FLAT, ty, at);
                        self.b.with(op, x, key & ty.mask())
                    }
                };
                if i == odd && how == 3 {
                    self.write(x)
                }
                ready.resize(count as usize, None);
                ready[i as usize] = Some(x);
                v = Some(x)
            }
            if early && round < count {
                continue;
            }
            let at = if by_table {
                let at = self.b.with(Op::Add, table, 0x40 + i);
                let x = self.b.load(Mem::FLAT, Ty::I8, at);
                let x = self.b.with(Op::And, x, 7);
                let x = self.b.zext(x, self.word);
                let x = self.b.with(Op::Mul, x, size);
                self.b.bin(Op::Add, x, to)
            } else {
                self.b.with(Op::Add, to, size * i)
            };
            if let Some(v) = v {
                self.b.store(Mem::FLAT, at, v);
            }
        }
    }

    /// `to[i] = calculated(from[i])` as a loop, upwards or downwards, with up to two rounds in front of it and
    /// with loads and stores around these rounds that may touch the same places.
    fn rolled(&mut self) {
        let ty = self.r.pick(&[Ty::I8, Ty::I16, Ty::I32, Ty::I32, self.word]);
        let size = ty.bytes() as u64;
        let count = (3 + self.r.below(9)).min(0x50 / size);
        let (to, from) = (self.array(), self.array());
        let far = self.r.pick(&[0, 0, 1, size, 2 * size]);
        let (near, key, op) = (self.r.pick(&[0, 0, size]), self.r.next(), self.r.pick(&[Op::Add, Op::Xor]));
        let (down, ahead, sum) = (self.r.chance(30), self.r.below(3), self.r.chance(40));
        let round = |m: &mut Self, i: Val, old: Val| {
            let off = m.b.with(Op::Mul, i, size);
            let at = m.b.bin(Op::Add, from, off);
            let at = m.b.with(Op::Add, at, far);
            let x = m.b.load(Mem::FLAT, ty, at);
            let x = m.b.with(op, x, key & ty.mask());
            let x = if sum { m.b.bin(Op::Add, x, old) } else { x };
            let at = m.b.bin(Op::Add, to, off);
            let at = m.b.with(Op::Add, at, near);
            m.b.store(Mem::FLAT, at, x);
            x
        };
        let number = |i: u64| if down { count - 1 - i } else { i };
        let mut old = self.part(ty);
        for i in 0..ahead {
            let i = self.b.con(self.word, number(i));
            old = round(self, i, old);
            if self.r.chance(40) {
                let base = self.r.pick(&[to, from]);
                let at = self.b.with(Op::Add, base, self.r.0 >> 8 & 0x1f);
                let v = self.b.load(Mem::FLAT, ty, at);
                self.write(v)
            }
            if self.r.chance(20) {
                self.step()
            }
        }
        let head = self.join();
        let i = self.b.f.new_param(head, self.word);
        let last = self.b.f.new_param(head, ty);
        let mut e = self.edge(head);
        e.args.extend([self.b.con(self.word, number(ahead)), old]);
        self.end(End::Jump(e));
        self.enter(head);
        self.regs.truncate(self.regs.len() - 2);
        self.deep += 1;
        let x = round(self, i, last);
        if self.r.chance(20) {
            self.step()
        }
        self.deep -= 1;
        let next = self.b.with(if down { Op::Sub } else { Op::Add }, i, 1);
        let done = self.b.with(Op::Eq, next, if down { self.word.mask() } else { count });
        let on = self.join();
        let mut back = self.edge(head);
        back.args.extend([next, x]);
        let out = self.edge(on);
        self.end(End::If(done, out, back));
        self.enter(on)
    }

    fn divide(&mut self, ty: Ty) {
        let a = self.part(ty);
        let v = match self.r.below(4) {
            0 => {
                let b = self.part(ty);
                let b = self.b.with(Op::Or, b, 1);
                let op = self.r.pick(&[Op::DivU, Op::RemU]);
                self.b.bin(op, a, b)
            }
            1 => {
                let k = 2 + self.r.below(100);
                let op = self.r.pick(&[Op::DivU, Op::RemU, Op::DivS, Op::RemS]);
                self.b.with(op, a, k)
            }
            2 => {
                let k = self.r.number();
                let op = self.r.pick(&[Op::HighU, Op::HighS]);
                self.b.with(op, a, k)
            }
            _ => {
                let a = self.part(Ty::I32);
                let a = self.b.zext(a, Ty::I64);
                let m = self.b.with(Op::Mul, a, 0xcccc_cccd);
                let q = self.b.with(Op::Shr, m, 35);
                self.b.trunc(q, Ty::I32)
            }
        };
        self.write(v)
    }

    fn vector(&mut self) {
        let mut v = self.b.undef(Ty::V128);
        for i in 0..2 {
            let r = self.reg();
            let r = self.b.zext(r, Ty::I64);
            v = self.b.pure(Op::Put(8 * i), Ty::V128, &[v, r])
        }
        let at = self.b.stack(-0x30);
        self.b.store(Mem::FLAT, at, v);
        let w = self.b.load(Mem::FLAT, Ty::V128, at);
        let n = self.r.below(4) as u8 * 4;
        let x = self.b.pure(Op::Lane(n), Ty::I32, &[w]);
        self.write(x)
    }

    /// An instruction without a meaning of its own, some with an operand in the frame.
    /// Another way of rounding, in one of the two control registers.
    fn rounding(&mut self) {
        self.b.f.modes = true;
        let (how, at) = (self.r.below(4), self.b.from);
        let n = if self.r.chance(50) {
            let v = self.b.con(Ty::I16, 0x37f | how << 10);
            Native::control(at, v)
        } else {
            let v = self.b.con(Ty::I32, 0x1f80 | how << 13);
            Native::mxcsr(at, v)
        };
        self.b.f.natives.push(n);
        let n = self.b.f.natives.len() as u32 - 1;
        self.b.effect(Op::Native(n));
    }

    fn native(&mut self) {
        let mut n = Native {
            code: vec![0x0f, 0xc7, self.r.below(3) as u8],
            at: self.b.from,
            ins: vec![Place::Operand(0)],
            args: vec![self.reg()],
            outs: vec![(Place::Fixed(Spot::Reg(RAX)), self.word)],
            effects: Effects { state: self.r.chance(50), ..Effects::NONE },
        };
        if self.w.stack && self.r.chance(50) {
            n.ins.push(Place::Address(1));
            n.args.push(self.slot(8));
            (n.effects.reads, n.effects.writes) = (true, self.r.chance(50))
        }
        self.b.f.natives.push(n);
        let n = self.b.f.natives.len() as u32 - 1;
        let v = self.b.effect(Op::Native(n));
        let v = self.b.get(v, 0, self.word);
        self.set(v)
    }

    fn convention(&self, count: usize) -> Abi {
        let conv = if self.w.bits == 64 { Conv::Win64 } else { Conv::Fastcall };
        conv.abi(&vec![self.word; count], Some(self.word))
    }

    fn call(&mut self) {
        let long = self.w.stack && self.w.bits == 64 && self.r.chance(30);
        let mut abi = self.convention(if long { 5 } else { 2 });
        abi.more = self.r.chance(20);
        // the lowest place of the frame is the first argument in memory
        let sp = LOW - if self.w.bits == 64 { 0x20 } else { 0 };
        let mut args = vec![self.reg(), self.reg()];
        if long {
            let none = self.b.undef(self.word);
            args.extend([self.reg(), none, none]);
            if self.r.chance(80) {
                let (at, v) = (self.b.stack(LOW), self.reg());
                self.b.store(Mem::FLAT, at, v);
            }
        }
        if self.w.stack && self.r.chance(30) {
            args[1] = self.b.stack(LOW + 8 * self.r.below(8) as i64)
        }
        if !self.bases.is_empty() && self.r.chance(30) {
            let base = self.r.pick(&self.bases);
            // where new memory is depends on the size of the frame, which is no difference
            if self.b.f.op(base) != Op::Alloc {
                args[0] = base
            }
        }
        if self.w.many {
            self.more(&mut abi, &mut args)
        }
        self.call_with(abi, args, sp)
    }

    fn call_with(&mut self, abi: Abi, args: Vec<Val>, sp: i64) {
        let effects = if self.r.chance(80) { Effects::ALL } else { Effects { writes: false, ..Effects::ALL } };
        let to = To::Code(0x1_4000_2000 & self.word.mask());
        let rets = abi.rets.clone();
        self.b.f.calls.push(Call { to, abi, args, sp, effects });
        let n = self.b.f.calls.len() as u32 - 1;
        let c = self.b.effect(Op::Call(n));
        let v = self.b.get(c, 0, self.word);
        self.set(v);
        for (k, p) in rets.iter().enumerate().skip(1) {
            let v = self.b.get(c, k as u32, p.ty);
            self.keep(v)
        }
    }
}

fn mix(a: u64, b: u64) -> u64 {
    let x = (a ^ b.rotate_left(23)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (x ^ x >> 29).wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ x >> 32
}

/// Something that is visible from outside of a function.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Event {
    pub what: String,
    /// The arguments of a call, nothing for one that is undefined.
    pub args: Vec<(Spot, Option<W>)>,
    /// Memory that others can read.
    pub bytes: Vec<(u64, u8)>,
}

impl Event {
    fn of(what: String) -> Event {
        Event { what, ..Event::default() }
    }

    /// What the second version does differently. It may leave out arguments that were undefined.
    fn unlike(&self, new: &Event) -> Vec<Unlike> {
        let of = |e: &Event, s: Spot| e.args.iter().find(|a| a.0 == s).map(|a| a.1);
        if self.what != new.what {
            return vec![(Piece::Whole, ALL)];
        }
        let more = new.args.iter().filter(|a| of(self, a.0).is_none()).map(|a| (Piece::Of(spot(a.0)), ALL));
        let other = self.args.iter().filter_map(|a| {
            let bits = turned(&a.1?, &of(new, a.0).flatten().unwrap_or([0; 8]));
            (bits != [0; 8]).then_some((Piece::Of(spot(a.0)), bits))
        });
        more.chain(other).chain(other_bytes(&self.bytes, &new.bytes)).collect()
    }
}

/// A piece of what a run does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Piece {
    Whole,
    /// An argument or a result.
    Of(u64),
    Byte(u64),
}

/// A piece that two runs do not have in common, and its bits that are different.
type Unlike = (Piece, W);

const ALL: W = [u64::MAX; 8];

fn turned(a: &W, b: &W) -> W {
    std::array::from_fn(|i| a[i] ^ b[i])
}

fn other_bytes(a: &[(u64, u8)], b: &[(u64, u8)]) -> Vec<Unlike> {
    let (a, b): (BTreeMap<u64, u8>, BTreeMap<u64, u8>) = (a.iter().copied().collect(), b.iter().copied().collect());
    let bits = |at: &u64| match (a.get(at), b.get(at)) {
        (Some(x), Some(y)) => (x ^ y) as u64,
        _ => 0xff,
    };
    let all: std::collections::BTreeSet<&u64> = a.keys().chain(b.keys()).collect();
    let one = |at: &u64| (Piece::Byte(*at), [bits(at), 0, 0, 0, 0, 0, 0, 0]);
    all.into_iter().map(one).filter(|x| x.1[0] != 0).collect()
}

/// Memory with random content and functions with random results. Everything that is visible from
/// outside of the function is recorded.
pub struct Around {
    seed: u64,
    stack: u64,
    word: u64,
    mem: BTreeMap<u64, u8>,
    /// Addresses of the stack that functions outside know.
    leaked: Vec<u64>,
    calls: u64,
    control: Control,
    /// What called functions leave in the places that belong to them.
    pub rest: Rest,
    /// Decides what is in places of the frame that nothing was written to. They are 0 without it.
    fresh: Option<u64>,
    shared: Option<Shared>,
    pub log: Vec<Event>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rest {
    Zero,
    /// What was there before the call.
    Same,
    Ones,
    Random,
}

const FRAME: u64 = 0x10_0000;

/// Steps of the second function. It can be the one from before something made it shorter.
const LONGEST: u64 = 400_000;

/// What is in a place of the frame that nothing was written to. Every second number turns all bits around, so that
/// each of them has both values.
fn unset(n: u64, at: u64) -> u8 {
    let b = mix(n / 2, at) as u8;
    if n % 2 == 0 {
        b
    } else {
        !b
    }
}

/// The stack pointer at the entry, and the size of an address.
const fn entry(bits: u32) -> (u64, u64) {
    if bits == 64 {
        (0x7f_ff00_0ff8, 8)
    } else {
        (0x7f00_0ff8, 4)
    }
}

impl Around {
    pub fn new(seed: u64, bits: u32) -> Around {
        let (stack, word) = entry(bits);
        Around {
            seed,
            stack,
            word,
            mem: BTreeMap::new(),
            leaked: vec![],
            calls: 0,
            control: Control::default(),
            rest: Rest::Zero,
            fresh: None,
            shared: None,
            log: vec![],
        }
    }

    fn own(&self, at: u64) -> bool {
        at < self.stack && self.stack - at < FRAME
    }

    /// Whether it is in the frame, or in the places above it that belong to the function if these are known.
    fn is_private(&self, at: u64) -> bool {
        self.shared.as_ref().map_or(self.own(at), |s| s.own.contains(&at))
    }

    /// What is there without the function.
    fn first(&self, at: u64) -> u8 {
        match &self.shared {
            Some(s) if !s.own.contains(&at) => s.content(self.seed, self.word, at),
            _ => mix(self.seed, at) as u8,
        }
    }

    fn byte(&self, at: u64) -> u8 {
        let new = || match self.fresh {
            None if self.own(at) => 0,
            Some(n) if self.own(at) => unset(n, at),
            _ => self.first(at),
        };
        self.mem.get(&at).copied().unwrap_or_else(new)
    }

    /// Others write to memory, wherever they can.
    fn renew(&mut self) {
        if let Some(s) = &mut self.shared {
            s.written += 1;
            let s = &*s;
            self.mem.retain(|at, _| s.own.contains(at) || !s.is_new(*at))
        }
    }

    /// An address from outside that comes out in memory of the function is a mistake of the function, and no pass
    /// has to keep what it does then.
    fn from_outside(&self, all: &[Val], args: &[W]) -> Result<(), String> {
        let strange = |s: &Shared| all.iter().zip(args).any(|(v, w)| s.is_strange(*v, w[0]));
        match &self.shared {
            Some(s) if strange(s) => Err("an address from outside leads into the frame".into()),
            _ => Ok(()),
        }
    }

    /// The place of a byte behind an address, which begins again at 0 after the last one of the space.
    fn place(&self, m: Mem, at: u64, i: usize) -> u64 {
        let at = at.wrapping_add(i as u64) & if self.word == 4 { u32::MAX as u64 } else { u64::MAX };
        match m.space {
            Space::Flat => at,
            Space::Fs => at ^ 1 << 60,
            Space::Gs => at ^ 1 << 61,
        }
    }

    /// Bytes outside of the frame that differ from the start.
    fn changed(&self) -> Vec<(u64, u8)> {
        let home = self.stack..self.shared.as_ref().map_or(self.stack + 0x38, |s| s.own.end);
        self.mem
            .iter()
            .map(|m| (*m.0, *m.1))
            .filter(|m| !self.own(m.0) && !home.contains(&m.0) && m.1 != self.first(m.0))
            .collect()
    }

    /// What a function outside does with memory it can reach.
    fn touch(&mut self, e: Effects, n: u64, sp: u64) {
        // what is below the stack pointer is gone
        for p in self.leaked.iter().copied().filter(|p| *p >= sp).collect::<Vec<_>>() {
            if e.reads {
                let b: Vec<u8> = (0..16).map(|i| self.byte(p + i)).collect();
                self.log.push(Event::of(format!("read {:x} {b:x?}", p.wrapping_sub(self.stack) as i64)))
            }
            if e.writes {
                (4..12).for_each(|i| {
                    self.mem.insert(p + i, mix(n, i) as u8);
                })
            }
        }
        if e.reads {
            self.log.push(Event { bytes: self.changed(), ..Event::of("memory".into()) })
        }
        if e.writes {
            self.renew();
            (0..8).for_each(|i| {
                self.mem.insert((DATA & if self.word == 8 { u64::MAX } else { 0xffff_ffff }) + i, mix(n, i) as u8);
            })
        }
    }

    fn leave(&mut self, n: u64, at: u64, size: u64) {
        for i in 0..size {
            let new = match self.rest {
                Rest::Same => continue,
                Rest::Zero => 0,
                Rest::Ones => 0xff,
                Rest::Random => mix(n, i) as u8,
            };
            // memory of the caller is none of a called function, however close the stack pointer is
            if self.shared.is_none() || self.is_private(at + i) {
                self.mem.insert(at + i, new);
            }
        }
    }

    fn know(&mut self, v: u64) {
        if self.is_private(v) && !self.leaked.contains(&v) {
            self.leaked.push(v)
        }
    }
}

fn cut(ty: Ty, mut w: W) -> W {
    w = crate::real::cut(&w, ty);
    if ty.is_int() {
        w[0] &= ty.mask()
    }
    w
}

impl Outside for Around {
    fn stack(&self) -> u64 {
        self.stack
    }

    fn control(&self) -> Control {
        self.control
    }

    fn access(&mut self, f: &Func, v: Val, args: &[W]) -> Result<(), String> {
        self.from_outside(f.args(v), args)
    }

    fn load(&mut self, m: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        to.iter_mut().enumerate().for_each(|(i, b)| *b = self.byte(self.place(m, at, i)));
        if m.hard {
            let at = self.place(m, at, 0);
            self.log.push(Event::of(format!("hard load {at:x} {to:x?}")))
        }
        Ok(())
    }

    fn store(&mut self, m: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        let first = self.place(m, at, 0);
        if m.hard {
            self.log.push(Event::of(format!("hard store {first:x} {from:x?}")))
        }
        if from.len() as u64 == self.word && !self.is_private(first) {
            let v = from.iter().rev().fold(0, |v, b| v << 8 | *b as u64);
            self.know(v)
        }
        from.iter().enumerate().for_each(|(i, b)| {
            self.mem.insert(self.place(m, at, i), *b);
        });
        Ok(())
    }

    fn call(&mut self, f: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String> {
        self.from_outside(&c.args, args)?;
        self.calls += 1;
        let skip = args.len() - c.abi.params.len();
        let to = match c.to {
            To::Value => To::Code(args[0][0]),
            to => to,
        };
        let sp = self.stack.wrapping_add(c.sp as u64);
        // the callee reads an undefined argument from memory
        let given = |i: usize| match (c.abi.params[i].at, f.op(c.args[skip + i])) {
            (Spot::Stack(n), Op::Undef) => {
                let at = sp.wrapping_add(n as u64).wrapping_sub(self.word);
                let written = |i: u64| self.mem.get(&(at + i)).copied();
                let b: Option<Vec<u8>> = (0..c.abi.params[i].ty.bytes() as u64).map(written).collect();
                b.map(|b| crate::eval::from_bytes(&b))
            }
            (_, Op::Undef) => None,
            _ => Some(args[skip + i]),
        };
        let given = (0..c.abi.params.len()).map(|i| (c.abi.params[i].at, given(i))).collect();
        self.log.push(Event { args: given, ..Event::of(format!("call {to:x?}")) });
        args.iter().for_each(|w| self.know(w[0]));
        if c.abi.more {
            // unlisted arguments follow each other, so the first place that was never written ends them
            let listed = c.abi.params.iter().filter_map(|p| match p.at {
                Spot::Stack(n) => Some(n as u64),
                _ => None,
            });
            let from = sp + listed.max().unwrap_or(0).max(if self.word == 8 { 0x20 } else { 0 });
            let written = |at: &u64| (0..self.word).any(|i| self.mem.contains_key(&(at + i)));
            let all: Vec<u64> = (0..4).map(|i| from + i * self.word).take_while(written).collect();
            let b: Vec<u8> = (0..all.len() as u64 * self.word).map(|i| self.byte(from + i)).collect();
            self.log.push(Event::of(format!("stack {b:x?}")))
        }
        let n = mix(self.seed, self.calls);
        self.touch(c.effects, n, sp);
        // the places of its arguments belong to the callee
        for p in &c.abi.params {
            if let Spot::Stack(off) = p.at {
                let at = sp.wrapping_add(off as u64).wrapping_sub(self.word);
                self.leave(n, at, self.word.max(p.ty.bytes() as u64))
            }
        }
        if self.word == 8 {
            self.leave(n, sp - 0x40, 0x60)
        }
        Ok(c.abi.rets.iter().map(|p| cut(p.ty, std::array::from_fn(|i| mix(n ^ i as u64, spot(p.at))))).collect())
    }

    fn native(&mut self, _: &Func, n: &Native, args: &[W]) -> Result<Vec<W>, String> {
        match n.ins[..] {
            [Place::Fixed(Spot::Control)] => self.control.cw = args[0][0] as u16,
            [Place::Fixed(Spot::Mxcsr)] => self.control.mxcsr = args[0][0] as u32,
            _ => {}
        }
        let is_address = |p: &Place| matches!(p, Place::Address(_));
        for ((_, v), w) in n.ins.iter().zip(&n.args).zip(args).filter(|x| is_address(x.0 .0)) {
            self.from_outside(&[*v], &[*w])?
        }
        let mut r = n.code.iter().fold(self.seed, |r, b| mix(r, *b as u64));
        for (place, w) in n.ins.iter().zip(args) {
            r = w.iter().fold(r, |r, w| mix(r, *w));
            if let (Place::Address(_), true) = (place, n.effects.reads) {
                r = (0..8).fold(r, |r, i| mix(r, self.byte(w[0].wrapping_add(i)) as u64))
            }
        }
        for (place, w) in n.ins.iter().zip(args) {
            if let (Place::Address(_), true) = (place, n.effects.writes) {
                (0..8).for_each(|i| {
                    self.mem.insert(w[0].wrapping_add(i), mix(r, i) as u8);
                })
            }
        }
        if n.effects.writes && !n.ins.iter().any(is_address) {
            self.renew()
        }
        if n.effects.state && !n.only_looks() {
            self.log.push(Event::of(format!("native {:x?} {args:x?}", n.code)))
        }
        Ok((0..n.outs.len()).map(|i| cut(n.outs[i].1, std::array::from_fn(|k| mix(r ^ k as u64, i as u64)))).collect())
    }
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

/// What a run did, with the values that it returned by their places.
struct Ran {
    end: Result<Left, String>,
    bytes: Vec<(u64, u8)>,
    log: Vec<Event>,
}

fn ran(f: &Func, start: &BTreeMap<u64, W>, mut o: Around, most: u64) -> Ran {
    let args: Vec<W> = f.abi.params.iter().map(|p| cut(p.ty, start[&spot(p.at)])).collect();
    for (p, w) in f.abi.params.iter().zip(&args) {
        if let Spot::Stack(n) = p.at {
            let at = o.stack.wrapping_add(n as u64);
            crate::eval::bytes(w)[..p.ty.bytes() as usize].iter().enumerate().for_each(|(i, b)| {
                o.mem.insert(at + i as u64, *b);
            })
        }
    }
    let end = run(f, &args, &mut o, most);
    Ran { end, bytes: o.changed(), log: o.log }
}

/// The first event that differs, or the number of all events for what is there at the end.
type Apart = (usize, Vec<Unlike>, String);

fn apart(a: &Func, b: &Func, start: &BTreeMap<u64, W>, x: &Ran, y: &Ran) -> Option<Apart> {
    let whole = || vec![(Piece::Whole, ALL)];
    let last = x.log.len().max(y.log.len());
    for i in 0..last {
        let (p, q) = (x.log.get(i), y.log.get(i));
        let parts = p.zip(q).map_or(whole(), |(p, q)| p.unlike(q));
        if !parts.is_empty() {
            return Some((i, parts, format!("event {i}: {p:x?} and {q:x?}")));
        }
    }
    let parts = other_bytes(&x.bytes, &y.bytes);
    if !parts.is_empty() {
        return Some((last, parts, format!("memory at the end: {:x?} and {:x?}", x.bytes, y.bytes)));
    }
    let (p, q) = match (&x.end, &y.end) {
        (Ok(Left::Ret(p)), Ok(Left::Ret(q))) => (p, q),
        (Ok(p), Ok(q)) if p == q => return None,
        (p, q) => return Some((last, whole(), format!("{p:x?} and {q:x?}"))),
    };
    for (part, w) in a.abi.rets.iter().zip(p) {
        let of = |bits: W, text: String| Some((last, vec![(Piece::Of(spot(part.at)), bits)], text));
        // a convention keeps only the lower half of these
        let kept = |w: W| if matches!(part.at, Spot::Vec(0..=15)) { cut(Ty::V128, w) } else { w };
        let got = match b.abi.rets.iter().position(|x| x.at == part.at) {
            Some(i) => q[i],
            None if b.abi.keeps.has(part.at) && start.contains_key(&spot(part.at)) => kept(start[&spot(part.at)]),
            // a result that was never set
            None if *w == [0; 8] => *w,
            None => return of(ALL, format!("{} is not returned", part.at)),
        };
        let bits = turned(&cut(part.ty, got), &cut(part.ty, *w));
        if bits != [0; 8] {
            return of(bits, format!("{}: {w:x?} and {got:x?}", part.at));
        }
    }
    None
}

/// Whether only bits differ that are other ones in the first function already when places of its
/// frame that it never wrote to have other content.
fn never_set(a: &Func, x: &Ran, (at, parts, _): &Apart, again: impl Fn(u64) -> Ran) -> bool {
    let mut free: Vec<Unlike> = vec![];
    for n in 0..16 {
        let z = again(n);
        match (x.log.get(*at), z.log.get(*at)) {
            (Some(p), Some(q)) => free.extend(p.unlike(q)),
            (None, None) => free.extend(other_bytes(&x.bytes, &z.bytes)),
            // it takes another way
            _ => return true,
        }
        match (&x.end, &z.end) {
            _ if *at < x.log.len() => {}
            (Ok(Left::Ret(p)), Ok(Left::Ret(q))) => {
                let all = a.abi.rets.iter().zip(p.iter().zip(q));
                free.extend(all.map(|(part, (p, q))| (Piece::Of(spot(part.at)), turned(p, q))))
            }
            (p, q) if p == q => {}
            _ => return true,
        }
    }
    let is_free = |(piece, bits): &Unlike| {
        let mut left = *bits;
        for (_, other) in free.iter().filter(|x| x.0 == *piece || x.0 == Piece::Whole) {
            left.iter_mut().zip(other).for_each(|(l, o)| *l &= !o)
        }
        left == [0; 8]
    };
    parts.iter().all(is_free)
}

/// What both functions of a comparison find.
struct Setting<'a> {
    seed: u64,
    start: &'a BTreeMap<u64, W>,
    shared: Option<Shared>,
    /// Steps of the first function.
    most: u64,
}

impl Setting<'_> {
    fn first(&self, a: &Func, rest: Rest, fresh: Option<u64>) -> Ran {
        let o = Around { rest, fresh, shared: self.shared.clone(), ..Around::new(self.seed, a.bits) };
        ran(a, self.start, o, self.most)
    }

    fn second(&self, b: &Func) -> Ran {
        let o = Around { shared: self.shared.clone().map(Shared::for_second), ..Around::new(self.seed, b.bits) };
        ran(b, self.start, o, LONGEST)
    }

    fn compare(&self, a: &Func, b: &Func) -> Result<bool, String> {
        let x = self.first(a, Rest::Zero, None);
        if matches!(x.end, Err(_) | Ok(Left::Long)) {
            return Ok(false);
        }
        let like = |z: Ran| (&z.end, &z.bytes, &z.log) == (&x.end, &x.bytes, &x.log);
        let rests = [Rest::Same, Rest::Ones, Rest::Random];
        if !a.calls.is_empty() && !rests.into_iter().all(|rest| like(self.first(a, rest, None))) {
            return Ok(false);
        }
        let y = self.second(b);
        if let Err(e) = &y.end {
            return Err(format!("the second function fails: {e}"));
        }
        match apart(a, b, self.start, &x, &y) {
            Some(d) if !never_set(a, &x, &d, |n| self.first(a, Rest::Zero, Some(n))) => Err(d.2),
            d => Ok(d.is_none()),
        }
    }
}

/// Runs both functions with the same random arguments in the same surroundings and describes the
/// first difference. A register that only the first function returns must be kept by the second.
/// Returns whether the runs could be compared. That is not the case if the first function reads what a
/// called function left behind in places of its own, or if they differ in something that was never set.
///
/// Both run a second time with pointers that lead to the stack of the caller, to each other or to what a
/// called function changes. That only adds differences: whether these runs could be compared is not told.
pub fn same(a: &Func, b: &Func, seed: u64) -> Result<bool, String> {
    let mut r = Random::new(seed ^ 0x5bd1);
    let mut start: BTreeMap<u64, W> = BTreeMap::new();
    for p in a.abi.params.iter().chain(&b.abi.params) {
        let mut w: W = std::array::from_fn(|_| r.next());
        w[0] = r.number();
        // pointers from outside may lead to the same places as addresses in the image
        if seed & 3 == 3 && r.chance(60) {
            w[0] = DATA + r.below(0x40)
        }
        start.entry(spot(p.at)).or_insert(w);
    }
    let done = Setting { seed, start: &start, shared: None, most: 200_000 }.compare(a, b)?;
    if let Some((shared, start)) = Shared::of(a, b, &start, seed) {
        let r = Setting { seed, start: &start, shared: Some(shared), most: 20_000 }.compare(a, b);
        r.map_err(|e| format!("in shared memory: {e}"))?;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{check::check, text};

    #[test]
    fn random_functions_are_well_formed() {
        let mut compared = 0;
        for seed in 0..60 {
            let wish = Wish {
                alloc: seed % 2 == 0,
                copies: seed % 3 == 0,
                ..Wish::all(if seed % 4 == 0 { 32 } else { 64 }, 40)
            };
            let f = func(seed, &wish);
            assert_eq!(check(&f), Vec::<String>::new(), "seed {seed}");
            let g = text::parse(&text::print(&f)).unwrap();
            compared += same(&f, &g, seed).unwrap() as usize
        }
        assert!(compared > 50, "{compared}")
    }

    /// The low byte of the result comes from a place of the frame that nothing was written to.
    #[test]
    fn only_bits_that_were_never_set_may_differ() {
        let f = |body: &str| {
            let head = "func 0x140001000 64 f\nabi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0\nb0(v0: i64)\n";
            text::parse(&format!("{head}{body}")).unwrap()
        };
        let high = "  v1: i64 = con 0xffffffffffffff00\n  v2: i64 = and v0 v1\n";
        let first = f(&format!(
            "{high}  v3: i64 = stack -0x10\n  v4: i8 = load v3\n  v5: i64 = zext v4\n  v6: i64 = or v2 v5\n  ret v6\n"
        ));
        let with = |k: u64| f(&format!("{high}  v3: i64 = con {k:#x}\n  v4: i64 = xor v2 v3\n  ret v4\n"));
        for seed in 0..20 {
            assert_eq!(same(&first, &with(0), seed), Ok(true));
            assert_eq!(same(&first, &with(0x5a), seed), Ok(false));
            assert!(same(&first, &with(0x100), seed).is_err() && same(&first, &with(0x15a), seed).is_err())
        }
    }

    /// Each of 512 bits counts for itself, so none may keep the same value by chance.
    #[test]
    fn a_whole_vector_that_was_never_set_may_differ() {
        let f = |body: &str| {
            let head = "func 0x140001000 64 f\nabi (rcx: i64) -> (xmm0: v512) keeps f0e8 ffc0\nb0(v0: i64)\n";
            text::parse(&format!("{head}{body}")).unwrap()
        };
        let first = f("  v1: i64 = stack -0x40\n  v2: v512 = load v1\n  ret v2\n");
        let other = f(&format!("  v1: v512 = wide {}\n  ret v1\n", "ff".repeat(64)));
        (0..4).for_each(|i| assert_eq!(same(&first, &other, i), Ok(false), "{i}"))
    }

    /// Nobody sees that a function looks at the flags of the system, but others see that it changes them.
    #[test]
    fn a_look_at_the_flags_of_the_system_may_go() {
        let f = |body: &str| {
            let head = "func 0x140001000 64 f\nabi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0\nb0(v0: i64)\n";
            text::parse(&format!("{head}{body}  ret v0\n")).unwrap()
        };
        for (code, is_seen) in [("9c pushfq", false), ("fa cli", true)] {
            let one = f(&format!("  v1 = native {code} at 0x140001000 () -> () state\n"));
            assert_eq!(one.may_drop(Val(1)), !is_seen, "{code}");
            assert_eq!(same(&one, &f(""), 1).is_err(), is_seen, "{code}")
        }
    }

    /// The new function comes first here, and the old one does the same with a loop.
    #[test]
    fn the_second_function_may_take_much_longer() {
        let f = |body: &str| {
            let head = "func 0x140001000 64 f\nabi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0\nb0(v0: i64)\n";
            text::parse(&format!("{head}{body}")).unwrap()
        };
        let short = f("  v1: i64 = con 0x0\n  ret v1\n");
        let long = f("  v1: i64 = con 0x4000
  v2: i64 = con 0x1
  v3: i64 = con 0x0
  jump b1(v1)
b1(v4: i64)
  v5: i64 = load v0
  v6: i64 = sub v4 v2
  v7: i1 = eq v6 v3
  if v7 b2() b1(v6)
b2()
  ret v6
");
        (0..2).for_each(|i| assert_eq!(same(&short, &long, i), Ok(true), "{i}"))
    }
}
