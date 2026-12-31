//! Random functions with every operation, compared between their definition and the emitted code.

mod common;

use common::{Bench, Map, Random, FLAGS};
use pretend_ssa::check::check;
use pretend_ssa::random::{paste, smaller};
use pretend_ssa::{
    Abi, Bb, Build, Call, Edge, Effects, End, Func, Mem, Native, Op, Part, Place, RegSet, Space, Spot, To, Ty, Val,
    ENTRY,
};

const INTS: [Ty; 5] = [Ty::I1, Ty::I8, Ty::I16, Ty::I32, Ty::I64];

/// Start of the memory for pointers that are rounded down.
const ROUNDED: i64 = -0x2f0;

struct Gen<'a> {
    b: Build<'a>,
    r: Random,
    map: Map,
    word: Ty,
    env: Vec<Val>,
    /// Flags of native instructions.
    flags: Vec<Val>,
    slots: Vec<(i64, Ty)>,
    /// A place on the stack that is read with an index.
    array: Option<i64>,
    /// Stack pointer of calls that find arguments the function stored.
    more: Option<i64>,
    /// Calls may leave the stack pointer anywhere.
    loose: bool,
    vectors: bool,
    wide: bool,
    left: usize,
    keeps: RegSet,
}

/// Bytes, operands that go in, results, and whether the memory is written.
type Known = (&'static str, &'static [(Place, Ty)], &'static [(Place, Ty)], bool);

const OP0: Place = Place::Operand(0);
const OP1: Place = Place::Operand(1);
const FL: Place = Place::Fixed(Spot::Flags);
const fn reg(n: u8) -> Place {
    Place::Fixed(Spot::Reg(n))
}

const BOTH: [Known; 19] = [
    ("11c8", &[(OP0, Ty::I32), (OP1, Ty::I32), (FL, Ty::I32)], &[(OP0, Ty::I32), (FL, Ty::I32)], false),
    ("29d9", &[(OP0, Ty::I32), (OP1, Ty::I32)], &[(FL, Ty::I32)], false),
    ("29d9", &[(OP0, Ty::I32), (OP1, Ty::I32)], &[(OP0, Ty::I32), (FL, Ty::I32)], false),
    ("38d1", &[(OP0, Ty::I8), (OP1, Ty::I8)], &[(FL, Ty::I32)], false),
    ("c1d005", &[(OP0, Ty::I32), (FL, Ty::I32)], &[(OP0, Ty::I32), (FL, Ty::I32)], false),
    (
        "0fb111",
        &[(Place::Address(0), Ty::I64), (OP1, Ty::I32), (reg(0), Ty::I32)],
        &[(reg(0), Ty::I32), (FL, Ty::I32)],
        true,
    ),
    ("f7e1", &[(OP0, Ty::I32), (reg(0), Ty::I32)], &[(reg(0), Ty::I32), (reg(2), Ty::I32)], false),
    ("0f94c1", &[(FL, Ty::I32)], &[(OP0, Ty::I8)], false),
    ("0fb6cc", &[(OP1, Ty::I8)], &[(OP0, Ty::I32)], false),
    ("660f3800ca", &[(OP0, Ty::V128), (OP1, Ty::V128)], &[(OP0, Ty::V128)], false),
    ("660fefca", &[(OP0, Ty::V128), (OP1, Ty::V128)], &[(OP0, Ty::V128)], false),
    ("660f6e01", &[(Place::Address(1), Ty::I64)], &[(OP0, Ty::V128)], false),
    ("f20f58c1", &[(OP0, Ty::I64), (OP1, Ty::I64)], &[(OP0, Ty::I64)], false),
    ("f20f2ac1", &[(OP0, Ty::V128), (OP1, Ty::I32)], &[(OP0, Ty::V128)], false),
    ("9f", &[(FL, Ty::I32), (reg(0), Ty::I32)], &[(reg(0), Ty::I32)], false),
    ("0fa2", &[(reg(0), Ty::I32), (reg(1), Ty::I32)], &[(reg(3), Ty::I32), (reg(2), Ty::I32)], false),
    ("ff01", &[(Place::Address(0), Ty::I64), (FL, Ty::I32)], &[(FL, Ty::I32)], true),
    ("a4", &[(Place::Fixed(Spot::Reg(6)), Ty::I64), (Place::Fixed(Spot::Reg(7)), Ty::I64)], &[], true),
    ("8b91c0000000", &[(Place::Address(1), Ty::I64)], &[(OP0, Ty::I32)], false),
];

const LONG: [Known; 6] = [
    ("4811c8", &[(OP0, Ty::I64), (OP1, Ty::I64), (FL, Ty::I32)], &[(OP0, Ty::I64), (FL, Ty::I32)], false),
    ("4d39c8", &[(OP0, Ty::I64), (OP1, Ty::I64)], &[(FL, Ty::I32)], false),
    ("480fc7f0", &[], &[], false),
    ("c5f458c2", &[(OP1, Ty::V256), (Place::Operand(2), Ty::V256)], &[(OP0, Ty::V256)], false),
    ("4885c0", &[(OP0, Ty::I64)], &[(FL, Ty::I32)], false),
    ("f3480f2ac1", &[(OP0, Ty::V128), (OP1, Ty::I64)], &[(OP0, Ty::V128)], false),
];

impl Gen<'_> {
    fn con(&mut self, ty: Ty) -> Val {
        let n = self.r.number();
        self.b.con(ty, n)
    }

    fn val(&mut self, ty: Ty) -> Val {
        if ty.is_int() && self.r.chance(20) {
            return self.con(ty);
        }
        for _ in 0..6 {
            let v = self.r.pick(&self.env);
            if self.b.f.ty(v) == ty {
                return v;
            }
        }
        let v = self.r.pick(&self.env);
        let from = self.b.f.ty(v);
        match (from.is_int(), ty.is_int()) {
            (true, true) if from.bits() > ty.bits() => {
                let v = if self.r.chance(30) {
                    let n = self.r.below(from.bits() as u64);
                    self.b.with(Op::Shr, v, n)
                } else {
                    v
                };
                self.b.trunc(v, ty)
            }
            (true, true) if self.r.chance(50) => self.b.sext(v, ty),
            (true, true) => self.b.zext(v, ty),
            (false, true) => {
                let n = self.r.below((from.bytes() - ty.bytes() + 1) as u64) as u8;
                let n = if self.r.chance(70) { n / ty.bytes() as u8 * ty.bytes() as u8 } else { n };
                self.b.pure(Op::Lane(n), ty, &[v])
            }
            (_, false) if from == ty => v,
            (_, false) => {
                let base = match self.r.below(3) {
                    0 => self.b.undef(ty),
                    1 => self.b.wide(ty, [0; 64]),
                    _ => {
                        let mut w = [0; 64];
                        w[..ty.bytes() as usize].iter_mut().for_each(|b| *b = self.r.next() as u8);
                        self.b.wide(ty, w)
                    }
                };
                if from == Ty::V256 {
                    let n = self.r.pick(&[0, 16, 8]);
                    return self.b.pure(Op::Lane(n), ty, &[v]);
                }
                let n = self.r.below((ty.bytes() - from.bytes() + 1) as u64) as u8;
                let n = if self.r.chance(70) { n / from.bytes() as u8 * from.bytes() as u8 } else { n };
                self.b.pure(Op::Put(n), ty, &[base, v])
            }
        }
    }

    fn int(&mut self) -> Ty {
        self.r.pick(&[Ty::I1, Ty::I8, Ty::I16, Ty::I32, Ty::I32, Ty::I64, Ty::I64, self.word])
    }

    fn any(&mut self) -> Ty {
        if self.vectors && self.r.chance(25) {
            return if self.wide && self.r.chance(40) { Ty::V256 } else { Ty::V128 };
        }
        self.int()
    }

    fn bit(&mut self) -> Val {
        if let (Some(f), true) = (self.flags.last().copied(), self.r.chance(30)) {
            let flag = |g: &mut Self, n| {
                let s = g.b.with(Op::Shr, f, n);
                g.b.trunc(s, Ty::I1)
            };
            return match self.r.below(5) {
                0 => {
                    let n = self.r.pick(&[0, 2, 4, 6, 7, 11]);
                    flag(self, n)
                }
                1 => {
                    let (x, y) = (flag(self, 7), flag(self, 11));
                    self.b.bin(Op::Ne, x, y)
                }
                2 => {
                    let (x, y) = (flag(self, 7), flag(self, 11));
                    let (z, l) = (flag(self, 6), self.b.bin(Op::Xor, x, y));
                    self.b.bin(Op::Or, z, l)
                }
                3 => {
                    let k = self.b.with(Op::And, f, 0x41);
                    self.b.with(Op::Eq, k, 0)
                }
                _ => {
                    let k = self.b.with(Op::And, f, 0x40);
                    self.b.with(Op::Ne, k, 0)
                }
            };
        }
        let ty = self.int();
        let op = self.r.pick(&[Op::Eq, Op::Ne, Op::Ult, Op::Ule, Op::Slt, Op::Sle]);
        let (x, y) = (self.val(ty), self.val(ty));
        let y = if self.r.chance(20) { self.b.con(ty, 0) } else { y };
        let x = if self.r.chance(20) {
            let z = self.val(ty);
            self.b.bin(Op::And, x, z)
        } else {
            x
        };
        let v = self.b.bin(op, x, y);
        if self.r.chance(15) {
            self.b.un(Op::Not, v)
        } else {
            v
        }
    }

    fn index(&mut self, most: u64) -> Val {
        let v = self.val(self.word);
        self.b.with(Op::And, v, most)
    }

    fn address(&mut self) -> (Mem, Val) {
        let space = match self.r.below(20) {
            0 => Space::Fs,
            1 => Space::Gs,
            _ => Space::Flat,
        };
        let m = Mem { space, hard: self.r.chance(10) };
        let base = if space == Space::Flat { self.b.image(self.map.data()) } else { self.b.word(0x40) };
        let mut at = base;
        if self.r.chance(60) {
            let i = self.index(0x7f);
            let k = self.r.below(4);
            let i = self.b.with(Op::Shl, i, k);
            at = self.b.bin(Op::Add, at, i)
        }
        if self.r.chance(30) {
            let i = self.index(0x3f);
            at = self.b.bin(Op::Add, at, i)
        }
        let k = self.r.below(0x200);
        (m, self.b.with(Op::Add, at, k))
    }

    fn keep(&mut self, v: Val) {
        self.env.push(v)
    }

    fn native(&mut self) {
        let long = self.map.bits == 64 && self.r.chance(35);
        let (code, ins, outs, writes) = if long { self.r.pick(&LONG) } else { self.r.pick(&BOTH) };
        let word = self.word;
        let fit = |t: Ty| if t == Ty::I64 && word == Ty::I32 { Ty::I32 } else { t };
        let is_vector = |t: &(Place, Ty)| !t.1.is_int();
        if !self.vectors && ins.iter().chain(outs).any(is_vector)
            || !self.wide && ins.iter().any(|t| t.1 == Ty::V256)
            || word == Ty::I32 && code == "f20f58c1"
            || ins.is_empty()
        {
            return;
        }
        let code: Vec<u8> =
            (0..code.len() / 2).map(|i| u8::from_str_radix(&code[2 * i..2 * i + 2], 16).unwrap()).collect();
        let mut args = vec![];
        for (p, t) in ins {
            args.push(match p {
                Place::Address(_) => self.address_flat(),
                Place::Fixed(Spot::Reg(6 | 7)) => self.address_flat(),
                Place::Fixed(Spot::Flags) => {
                    let v = self.val(Ty::I32);
                    self.b.with(Op::And, v, FLAGS)
                }
                _ => self.val(fit(*t)),
            })
        }
        let reads = ins.iter().any(|p| matches!(p.0, Place::Address(_)));
        self.b.f.natives.push(Native {
            code,
            at: 0x1000,
            ins: ins.iter().map(|p| p.0).collect(),
            args,
            outs: outs.iter().map(|p| (p.0, fit(p.1))).collect(),
            effects: Effects { reads: reads || writes, writes, ..Effects::NONE },
        });
        let n = self.b.f.natives.len() as u32 - 1;
        let v = self.b.effect(Op::Native(n));
        for (k, (p, t)) in outs.iter().enumerate() {
            let g = self.b.get(v, k as u32, fit(*t));
            if *p == FL {
                self.flags.push(g)
            }
            self.keep(g)
        }
    }

    fn address_flat(&mut self) -> Val {
        loop {
            let (m, v) = self.address();
            if m.space == Space::Flat {
                return v;
            }
        }
    }

    /// Registers and stack places for values, each used once.
    fn parts(&mut self, n: u64, not: RegSet, from: i32, most: u64, stacked: bool) -> Vec<Part> {
        let word = self.word.bytes() as i32;
        let (mut used, mut at, mut all) = (not, from, vec![]);
        used.r |= 1 << 4;
        let count = if word == 8 { 16 } else { 8 };
        for _ in 0..n {
            let ty = self.any();
            let vector = !ty.is_int() || self.vectors && ty.bits() >= 32 && self.r.chance(10);
            if stacked && self.r.chance(35) || used.r.count_ones() as u64 > most {
                if !stacked {
                    break;
                }
                all.push(Part { at: Spot::Stack(at), ty });
                at += (ty.bytes() as i32 + word - 1) / word * word;
                continue;
            }
            let ty = if !vector && word == 4 && ty == Ty::I64 { Ty::I32 } else { ty };
            let k = self.r.below(count) as u8;
            let s = if vector { Spot::Vec(k) } else { Spot::Reg(k) };
            if !used.has(s) {
                match s {
                    Spot::Reg(k) => used.r |= 1 << k,
                    _ => used.v |= 1 << k,
                }
                all.push(Part { at: s, ty })
            }
        }
        all
    }

    fn keeps(&mut self) -> RegSet {
        let all = match self.r.below(4) {
            0 => RegSet::new(self.r.next() as u32 & 0xffef, self.r.next() as u32 & 0xffff),
            _ if self.map.bits == 32 => RegSet::new(0xe8, 0),
            _ if self.map.windows => RegSet::new(0xf0e8, 0xffc0),
            _ => RegSet::new(0xf028, 0),
        };
        if self.map.bits == 32 {
            all.both(RegSet::new(0xff, 0xff))
        } else {
            all
        }
    }

    fn abi(&mut self, tail: bool) -> Abi {
        let word = self.word.bytes() as i32;
        let home = if self.map.windows && self.map.bits == 64 { 32 } else { 0 };
        // three free registers are enough for the target of a call
        let keeps = self.keeps().without(RegSet::new(7, 0));
        let n = self.r.below(5);
        let not = if tail { self.keeps.either(RegSet::of(Spot::Reg(0))) } else { RegSet::default() };
        let most = if tail { 16 } else { 4 };
        let params = self.parts(n, not, word + home, most, !tail);
        let stack = params.iter().filter_map(|p| match p.at {
            Spot::Stack(n) => Some(n - word + (p.ty.bytes() as i32 + word - 1) / word * word),
            _ => None,
        });
        let pops = if word == 4 && self.r.chance(40) { stack.max().unwrap_or(0) as u32 } else { 0 };
        let n = self.r.below(3);
        let mut rets = self.parts(n, keeps, 0, 16, false);
        if self.r.chance(15) {
            rets.push(Part { at: Spot::Flags, ty: Ty::I32 })
        }
        Abi { params, rets, keeps, pops, ..Abi::default() }
    }

    fn call(&mut self) {
        let mut abi = self.abi(false);
        let mut args = vec![];
        let k = self.r.below(8);
        let to = match self.r.below(3) {
            0 => To::Code(self.map.callee(k)),
            1 => To::Import(self.map.slot(k)),
            _ => {
                let at = self.b.image(self.map.slot(9));
                args.push(self.b.load(Mem::FLAT, self.word, at));
                To::Value
            }
        };
        // the comparison finds a call by its target
        if self.b.f.calls.iter().any(|c| c.to == to || matches!((c.to, to), (To::Code(a), To::Import(b)) if a == self.map.callee((b - self.map.slot(0)) / 8)) || matches!((c.to, to), (To::Import(b), To::Code(a)) if a == self.map.callee((b - self.map.slot(0)) / 8))) {
            return;
        }
        for i in 0..abi.params.len() {
            let ty = abi.params[i].ty;
            let v = match self.array {
                Some(n) if ty == self.word && self.r.chance(30) => self.b.stack(n),
                _ => self.val(ty),
            };
            args.push(v)
        }
        let mut sp = if self.map.bits == 64 { -0x108 } else { -0x10c } + self.b.f.low;
        if let Some(n) = self.more {
            sp = n;
            let up = self.r.below(3) as i64 * 16;
            sp += up;
            abi.params.retain(|p| !matches!(p.at, Spot::Stack(_)));
            args.truncate((to == To::Value) as usize);
            for i in 0..abi.params.len() {
                args.push(self.val(abi.params[i].ty))
            }
            abi.more = true;
            abi.pops = 0;
            let home = if self.map.windows && self.map.bits == 64 { 32 } else { 0 };
            let (word, named) = (self.word.bytes() as i64, self.r.below(3) as i64);
            for i in 0..16 / word {
                let (at, v) = (self.b.stack(sp + home + i * word), self.val(self.word));
                if i < named {
                    abi.params.push(Part { at: Spot::Stack((word + home + i * word) as i32), ty: self.word });
                    args.push(v)
                } else {
                    self.b.store(Mem::FLAT, at, v);
                }
            }
        }
        let is_free = |n: u8| abi.keeps.has(Spot::Reg(n)) && abi.params.iter().all(|p| p.at != Spot::Reg(n));
        abi.loose = self.loose && [3, 5, 6, 7].into_iter().any(is_free) && self.r.chance(30);
        let effects = if self.r.chance(80) { Effects::ALL } else { Effects { writes: false, ..Effects::ALL } };
        let rets = abi.rets.clone();
        self.b.f.calls.push(Call { to, abi, args, sp, effects });
        let n = self.b.f.calls.len() as u32 - 1;
        let v = self.b.effect(Op::Call(n));
        for (k, p) in rets.iter().enumerate() {
            let g = self.b.get(v, k as u32, p.ty);
            if p.at == Spot::Flags {
                self.flags.push(g)
            }
            self.keep(g)
        }
    }

    /// Uses a pointer below everything else that is rounded down.
    fn rounded(&mut self) {
        let k = 3 + self.r.below(4);
        let at = self.b.stack(ROUNDED + (1 << k) + self.r.below(0x20) as i64);
        let at = self.b.with(Op::Shr, at, k);
        let at = self.b.with(Op::Shl, at, k);
        let (i, x, y) = (self.val(self.word), self.val(self.word), self.val(self.word));
        let i = self.b.with(Op::And, i, 0x38);
        let other = self.b.bin(Op::Add, at, i);
        self.b.store(Mem::FLAT, at, x);
        self.b.store(Mem::FLAT, other, y);
        self.call();
        for at in [at, other] {
            let v = self.b.load(Mem::FLAT, self.word, at);
            self.keep(v)
        }
    }

    fn step(&mut self) {
        self.b.from += 4;
        if self.b.f.low != 0 && self.r.chance(6) {
            return self.rounded();
        }
        let ty = self.int();
        match self.r.below(40) {
            0..=13 => {
                let ops = [
                    Op::Add,
                    Op::Sub,
                    Op::Mul,
                    Op::And,
                    Op::Or,
                    Op::Xor,
                    Op::HighU,
                    Op::HighS,
                    Op::Add,
                    Op::Sub,
                    Op::Add,
                ];
                let op = self.r.pick(&ops);
                let (x, y) = (self.val(ty), self.val(ty));
                let v = self.b.bin(op, x, y);
                self.keep(v)
            }
            14..=17 => {
                let op = self.r.pick(&[Op::Shl, Op::Shr, Op::Sar, Op::Rol, Op::Ror]);
                let (x, mut n) = (self.val(ty), self.val(ty));
                if self.r.chance(60) {
                    n = self.b.with(Op::And, n, ty.bits() as u64 - 1)
                }
                let v = self.b.bin(op, x, n);
                self.keep(v)
            }
            18 | 19 => {
                let op = self.r.pick(&[Op::Not, Op::Neg, Op::Bswap, Op::Popcnt, Op::Clz, Op::Ctz]);
                // a bit has no bytes that could change places
                let op = if (op, ty) == (Op::Bswap, Ty::I1) { Op::Not } else { op };
                let x = self.val(ty);
                let v = self.b.un(op, x);
                self.keep(v)
            }
            20 => {
                let (x, y) = (self.val(ty), self.val(ty));
                let y = self.b.with(Op::Or, y, 1);
                let (o, p) = if self.r.chance(50) { (Op::DivU, Op::RemU) } else { (Op::DivS, Op::RemS) };
                let v = self.b.bin(o, x, y);
                self.keep(v);
                if self.r.chance(50) {
                    let v = self.b.bin(p, x, y);
                    self.keep(v)
                }
            }
            21 | 22 => {
                let ty = self.any();
                let (c, x, y) = (self.bit(), self.val(ty), self.val(ty));
                let v = self.b.select(c, x, y);
                self.keep(v)
            }
            23 | 24 => {
                let v = self.bit();
                self.keep(v)
            }
            25..=27 => {
                let ty = self.any();
                let (m, at) = self.address();
                let v = self.b.load(m, ty, at);
                self.keep(v)
            }
            28 | 29 => {
                let ty = self.any();
                let ((m, at), v) = (self.address(), self.val(ty));
                self.b.store(m, at, v);
            }
            30 => {
                let (m, at) = self.address();
                let old = self.b.load(m, ty, at);
                let op = self.r.pick(&[Op::Add, Op::Sub, Op::And, Op::Xor, Op::Shl, Op::Or]);
                let x = self.val(ty);
                let x = if op == Op::Shl { self.b.con(ty, 3 % ty.bits() as u64) } else { x };
                let v = self.b.bin(op, old, x);
                self.b.store(m, at, v);
            }
            31 | 32 if !self.slots.is_empty() => {
                let (n, ty) = self.r.pick(&self.slots);
                let at = self.b.stack(n);
                if self.r.chance(50) {
                    let v = self.b.load(Mem::FLAT, ty, at);
                    self.keep(v)
                } else {
                    let v = self.val(ty);
                    self.b.store(Mem::FLAT, at, v);
                }
            }
            33 if self.array.is_some() => {
                let i = self.index(3);
                let i = self.b.with(Op::Shl, i, 2);
                let at = self.b.stack(self.array.unwrap());
                let at = self.b.bin(Op::Add, at, i);
                if self.r.chance(50) {
                    let v = self.b.load(Mem::FLAT, Ty::I32, at);
                    self.keep(v)
                } else {
                    let v = self.val(Ty::I32);
                    self.b.store(Mem::FLAT, at, v);
                }
            }
            34 | 35 => self.call(),
            36 | 37 => self.native(),
            _ if self.vectors => {
                let ty = if self.wide && self.r.chance(50) { Ty::V256 } else { Ty::V128 };
                let part = self.any();
                let part = if part.bytes() > ty.bytes() { Ty::I64 } else { part };
                let (x, y) = (self.val(ty), self.val(part));
                let n = self.r.below((ty.bytes() - part.bytes() + 1) as u64) as u8;
                let n = if self.r.chance(80) { n / part.bytes() as u8 * part.bytes() as u8 } else { n };
                let v = self.b.pure(Op::Put(n), ty, &[x, y]);
                self.keep(v)
            }
            _ => {}
        }
    }

    fn end(&mut self, e: End) {
        let at = self.b.at;
        self.b.f.block_mut(at).end = e
    }

    fn block(&mut self) -> Bb {
        self.b.f.new_block(0x2000)
    }

    fn join(&mut self) -> (Bb, Vec<Ty>) {
        let b = self.block();
        let types: Vec<Ty> = (0..self.r.below(4)).map(|_| self.any()).collect();
        for t in &types {
            self.b.f.new_param(b, *t);
        }
        (b, types)
    }

    fn edge(&mut self, to: &(Bb, Vec<Ty>)) -> Edge {
        Edge { to: to.0, args: to.1.iter().map(|t| self.val(*t)).collect() }
    }

    fn enter(&mut self, b: Bb) {
        self.b.go(b);
        let p = self.b.f.block(b).params.clone();
        self.env.extend(p)
    }

    fn body(&mut self, deep: usize) {
        for _ in 0..1 + self.r.below(6) {
            self.step();
            self.left = self.left.saturating_sub(1)
        }
        if deep == 0 || self.left == 0 {
            return;
        }
        let env = self.env.len();
        let flags = self.flags.len();
        match self.r.below(5) {
            0 | 1 => {
                let c = self.bit();
                let on = self.join();
                let (x, y) = (self.block(), self.r.chance(50));
                if y {
                    let e = self.edge(&on);
                    self.end(End::If(c, Edge::new(x), e))
                } else {
                    let z = self.block();
                    self.end(End::If(c, Edge::new(x), Edge::new(z)));
                    self.enter(z);
                    self.body(deep - 1);
                    let e = self.edge(&on);
                    self.end(End::Jump(e));
                    self.env.truncate(env);
                    self.flags.truncate(flags)
                }
                self.enter(x);
                self.body(deep - 1);
                let e = if self.r.chance(4) { End::Stop } else { End::Jump(self.edge(&on)) };
                self.end(e);
                self.env.truncate(env);
                self.flags.truncate(flags);
                self.enter(on.0)
            }
            2 | 3 => {
                let mut head = self.join();
                let on = self.join();
                let count = self.b.f.new_param(head.0, Ty::I32);
                let mut e = self.edge(&head);
                let n = self.r.below(5) + 1;
                e.args.push(self.b.con(Ty::I32, n));
                self.end(End::Jump(e));
                self.enter(head.0);
                self.body(deep - 1);
                let next = self.b.with(Op::Sub, count, 1);
                let c = self.b.with(Op::Ne, next, 0);
                head.1.truncate(self.b.f.block(head.0).params.len() - 1);
                let mut back = self.edge(&head);
                back.args.push(next);
                let out = self.edge(&on);
                self.end(End::If(c, back, out));
                // what the loop made is known after it, as the only way out is its end
                if self.r.chance(50) {
                    self.env.truncate(env);
                    self.flags.truncate(flags)
                }
                self.enter(on.0)
            }
            _ => {
                let ty = self.r.pick(&INTS[1..]);
                let v = self.val(ty);
                let v = if self.r.chance(70) { self.b.with(Op::And, v, 7) } else { v };
                let on = self.join();
                let n = self.r.below(9);
                let first = self.r.pick(&[0, 0, 1, 5, 100]);
                let step = self.r.pick(&[1, 1, 2, 17]);
                let mut cases: Vec<(u64, Edge)> = vec![];
                let mut inner = vec![];
                for i in 0..n {
                    let k = first + i * step & ty.mask();
                    if cases.iter().any(|c| c.0 == k) {
                        continue;
                    }
                    if self.r.chance(50) {
                        cases.push((k, self.edge(&on)))
                    } else {
                        let b = self.block();
                        inner.push(b);
                        cases.push((k, Edge::new(b)))
                    }
                }
                let e = self.edge(&on);
                self.end(End::Switch(v, cases, Some(e)));
                for b in inner {
                    self.enter(b);
                    self.body(0);
                    let e = self.edge(&on);
                    self.end(End::Jump(e));
                    self.env.truncate(env);
                    self.flags.truncate(flags)
                }
                self.enter(on.0)
            }
        }
        self.body(deep - 1)
    }
}

/// A function, and the places on its stack that matter if it is left in the middle.
fn func(seed: u64, map: Map, size: usize) -> (Func, Vec<(i64, i64)>) {
    let mut f = Func::new(map.code(), map.bits);
    let word = f.word();
    let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let vectors = r.chance(50);
    let wide = vectors && r.chance(30);
    let end = r.below(12);
    let pinned = end == 0;
    let mut g = Gen {
        b: Build::new(&mut f, ENTRY),
        r,
        map,
        word,
        env: vec![],
        flags: vec![],
        slots: vec![],
        array: None,
        more: None,
        loose: map.bits == 32 && !pinned,
        vectors,
        wide,
        left: size,
        keeps: RegSet::default(),
    };
    g.keeps = g.keeps();
    let bytes = word.bytes() as i32;
    let n = 1 + g.r.below(6);
    let mut params = g.parts(n, RegSet::default(), bytes, 16, true);
    if g.r.chance(10) {
        params.push(Part { at: Spot::Flags, ty: Ty::I32 })
    }
    for p in &params {
        let v = g.b.f.new_param(ENTRY, p.ty);
        if p.at == Spot::Flags {
            g.flags.push(v)
        }
        g.env.push(v)
    }
    let v = g.b.image(map.data());
    let v = g.b.load(Mem::FLAT, word, v);
    g.env.push(v);
    if g.r.chance(60) {
        let mut at = -(g.r.below(4) as i64) * 8;
        for _ in 0..1 + g.r.below(5) {
            let ty = g.any();
            at = (at - ty.bytes() as i64) & -(ty.bytes().min(16) as i64);
            let (v, slot) = (g.val(ty), g.b.stack(at));
            g.b.store(Mem::FLAT, slot, v);
            g.slots.push((at, ty));
            at -= g.r.pick(&[0, 0, 8, 40])
        }
        if g.r.chance(40) {
            at = (at - 32) & !15;
            for i in 0..4 {
                let (v, slot) = (g.val(Ty::I32), g.b.stack(at + 4 * i));
                g.b.store(Mem::FLAT, slot, v);
            }
            g.array = Some(at)
        }
    }
    if g.r.chance(if pinned { 50 } else { 20 }) {
        g.more = Some(if map.bits == 64 { -0x208 } else { -0x20c })
    }
    if g.more.is_none() && seed % 5 == 4 {
        g.b.f.low = ROUNDED - 0x10
    }
    if g.r.chance(20) {
        // the function writes over its own parameters
        let at = bytes as i64 * (1 + g.r.below(4) as i64);
        let (v, slot) = (g.val(word), g.b.stack(at));
        g.b.store(Mem::FLAT, slot, v);
    }
    while g.left > 0 {
        g.body(3)
    }
    let mut pops = if bytes == 4 && g.r.chance(40) { 4 * g.r.below(4) as u32 } else { 0 };
    let mut rets = vec![];
    let mut own: Vec<(i64, i64)> = vec![];
    match end {
        0 => {
            let sp = -0x90;
            let mut all = vec![(Spot::Reg(4), g.b.stack(sp))];
            for p in g.parts(6, RegSet::default(), 0, 16, false) {
                all.push((p.at, g.val(p.ty)))
            }
            if g.r.chance(50) {
                let v = g.val(Ty::I32);
                all.push((Spot::Flags, g.b.with(Op::And, v, FLAGS)))
            }
            let to = if g.r.chance(50) {
                g.b.image(map.callee(12))
            } else {
                let at = g.b.image(map.slot(12));
                g.b.load(Mem::FLAT, word, at)
            };
            own.extend(g.slots.iter().filter(|s| s.0 >= sp).map(|s| (s.0, s.1.bytes() as i64)));
            g.end(End::Lost(to, all))
        }
        1 => {
            let abi = g.abi(true);
            pops = abi.pops;
            let mut args: Vec<Val> = vec![];
            let to = if g.r.chance(50) {
                To::Code(map.callee(10))
            } else {
                let at = g.b.image(map.slot(9));
                args.push(g.b.load(Mem::FLAT, word, at));
                To::Value
            };
            let to = if g.b.f.calls.iter().any(|c| c.to == to) {
                args.clear();
                To::Import(map.slot(11))
            } else {
                to
            };
            for p in &abi.params {
                args.push(g.val(p.ty))
            }
            g.b.f.calls.push(Call { to, abi, args, sp: 0, effects: Effects::ALL });
            let n = g.b.f.calls.len() as u32 - 1;
            g.end(End::Tail(n))
        }
        _ => {
            let n = g.r.below(4);
            rets = g.parts(n, RegSet::default(), bytes, 16, true);
            if g.r.chance(10) {
                rets.push(Part { at: Spot::Flags, ty: Ty::I32 })
            }
            let list = rets.iter().map(|p| g.val(p.ty)).collect();
            g.end(End::Ret(list))
        }
    }
    let keeps = g.keeps;
    f.abi = Abi { params, rets, keeps, pops, ..Abi::default() };
    (f, own)
}

fn all(bits: u32, windows: bool, seeds: std::ops::Range<u64>) {
    let mut bench = Bench::new(bits, windows);
    let (mut ran, mut limits) = (0, 0);
    let count = seeds.end - seeds.start;
    let mut bad: Vec<(String, Func, u64, Vec<(i64, i64)>)> = vec![];
    for seed in seeds {
        let (f, own) = func(seed, bench.map, 10 + seed as usize % 50);
        let wrong = check(&f);
        assert!(wrong.is_empty(), "seed {seed}: {wrong:?}");
        match bench.compare(&f, seed, &own) {
            Ok(yes) => ran += yes as u64,
            Err(e) if e.contains("no register is left") => limits += 1,
            Err(e) => bad.push((e, f, seed, own)),
        }
    }
    bad.sort_by_key(|b| b.1.insts.len());
    for (e, _, seed, _) in bad.iter().take(25) {
        println!("seed {seed}: {}", e.lines().next().unwrap_or_default())
    }
    if let Some((e, f, seed, own)) = bad.first() {
        // a limit of the test or of the registers is another mistake
        let is_other = |e: &str| e.contains("no register is left") || e.starts_with("the function itself");
        let small = smaller(f, |f| bench.compare(f, *seed, own).is_err_and(|e| !is_other(&e)));
        let now = bench.compare(&small, *seed, own).err().unwrap_or_default();
        panic!("{} of {count} fail, seed {seed}: {e}\nThe same with less: {now}\n{}", bad.len(), paste(&small))
    }
    println!("{ran} of {count} ran, {limits} need more registers than there are");
    assert!(ran * 4 > count * 3 && limits * 100 < count)
}

fn seeds() -> std::ops::Range<u64> {
    let set = |n: &str| std::env::var(n).ok().and_then(|s| s.parse().ok());
    let from = set("EMIT_FROM").unwrap_or(0);
    from..from + set("EMIT_COUNT").unwrap_or(1500)
}

#[test]
fn windows_64() {
    all(64, true, seeds())
}

#[test]
fn linux_64() {
    all(64, false, seeds())
}

#[test]
fn windows_32() {
    all(32, true, seeds())
}

#[test]
fn linux_32() {
    all(32, false, seeds())
}

/// A time depends on what else the computer does, the steps do not.
#[test]
fn long_functions_are_quick() {
    let map = Map::new(64, true);
    let [short, long] = [2_500, 10_000].map(|n| {
        let f = func(1, map, n).0;
        assert!(f.insts.len() > n, "{}", f.insts.len());
        let e = pretend_emit::emit(&f, &pretend_emit::Options { windows: true, base: map.image }).unwrap();
        println!("{} instructions, {} steps", f.insts.len(), e.steps);
        e.steps as f64 / f.insts.len() as f64
    });
    assert!(short > 0.0 && long < short * 1.5, "{short:.1} and {long:.1} steps for each instruction")
}
