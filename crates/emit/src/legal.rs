//! Brings a function into a form where every operation has a short machine equivalent: no
//! arithmetic on single bits, shift counts within the width, 64-bit values in two halves on 32-bit
//! processors, stack parameters as loads, and only dense switches.

use crate::order::Loops;
use crate::table::{is_mask, Chosen};
use pretend_core::code::FxMap;
use pretend_ssa::fold::bits;
use pretend_ssa::shape::Shape;
use pretend_ssa::{
    Bb, Block, Build, Edge, Effects, End, Func, Level, Mem, Native, Op, Part, Place, Space, Spot, To, Ty, Val, ENTRY,
};

/// Operations on halves of 64-bit values. In the legal form they are native instructions without
/// code, with this number as address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum Pair {
    Add,
    Sub,
    Neg,
    MulU,
    MulS,
    /// Quotient and remainder without sign.
    Div,
    Shl,
    Shr,
    Sar,
    /// High half, low half, constant count.
    Shld,
    /// Low half, high half, constant count.
    Shrd,
    LtU,
    LtS,
    /// Whether the number of bits that are 1 in a byte is odd.
    Odd,
}

const PAIRS: [Pair; 14] = [
    Pair::Add,
    Pair::Sub,
    Pair::Neg,
    Pair::MulU,
    Pair::MulS,
    Pair::Div,
    Pair::Shl,
    Pair::Shr,
    Pair::Sar,
    Pair::Shld,
    Pair::Shrd,
    Pair::LtU,
    Pair::LtS,
    Pair::Odd,
];

pub fn pair(n: &Native) -> Option<Pair> {
    PAIRS.get(n.at as usize).copied().filter(|_| n.code.is_empty())
}

pub struct Legal {
    pub f: Func,
    /// What became of each value, with the upper half second.
    pub new: Vec<[Val; 2]>,
    /// The function never changes the stack parameters.
    pub settled: bool,
}

const NONE: [Val; 2] = [Val::NONE; 2];

/// The largest jump table, in entries for each case and at all.
const SPARSE: u64 = 4;
const TABLE: u64 = 1 << 16;

struct Legalizer<'a> {
    f: &'a Func,
    narrow: bool,
    live: Vec<bool>,
    /// 64-bit values that stay in one vector register on 32-bit processors.
    whole: Vec<bool>,
    /// Vectors with 256 bits whose upper half matters.
    high: Vec<bool>,
    wide_outs: Vec<(Val, u32)>,
    new: Vec<[Val; 2]>,
    entries: Vec<u32>,
    /// Stack parameters and where they are.
    stacked: FxMap<Val, i64>,
    division: Option<([Val; 4], Val)>,
}

/// Values that something depends on.
pub fn live(f: &Func, order: &[Bb]) -> Vec<bool> {
    let mut live = vec![false; f.insts.len()];
    let mut feeds: FxMap<Val, (Bb, usize)> = FxMap::default();
    let mut before: Vec<Vec<Bb>> = vec![vec![]; f.blocks.len()];
    let mut work = vec![];
    for b in order {
        let x = f.block(*b);
        feeds.extend(x.params.iter().enumerate().map(|(i, p)| (*p, (*b, i))));
        work.extend(x.insts.iter().filter(|v| !f.may_drop(**v)));
        match &x.end {
            End::If(v, ..) | End::Switch(v, ..) => work.push(*v),
            End::Ret(all) => work.extend(all),
            End::Lost(v, all) => {
                work.push(*v);
                work.extend(all.iter().map(|x| x.1))
            }
            End::Tail(c) => work.extend(&f.calls[*c as usize].args),
            _ => {}
        }
        for e in x.end.edges() {
            if !before[e.to.0 as usize].contains(b) {
                before[e.to.0 as usize].push(*b)
            }
        }
    }
    while let Some(v) = work.pop() {
        if std::mem::replace(&mut live[v.0 as usize], true) {
            continue;
        }
        work.extend(f.args(v));
        if let Some((b, i)) = feeds.get(&v) {
            for p in &before[b.0 as usize] {
                work.extend(f.edges(*p).iter().filter(|e| e.to == *b).map(|e| e.args[*i]))
            }
        }
    }
    live
}

fn pseudo(b: &mut Build, kind: Pair, args: &[Val], outs: &[Ty]) -> Vec<Val> {
    b.f.natives.push(Native {
        code: vec![],
        at: kind as u64,
        ins: (0..args.len() as u8).map(Place::Operand).collect(),
        args: args.to_vec(),
        outs: outs.iter().enumerate().map(|(i, t)| (Place::Operand(i as u8), *t)).collect(),
        effects: Effects::NONE,
    });
    let v = b.effect(Op::Native(b.f.natives.len() as u32 - 1));
    outs.iter().enumerate().map(|(i, t)| b.get(v, i as u32, *t)).collect()
}

fn two(v: Vec<Val>) -> [Val; 2] {
    [v[0], v[1]]
}

const I32: Ty = Ty::I32;

/// An integer operation in terms of those that the processor has.
fn int(b: &mut Build, op: Op, ty: Ty, a: &[Val]) -> Val {
    let from = b.f.ty(a[0]);
    if from == Ty::I1 && !matches!(op, Op::Select | Op::Zext | Op::Sext | Op::Trunc) {
        return bit(b, op, a);
    }
    let small = matches!(from, Ty::I8 | Ty::I16);
    let w = from.bits() as u64;
    match op {
        Op::Shl | Op::Shr | Op::Sar => shift(b, op, ty, a[0], a[1]),
        Op::HighU | Op::HighS | Op::DivU | Op::DivS | Op::RemU | Op::RemS if small => {
            let ext = if matches!(op, Op::HighU | Op::DivU | Op::RemU) { Op::Zext } else { Op::Sext };
            let (x, y) = (b.pure(ext, I32, &[a[0]]), b.pure(ext, I32, &[a[1]]));
            let r = if matches!(op, Op::HighU | Op::HighS) {
                let m = b.bin(Op::Mul, x, y);
                b.with(Op::Shr, m, w)
            } else {
                b.bin(op, x, y)
            };
            b.trunc(r, ty)
        }
        Op::Popcnt | Op::Clz | Op::Ctz if small => {
            let x = b.zext(a[0], I32);
            let r = match op {
                Op::Popcnt => int(b, op, I32, &[x]),
                Op::Clz => {
                    let n = b.un(op, x);
                    b.with(Op::Sub, n, 32 - w)
                }
                _ => {
                    let x = b.with(Op::Or, x, 1 << w);
                    b.un(op, x)
                }
            };
            b.trunc(r, ty)
        }
        Op::Popcnt if b.f.level < Level::Sse4 => ones(b, a[0]),
        Op::Bswap if from == Ty::I8 => a[0],
        Op::Bswap if from == Ty::I16 => b.with(Op::Rol, a[0], 8),
        _ => b.pure(op, ty, a),
    }
}

/// The number of bits that are 1, for processors without an instruction for it.
fn ones(b: &mut Build, x: Val) -> Val {
    let ty = b.f.ty(x);
    // 1 in every byte
    let every = ty.mask() / 0xff;
    let half = b.with(Op::Shr, x, 1);
    let half = b.with(Op::And, half, 0x55 * every);
    let v = b.bin(Op::Sub, x, half);
    let (p, q) = (b.with(Op::And, v, 0x33 * every), b.with(Op::Shr, v, 2));
    let q = b.with(Op::And, q, 0x33 * every);
    let v = b.bin(Op::Add, p, q);
    let q = b.with(Op::Shr, v, 4);
    let v = b.bin(Op::Add, v, q);
    let v = b.with(Op::And, v, 0xf * every);
    if bits(b.f, x).may() <= 0xff {
        return v;
    }
    let v = b.with(Op::Mul, v, every);
    b.with(Op::Shr, v, ty.bits() as u64 - 8)
}

/// Whether the number of bits that are 1 is odd. Only the parity of the lowest byte is a flag.
fn odd(b: &mut Build, x: [Val; 2]) -> Val {
    let mut v = if x[1] == Val::NONE { x[0] } else { b.bin(Op::Xor, x[0], x[1]) };
    if b.f.ty(v) == Ty::I16 {
        v = b.zext(v, I32)
    }
    let mut n = b.f.ty(v).bits() as u64 / 2;
    while n >= 8 {
        if bits(b.f, v).may() >> n != 0 {
            let high = b.with(Op::Shr, v, n);
            v = b.bin(Op::Xor, v, high)
        }
        n /= 2
    }
    let v = b.trunc(v, Ty::I8);
    pseudo(b, Pair::Odd, &[v], &[Ty::I1])[0]
}

fn bit(b: &mut Build, op: Op, a: &[Val]) -> Val {
    let (x, y) = (a[0], a.get(1).copied().unwrap_or(a[0]));
    let mut and_not = |x: Val, y: Val| {
        let n = b.un(Op::Not, y);
        b.bin(Op::And, x, n)
    };
    match op {
        Op::Add | Op::Sub | Op::Ne => b.bin(Op::Xor, x, y),
        Op::Mul => b.bin(Op::And, x, y),
        Op::HighU | Op::HighS | Op::RemU | Op::RemS | Op::Bswap => b.con(Ty::I1, 0),
        Op::DivU | Op::DivS | Op::Sar | Op::Rol | Op::Ror | Op::Popcnt | Op::Neg => x,
        Op::Shl | Op::Shr | Op::Slt => and_not(x, y),
        Op::Ult => and_not(y, x),
        Op::Ule | Op::Sle => {
            let r = if op == Op::Ule { and_not(x, y) } else { and_not(y, x) };
            b.un(Op::Not, r)
        }
        Op::Clz | Op::Ctz => b.un(Op::Not, x),
        Op::Eq => {
            let r = b.bin(Op::Xor, x, y);
            b.un(Op::Not, r)
        }
        _ => b.pure(op, Ty::I1, a),
    }
}

fn shift(b: &mut Build, op: Op, ty: Ty, x: Val, n: Val) -> Val {
    if matches!(ty, Ty::I8 | Ty::I16) && op != Op::Shl {
        let ext = if op == Op::Shr { Op::Zext } else { Op::Sext };
        let (x, n) = (b.pure(ext, I32, &[x]), b.zext(n, I32));
        let r = shift(b, op, I32, x, n);
        return b.trunc(r, ty);
    }
    // the processor takes counts modulo 32 for everything below 64 bits
    let most = if ty == Ty::I64 { 64 } else { 32 };
    if bits(b.f, n).may() < most {
        return b.bin(op, x, n);
    }
    let ok = b.with(Op::Ult, n, most);
    if op == Op::Sar {
        let last = b.con(ty, most - 1);
        let n = b.select(ok, n, last);
        return b.bin(op, x, n);
    }
    let n = b.with(Op::And, n, most - 1);
    let (r, zero) = (b.bin(op, x, n), b.con(ty, 0));
    b.select(ok, r, zero)
}

/// A part of a vector, taken from where it was put if possible.
pub fn lane(b: &mut Build, mut x: Val, mut n: u32, ty: Ty) -> Val {
    let size = ty.bytes();
    loop {
        let i = *b.f.inst(x);
        if n == 0 && i.ty == ty {
            return x;
        }
        match i.op {
            Op::Undef if ty.is_int() => return b.con(ty, 0),
            Op::Undef => return b.undef(ty),
            Op::Wide(w) if ty.is_int() => {
                let mut k = [0; 8];
                k[..size as usize].copy_from_slice(&b.f.wide[w as usize][n as usize..(n + size) as usize]);
                return b.con(ty, u64::from_le_bytes(k));
            }
            Op::Wide(w) => {
                let mut k = [0; 64];
                k[..size as usize].copy_from_slice(&b.f.wide[w as usize][n as usize..(n + size) as usize]);
                return b.wide(ty, k);
            }
            Op::Put(m) => {
                let (m, part) = (m as u32, b.f.ty(i.a[1]));
                if n + size <= m || m + part.bytes() <= n {
                    x = i.a[0];
                    continue;
                }
                if part.is_float() || ty.is_float() {
                    if part == ty && n == m {
                        return i.a[1];
                    }
                    if !part.is_vector() {
                        break;
                    }
                }
                if n < m || n + size > m + part.bytes() {
                    break;
                }
                n -= m;
                if !part.is_int() {
                    x = i.a[1];
                    continue;
                }
                if part == Ty::I64 && b.f.bits == 32 {
                    n += m;
                    break;
                }
                if part == Ty::I1 {
                    return b.zext(i.a[1], ty);
                }
                let y = if n == 0 { i.a[1] } else { b.with(Op::Shr, i.a[1], 8 * n as u64) };
                return b.trunc(y, ty);
            }
            _ => break,
        }
    }
    b.pure(Op::Lane(n as u8), ty, &[x])
}

impl Legalizer<'_> {
    fn is_split(&self, v: Val) -> bool {
        self.narrow && self.f.ty(v) == Ty::I64 && !self.whole[v.0 as usize] && !is_mask(self.f, v)
    }

    fn ty(&self, v: Val) -> Ty {
        match self.f.ty(v) {
            Ty::V256 if !self.high[v.0 as usize] => Ty::V128,
            t => t,
        }
    }

    fn get(&mut self, b: &mut Build, v: Val) -> [Val; 2] {
        let n = v.0 as usize;
        if self.new[n] == NONE {
            if let Some(at) = self.stacked.get(&v).copied() {
                let ty = self.ty(v);
                self.new[n] = if self.is_split(v) {
                    self.load_halves(b, at)
                } else {
                    let p = b.stack(at);
                    [b.load(Mem::FLAT, ty, p), Val::NONE]
                }
            }
        }
        self.new[n]
    }

    fn load_halves(&mut self, b: &mut Build, at: i64) -> [Val; 2] {
        [at, at + 4].map(|n| {
            let p = b.stack(n);
            b.load(Mem::FLAT, I32, p)
        })
    }

    /// The value as this type, which differs from its own only for vectors.
    fn vec(&mut self, b: &mut Build, v: Val, ty: Ty) -> Val {
        let x = self.get(b, v)[0];
        if !ty.is_int() && b.f.ty(x) != ty {
            return lane(b, x, 0, ty);
        }
        x
    }

    /// Adds what the value becomes to a list of arguments for these places.
    fn give(&mut self, b: &mut Build, p: Part, v: Val, to: &mut Vec<(Part, Val)>) -> Result<(), String> {
        let x = self.get(b, v);
        match p.at {
            Spot::Vec(_) if p.ty.is_int() => {
                let zero = b.wide(Ty::V128, [0; 64]);
                let mut r = b.pure(Op::Put(0), Ty::V128, &[zero, x[0]]);
                if self.is_split(v) {
                    r = b.pure(Op::Put(4), Ty::V128, &[r, x[1]])
                }
                to.push((Part { at: p.at, ty: Ty::V128 }, r))
            }
            Spot::Stack(n) if self.is_split(v) => {
                to.push((Part { at: p.at, ty: I32 }, x[0]));
                to.push((Part { at: Spot::Stack(n + 4), ty: I32 }, x[1]))
            }
            Spot::Reg(_) if self.is_split(v) => return Err(format!("{} does not hold 64 bits here", p.at)),
            Spot::Reg(_) if !p.ty.is_int() => return Err(format!("{} does not hold a vector", p.at)),
            _ => {
                let x = self.vec(b, v, p.ty);
                to.push((p, x))
            }
        }
        Ok(())
    }

    /// Number and type of a result in the new list of results.
    fn result(&self, call: Val, all: &[Part], n: u32) -> (u32, Part) {
        let mut k = 0;
        for p in &all[..n as usize] {
            k += 1 + (self.narrow && p.ty == Ty::I64 && matches!(p.at, Spot::Stack(_))) as u32
        }
        let mut p = all[n as usize];
        if p.ty == Ty::V256 && !self.wide_outs.contains(&(call, n)) {
            p.ty = Ty::V128
        }
        (k, p)
    }

    fn results(&self, call: Val, all: &[Part]) -> Result<Vec<Part>, String> {
        let mut out = vec![];
        for n in 0..all.len() as u32 {
            let p = self.result(call, all, n).1;
            match p.at {
                Spot::Vec(_) if p.ty.is_int() => out.push(Part { at: p.at, ty: Ty::V128 }),
                Spot::Stack(at) if self.narrow && p.ty == Ty::I64 => {
                    out.push(Part { at: p.at, ty: I32 });
                    out.push(Part { at: Spot::Stack(at + 4), ty: I32 })
                }
                Spot::Reg(_) if self.narrow && p.ty == Ty::I64 => {
                    return Err(format!("{} does not hold 64 bits here", p.at))
                }
                Spot::Reg(_) if !p.ty.is_int() => return Err(format!("{} does not hold a vector", p.at)),
                _ => out.push(p),
            }
        }
        Ok(out)
    }

    /// The integer in the lowest bits of a vector register.
    fn lowest(&self, b: &mut Build, x: Val, ty: Ty) -> [Val; 2] {
        if self.narrow && ty == Ty::I64 {
            [lane(b, x, 0, I32), lane(b, x, 4, I32)]
        } else {
            [lane(b, x, 0, ty), Val::NONE]
        }
    }

    fn call(&mut self, b: &mut Build, n: u32, v: Val) -> Result<(), String> {
        let c = &self.f.calls[n as usize];
        let (mut args, skip) = (vec![], (c.to == To::Value) as usize);
        for (p, a) in c.abi.params.iter().zip(&c.args[skip..]) {
            self.give(b, *p, *a, &mut args)?
        }
        let mut list = vec![];
        if skip == 1 {
            list.push(self.get(b, c.args[0])[0])
        }
        list.extend(args.iter().map(|a| a.1));
        let rets = self.results(v, &c.abi.rets)?;
        let new = &mut b.f.calls[n as usize];
        new.args = list;
        new.abi.params = args.iter().map(|a| a.0).collect();
        new.abi.rets = rets;
        Ok(())
    }

    fn inst(&mut self, b: &mut Build, v: Val) -> Result<[Val; 2], String> {
        let i = *self.f.inst(v);
        let one = |x: Val| [x, Val::NONE];
        let ty = self.ty(v);
        Ok(match i.op {
            Op::Param => return Err("a parameter in the middle of a block".into()),
            Op::Con(n) if self.is_split(v) => [b.con(I32, n), b.con(I32, n >> 32)],
            Op::Undef if self.is_split(v) => [b.undef(I32); 2],
            Op::Con(_) | Op::Real(_) | Op::Wide(_) | Op::Undef | Op::Stack(_) | Op::Image(_) => {
                one(b.pure(i.op, ty, &[]))
            }
            Op::Alloc | Op::Release => {
                let a = self.get(b, i.a[0])[0];
                one(b.add(i.op, ty, &[a]))
            }
            Op::Call(n) => {
                self.call(b, n, v)?;
                one(b.effect(i.op))
            }
            Op::Native(n) => {
                let old = &self.f.natives[n as usize];
                let mut args = vec![];
                for a in &old.args {
                    if self.is_split(*a) {
                        return Err(format!("the instruction at {:#x} takes 64 bits at once", old.at));
                    }
                    let ty = self.ty(*a);
                    args.push(self.vec(b, *a, ty))
                }
                let mut outs = old.outs.clone();
                for (k, o) in outs.iter_mut().enumerate() {
                    if o.1 == Ty::V256 && !self.wide_outs.contains(&(v, k as u32)) {
                        o.1 = Ty::V128
                    }
                }
                b.f.natives[n as usize].args = args;
                b.f.natives[n as usize].outs = outs;
                one(b.effect(i.op))
            }
            Op::Get(k) => {
                let of = i.a[0];
                let from = self.get(b, of)[0];
                if let Op::Native(n) = self.f.op(of) {
                    let t = b.f.natives[n as usize].outs[k as usize].1;
                    if self.is_split(v) {
                        return Err("an instruction gives 64 bits at once".into());
                    }
                    let r = b.get(from, k, t);
                    return Ok(one(if ty.is_int() { r } else { lane(b, r, 0, ty) }));
                }
                let Op::Call(c) = self.f.op(of) else { return Err("a result of nothing".into()) };
                let (k, p) = self.result(of, &self.f.calls[c as usize].abi.rets, k);
                match p.at {
                    Spot::Vec(_) if ty.is_int() => {
                        let r = b.get(from, k, Ty::V128);
                        self.lowest(b, r, i.ty)
                    }
                    _ if self.is_split(v) => [b.get(from, k, I32), b.get(from, k + 1, I32)],
                    _ => {
                        let r = b.get(from, k, p.ty);
                        one(if ty.is_int() { r } else { lane(b, r, 0, ty) })
                    }
                }
            }
            Op::Load(m) => {
                let at = self.get(b, i.a[0])[0];
                if self.is_split(v) {
                    let next = b.with(Op::Add, at, 4);
                    [b.load(m, I32, at), b.load(m, I32, next)]
                } else {
                    one(b.load(m, ty, at))
                }
            }
            Op::Store(m) => {
                let at = self.get(b, i.a[0])[0];
                if self.is_split(i.a[1]) {
                    let x = self.get(b, i.a[1]);
                    let next = b.with(Op::Add, at, 4);
                    b.store(m, at, x[0]);
                    one(b.store(m, next, x[1]))
                } else {
                    let ty = self.ty(i.a[1]);
                    let x = self.vec(b, i.a[1], ty);
                    one(b.store(m, at, x))
                }
            }
            Op::Lane(n) => {
                let x = self.get(b, i.a[0])[0];
                if self.is_split(v) {
                    [lane(b, x, n as u32, I32), lane(b, x, n as u32 + 4, I32)]
                } else {
                    one(lane(b, x, n as u32, ty))
                }
            }
            Op::Put(n) => {
                let part = self.ty(i.a[1]);
                if ty == Ty::V128 && n >= 16 {
                    return Ok(one(self.vec(b, i.a[0], ty)));
                }
                if n == 0 && !part.is_int() && self.f.ty(i.a[1]).bytes() >= ty.bytes() {
                    return Ok(one(self.vec(b, i.a[1], ty)));
                }
                let mut x = self.vec(b, i.a[0], ty);
                if self.is_split(i.a[1]) {
                    let y = self.get(b, i.a[1]);
                    x = b.pure(Op::Put(n), ty, &[x, y[0]]);
                    one(b.pure(Op::Put(n + 4), ty, &[x, y[1]]))
                } else {
                    let y = self.vec(b, i.a[1], part);
                    one(b.pure(Op::Put(n), ty, &[x, y]))
                }
            }
            Op::Select => {
                let c = self.get(b, i.a[0])[0];
                if self.is_split(v) {
                    let (x, y) = (self.get(b, i.a[1]), self.get(b, i.a[2]));
                    [b.select(c, x[0], y[0]), b.select(c, x[1], y[1])]
                } else {
                    let (x, y) = (self.vec(b, i.a[1], ty), self.vec(b, i.a[2], ty));
                    one(b.pure(Op::Select, ty, &[c, x, y]))
                }
            }
            op => {
                if let Some((x, even)) = self.parity(v).filter(|_| b.f.level < Level::Sse4) {
                    let x = self.get(b, x);
                    let r = odd(b, x);
                    return Ok(one(if even { b.un(Op::Not, r) } else { r }));
                }
                let mut a = [NONE; 2];
                for (k, x) in i.a[..op.count()].iter().enumerate() {
                    a[k] = self.get(b, *x)
                }
                if self.is_split(v) || self.is_split(i.a[0]) {
                    return self.halves(b, op, ty, a, self.f.ty(i.a[0]));
                }
                one(int(b, op, ty, &[a[0][0], a[1][0]][..op.count()]))
            }
        })
    }

    /// The value whose count of bits decides this bit, if that is only by the lowest bit of the count,
    /// and whether the bit is 1 for an even one.
    fn parity(&self, v: Val) -> Option<(Val, bool)> {
        let i = self.f.inst(v);
        let counted = |v: Val| {
            let x = self.f.inst(v).a[0];
            (self.f.op(v) == Op::Popcnt && self.f.ty(x) != Ty::I1).then_some(x)
        };
        match i.op {
            Op::Trunc if i.ty == Ty::I1 => Some((counted(i.a[0])?, false)),
            Op::Eq | Op::Ne if self.f.op(i.a[0]) == Op::And => {
                let (j, k) = (self.f.inst(i.a[0]), self.f.con(i.a[1])?);
                let single = k < 2 && self.f.con(j.a[1]) == Some(1);
                Some((counted(j.a[0]).filter(|_| single)?, (k == 0) == (i.op == Op::Eq)))
            }
            _ => None,
        }
    }

    /// An operation on 64-bit values for a 32-bit processor.
    fn halves(&mut self, b: &mut Build, op: Op, ty: Ty, a: [[Val; 2]; 2], from: Ty) -> Result<[Val; 2], String> {
        let one = |x: Val| [x, Val::NONE];
        let [x, y] = a;
        let zero = b.con(I32, 0);
        let is = |b: &Build, v: Val, n: u64| v != Val::NONE && b.f.con(v) == Some(n);
        Ok(match op {
            Op::Zext | Op::Sext if from == Ty::I64 => x,
            Op::Zext => [int(b, op, I32, &[x[0]]), zero],
            Op::Sext => {
                let low = b.sext(x[0], I32);
                [low, b.with(Op::Sar, low, 31)]
            }
            Op::Trunc if ty == Ty::I64 => x,
            Op::Trunc => one(b.trunc(x[0], ty)),
            Op::Add if is(b, y[0], 0) => [x[0], b.bin(Op::Add, x[1], y[1])],
            Op::Sub if is(b, y[0], 0) => [x[0], b.bin(Op::Sub, x[1], y[1])],
            Op::Add => two(pseudo(b, Pair::Add, &[x[0], y[0], x[1], y[1]], &[I32; 2])),
            Op::Sub if is(b, x[0], 0) && is(b, x[1], 0) => two(pseudo(b, Pair::Neg, &y, &[I32; 2])),
            Op::Sub => two(pseudo(b, Pair::Sub, &[x[0], y[0], x[1], y[1]], &[I32; 2])),
            Op::Neg => two(pseudo(b, Pair::Neg, &x, &[I32; 2])),
            Op::Not => x.map(|v| b.un(op, v)),
            Op::And | Op::Or | Op::Xor => [b.bin(op, x[0], y[0]), b.bin(op, x[1], y[1])],
            Op::Mul => {
                let sign = |b: &Build, p: [Val; 2]| {
                    let i = b.f.inst(p[1]);
                    i.op == Op::Sar && i.a[0] == p[0] && b.f.con(i.a[1]) == Some(31)
                        || matches!((b.f.con(p[0]), b.f.con(p[1])),
                            (Some(l), Some(h)) if h == if l >> 31 != 0 { u32::MAX as u64 } else { 0 })
                };
                if sign(b, x) && sign(b, y) {
                    return Ok(two(pseudo(b, Pair::MulS, &[x[0], y[0]], &[I32; 2])));
                }
                let low = two(pseudo(b, Pair::MulU, &[x[0], y[0]], &[I32; 2]));
                let (p, q) = (b.bin(Op::Mul, x[0], y[1]), b.bin(Op::Mul, x[1], y[0]));
                let high = b.bin(Op::Add, low[1], p);
                [low[0], b.bin(Op::Add, high, q)]
            }
            Op::HighU => self.high_half(b, x, y),
            Op::HighS => {
                let mut r = self.high_half(b, x, y);
                for (s, t) in [(x, y), (y, x)] {
                    let m = b.with(Op::Sar, s[1], 31);
                    let t = t.map(|v| b.bin(Op::And, v, m));
                    r = self.halves(b, Op::Sub, ty, [r, t], ty)?
                }
                r
            }
            Op::DivU | Op::RemU => {
                if is(b, x[1], 0) && is(b, y[1], 0) {
                    return Ok([b.bin(op, x[0], y[0]), zero]);
                }
                let r = self.divide(b, x, y);
                if op == Op::DivU {
                    [r[0], r[1]]
                } else {
                    [r[2], r[3]]
                }
            }
            Op::DivS | Op::RemS => {
                let sign = [x, y].map(|v| b.with(Op::Sar, v[1], 31));
                let mut size = [x, y];
                for (v, s) in size.iter_mut().zip(sign) {
                    let t = v.map(|v| b.bin(Op::Xor, v, s));
                    *v = self.halves(b, Op::Sub, ty, [t, [s, s]], ty)?
                }
                let r = self.divide(b, size[0], size[1]);
                let (r, s) = if op == Op::DivS {
                    ([r[0], r[1]], b.bin(Op::Xor, sign[0], sign[1]))
                } else {
                    ([r[2], r[3]], sign[0])
                };
                let r = r.map(|v| b.bin(Op::Xor, v, s));
                self.halves(b, Op::Sub, ty, [r, [s, s]], ty)?
            }
            Op::Shl | Op::Shr | Op::Sar => self.shift(b, op, x, y),
            Op::Rol | Op::Ror => {
                let n = b.with(Op::And, y[0], 63);
                let back = b.bin(Op::Sub, zero, n);
                let back = b.with(Op::And, back, 63);
                let (l, r) = if op == Op::Rol { (n, back) } else { (back, n) };
                let (l, r) = (self.shift(b, Op::Shl, x, [l, zero]), self.shift(b, Op::Shr, x, [r, zero]));
                [b.bin(Op::Or, l[0], r[0]), b.bin(Op::Or, l[1], r[1])]
            }
            Op::Bswap => [b.un(op, x[1]), b.un(op, x[0])],
            Op::Popcnt => {
                let (p, q) = (int(b, op, I32, &[x[0]]), int(b, op, I32, &[x[1]]));
                [b.bin(Op::Add, p, q), zero]
            }
            Op::Clz | Op::Ctz => {
                let (first, then) = if op == Op::Clz { (x[1], x[0]) } else { (x[0], x[1]) };
                let (p, q) = (b.un(op, first), b.un(op, then));
                let (none, q) = (b.bin(Op::Eq, first, zero), b.with(Op::Add, q, 32));
                [b.select(none, q, p), zero]
            }
            Op::Eq | Op::Ne => {
                let (p, q) = (b.bin(Op::Xor, x[0], y[0]), b.bin(Op::Xor, x[1], y[1]));
                let r = b.bin(Op::Or, p, q);
                one(b.bin(op, r, zero))
            }
            Op::Ult if is(b, x[1], 0) && is(b, y[1], 0) => one(b.bin(op, x[0], y[0])),
            Op::Slt if is(b, y[0], 0) && is(b, y[1], 0) => one(b.bin(op, x[1], zero)),
            Op::Ult => one(pseudo(b, Pair::LtU, &[x[0], y[0], x[1], y[1]], &[Ty::I1])[0]),
            Op::Slt => one(pseudo(b, Pair::LtS, &[x[0], y[0], x[1], y[1]], &[Ty::I1])[0]),
            Op::Ule | Op::Sle => {
                let less = if op == Op::Ule { Op::Ult } else { Op::Slt };
                let r = self.halves(b, less, ty, [y, x], from)?;
                one(b.un(Op::Not, r[0]))
            }
            _ => return Err(format!("{op:?} is not possible with 64 bits here")),
        })
    }

    fn high_half(&mut self, b: &mut Build, x: [Val; 2], y: [Val; 2]) -> [Val; 2] {
        let zero = b.con(I32, 0);
        let mut mul = |p: Val, q: Val| two(pseudo(b, Pair::MulU, &[p, q], &[I32; 2]));
        let (ll, lh, hl, hh) = (mul(x[0], y[0]), mul(x[0], y[1]), mul(x[1], y[0]), mul(x[1], y[1]));
        let mut add = |p: [Val; 2], q: Val| two(pseudo(b, Pair::Add, &[p[0], q, p[1], zero], &[I32; 2]));
        let mid = add(lh, ll[1]);
        let low = add(hl, mid[0]);
        let r = add(hh, mid[1]);
        add(r, low[1])
    }

    fn divide(&mut self, b: &mut Build, x: [Val; 2], y: [Val; 2]) -> [Val; 4] {
        let key = [x[0], x[1], y[0], y[1]];
        let v = match self.division {
            Some((k, v)) if k == key => v,
            _ => {
                let r = pseudo(b, Pair::Div, &key, &[I32; 4]);
                b.f.inst(r[0]).a[0]
            }
        };
        self.division = Some((key, v));
        [0, 1, 2, 3].map(|n| b.get(v, n, I32))
    }

    fn shift(&mut self, b: &mut Build, op: Op, x: [Val; 2], n: [Val; 2]) -> [Val; 2] {
        let zero = b.con(I32, 0);
        let above = |b: &mut Build| if op == Op::Sar { b.with(Op::Sar, x[1], 31) } else { zero };
        if let (Some(low), Some(high)) = (b.f.con(n[0]), b.f.con(n[1])) {
            let k = b.con(I32, low & 31);
            let funnel = |b: &mut Build, kind, p, q| if low == 0 { p } else { pseudo(b, kind, &[p, q, k], &[I32])[0] };
            return match (op, high << 32 | low) {
                (Op::Sar, 64..) => [above(b); 2],
                (_, 64..) => [zero; 2],
                (Op::Shl, 32..) => [zero, b.bin(op, x[0], k)],
                (_, 32..) => [b.bin(op, x[1], k), above(b)],
                (Op::Shl, _) => [b.bin(op, x[0], k), funnel(b, Pair::Shld, x[1], x[0])],
                _ => [funnel(b, Pair::Shrd, x[0], x[1]), b.bin(op, x[1], k)],
            };
        }
        let kind = match op {
            Op::Shl => Pair::Shl,
            Op::Shr => Pair::Shr,
            _ => Pair::Sar,
        };
        if b.f.con(n[1]) == Some(0) && bits(b.f, n[0]).may() < 64 {
            return two(pseudo(b, kind, &[x[0], x[1], n[0]], &[I32; 2]));
        }
        let (p, q) = (b.bin(Op::Eq, n[1], zero), b.with(Op::Ult, n[0], 64));
        let ok = b.bin(Op::And, p, q);
        if op == Op::Sar {
            let last = b.con(I32, 63);
            let n = b.select(ok, n[0], last);
            return two(pseudo(b, kind, &[x[0], x[1], n], &[I32; 2]));
        }
        two(pseudo(b, kind, &[x[0], x[1], n[0]], &[I32; 2])).map(|r| b.select(ok, r, zero))
    }

    fn edge(&mut self, b: &mut Build, e: &Edge) -> Edge {
        let mut args = vec![];
        if self.entries[e.to.0 as usize] > 1 {
            for (p, a) in self.f.block(e.to).params.iter().zip(&e.args) {
                if self.live[p.0 as usize] {
                    let ty = self.ty(*p);
                    args.push(self.vec(b, *a, ty));
                    if self.is_split(*p) {
                        args.push(self.new[a.0 as usize][1])
                    }
                }
            }
        }
        Edge { to: e.to, args }
    }

    fn end(&mut self, b: &mut Build, end: &End) -> Result<End, String> {
        Ok(match end {
            End::Open => return Err("a block has no end".into()),
            End::Jump(e) => End::Jump(self.edge(b, e)),
            End::If(c, x, y) => {
                let c = self.get(b, *c)[0];
                let (x, y) = (self.edge(b, x), self.edge(b, y));
                branch(b, c, x, y)
            }
            End::Switch(v, all, other) => {
                let (x, ty) = (self.get(b, *v), self.f.ty(*v));
                let mut cases: Vec<(u64, Edge)> = vec![];
                for (n, e) in all {
                    if n & !ty.mask() == 0 {
                        cases.push((*n, self.edge(b, e)))
                    }
                }
                let other = other.as_ref().map(|e| self.edge(b, e));
                cases.sort_by_key(|c| c.0);
                cases.dedup_by_key(|c| c.0);
                self.switch(b, x, ty, cases, other)?
            }
            End::Ret(all) => {
                let mut list = vec![];
                for (p, v) in self.f.abi.rets.iter().zip(all) {
                    self.give(b, *p, *v, &mut list)?
                }
                b.f.abi.rets = list.iter().map(|x| x.0).collect();
                End::Ret(list.into_iter().map(|x| x.1).collect())
            }
            End::Tail(n) => {
                self.call(b, *n, Val::NONE)?;
                End::Tail(*n)
            }
            End::Stop => End::Stop,
            End::Lost(to, all) => {
                let mut list = vec![];
                for (at, v) in all {
                    let ty = self.ty(*v);
                    self.give(b, Part { at: *at, ty }, *v, &mut list)?
                }
                End::Lost(self.get(b, *to)[0], list.into_iter().map(|x| (x.0.at, x.1)).collect())
            }
        })
    }

    fn switch(
        &mut self,
        b: &mut Build,
        x: [Val; 2],
        ty: Ty,
        mut cases: Vec<(u64, Edge)>,
        other: Option<Edge>,
    ) -> Result<End, String> {
        let Some(last) = cases.last().map(|c| c.0) else {
            return Ok(other.map_or(End::Stop, End::Jump));
        };
        if self.narrow && ty == Ty::I64 {
            // comparisons one after the other, a value of 64 bits is rare here
            let end = match other {
                Some(e) => e,
                None => cases.pop().unwrap().1,
            };
            for (i, (n, e)) in cases.iter().enumerate() {
                let k = [b.con(I32, *n), b.con(I32, n >> 32)];
                let c = self.halves(b, Op::Eq, Ty::I1, [x, k], ty)?[0];
                if i + 1 == cases.len() {
                    return Ok(branch(b, c, e.clone(), end));
                }
                let next = b.f.new_block(b.from);
                let here = branch(b, c, e.clone(), Edge::new(next));
                b.f.block_mut(b.at).end = here;
                b.go(next)
            }
            return Ok(End::Jump(end));
        }
        let (mut v, mut ty) = (x[0], ty);
        if ty.bits() < 32 {
            v = b.zext(v, I32);
            ty = I32
        }
        let first = cases[0].0;
        let range = last - first;
        if cases.len() >= 4 && range < TABLE && range < SPARSE * cases.len() as u64 {
            // a small start is cheaper as unused entries than as a subtraction
            let first = if first <= 2 && other.is_some() { 0 } else { first };
            let range = last - first;
            let v = b.with(Op::Sub, v, first);
            let hole = other.clone().unwrap_or_else(|| cases[0].1.clone());
            if let Some(e) = other {
                let next = b.f.new_block(b.from);
                let most = b.con(ty, range);
                let out = b.bin(Op::Ult, most, v);
                let end = branch(b, out, e, Edge::new(next));
                b.f.block_mut(b.at).end = end;
                b.go(next)
            }
            let word = b.f.word();
            let v = b.zext(v, word);
            let mut all: Vec<(u64, Edge)> = (0..=range).map(|n| (n, hole.clone())).collect();
            cases.into_iter().for_each(|(n, e)| all[(n - first) as usize].1 = e);
            if b.f.con(v).is_some() || all.iter().all(|c| c.1 == all[0].1) {
                let n = b.f.con(v).unwrap_or(0).min(range);
                return Ok(End::Jump(all.swap_remove(n as usize).1));
            }
            return Ok(End::Switch(v, all, None));
        }
        let mut work = vec![(b.at, cases)];
        while let Some((at, mut cases)) = work.pop() {
            b.go(at);
            let here = if cases.len() <= 3 {
                let last = match &other {
                    Some(e) => e.clone(),
                    None => cases.pop().unwrap().1,
                };
                let mut here = End::Jump(last.clone());
                for (i, (n, e)) in cases.iter().enumerate() {
                    let k = b.con(ty, *n);
                    let c = b.bin(Op::Eq, v, k);
                    if i + 1 == cases.len() {
                        here = branch(b, c, e.clone(), last.clone());
                        break;
                    }
                    let next = b.f.new_block(b.from);
                    let end = branch(b, c, e.clone(), Edge::new(next));
                    b.f.block_mut(b.at).end = end;
                    b.go(next)
                }
                here
            } else {
                let upper = cases.split_off(cases.len() / 2);
                let (l, u) = (b.f.new_block(b.from), b.f.new_block(b.from));
                let k = b.con(ty, upper[0].0);
                let c = b.bin(Op::Ult, v, k);
                work.push((u, upper));
                work.push((l, cases));
                branch(b, c, Edge::new(l), Edge::new(u))
            };
            b.f.block_mut(b.at).end = here
        }
        Ok(std::mem::take(&mut b.f.block_mut(b.at).end))
    }
}

fn branch(b: &Build, mut c: Val, mut x: Edge, mut y: Edge) -> End {
    while b.f.op(c) == Op::Not {
        c = b.f.inst(c).a[0];
        std::mem::swap(&mut x, &mut y)
    }
    match b.f.con(c) {
        Some(n) => End::Jump(if n != 0 { x } else { y }),
        None if x == y => End::Jump(x),
        None => End::If(c, x, y),
    }
}

/// Values that stay whole in vector registers, vectors that need all their bits, and results with
/// 256 bits.
fn vectors(l: &mut Legalizer, order: &[Bb]) {
    let f = l.f;
    let mut plain = vec![false; f.insts.len()];
    let mut work: Vec<Val> = vec![];
    let mut feeds: FxMap<Val, (Bb, usize)> = FxMap::default();
    let wide = |v: Val| f.ty(v) == Ty::V256;
    for b in order {
        let x = f.block(*b);
        feeds.extend(x.params.iter().enumerate().map(|(i, p)| (*p, (*b, i))));
        for v in x.insts.iter().filter(|v| l.live[v.0 as usize]) {
            let i = f.inst(*v);
            for (k, a) in f.args(*v).iter().enumerate() {
                if k != 1 || !matches!(i.op, Op::Put(_) | Op::Store(_)) {
                    plain[a.0 as usize] = true
                }
                let all = match i.op {
                    Op::Lane(n) => n as u32 + i.ty.bytes() > 16,
                    Op::Put(_) => i.ty == Ty::V512,
                    Op::Select => false,
                    _ => true,
                };
                if all && wide(*a) {
                    work.push(*a)
                }
            }
            // an instruction that was chosen already names the whole register
            let is_chosen = |v: Val| matches!(f.op(v), Op::Native(n) if Chosen::of(&f.natives[n as usize]).is_some());
            if matches!(i.op, Op::Get(_)) && wide(*v) && is_chosen(i.a[0]) {
                work.push(*v)
            }
            if let Op::Put(n) = i.op {
                let size = f.ty(i.a[1]).bytes();
                if n < 16 && n as u32 + size > 16 && size < 32 {
                    work.push(*v)
                }
            }
        }
        x.end.each(|v| {
            plain[v.0 as usize] = true;
            if wide(v) && !matches!(x.end, End::Jump(_) | End::If(..) | End::Switch(..)) {
                work.push(v)
            }
        });
        if let End::Tail(c) = x.end {
            f.calls[c as usize].args.iter().for_each(|v| {
                plain[v.0 as usize] = true;
                work.extend(Some(*v).filter(|v| wide(*v)))
            })
        }
    }
    while let Some(v) = work.pop() {
        if std::mem::replace(&mut l.high[v.0 as usize], true) {
            continue;
        }
        let i = f.inst(v);
        match i.op {
            Op::Put(n) => {
                if n != 16 || f.ty(i.a[1]) != Ty::V128 {
                    work.push(i.a[0])
                }
                work.extend(Some(i.a[1]).filter(|v| wide(*v)))
            }
            Op::Select => work.extend(&i.a[1..]),
            Op::Get(n) => l.wide_outs.push((i.a[0], n)),
            Op::Param => {
                if let Some((b, k)) = feeds.get(&v) {
                    let from = order.iter().flat_map(|p| f.edges(*p)).filter(|e| e.to == *b);
                    work.extend(from.map(|e| e.args[*k]))
                }
            }
            _ => {}
        }
    }
    if l.narrow {
        for (n, i) in f.insts.iter().enumerate() {
            l.whole[n] = i.ty == Ty::I64 && !plain[n] && matches!(i.op, Op::Load(_) | Op::Lane(_))
        }
    }
}

/// Whether the parameters on the stack keep their values until the function ends.
fn is_settled(f: &Func, order: &[Bb], live: &[bool]) -> bool {
    let params: Vec<(i64, i64)> = f
        .abi
        .params
        .iter()
        .filter_map(|p| match p.at {
            Spot::Stack(n) => Some((n as i64, n as i64 + p.ty.bytes() as i64)),
            _ => None,
        })
        .collect();
    let above = |v: Val| matches!(f.op(v), Op::Stack(n) if n >= 0);
    order.iter().all(|b| {
        let x = f.block(*b);
        let insts = x.insts.iter().filter(|v| live[v.0 as usize]).all(|v| {
            let a = f.args(*v);
            match f.op(*v) {
                Op::Load(_) => true,
                Op::Store(m) if above(a[0]) && !above(a[1]) => {
                    let Op::Stack(n) = f.op(a[0]) else { return false };
                    let end = n.saturating_add(f.ty(a[1]).bytes() as i64);
                    m.space == Space::Flat && params.iter().all(|p| end <= p.0 || p.1 <= n)
                }
                _ => !a.iter().any(|v| above(*v)),
            }
        });
        let mut ends = true;
        x.end.each(|v| ends &= !above(v));
        if let End::Tail(c) = x.end {
            let c = &f.calls[c as usize];
            ends &= !c.args.iter().any(|v| above(*v)) && !c.abi.params.iter().any(|p| matches!(p.at, Spot::Stack(_)))
        }
        insts && ends
    })
}

/// The block for the load of each stack parameter: before all uses, outside of loops.
fn meeting(l: &Legalizer, s: &Shape, loops: &Loops) -> FxMap<Bb, Vec<Val>> {
    let f = l.f;
    let mut at: FxMap<Val, Bb> = FxMap::default();
    let mut used = |v: Val, b: Bb| {
        if l.stacked.contains_key(&v) {
            at.entry(v)
                .and_modify(|a| {
                    while *a != b && !s.dominates(*a, b) {
                        *a = s.over[a.0 as usize]
                    }
                })
                .or_insert(b);
        }
    };
    for b in &s.order {
        let x = f.block(*b);
        for v in x.insts.iter().filter(|v| l.live[v.0 as usize]) {
            f.args(*v).iter().for_each(|a| used(*a, *b))
        }
        x.end.each(|v| used(v, *b));
        if let End::Tail(c) = x.end {
            f.calls[c as usize].args.iter().for_each(|v| used(*v, *b))
        }
    }
    let mut all: FxMap<Bb, Vec<Val>> = FxMap::default();
    let mut list: Vec<(Val, Bb)> = at.into_iter().collect();
    list.sort_unstable();
    for (v, mut b) in list {
        while let Some(h) = loops.head[b.0 as usize] {
            b = s.over[h.0 as usize]
        }
        all.entry(b).or_default().push(v)
    }
    all
}

pub fn legal(f: &Func, level: Level) -> Result<Legal, String> {
    let s = Shape::of(f);
    let live = live(f, &s.order);
    let n = f.insts.len();
    let mut entries = vec![0; f.blocks.len()];
    s.order.iter().flat_map(|b| f.edges(*b)).for_each(|e| entries[e.to.0 as usize] += 1);
    let mut l = Legalizer {
        f,
        narrow: f.bits == 32,
        live,
        whole: vec![false; n],
        high: vec![false; n],
        wide_outs: vec![],
        new: vec![NONE; n],
        entries,
        stacked: FxMap::default(),
        division: None,
    };
    vectors(&mut l, &s.order);
    let mut g = Func {
        at: f.at,
        name: f.name.clone(),
        bits: f.bits,
        abi: f.abi.clone(),
        insts: Vec::with_capacity(n + n / 4),
        blocks: f.blocks.iter().map(|b| Block { from: b.from, ..Block::default() }).collect(),
        wide: f.wide.clone(),
        shuffles: f.shuffles.clone(),
        level,
        modes: f.modes,
        low: f.low,
        calls: f.calls.clone(),
        natives: f.natives.clone(),
        ..Func::default()
    };
    g.abi.params.clear();
    let settled = is_settled(f, &s.order, &l.live);
    let mut b = Build::new(&mut g, ENTRY);
    for (p, v) in f.abi.params.iter().zip(&f.block(ENTRY).params) {
        // a number on the stack of x87 has to be taken from there in any case
        if !l.live[v.0 as usize] && !matches!(p.at, Spot::St(_)) {
            continue;
        }
        let ty = l.ty(*v);
        let mut part = Part { at: p.at, ty };
        match p.at {
            Spot::Stack(n) => {
                l.stacked.insert(*v, n as i64);
                continue;
            }
            Spot::Reg(_) if !ty.is_int() || l.is_split(*v) => {
                return Err(format!("the parameter in {} does not fit into it", p.at))
            }
            Spot::Flags if ty != I32 => return Err("the flags are a value with 32 bits".into()),
            Spot::Vec(_) if ty.is_int() => part.ty = Ty::V128,
            _ => {}
        }
        let x = b.f.new_param(ENTRY, part.ty);
        b.f.abi.params.push(part);
        l.new[v.0 as usize] = if part.ty == ty { [x, Val::NONE] } else { l.lowest(&mut b, x, f.ty(*v)) }
    }
    let mut loads = if settled {
        meeting(&l, &s, &Loops::of(f, &s))
    } else {
        let mut all: Vec<Val> = l.stacked.keys().copied().collect();
        all.sort_unstable();
        for v in all {
            l.get(&mut b, v);
        }
        FxMap::default()
    };
    for (n, at) in s.order.iter().enumerate() {
        b.go(*at);
        l.division = None;
        let x = f.block(*at);
        if n != 0 {
            let live: Vec<usize> = (0..x.params.len()).filter(|i| l.live[x.params[*i].0 as usize]).collect();
            let single = (l.entries[at.0 as usize] == 1).then(|| s.before[at.0 as usize][0]);
            let from = single.and_then(|p| f.edges(p).into_iter().find(|e| e.to == *at));
            for i in live {
                let p = x.params[i];
                let ty = l.ty(p);
                l.new[p.0 as usize] = match from {
                    Some(e) => {
                        let v = l.vec(&mut b, e.args[i], ty);
                        [v, l.new[e.args[i].0 as usize][1]]
                    }
                    None if l.is_split(p) => [b.f.new_param(*at, I32), b.f.new_param(*at, I32)],
                    None => [b.f.new_param(*at, ty), Val::NONE],
                }
            }
        }
        for v in &x.insts {
            if l.live[v.0 as usize] {
                b.from = f.inst(*v).from;
                l.new[v.0 as usize] = l.inst(&mut b, *v)?
            }
        }
        for v in loads.remove(at).unwrap_or_default() {
            l.get(&mut b, v);
        }
        let end = l.end(&mut b, &x.end)?;
        b.f.block_mut(b.at).end = end
    }
    let new = l.new;
    if l.narrow {
        // a sum of distances may have left the range, although the address did not
        for i in &mut g.insts {
            if let Op::Stack(n) = &mut i.op {
                *n = *n as i32 as i64
            }
        }
    }
    Ok(Legal { f: g, new, settled })
}
