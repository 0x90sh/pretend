//! Floating-point numbers and vectors in terms of what the processor has. Afterwards every vector
//! fits into a register, and every operation on lanes is an instruction that was chosen here.

use crate::legal::lane;
use crate::table::{find, is_mask, Chosen, Enc};
use iced_x86::Code;
use pretend_core::code::FxMap;
use pretend_ssa::eval::{bytes, from_bytes};
use pretend_ssa::fold::{simple, Simple};
use pretend_ssa::real::{Float, Round, Turn};
use pretend_ssa::shape::Shape;
use pretend_ssa::wide::{constant, uses_mode, Alu};
use pretend_ssa::{
    Bb, Block, Build, Edge, Effects, End, Func, Level, Mem, Native, Op, Part, Place, Spot, Ty, Val, ENTRY,
};

type Res<T> = Result<T, String>;

/// A value, in several registers if it does not fit into one.
#[derive(Clone, Copy, Debug)]
pub struct Parts {
    v: [Val; 4],
    n: u8,
}

impl Parts {
    pub fn of(all: &[Val]) -> Parts {
        let mut v = [Val::NONE; 4];
        v[..all.len()].copy_from_slice(all);
        Parts { v, n: all.len() as u8 }
    }

    pub fn all(&self) -> &[Val] {
        &self.v[..self.n as usize]
    }
}

/// Another form of a mask in an integer.
#[derive(Clone, Copy, Debug)]
pub struct Mask {
    /// Bytes of a lane and type of the vector.
    pub lane: u32,
    pub ty: Ty,
    /// All bits of the lanes, or only the highest one if `full` is false.
    pub lanes: Parts,
    pub full: bool,
}

pub struct Wide<'a, 'b> {
    pub f: &'a Func,
    live: Vec<bool>,
    pub b: Build<'b>,
    pub level: Level,
    pub narrow: bool,
    /// The largest vector.
    pub most: Ty,
    pub new: Vec<Parts>,
    /// Instructions of the present block by what they do.
    same: FxMap<(u64, Ty, [Val; 4]), Val>,
    pub masks: FxMap<Val, Mask>,
    /// The number in every lane of a vector.
    pub splats: FxMap<Val, Val>,
    /// What is made next depends on the control registers.
    pub state: bool,
    pub bad: Option<String>,
}

const NONE: Val = Val::NONE;

/// What the registers and instructions that stay need, or more if the original has it.
pub fn level(f: &Func, order: &[Bb]) -> Level {
    let mut l = f.level;
    let mut place = |at: Spot, ty: Ty| match at {
        Spot::Mask(_) | Spot::Vec(16..) => l = Level::Avx512,
        Spot::Vec(_) if ty == Ty::V512 => l = Level::Avx512,
        Spot::Vec(_) if ty == Ty::V256 => l = l.max(Level::Avx),
        _ => {}
    };
    f.abi.params.iter().chain(&f.abi.rets).for_each(|p| place(p.at, p.ty));
    for b in order {
        for v in &f.block(*b).insts {
            match f.op(*v) {
                Op::Call(n) => {
                    let a = &f.calls[n as usize].abi;
                    a.params.iter().chain(&a.rets).for_each(|p| place(p.at, p.ty))
                }
                Op::Native(n) => {
                    let n = &f.natives[n as usize];
                    let all = n.args.iter().map(|v| f.ty(*v)).chain(n.outs.iter().map(|o| o.1));
                    all.for_each(|t| place(Spot::Vec(0), t));
                    if let Some(at) = crate::native::level(n, f.bits) {
                        place(if at == Level::Avx512 { Spot::Vec(16) } else { Spot::Vec(0) }, Ty::V256)
                    }
                }
                _ => {}
            }
        }
        match &f.block(*b).end {
            End::Tail(n) => f.calls[*n as usize].abi.params.iter().for_each(|p| place(p.at, p.ty)),
            End::Lost(_, all) => all.iter().for_each(|x| place(x.0, f.ty(x.1))),
            _ => {}
        }
    }
    let is_fused = |o: Float| matches!(o, Float::Fma | Float::Fms | Float::Fnma | Float::Fnms);
    let fused = |v: &Val| matches!(f.op(*v), Op::Float(o) | Op::Each(_, Alu::Float(o)) if is_fused(o));
    if l < Level::Avx2 && order.iter().any(|b| f.block(*b).insts.iter().any(fused)) {
        l = Level::Avx2
    }
    l
}

fn is_needed(f: &Func, v: Val, level: Level) -> bool {
    let ty = f.ty(v);
    ty.is_float()
        || ty == Ty::V512
        || ty == Ty::V256 && level < Level::Avx
        || match f.op(v) {
            // a part that is written into a register clears what is above 128 bits
            Op::Put(_) => ty == Ty::V256,
            Op::Lane(_) => f.ty(f.inst(v).a[0]) == Ty::V256,
            Op::And | Op::Or | Op::Xor | Op::Not => ty.is_vector(),
            Op::Raw | Op::Float(_) | Op::Fcmp(_) | Op::Turn(_) | Op::Each(..) | Op::EachCmp(..) => true,
            Op::EachTurn(..) | Op::Spread(_) | Op::Signs(_) | Op::Blend(_) | Op::Splat | Op::Shuffle(_) => true,
            Op::Pick(_) | Op::Pick2(_) | Op::PickBytes | Op::Compress(_) | Op::Expand(_) => true,
            Op::LoadMask(..) | Op::StoreMask(..) => true,
            _ => false,
        }
}

/// Whether masks or floating-point numbers are in registers at the borders of the function or of an
/// instruction.
fn has_masks(f: &Func) -> bool {
    let at = |p: &Part| matches!(p.at, Spot::Mask(_)) || p.ty.is_float();
    let native =
        |n: &Native| n.ins.iter().chain(n.outs.iter().map(|o| &o.0)).any(|p| matches!(p, Place::Fixed(Spot::Mask(_))));
    f.abi.params.iter().chain(&f.abi.rets).any(at)
        || f.calls.iter().any(|c| c.abi.params.iter().chain(&c.abi.rets).any(at))
        || f.natives.iter().any(native)
        || f.blocks
            .iter()
            .any(|b| matches!(&b.end, End::Lost(_, all) if all.iter().any(|x| matches!(x.0, Spot::Mask(_)))))
}

/// The function in the new form and what became of its values, or nothing if it has none of these
/// operations.
pub fn wide(f: &Func, s: &Shape, level: Level) -> Res<Option<(Func, Vec<Val>)>> {
    let insts = |b: &Bb| f.block(*b).insts.iter().chain(&f.block(*b).params);
    if !has_masks(f) && !s.order.iter().flat_map(insts).any(|v| is_needed(f, *v, level)) {
        return Ok(None);
    }
    let live = crate::legal::live(f, &s.order);
    let mut g = Func {
        at: f.at,
        name: f.name.clone(),
        bits: f.bits,
        abi: f.abi.clone(),
        insts: Vec::with_capacity(2 * f.insts.len()),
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
    let most = match level {
        Level::Sse2 | Level::Sse4 => Ty::V128,
        Level::Avx512 => Ty::V512,
        _ => Ty::V256,
    };
    let mut w = Wide {
        f,
        live,
        b: Build::new(&mut g, ENTRY),
        level,
        narrow: f.bits == 32,
        most,
        new: vec![Parts { v: [NONE; 4], n: 0 }; f.insts.len()],
        same: FxMap::default(),
        masks: FxMap::default(),
        splats: FxMap::default(),
        state: false,
        bad: None,
    };
    for (p, v) in f.abi.params.iter().zip(&f.block(ENTRY).params) {
        w.new[v.0 as usize] = w.param(*p)
    }
    for (n, at) in s.order.iter().enumerate() {
        w.go(*at);
        let x = f.block(*at);
        for p in x.params.iter().filter(|p| n != 0 && w.live[p.0 as usize]).copied().collect::<Vec<_>>() {
            let (ty, k) = w.split(f.ty(p));
            let all: Vec<Val> = (0..k).map(|_| w.b.f.new_param(*at, ty)).collect();
            w.new[p.0 as usize] = Parts::of(&all)
        }
        for v in x.insts.iter().filter(|v| w.live[v.0 as usize]).copied().collect::<Vec<_>>() {
            w.b.from = f.inst(v).from;
            w.state = f.modes && uses_mode(f.op(v));
            w.new[v.0 as usize] = w.inst(v)?;
            w.state = false
        }
        let end = w.end(&x.end)?;
        let at = w.b.at;
        w.b.f.block_mut(at).end = end;
        if let Some(e) = w.bad {
            return Err(e);
        }
    }
    let new = w.new.iter().map(|p| if p.n == 1 { p.v[0] } else { NONE }).collect();
    Ok(Some((g, new)))
}

impl Wide<'_, '_> {
    pub fn go(&mut self, b: Bb) {
        self.b.go(b);
        self.same.clear();
        self.masks.clear()
    }

    /// The type of the parts of a value and how many there are.
    pub fn split(&self, ty: Ty) -> (Ty, usize) {
        match ty.bits() / self.most.bits() {
            n @ 2.. if ty.is_vector() => (self.most, n as usize),
            _ => (ty, 1),
        }
    }

    pub fn ty(&self, v: Val) -> Ty {
        self.b.f.ty(v)
    }

    pub fn parts(&self, v: Val) -> Parts {
        self.new[v.0 as usize]
    }

    fn one(&self, v: Val) -> Val {
        self.new[v.0 as usize].v[0]
    }

    /// Remembers what is not possible. The value only keeps the rest going.
    pub fn fail(&mut self, s: String, ty: Ty) -> Val {
        self.bad.get_or_insert(s);
        self.b.undef(ty)
    }

    /// Adds a chosen instruction, or gives the result of an equal one.
    pub fn add(&mut self, c: Chosen, args: &[Val], out: Ty, mask: bool) -> Val {
        let mut key = (c.pack(), out, [NONE; 4]);
        key.2[..args.len()].copy_from_slice(args);
        if let (false, Some(v)) = (self.state, self.same.get(&key)) {
            return *v;
        }
        let out = (if mask { Place::Fixed(Spot::Mask(0)) } else { Place::Operand(0) }, out);
        let ins = vec![Place::Operand(0); args.len()];
        let v = self.native(c, ins, args, vec![out], Effects { state: self.state, ..Effects::NONE });
        let v = self.b.get(v, 0, out.1);
        if !self.state {
            self.same.insert(key, v);
        }
        v
    }

    fn native(&mut self, c: Chosen, ins: Vec<Place>, args: &[Val], outs: Vec<(Place, Ty)>, effects: Effects) -> Val {
        self.b.f.natives.push(Native { code: vec![], at: c.pack(), ins, args: args.to_vec(), outs, effects });
        self.b.effect(Op::Native(self.b.f.natives.len() as u32 - 1))
    }

    /// Loads or stores the lanes of a mask.
    pub fn memory(&mut self, e: Enc, name: &str, m: Mem, at: Val, mask: Val, x: Val, loads: bool) -> Val {
        let ty = self.ty(x);
        let t = letter(ty);
        let ops = match (e, loads) {
            (Enc::Evex, true) => vec![t, b'm'],
            (Enc::Evex, false) => vec![b'm', t],
            (_, true) => vec![t, t, b'm'],
            _ => vec![b'm', t, t],
        };
        let Some(code) = find(e, name, &ops) else { return self.fail(format!("no instruction {name}"), ty) };
        let c = Chosen { masked: e == Enc::Evex, space: m.space, ..Chosen::plain(code, None) };
        let ins = vec![Place::Address(0), Place::Operand(0), Place::Operand(0)];
        let effects = Effects { reads: loads, writes: !loads, stops: false, state: m.hard };
        let outs = if loads { vec![(Place::Operand(0), ty)] } else { vec![] };
        let v = self.native(c, ins, &[at, mask, x], outs, effects);
        if loads {
            self.b.get(v, 0, ty)
        } else {
            v
        }
    }

    /// A special instruction with several results of the same type.
    pub fn several(&mut self, code: Code, imm: u8, args: &[Val], ty: Ty, outs: usize) -> Parts {
        let ins = vec![Place::Operand(0); args.len()];
        let list = vec![(Place::Operand(0), ty); outs];
        let v = self.native(Chosen::plain(code, Some(imm)), ins, args, list, Effects::NONE);
        let all: Vec<Val> = (0..outs as u32).map(|n| self.b.get(v, n, ty)).collect();
        Parts::of(&all)
    }

    pub fn is_mask(&self, v: Val) -> bool {
        is_mask(self.b.f, v)
    }

    fn letter(&self, v: Val) -> u8 {
        if self.is_mask(v) {
            return b'k';
        }
        letter(self.ty(v))
    }

    /// The code for these operands and whether the first argument stands at the first place too.
    fn find(&mut self, e: Enc, name: &str, out: u8, args: &[u8], imm: bool) -> Option<(Code, bool)> {
        let mut ops = vec![out];
        ops.extend(args);
        ops.extend(imm.then_some(b'i'));
        if let Some(c) = find(e, name, &ops) {
            return Some((c, false));
        }
        if let Some(c) = find(e, name, &ops[1..]).filter(|_| args.first() == Some(&out)) {
            return Some((c, false));
        }
        // the rest of the register comes from an operand of its own
        ops.insert(1, *args.first()?);
        find(e, name, &ops).map(|c| (c, true))
    }

    fn make(&mut self, e: Enc, name: &str, args: &[Val], imm: Option<u8>, out: (Ty, bool), m: Option<bool>) -> Val {
        let letters: Vec<u8> = args.iter().map(|v| self.letter(*v)).collect();
        let last = letters.len() - m.is_some() as usize;
        let to = if out.1 { b'k' } else { letter(out.0) };
        let Some((code, twice)) = self.find(e, name, to, &letters[..last], imm.is_some()) else {
            let s = format!("no instruction {name} with {e:?} and {}", String::from_utf8_lossy(&letters));
            return self.fail(s, out.0);
        };
        let commutes = last == 2 && !name.starts_with("pandn") && COMMUTES.iter().any(|p| name.starts_with(p));
        let c = Chosen { commutes, masked: m.is_some(), zero: m == Some(true), ..Chosen::plain(code, imm) };
        let mut list = args.to_vec();
        if twice {
            list.insert(0, args[0])
        }
        self.add(c, &list, out.0, out.1)
    }

    fn enc(&self, args: &[Val], out: Ty) -> Enc {
        if out == Ty::V512 || args.iter().any(|v| self.ty(*v) == Ty::V512) {
            Enc::Evex
        } else if self.level >= Level::Avx {
            Enc::Vex
        } else {
            Enc::Legacy
        }
    }

    /// An instruction with this name, in the encoding that fits the level and the operands.
    pub fn m(&mut self, name: &str, args: &[Val], out: Ty) -> Val {
        self.make(self.enc(args, out), name, args, None, (out, false), None)
    }

    pub fn mi(&mut self, name: &str, args: &[Val], imm: u8, out: Ty) -> Val {
        self.make(self.enc(args, out), name, args, Some(imm), (out, false), None)
    }

    /// The same for what exists only with AVX-512.
    pub fn e(&mut self, name: &str, args: &[Val], imm: Option<u8>, out: Ty) -> Val {
        self.make(Enc::Evex, name, args, imm, (out, false), None)
    }

    /// With a mask register as result.
    pub fn k(&mut self, name: &str, args: &[Val], imm: Option<u8>, out: Ty) -> Val {
        let e = if name.starts_with('k') { Enc::Vex } else { Enc::Evex };
        self.make(e, name, args, imm, (out, true), None)
    }

    /// With a mask register as last argument.
    pub fn masked(&mut self, name: &str, args: &[Val], zero: bool, out: Ty) -> Val {
        self.make(Enc::Evex, name, args, None, (out, false), Some(zero))
    }

    /// Instructions that have a special meaning here, see [`crate::vector`].
    pub fn special(&mut self, code: Code, imm: Option<u8>, args: &[Val], out: Ty) -> Val {
        self.add(Chosen::plain(code, imm), args, out, false)
    }

    pub fn con(&mut self, ty: Ty, b: [u8; 64]) -> Val {
        self.b.wide(ty, b)
    }

    /// A constant with the same number in every lane.
    pub fn all(&mut self, ty: Ty, lane: Ty, n: u64) -> Val {
        let mut b = [0; 64];
        let k = lane.bytes() as usize;
        b.chunks_mut(k).for_each(|c| c.copy_from_slice(&n.to_le_bytes()[..k]));
        self.con(ty, b)
    }

    pub fn zero(&mut self, ty: Ty) -> Val {
        self.con(ty, [0; 64])
    }

    /// The bytes of a constant, 0 for a value that can be anything.
    pub fn known(&self, v: Val) -> Option<[u8; 64]> {
        match self.b.f.op(v) {
            Op::Undef => Some([0; 64]),
            _ => constant(self.b.f, v).map(|w| bytes(&w)),
        }
    }

    pub fn is_zero(&self, v: Val) -> bool {
        self.known(v) == Some([0; 64])
    }

    /// The simplest form of an operation, if that is a constant or another value.
    pub fn simple(&mut self, op: Op, ty: Ty, args: &[Val]) -> Option<Val> {
        if self.state {
            return None;
        }
        match simple(self.b.f, op, ty, args)? {
            Simple::Same(v) => Some(v),
            Simple::Con(w) => Some(self.b.wide(ty, bytes(&w))),
            Simple::Inst(..) => None,
        }
    }

    /// A part of a vector that begins at a multiple of its size.
    pub fn part(&mut self, x: Val, ty: Ty, at: u32) -> Val {
        if self.ty(x) == ty {
            return x;
        }
        if let Some(b) = self.known(x) {
            let n = ty.bytes() as usize;
            return self.b.wide(ty, bytes(&from_bytes(&b[at as usize..at as usize + n])));
        }
        lane(&mut self.b, x, at, ty)
    }

    /// Two halves as one vector.
    pub fn join(&mut self, lo: Val, hi: Val) -> Val {
        let half = self.ty(lo);
        let ty = if half == Ty::V128 { Ty::V256 } else { Ty::V512 };
        let n = half.bytes() as u8;
        if let (Some(a), Some(b)) = (self.known(lo), self.known(hi)) {
            let mut all = [0; 64];
            all[..n as usize].copy_from_slice(&a[..n as usize]);
            all[n as usize..2 * n as usize].copy_from_slice(&b[..n as usize]);
            return self.con(ty, all);
        }
        let from = |v: Val| {
            let i = self.b.f.inst(v);
            match i.op {
                Op::Lane(k) if self.ty(i.a[0]) == ty => Some((i.a[0], k)),
                _ => None,
            }
        };
        if let (Some((x, 0)), Some((y, k))) = (from(lo), from(hi)) {
            if x == y && k == n {
                return x;
            }
        }
        if self.is_zero(hi) {
            let zero = self.zero(ty);
            return self.b.pure(Op::Put(0), ty, &[zero, lo]);
        }
        let none = self.b.undef(ty);
        let x = self.b.pure(Op::Put(0), ty, &[none, lo]);
        self.b.pure(Op::Put(n), ty, &[x, hi])
    }

    /// Does the operation on both halves.
    pub fn halves(&mut self, ty: Ty, a: &[Val], run: impl Fn(&mut Self, Ty, &[Val]) -> Val) -> Val {
        let half = if ty == Ty::V512 { Ty::V256 } else { Ty::V128 };
        let [lo, hi] = [0, half.bytes()].map(|at| {
            let a: Vec<Val> = a.iter().map(|v| if self.ty(*v) == ty { self.part(*v, half, at) } else { *v }).collect();
            run(self, half, &a)
        });
        self.join(lo, hi)
    }

    /// All vectors with 128 bits that a value consists of.
    pub fn quarters(&mut self, p: Parts) -> Vec<Val> {
        let mut out = vec![];
        for v in p.all() {
            let size = self.ty(*v).bytes();
            for at in (0..size).step_by(16) {
                out.push(if size == 16 { *v } else { self.part(*v, Ty::V128, at) })
            }
        }
        out
    }

    /// The reverse, for a vector of this type.
    pub fn unite(&mut self, q: &[Val], ty: Ty) -> Parts {
        let (part, n) = self.split(ty);
        let size = part.bytes() as usize / 16;
        let all: Vec<Val> = (0..n)
            .map(|i| match &q[i * size..(i + 1) * size] {
                [a] => *a,
                [a, b] => self.join(*a, *b),
                [a, b, c, d] => {
                    let (lo, hi) = (self.join(*a, *b), self.join(*c, *d));
                    self.join(lo, hi)
                }
                _ => NONE,
            })
            .collect();
        Parts::of(&all)
    }

    fn param(&mut self, p: Part) -> Parts {
        let (ty, n) = self.split(p.ty);
        let mut add = |at, ty| {
            self.b.f.abi.params.push(Part { at, ty });
            self.b.f.new_param(ENTRY, ty)
        };
        match p.at {
            Spot::Stack(k) => {
                let list: Vec<Val> = (0..n).map(|i| add(Spot::Stack(k + (i as u32 * ty.bytes()) as i32), ty)).collect();
                Parts::of(&list)
            }
            Spot::St(_) => {
                let v = add(p.at, Ty::F80);
                Parts::of(&[self.b.pure(Op::Turn(Turn::Real), ty, &[v])])
            }
            Spot::Reg(_) if ty.is_float() => {
                let int = if ty == Ty::F32 { Ty::I32 } else { Ty::I64 };
                let v = add(p.at, int);
                Parts::of(&[self.raw(v, ty)])
            }
            Spot::Mask(_) => {
                let k = add(p.at, ty);
                Parts::of(&[self.from_mask(k)])
            }
            _ => Parts::of(&[add(p.at, ty)]),
        }
    }

    /// Adds what the value becomes to a list of arguments for these places.
    fn give(&mut self, p: Part, v: Val, to: &mut Vec<(Part, Val)>) {
        let x = self.parts(v);
        let ty = self.ty(x.v[0]);
        match p.at {
            Spot::Stack(k) => {
                for (i, v) in x.all().iter().enumerate() {
                    to.push((Part { at: Spot::Stack(k + (i as u32 * ty.bytes()) as i32), ty }, *v))
                }
            }
            Spot::St(_) if ty != Ty::F80 => {
                let v = self.b.pure(Op::Turn(Turn::Real), Ty::F80, &[x.v[0]]);
                to.push((Part { at: p.at, ty: Ty::F80 }, v))
            }
            Spot::Reg(_) if ty.is_float() => {
                let int = if ty == Ty::F32 { Ty::I32 } else { Ty::I64 };
                let v = self.raw(x.v[0], int);
                to.push((Part { at: p.at, ty: int }, v))
            }
            Spot::Mask(_) => {
                let k = self.to_mask(x.v[0]);
                to.push((Part { at: p.at, ty }, k))
            }
            _ => to.push((Part { at: p.at, ty }, x.v[0])),
        }
    }

    /// Results in the new form, and the number of the first one for each of the old ones.
    fn results(&self, all: &[Part]) -> (Vec<Part>, Vec<u32>) {
        let (mut out, mut first) = (vec![], vec![]);
        for p in all {
            first.push(out.len() as u32);
            let (ty, n) = self.split(p.ty);
            match p.at {
                Spot::Stack(k) => {
                    out.extend((0..n).map(|i| Part { at: Spot::Stack(k + (i as u32 * ty.bytes()) as i32), ty }))
                }
                Spot::St(_) => out.push(Part { at: p.at, ty: Ty::F80 }),
                Spot::Reg(_) if ty == Ty::F32 => out.push(Part { at: p.at, ty: Ty::I32 }),
                Spot::Reg(_) if ty == Ty::F64 => out.push(Part { at: p.at, ty: Ty::I64 }),
                _ => out.push(*p),
            }
        }
        (out, first)
    }

    fn call(&mut self, n: u32) {
        let c = &self.f.calls[n as usize];
        let skip = (c.to == pretend_ssa::To::Value) as usize;
        let mut args = vec![];
        for (p, a) in c.abi.params.iter().zip(&c.args[skip..]) {
            self.give(*p, *a, &mut args)
        }
        let target: Vec<Val> = c.args[..skip].iter().map(|v| self.one(*v)).collect();
        let rets = self.results(&c.abi.rets).0;
        let new = &mut self.b.f.calls[n as usize];
        new.args = target.into_iter().chain(args.iter().map(|a| a.1)).collect();
        new.abi.params = args.iter().map(|a| a.0).collect();
        new.abi.rets = rets
    }

    fn get(&mut self, v: Val, k: u32) -> Res<Parts> {
        let i = self.f.inst(v);
        let from = self.one(i.a[0]);
        let ty = i.ty;
        let Op::Call(c) = self.f.op(i.a[0]) else {
            if self.split(ty).1 > 1 {
                return Err("an instruction gives more than the registers hold".into());
            }
            let v = self.b.get(from, k, ty);
            return Ok(Parts::of(&[if self.is_mask(v) { self.from_mask(v) } else { v }]));
        };
        let rets = &self.f.calls[c as usize].abi.rets;
        let (all, first) = self.results(rets);
        let k = first[k as usize];
        let list: Vec<Val> = (0..self.split(ty).1 as u32)
            .map(|i| {
                let t = all[(k + i) as usize].ty;
                self.b.get(from, k + i, t)
            })
            .collect();
        if self.is_mask(list[0]) {
            return Ok(Parts::of(&[self.from_mask(list[0])]));
        }
        let t = self.ty(list[0]);
        Ok(match (t, ty.is_float()) {
            (Ty::F80, true) if ty != t => Parts::of(&[self.b.pure(Op::Turn(Turn::Real), ty, &list)]),
            (_, true) if t.is_int() => Parts::of(&[self.raw(list[0], ty)]),
            _ => Parts::of(&list),
        })
    }

    fn edge(&mut self, e: &Edge) -> Edge {
        let params = &self.f.block(e.to).params;
        let live = params.iter().zip(&e.args).filter(|x| self.live[x.0 .0 as usize]);
        Edge { to: e.to, args: live.flat_map(|x| self.parts(*x.1).all().to_vec()).collect() }
    }

    fn end(&mut self, end: &End) -> Res<End> {
        Ok(match end {
            End::Open => return Err("a block has no end".into()),
            End::Jump(e) => End::Jump(self.edge(e)),
            End::If(c, x, y) => End::If(self.one(*c), self.edge(x), self.edge(y)),
            End::Switch(v, all, other) => {
                let all = all.iter().map(|(n, e)| (*n, self.edge(e))).collect();
                End::Switch(self.one(*v), all, other.as_ref().map(|e| self.edge(e)))
            }
            End::Ret(all) => {
                let mut list = vec![];
                for (p, v) in self.f.abi.rets.iter().zip(all) {
                    self.give(*p, *v, &mut list)
                }
                self.b.f.abi.rets = list.iter().map(|x| x.0).collect();
                End::Ret(list.into_iter().map(|x| x.1).collect())
            }
            End::Tail(n) => {
                self.call(*n);
                End::Tail(*n)
            }
            End::Stop => End::Stop,
            End::Lost(to, all) => {
                let mut list = vec![];
                for (at, v) in all {
                    self.give(Part { at: *at, ty: self.f.ty(*v) }, *v, &mut list)
                }
                End::Lost(self.one(*to), list.into_iter().map(|x| (x.0.at, x.1)).collect())
            }
        })
    }

    fn inst(&mut self, v: Val) -> Res<Parts> {
        let i = *self.f.inst(v);
        let (ty, a) = (i.ty, i.a);
        let (part, n) = self.split(ty);
        let single = |v: Val| Parts::of(&[v]);
        let from = if a[0] == NONE { ty } else { self.f.ty(a[0]) };
        Ok(match i.op {
            Op::Param => return Err("a parameter in the middle of a block".into()),
            Op::Undef => {
                let v = self.b.undef(part);
                Parts::of(&vec![v; n])
            }
            Op::Wide(k) if n > 1 => {
                let b = self.f.wide[k as usize];
                let size = part.bytes() as usize;
                let list: Vec<Val> =
                    (0..n).map(|i| self.con(part, bytes(&from_bytes(&b[i * size..(i + 1) * size])))).collect();
                Parts::of(&list)
            }
            Op::Con(_) | Op::Real(_) | Op::Wide(_) | Op::Stack(_) | Op::Image(_) => single(self.b.pure(i.op, ty, &[])),
            Op::Alloc | Op::Release => single(self.b.add(i.op, ty, &[self.one(a[0])])),
            Op::Call(k) => {
                self.call(k);
                single(self.b.effect(i.op))
            }
            Op::Native(k) => {
                let old = &self.f.natives[k as usize];
                if old.args.iter().any(|a| self.parts(*a).n != 1) {
                    return Err("an instruction takes more than the registers hold".into());
                }
                let args = old.ins.iter().zip(&old.args).map(|(p, a)| match p {
                    Place::Fixed(Spot::Mask(_)) => self.to_mask(self.one(*a)),
                    _ => self.one(*a),
                });
                let args = args.collect();
                self.b.f.natives[k as usize].args = args;
                single(self.b.effect(i.op))
            }
            Op::Get(k) => return self.get(v, k),
            Op::Load(m) => {
                let at = self.one(a[0]);
                let size = part.bytes() as u64;
                let list: Vec<Val> = (0..n as u64)
                    .map(|i| {
                        let p = self.b.with(Op::Add, at, i * size);
                        self.b.load(m, part, p)
                    })
                    .collect();
                Parts::of(&list)
            }
            Op::Store(m) => {
                let (at, x) = (self.one(a[0]), self.parts(a[1]));
                let mut last = NONE;
                for (i, v) in x.all().iter().enumerate() {
                    let p = self.b.with(Op::Add, at, i as u64 * part.bytes() as u64);
                    last = self.b.store(m, p, *v)
                }
                single(last)
            }
            Op::LoadMask(m, l) => self.load_mask(m, l, ty, a),
            Op::StoreMask(m, l) => {
                self.store_mask(m, l, ty, a);
                single(NONE)
            }
            Op::Select => {
                let (c, x, y) = (self.one(a[0]), self.parts(a[1]), self.parts(a[2]));
                let list: Vec<Val> =
                    x.all().iter().zip(y.all()).map(|(x, y)| self.b.pure(Op::Select, part, &[c, *x, *y])).collect();
                Parts::of(&list)
            }
            Op::Raw => single(self.raw(self.one(a[0]), ty)),
            Op::Float(o) if ty == Ty::F80 && !o.is_for(ty) => {
                return Err(format!("no x87 instruction does {o:?}"));
            }
            Op::Float(o) if ty != Ty::F80 => {
                let a: Vec<Val> = a[..o.count()].iter().map(|v| self.one(*v)).collect();
                single(self.float(o, ty, ty, &a))
            }
            Op::Turn(t) => single(self.turn(t, from, ty, self.one(a[0]))),
            op if ty.is_vector() || !from.is_int() && !matches!(op, Op::Fcmp(_)) && from != Ty::F80 => {
                let list: Vec<Parts> = a[..op.count()].iter().map(|v| self.parts(*v)).collect();
                self.lanes(op, ty, from, &list)
            }
            op => {
                let list: Vec<Val> = a[..op.count()].iter().map(|v| self.one(*v)).collect();
                let v = self.b.pure(op, ty, &list);
                self.combine(op, v, &list);
                single(v)
            }
        })
    }

    /// Keeps the other form of a mask when masks are combined.
    fn combine(&mut self, op: Op, v: Val, a: &[Val]) {
        if !matches!(op, Op::And | Op::Or | Op::Xor | Op::Not) || self.masks.contains_key(&v) {
            return;
        }
        let all: Option<Vec<Mask>> = a.iter().map(|a| self.masks.get(a).copied()).collect();
        let Some(all) = all else { return };
        let (x, y) = (all[0], all[all.len() - 1]);
        if x.lane != y.lane || x.ty != y.ty || self.level == Level::Avx512 {
            return;
        }
        let list: Vec<Val> = (0..x.lanes.n as usize)
            .map(|i| match op {
                Op::Not => self.not(x.lanes.v[i]),
                _ => self.logic(op, x.lanes.v[i], y.lanes.v[i]),
            })
            .collect();
        self.masks.insert(v, Mask { lanes: Parts::of(&list), full: x.full && y.full, ..x });
    }

    /// Runs instructions with another way of rounding.
    pub fn rounded<T>(&mut self, r: Round, run: impl FnOnce(&mut Self) -> T) -> T {
        let Some(n) = [Round::Near, Round::Down, Round::Up, Round::Zero].iter().position(|x| *x == r) else {
            return run(self);
        };
        let old = std::mem::replace(&mut self.state, true);
        self.special(Code::Ldmxcsr_m32, Some(n as u8), &[], Ty::I32);
        let v = run(self);
        self.special(Code::Ldmxcsr_m32, Some(8), &[], Ty::I32);
        self.state = old;
        v
    }
}

const COMMUTES: [&str; 12] =
    ["padd", "pand", "por", "pxor", "pmul", "pcmpeq", "pmin", "pmax", "pavg", "andp", "xorp", "orp"];

fn letter(ty: Ty) -> u8 {
    match ty {
        Ty::V256 => b'y',
        Ty::V512 => b'z',
        Ty::I64 => b'q',
        t if t.is_int() => b'd',
        _ => b'x',
    }
}
