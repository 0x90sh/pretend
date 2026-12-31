//! Numbers in place of vectors of which only the lowest number matters. Instructions for one number
//! leave the rest of a register as it was, so that code without any vector seems to calculate with them.

use pretend_image::types::{Proto, Type, Types};
use pretend_image::Names;
use pretend_ssa::real::{Float, Turn};
use pretend_ssa::wide::get;
use pretend_ssa::{Bb, End, Func, Op, Spot, To, Ty, Val, ENTRY};
use std::collections::BTreeMap;

/// All bits of a vector are needed. Otherwise 0, 32 or 64.
const ALL: u32 = u32::MAX;
/// Rounds until everything is settled. Code that takes longer stays as it is.
const MOST_ROUNDS: usize = 200;

fn join(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, n) | (n, 0) => n,
        (a, b) if a == b => a,
        _ => ALL,
    }
}

fn float(bits: u32) -> Ty {
    if bits == 32 {
        Ty::F32
    } else {
        Ty::F64
    }
}

fn is_size(n: u32) -> bool {
    matches!(n, 32 | 64)
}

/// The size of a number whose sign, or all but its sign, a constant selects. 0 for other constants.
fn sign_of(b: &[u8]) -> u32 {
    let low = get(b, Ty::I64, 0);
    let size = match (low, low as u32) {
        (0x8000_0000_0000_0000 | 0x7fff_ffff_ffff_ffff, _) => 64,
        (_, 0x8000_0000 | 0x7fff_ffff) => 32,
        _ => 0,
    };
    if fits(b, size) {
        size
    } else {
        0
    }
}

/// Nothing is above the lowest number of this size.
fn is_alone(b: &[u8], size: u32) -> bool {
    b[size as usize / 8..].iter().all(|x| *x == 0)
}

/// A constant for one number of this size. Compilers often repeat it in every lane.
fn fits(b: &[u8], size: u32) -> bool {
    let n = size as usize / 8;
    is_size(size) && (is_alone(b, size) || b.chunks_exact(n).all(|c| *c == b[..n]))
}

/// How a vector becomes its lowest number.
enum Way {
    /// It gets another type.
    Keep,
    /// It is this number, or the lowest number of this vector.
    Same(Val),
    Through(Val),
    /// The bits of an integer, and a constant.
    Raw(Val),
    Real(u64),
    Choice(Val, Val),
    FromInt(Turn, Val),
    FromFloat(Val, u32),
    Sign(Float, Val),
    /// It stays a vector, and the number is taken out of it.
    Take,
}

struct Look<'a> {
    f: &'a Func,
    names: &'a Names,
    /// Numbers that are read from the start of a vector.
    sizes: Vec<u32>,
    /// Nothing calculated what is above the lowest number.
    blank: Vec<bool>,
    /// Size of the lowest number, judging by what made it.
    made: Vec<u32>,
    /// Something tells that there is only one number, more than a constant with the same one in every lane.
    sure: Vec<bool>,
    need: Vec<u32>,
    live: Vec<bool>,
    /// Needed bits of the results of calls.
    gets: BTreeMap<(Val, u32), u32>,
    rets: Vec<u32>,
}

/// The size of the number that a declaration tells, or all bits.
fn told(t: &Type, types: &Types) -> u32 {
    match types.plain(t) {
        Type::Float(n @ (4 | 8)) => *n as u32 * 8,
        Type::Void => 0,
        _ => ALL,
    }
}

impl<'a> Look<'a> {
    fn proto(&self, at: u64, params: usize) -> Option<&'a Proto> {
        let p = self.names.functions.get(&at)?.proto.as_ref()?;
        (p.params.len() == params || p.more && p.params.len() < params).then_some(p)
    }

    /// The proto of the function that a call goes to.
    fn callee(&self, n: u32) -> Option<&'a Proto> {
        let c = &self.f.calls[n as usize];
        match c.to {
            To::Code(a) | To::Import(a) => self.proto(a, c.abi.params.len()),
            To::Value => None,
        }
    }

    fn is_vector(&self, v: Val) -> bool {
        self.f.ty(v).is_vector()
    }

    /// The bytes of a constant vector.
    fn constant(&self, v: Val) -> Option<&'a [u8]> {
        let f = self.f;
        match f.op(v) {
            Op::Wide(n) => Some(&f.wide[n as usize][..f.ty(v).bytes() as usize]),
            _ => None,
        }
    }

    /// On 64-bit Windows vectors are passed in memory, a register holds one number.
    fn passes_numbers(&self) -> bool {
        self.names.types.windows && self.f.bits == 64
    }

    fn is_number_by_convention(&self, v: Val) -> bool {
        let is_param = || self.f.blocks[ENTRY.0 as usize].params.contains(&v);
        self.passes_numbers() && self.is_vector(v) && is_param()
    }

    /// The size of the only number in values that are passed on together. `sure` if there cannot be more.
    fn size_of(&self, all: &[Val], sure: bool) -> u32 {
        if all.iter().any(|v| !self.blank[v.0 as usize]) || !sure && !all.iter().any(|v| self.sure[v.0 as usize]) {
            return ALL;
        }
        let size = all.iter().fold(0, |n, v| join(n, self.made[v.0 as usize]));
        let known = is_size(size) || !all.iter().any(|v| self.is_number_by_convention(*v));
        match (size, known) {
            (0, false) => 64,
            (0, true) => ALL,
            (n, _) => n,
        }
    }

    /// What is known about the origin of all vectors. Whether that came to an end.
    fn origins(&mut self) -> bool {
        let f = self.f;
        for v in f.blocks.iter().flat_map(|b| &b.insts) {
            if let (Op::Lane(0), t) = (f.op(*v), f.ty(*v)) {
                if t.is_float() {
                    let n = &mut self.sizes[f.args(*v)[0].0 as usize];
                    *n = join(*n, t.bits())
                }
            }
        }
        let own = self.proto(f.at, f.abi.params.len());
        for (i, v) in f.blocks[ENTRY.0 as usize].params.iter().enumerate() {
            let given = own.and_then(|p| p.params.get(i)).map(|p| told(&p.1, &self.names.types));
            let there = f.abi.params.get(i).is_some_and(|p| matches!(p.at, Spot::Vec(_)));
            self.blank[v.0 as usize] = there && given != Some(ALL);
            self.made[v.0 as usize] = given.filter(|n| is_size(*n)).unwrap_or(self.sizes[v.0 as usize]);
            self.sure[v.0 as usize] = is_size(self.made[v.0 as usize]) || self.is_number_by_convention(*v)
        }
        for _ in 0..MOST_ROUNDS {
            let mut changed = false;
            for b in &f.blocks {
                for v in b.insts.iter().filter(|v| f.ty(**v).is_vector()) {
                    let (blank, made) = self.origin(*v);
                    changed |= self.learn(*v, blank, made, self.tells(*v))
                }
                for e in b.end.edges() {
                    for (p, v) in f.block(e.to).params.iter().zip(&e.args).filter(|x| f.ty(*x.0).is_vector()) {
                        let (i, size) = (v.0 as usize, self.sizes[p.0 as usize]);
                        let sure = self.sure[i] || size != 0;
                        changed |= self.learn(*p, self.blank[i], join(self.made[i], size), sure)
                    }
                }
            }
            if !changed {
                return true;
            }
        }
        false
    }

    fn learn(&mut self, v: Val, blank: bool, made: u32, sure: bool) -> bool {
        let i = v.0 as usize;
        let new = (self.blank[i] && blank, join(self.made[i], made), self.sure[i] || sure);
        let changed = new != (self.blank[i], self.made[i], self.sure[i]);
        (self.blank[i], self.made[i], self.sure[i]) = new;
        changed
    }

    /// Whether the origin of a vector tells that it holds one number. The sign of one number and the signs of
    /// all lanes are changed with the same constant, so that alone tells nothing.
    fn tells(&self, v: Val) -> bool {
        let f = self.f;
        let of = |x: &Val| match self.constant(*x) {
            Some(b) => sign_of(b) != 0 && is_alone(b, sign_of(b)),
            None => self.sure[x.0 as usize],
        };
        let own = match f.op(v) {
            Op::Put(0) if !self.is_vector(f.args(v)[1]) => true,
            Op::Get(i) => self.returned(v, i).is_some_and(is_size),
            Op::And | Op::Or | Op::Xor => f.args(v).iter().any(of),
            Op::Wide(_) => self.made[v.0 as usize] != 0,
            _ => f.args(v).iter().any(|x| self.sure[x.0 as usize]),
        };
        own || self.sizes[v.0 as usize] != 0
    }

    /// The size that a declaration tells for a result of a call.
    fn returned(&self, v: Val, i: u32) -> Option<u32> {
        let Op::Call(n) = self.f.op(self.f.args(v)[0]) else { return None };
        self.callee(n).filter(|_| i == 0).map(|p| told(&p.ret, &self.names.types))
    }

    fn origin(&self, v: Val) -> (bool, u32) {
        let f = self.f;
        let a = f.args(v);
        let of = |v: Val| (self.blank[v.0 as usize], self.made[v.0 as usize]);
        let (blank, made) = match f.op(v) {
            Op::Undef => (true, 0),
            Op::Put(0) if self.is_vector(a[1]) => (of(a[0]).0 && of(a[1]).0, of(a[1]).1),
            Op::Put(0) => (of(a[0]).0, if f.ty(a[1]).is_float() { f.ty(a[1]).bits() } else { 0 }),
            Op::Lane(0) => of(a[0]),
            Op::Wide(n) => {
                let b = &f.wide[n as usize][..f.ty(v).bytes() as usize];
                let size = if b[4..8] != [0; 4] { 64 } else { 32 * (b[..4] != [0; 4]) as u32 };
                (b[8..].iter().all(|x| *x == 0), size)
            }
            Op::Select => (of(a[1]).0 && of(a[2]).0, join(of(a[1]).1, of(a[2]).1)),
            Op::EachTurn(from, to, _) if to.is_float() => {
                let one = match f.op(a[0]) {
                    Op::Put(0) => f.ty(f.args(a[0])[1]).bits() <= from.bits() && of(f.args(a[0])[0]).0,
                    _ => of(a[0]) == (true, from.bits()),
                };
                (one, to.bits())
            }
            Op::And | Op::Or | Op::Xor => {
                let (masks, own): (Vec<Val>, Vec<Val>) = a.iter().copied().partition(|x| self.constant(*x).is_some());
                let first = (true, self.sizes[v.0 as usize]);
                let start = own.iter().fold(first, |s, x| (s.0 && of(*x).0, join(s.1, of(*x).1)));
                masks.iter().filter_map(|x| self.constant(*x)).fold(start, |s, b| {
                    let one = if is_size(s.1) { fits(b, s.1) } else { fits(b, 32) || fits(b, 64) };
                    (s.0 && one, join(s.1, sign_of(b)))
                })
            }
            Op::Get(i) if matches!(f.op(a[0]), Op::Call(_)) => {
                let told = self.returned(v, i);
                (told != Some(ALL), told.filter(|n| is_size(*n)).unwrap_or(0))
            }
            _ => (false, 0),
        };
        (blank, join(made, self.sizes[v.0 as usize]))
    }

    /// What the function gives back.
    fn results(&mut self) {
        let f = self.f;
        let own = self.proto(f.at, f.abi.params.len());
        for (i, part) in f.abi.rets.iter().enumerate() {
            let given = own.filter(|_| i == 0).map(|p| told(&p.ret, &self.names.types));
            let lists = f.blocks.iter().filter_map(|b| if let End::Ret(l) = &b.end { l.get(i) } else { None });
            let all: Vec<Val> = lists.copied().filter(|v| f.op(*v) != Op::Undef).collect();
            self.rets.push(match given {
                _ if !part.ty.is_vector() => 0,
                Some(n) => n,
                None if all.is_empty() => 0,
                None => self.size_of(&all, false),
            })
        }
    }

    /// The numbers that a call gets in vector registers.
    fn passed(&self, n: u32) -> Vec<u32> {
        let c = &self.f.calls[n as usize];
        let (skip, proto) = (c.args.len() - c.abi.params.len(), self.callee(n));
        let one = |(i, v): (usize, &Val)| {
            let given = i.checked_sub(skip).and_then(|i| proto?.params.get(i));
            match given.map(|p| told(&p.1, &self.names.types)) {
                _ if !self.is_vector(*v) => 0,
                Some(n) if n != 0 => n,
                _ => self.size_of(&[*v], self.passes_numbers()),
            }
        };
        c.args.iter().enumerate().map(one).collect()
    }

    fn way(&self, v: Val, n: u32) -> Way {
        let f = self.f;
        let a = f.args(v);
        match f.op(v) {
            Op::Param | Op::Undef => Way::Keep,
            Op::Get(i) if self.gets.get(&(a[0], i)) == Some(&n) => Way::Keep,
            Op::Lane(0) => Way::Through(a[0]),
            Op::Put(0) if self.is_vector(a[1]) => Way::Through(a[1]),
            Op::Put(0) if f.ty(a[1]) == float(n) => Way::Same(a[1]),
            Op::Put(0) if f.ty(a[1]).is_int() && f.ty(a[1]).bits() == n => Way::Raw(a[1]),
            Op::Wide(w) => {
                let b = &f.wide[w as usize];
                let low = u64::from_le_bytes(std::array::from_fn(|i| b[i]));
                Way::Real(low & u64::MAX >> (64 - n))
            }
            Op::Select => Way::Choice(a[1], a[2]),
            Op::EachTurn(from, to, t) if to == float(n) => match (f.op(a[0]), t) {
                (Op::Put(0), Turn::FromS | Turn::FromU) if f.ty(f.args(a[0])[1]) == from => {
                    Way::FromInt(t, f.args(a[0])[1])
                }
                (_, Turn::Real) if from.is_float() => Way::FromFloat(a[0], from.bits()),
                _ => Way::Take,
            },
            Op::Xor | Op::And => {
                let mask = a.iter().position(|x| matches!(f.op(*x), Op::Wide(_)));
                let Some(i) = mask else { return Way::Take };
                let Way::Real(low) = self.way(a[i], n) else { return Way::Take };
                let sign = 1 << (n - 1);
                match f.op(v) {
                    Op::Xor if low == sign => Way::Sign(Float::Neg, a[1 - i]),
                    Op::And if low == sign - 1 => Way::Sign(Float::Abs, a[1 - i]),
                    _ => Way::Take,
                }
            }
            _ => Way::Take,
        }
    }

    fn ask(&mut self, v: Val, n: u32) -> bool {
        let i = v.0 as usize;
        let was = (self.need[i], self.live[i]);
        if self.is_vector(v) {
            self.need[i] = join(was.0, n);
            self.live[i] |= n != 0
        } else {
            self.live[i] = true
        }
        was != (self.need[i], self.live[i])
    }

    /// Which bits of all vectors are used. Whether that came to an end.
    fn needs(&mut self) -> bool {
        let f = self.f;
        for _ in 0..MOST_ROUNDS {
            let mut changed = false;
            for b in f.blocks.iter().rev() {
                changed |= self.end(&b.end);
                for v in b.insts.iter().rev() {
                    changed |= self.inst(*v)
                }
            }
            if !changed {
                return true;
            }
        }
        false
    }

    fn end(&mut self, end: &End) -> bool {
        let f = self.f;
        let mut changed = false;
        for e in end.edges() {
            for (p, v) in f.block(e.to).params.iter().zip(&e.args) {
                if self.live[p.0 as usize] {
                    changed |= self.ask(*v, self.need[p.0 as usize])
                }
            }
        }
        match end {
            End::If(v, ..) | End::Switch(v, ..) => changed |= self.ask(*v, ALL),
            End::Ret(l) => {
                for (i, v) in l.iter().enumerate() {
                    changed |= self.ask(*v, self.rets.get(i).copied().unwrap_or(ALL))
                }
            }
            End::Lost(v, l) => {
                changed |= self.ask(*v, ALL);
                l.iter().for_each(|x| changed |= self.ask(x.1, ALL))
            }
            End::Tail(n) => changed |= self.call(*n),
            _ => {}
        }
        changed
    }

    fn call(&mut self, n: u32) -> bool {
        let sizes = self.passed(n);
        let mut changed = false;
        for (v, n) in self.f.calls[n as usize].args.iter().zip(sizes) {
            changed |= self.ask(*v, n)
        }
        changed
    }

    fn inst(&mut self, v: Val) -> bool {
        let f = self.f;
        if !self.live[v.0 as usize] && f.may_drop(v) {
            return false;
        }
        let (n, a) = (self.need[v.0 as usize], f.args(v));
        let mut changed = false;
        match f.op(v) {
            Op::Call(c) => return self.call(c),
            Op::Native(c) => f.natives[c as usize].args.iter().for_each(|v| changed |= self.ask(*v, ALL)),
            Op::Get(i) => {
                let all = self.gets.entry((a[0], i)).or_default();
                let new = join(*all, n);
                changed = std::mem::replace(all, new) != new;
                changed |= self.ask(a[0], ALL)
            }
            Op::Lane(0) if !self.is_vector(v) && is_size(f.ty(v).bits()) => changed = self.ask(a[0], f.ty(v).bits()),
            Op::Put(0) if is_size(n) && n <= f.ty(a[1]).bits() && !matches!(self.way(v, n), Way::Take) => {
                changed = self.ask(a[1], n)
            }
            _ if self.is_vector(v) && is_size(n) => match self.way(v, n) {
                Way::Through(x) | Way::Sign(_, x) => changed = self.ask(x, n),
                Way::Choice(x, y) => {
                    changed = self.ask(a[0], ALL);
                    changed |= self.ask(x, n);
                    changed |= self.ask(y, n)
                }
                Way::FromInt(_, x) => changed = self.ask(x, ALL),
                Way::FromFloat(x, n) => changed = self.ask(x, n),
                _ => a.iter().for_each(|x| changed |= self.ask(*x, ALL)),
            },
            _ => a.iter().for_each(|x| changed |= self.ask(*x, ALL)),
        }
        changed
    }
}

/// The function with other values in place of some.
struct Change<'a> {
    l: Look<'a>,
    new: Func,
    /// Numbers that are taken out of vectors that stay, by vector and size.
    taken: BTreeMap<(Val, u32), Val>,
}

impl Change<'_> {
    fn take(&mut self, v: Val, n: u32) -> Val {
        if let Some(x) = self.taken.get(&(v, n)) {
            return *x;
        }
        let x = self.new.new_inst(Op::Lane(0), float(n), &[v], self.new.inst(v).from);
        self.taken.insert((v, n), x);
        x
    }

    /// The lowest number of a vector.
    fn number(&mut self, mut v: Val, n: u32) -> Val {
        loop {
            if self.l.need[v.0 as usize] != n {
                return self.take(v, n);
            }
            match self.l.way(v, n) {
                Way::Through(x) => v = x,
                Way::Same(x) => match self.source(x) {
                    Some(from) => v = from,
                    None => return x,
                },
                Way::Take => return self.take(v, n),
                _ => return v,
            }
        }
    }

    /// The vector that a number is read from, if it becomes a number itself.
    fn source(&self, x: Val) -> Option<Val> {
        let f = self.l.f;
        let (Op::Lane(0), true) = (f.op(x), f.ty(x).is_float()) else { return None };
        Some(f.args(x)[0]).filter(|v| self.l.need[v.0 as usize] == f.ty(x).bits())
    }

    fn value(&mut self, x: Val) -> Val {
        match self.source(x) {
            Some(v) => self.number(v, self.l.f.ty(x).bits()),
            None => x,
        }
    }

    fn inst(&mut self, v: Val) {
        let f = self.l.f;
        let (n, i) = (self.l.need[v.0 as usize], v.0 as usize);
        if f.ty(v).is_vector() && is_size(n) {
            let way = self.l.way(v, n);
            let (op, args) = match way {
                Way::Through(_) | Way::Same(_) => return,
                Way::Keep => (f.op(v), f.args(v).to_vec()),
                Way::Raw(x) => (Op::Raw, vec![x]),
                Way::Real(b) => (Op::Real(b), vec![]),
                Way::Choice(x, y) => (Op::Select, vec![f.args(v)[0], self.number(x, n), self.number(y, n)]),
                Way::FromInt(t, x) => (Op::Turn(t), vec![x]),
                Way::FromFloat(x, from) => (Op::Turn(Turn::Real), vec![self.number(x, from)]),
                Way::Sign(o, x) => (Op::Float(o), vec![self.number(x, n)]),
                Way::Take => (f.op(v), f.args(v).to_vec()),
            };
            if !matches!(self.l.way(v, n), Way::Take) {
                self.new.insts[i].ty = float(n)
            }
            self.new.insts[i].op = op;
            args.iter().zip(&mut self.new.insts[i].a).for_each(|(x, a)| *a = *x);
        } else if let (Op::Lane(0), true) = (f.op(v), f.ty(v).is_int()) {
            let (from, bits) = (f.args(v)[0], f.ty(v).bits());
            if self.l.need[from.0 as usize] == bits {
                self.new.insts[i].op = Op::Raw;
                self.new.insts[i].a[0] = self.number(from, bits)
            }
        }
        for k in 0..self.new.args(v).len() {
            let x = self.new.args(v)[k];
            if (x.0 as usize) < f.insts.len() {
                let x = self.value(x);
                self.new.args_mut(v)[k] = x
            }
        }
    }

    fn call(&mut self, n: u32) {
        let sizes = self.l.passed(n);
        let skip = sizes.len() - self.new.calls[n as usize].abi.params.len();
        for (i, size) in sizes.into_iter().enumerate() {
            let v = self.l.f.calls[n as usize].args[i];
            let is_number = self.l.is_vector(v) && is_size(size);
            let x = if is_number { self.number(v, size) } else { self.value(v) };
            let c = &mut self.new.calls[n as usize];
            c.args[i] = x;
            if let (true, Some(i)) = (is_number, i.checked_sub(skip)) {
                c.abi.params[i].ty = float(size)
            }
        }
    }

    fn end(&mut self, b: Bb) {
        let f = self.l.f;
        let mut end = f.block(b).end.clone();
        for e in end.edges_mut() {
            for (p, v) in f.block(e.to).params.iter().zip(&mut e.args) {
                let n = self.l.need[p.0 as usize];
                *v = if f.ty(*p).is_vector() && is_size(n) { self.number(*v, n) } else { self.value(*v) }
            }
        }
        match &mut end {
            End::If(v, ..) | End::Switch(v, ..) => *v = self.value(*v),
            End::Ret(l) => {
                for (i, v) in l.iter_mut().enumerate() {
                    let n = self.l.rets.get(i).copied().unwrap_or(ALL);
                    *v = if f.ty(*v).is_vector() && is_size(n) { self.number(*v, n) } else { self.value(*v) }
                }
            }
            End::Lost(v, l) => {
                *v = self.value(*v);
                l.iter_mut().for_each(|x| x.1 = self.value(x.1))
            }
            End::Tail(n) => self.call(*n),
            _ => {}
        }
        self.new.block_mut(b).end = end
    }

    fn all(mut self) -> Func {
        let f = self.l.f;
        for b in f.ids() {
            for v in &f.block(b).params {
                let n = self.l.need[v.0 as usize];
                if f.ty(*v).is_vector() && is_size(n) {
                    self.new.insts[v.0 as usize].ty = float(n)
                }
            }
            for v in &f.block(b).insts {
                match f.op(*v) {
                    Op::Call(n) => self.call(n),
                    Op::Native(n) => {
                        for i in 0..f.natives[n as usize].args.len() {
                            let x = self.value(f.natives[n as usize].args[i]);
                            self.new.natives[n as usize].args[i] = x
                        }
                    }
                    _ => self.inst(*v),
                }
            }
            self.end(b)
        }
        let mut own: Vec<(usize, u32)> = vec![];
        for (i, v) in f.blocks[ENTRY.0 as usize].params.iter().enumerate() {
            let there = f.abi.params.get(i).is_some_and(|p| matches!(p.at, Spot::Vec(_)));
            match self.l.need[v.0 as usize] {
                _ if !f.ty(*v).is_vector() || !there => {}
                0 if self.l.is_number_by_convention(*v) => own.push((i, 64)),
                n if is_size(n) => own.push((i, n)),
                _ => {}
            }
        }
        for (i, n) in own {
            self.new.abi.params[i].ty = float(n);
            self.new.insts[f.blocks[ENTRY.0 as usize].params[i].0 as usize].ty = float(n)
        }
        for (i, n) in self.l.rets.iter().enumerate().filter(|x| is_size(*x.1)) {
            self.new.abi.rets[i].ty = float(*n)
        }
        for ((c, i), n) in self.l.gets.iter().filter(|x| is_size(*x.1)) {
            if let Op::Call(c) = f.op(*c) {
                if let Some(p) = self.new.calls[c as usize].abi.rets.get_mut(*i as usize) {
                    p.ty = float(*n)
                }
            }
        }
        self.place();
        self.new
    }

    /// Puts the new instructions behind the vectors that they read.
    fn place(&mut self) {
        for b in 0..self.new.blocks.len() {
            let old = std::mem::take(&mut self.new.blocks[b].insts);
            let after = |v: Val| [32, 64].into_iter().filter_map(move |n| Some((v, n)));
            let mut out: Vec<Val> = vec![];
            for v in self.new.blocks[b].params.iter().flat_map(|v| after(*v)) {
                out.extend(self.taken.get(&v))
            }
            for v in old {
                out.push(v);
                out.extend(after(v).filter_map(|k| self.taken.get(&k)))
            }
            self.new.blocks[b].insts = out
        }
    }
}

/// The same function, with numbers instead of vectors where nothing else is lost. New instructions
/// come behind the old ones in the list, which keep their numbers.
pub fn single(f: &Func, names: &Names) -> Option<Func> {
    if !f.insts.iter().any(|i| i.ty.is_vector()) {
        return None;
    }
    let n = f.insts.len();
    let mut l = Look {
        f,
        names,
        sizes: vec![0; n],
        blank: vec![true; n],
        made: vec![0; n],
        sure: vec![false; n],
        need: vec![0; n],
        live: vec![false; n],
        gets: BTreeMap::new(),
        rets: vec![],
    };
    if !l.origins() {
        return None;
    }
    l.results();
    if !l.needs() {
        return None;
    }
    let by_convention = |v: &Val| l.need[v.0 as usize] == 0 && l.is_number_by_convention(*v);
    if !l.need.iter().any(|n| is_size(*n)) && !f.blocks[ENTRY.0 as usize].params.iter().any(by_convention) {
        return None;
    }
    Some(Change { l, new: f.clone(), taken: BTreeMap::new() }.all())
}
